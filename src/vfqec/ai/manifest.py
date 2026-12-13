"""A signed manifest of the installed VFQEC package, to catch tampering and drift.

``create`` hashes every file of the installed package with SHA3-256 and signs the list
with a VFQEC signing key (post-quantum: ML-DSA, SLH-DSA or a composite). ``check``
verifies the signature and compares the install with it. For the strongest guarantee,
verify against a ``.vk`` kept off the machine (``--key``): a copy stored next to the
manifest only proves the manifest was not changed by someone without the signing key.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import vfqec
from vfqec.ai import audit, state
from vfqec.ai.safety import clean

CONTEXT = b"vfqec-ai-manifest-v1"


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def package_dir() -> Path:
    return Path(vfqec.__file__).resolve().parent


def build(root: Path | None = None) -> dict:
    root = root or package_dir()
    files = {}
    for path in sorted(root.rglob("*")):
        if "__pycache__" in path.parts or path.suffix in {".pyc", ".pyo"}:
            continue
        if path.is_file() and not path.is_symlink():
            files[path.relative_to(root).as_posix()] = hashlib.sha3_256(
                path.read_bytes()
            ).hexdigest()
    return {"package": "vfqec", "version": vfqec.__version__, "files": files}


def create(signing_key, root: Path | None = None) -> dict:
    doc = build(root)
    data = _canonical(doc)
    vk = signing_key.verify_key()
    home = state.home()
    state.write_private(home / "manifest.json", data)
    state.write_private(home / "manifest.sig", signing_key.sign(data, CONTEXT))
    state.write_private(home / "manifest.vk", vk.to_bytes())
    audit.record("manifest-created", files=len(doc["files"]), fingerprint=vk.fingerprint())
    return {
        "files": len(doc["files"]),
        "algorithm": vk.algorithm.name,
        "fingerprint": vk.fingerprint(),
    }


def check(verify_key=None, root: Path | None = None) -> dict:
    from vfqec.pqc import sign

    def result(status, summary, **details):
        return {"check": "integrity", "status": status, "summary": summary, "details": details}

    home = state.home()
    try:
        data = (home / "manifest.json").read_bytes()
    except OSError:
        return result("skipped", "no signed manifest; create one with 'vfqec ai manifest create'")
    try:
        signature = (home / "manifest.sig").read_bytes()
        vk = verify_key or sign.VerifyKey.from_bytes((home / "manifest.vk").read_bytes())
    except (OSError, ValueError):
        return result("fail", "manifest signature or key is missing or unreadable")
    signer = {
        "algorithm": vk.algorithm.name,
        "fingerprint": vk.fingerprint(),
        "key": "supplied" if verify_key else "stored copy",
    }
    if not vk.verify(data, signature, CONTEXT):
        return result("fail", "manifest signature is invalid", signer=signer)
    try:
        signed = json.loads(data)["files"]
    except (ValueError, KeyError):
        return result("fail", "manifest is malformed", signer=signer)
    current = build(root)["files"]
    changed = sorted(k for k in signed.keys() & current.keys() if signed[k] != current[k])
    removed = sorted(signed.keys() - current.keys())
    added = sorted(current.keys() - signed.keys())
    details = {
        "signer": signer,
        "files": len(signed),
        "changed": [clean(p) for p in changed[:50]],
        "removed": [clean(p) for p in removed[:50]],
        "added": [clean(p) for p in added[:50]],
    }
    if changed or removed or added:
        n = len(changed) + len(removed) + len(added)
        return result("fail", f"{n} installed files differ from the signed manifest", **details)
    return result("ok", f"all {len(signed)} files match the signed manifest", **details)
