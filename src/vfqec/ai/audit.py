"""A hash-chained, append-only audit log of every tool call and fix decision.

Each entry carries the SHA-256 of the previous one, so editing or deleting a line breaks
the chain. A chain alone can be rewritten wholesale by someone with write access, so
``seal`` signs the current head with a VFQEC signing key (ML-DSA, SLH-DSA or a
composite); a verified seal proves every entry up to it is authentic.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
from contextlib import contextmanager

from vfqec.ai import state

GENESIS = "0" * 64
SEAL_CONTEXT = b"vfqec-ai-audit-seal-v1"


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def _path():
    return state.home() / "audit.jsonl"


@contextmanager
def _locked():
    lock = state.home() / "audit.lock"
    with open(lock, "a") as handle:
        try:
            import fcntl

            fcntl.flock(handle, fcntl.LOCK_EX)
        except ImportError:  # Windows: single-writer assumption
            pass
        yield


def _entries() -> list[dict]:
    try:
        lines = _path().read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    out = []
    for line in lines:
        try:
            out.append(json.loads(line))
        except ValueError:
            out.append({"corrupt": True})
    return out


def _hash(entry: dict) -> str:
    return hashlib.sha256(_canonical({k: v for k, v in entry.items() if k != "hash"})).hexdigest()


def record(event: str, **fields) -> dict:
    """Append one entry. ``fields`` must already be free of secrets."""
    with _locked():
        entries = _entries()
        prev = entries[-1].get("hash", GENESIS) if entries else GENESIS
        entry = {
            "seq": len(entries) + 1,
            "ts": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
            "event": event,
            **fields,
            "prev": prev,
        }
        entry["hash"] = _hash(entry)
        state.append_private(_path(), json.dumps(entry, sort_keys=True, ensure_ascii=True))
    return entry


def verify() -> dict:
    prev = GENESIS
    entries = _entries()
    for i, entry in enumerate(entries, 1):
        if entry.get("seq") != i or entry.get("prev") != prev or entry.get("hash") != _hash(entry):
            return {"ok": False, "entries": len(entries), "broken_at": i}
        prev = entry["hash"]
    return {"ok": True, "entries": len(entries), "head": prev}


def tail(limit: int = 20) -> list[dict]:
    return _entries()[-max(0, limit) :]


def seal(signing_key) -> dict:
    """Sign the current head; ``signing_key`` is a :class:`vfqec.pqc.sign.SigningKey`."""
    result = verify()
    if not result["ok"]:
        raise ValueError(f"audit chain broken at entry {result['broken_at']}; not sealing")
    body = {"entries": result["entries"], "head": result.get("head", GENESIS)}
    signature = signing_key.sign(_canonical(body), SEAL_CONTEXT)
    vk = signing_key.verify_key()
    seal_doc = body | {
        "algorithm": vk.algorithm.name,
        "fingerprint": vk.fingerprint(),
        "signature": base64.b64encode(signature).decode(),
    }
    state.write_private(state.home() / "audit.seal.json", _canonical(seal_doc))
    record("audit-sealed", entries=body["entries"], fingerprint=vk.fingerprint())
    return seal_doc


def check_seal(verify_key) -> dict:
    """The seal is valid and the log still holds exactly the sealed entries as a prefix."""
    doc = state.read_json(state.home() / "audit.seal.json", None)
    if not doc:
        return {"ok": False, "reason": "no seal"}
    body = {"entries": doc.get("entries"), "head": doc.get("head")}
    try:
        signature = base64.b64decode(doc.get("signature", ""), validate=True)
    except ValueError:
        return {"ok": False, "reason": "malformed seal"}
    if not verify_key.verify(_canonical(body), signature, SEAL_CONTEXT):
        return {"ok": False, "reason": "signature invalid"}
    entries = _entries()
    n = body["entries"]
    if not isinstance(n, int) or n > len(entries):
        return {"ok": False, "reason": "log shorter than the seal"}
    chain = verify()
    if not chain["ok"] and chain["broken_at"] <= n:
        return {"ok": False, "reason": f"sealed entry {chain['broken_at']} was altered"}
    head = entries[n - 1]["hash"] if n else GENESIS
    if head != body["head"]:
        return {"ok": False, "reason": "sealed head does not match the log"}
    return {"ok": True, "sealed_entries": n, "entries_after_seal": len(entries) - n}
