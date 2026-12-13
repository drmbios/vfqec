"""Fix proposals: a model suggests, a person on the machine decides.

Tools can only *queue* a proposal. Nothing changes until someone runs
``vfqec ai approve ID`` locally; that command re-checks the target, so a file swapped
for a symlink or replaced after the proposal is refused. Patches are never applied by
VFQEC: approving one prints the ``git apply`` command for the person to run after review.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import secrets
import shlex
import stat
from pathlib import Path

from vfqec.ai import audit, checks, state
from vfqec.ai.safety import clean

KINDS = {
    "restrict_key_permissions": "make a private key file readable only by its owner (mode 600)",
    "patch": "a unified diff for a person to review and apply with git",
    "advice": "a note for the owner, such as which algorithm to migrate to",
}
MAX_PENDING = 50
MAX_PATCH = 64 * 1024
_ID = re.compile(r"^[0-9a-f]{12}$")
# Every header line through which git apply learns a path it will touch.
_DIFF_PATH = re.compile(r"^(?:---|\+\+\+) (.+?)(?:\t.*)?$", re.M)
_GIT_HEADER = re.compile(r"^diff --git (.*)$", re.M)
_GIT_PAIR = re.compile(r"^a/(\S+) b/(\S+)$")
_RENAME = re.compile(r"^(?:rename|copy) (?:from|to) (.+)$", re.M)


class ProposalError(ValueError):
    pass


def _dir() -> Path:
    path = state.home() / "proposals"
    path.mkdir(mode=0o700, exist_ok=True)
    return path


def _save(p: dict) -> None:
    state.write_private(_dir() / f"{p['id']}.json", (json.dumps(p, indent=2) + "\n").encode())


def list_proposals(status: str | None = None) -> list[dict]:
    out = []
    for path in sorted(_dir().glob("*.json")):
        p = state.read_json(path, None)
        if p and (status is None or p.get("status") == status):
            out.append(p)
    return sorted(out, key=lambda p: p["created"])


def get(proposal_id: str) -> dict:
    if not isinstance(proposal_id, str) or not _ID.match(proposal_id):
        raise ProposalError("proposal ids are 12 hex characters")
    p = state.read_json(_dir() / f"{proposal_id}.json", None)
    if p is None:
        raise ProposalError("no such proposal")
    return p


def patch_text(proposal_id: str) -> str:
    get(proposal_id)
    return (_dir() / f"{proposal_id}.patch").read_text(newline="")


def _key_target(settings, target: str):
    label, root, path = settings.resolve(target)
    st = path.lstat()
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ProposalError("target must be a regular file, not a link")
    if checks._is_private_key(path) is None:
        raise ProposalError("target is not a recognised private key")
    return label, root, path, st


def propose(
    settings, kind: str, target: str, reason: str, patch: str | None = None, source: str = "cli"
) -> dict:
    if kind not in KINDS:
        raise ProposalError(f"kind must be one of {sorted(KINDS)}")
    if len(list_proposals("pending")) >= MAX_PENDING:
        raise ProposalError("too many pending proposals; review or reject some first")
    proposal = {
        "id": secrets.token_hex(6),
        "created": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "kind": kind,
        "source": clean(source, 40),
        "reason": clean(reason or "", 500),
        "status": "pending",
    }
    if kind == "restrict_key_permissions":
        label, root, path, st = _key_target(settings, target)
        if not st.st_mode & 0o077:
            raise ProposalError("that key is already owner-only")
        proposal |= {
            "target": settings.label_path(label, root, path),
            "change": f"chmod 600 (now {oct(stat.S_IMODE(st.st_mode))})",
            "precondition": _identity(st),
        }
    elif kind == "patch":
        if not patch or len(patch.encode()) > MAX_PATCH:
            raise ProposalError(f"a patch is required and must be under {MAX_PATCH} bytes")
        label, root, base = settings.resolve(target)
        if not base.is_dir():
            raise ProposalError("a patch's target is a directory inside a root")
        files = sorted(_patch_paths(patch))
        if not files:
            raise ProposalError("the patch names no files")
        for name in files:
            settings.resolve(settings.label_path(label, root, base) + "/" + name)
        proposal |= {
            "target": settings.label_path(label, root, base),
            "change": f"patch touching {len(files)} file(s): "
            + ", ".join(clean(f, 80) for f in files[:10]),
        }
        # Stored byte for byte; clean_block is only for display ('vfqec ai show').
        state.write_private(_dir() / f"{proposal['id']}.patch", patch.encode())
    else:
        if target:
            label, root, path = settings.resolve(target)
            proposal["target"] = settings.label_path(label, root, path)
        else:
            proposal["target"] = ""
        proposal["change"] = "none (advice only)"
    _save(proposal)
    audit.record(
        "fix-proposed",
        id=proposal["id"],
        kind=kind,
        target=proposal["target"],
        source=proposal["source"],
    )
    return proposal


def _patch_paths(patch: str) -> set[str]:
    """Every path a patch names; refuses headers this parser cannot read reliably."""
    names = [m.rstrip("\r") for m in _DIFF_PATH.findall(patch)]
    names += [m.rstrip("\r") for m in _RENAME.findall(patch)]
    for header in _GIT_HEADER.findall(patch):
        pair = _GIT_PAIR.match(header.rstrip("\r"))
        if pair is None:
            raise ProposalError("unsupported diff --git header (quoted or spaced paths)")
        names += ["a/" + pair.group(1), "b/" + pair.group(2)]
    out = set()
    for name in names:
        if name.startswith('"'):
            raise ProposalError("quoted paths in patches are not supported")
        if name == "/dev/null":
            continue
        out.add(name[2:] if name[:2] in ("a/", "b/") else name)
    return out


def _identity(st) -> dict:
    """What must still match at approval: same file (device, inode; inode numbers can be
    reused, so also its change and modification times) and same contents size."""
    return {
        "dev": st.st_dev,
        "ino": st.st_ino,
        "ctime_ns": st.st_ctime_ns,
        "mtime_ns": st.st_mtime_ns,
        "size": st.st_size,
    }


def approve(settings, proposal_id: str) -> dict:
    p = get(proposal_id)
    if p["status"] != "pending":
        raise ProposalError(f"proposal is {p['status']}")
    outcome: dict = {}
    if p["kind"] == "restrict_key_permissions":
        label, root, path, st = _key_target(settings, p["target"])
        pre = p["precondition"]
        if _identity(st) != pre:
            raise ProposalError("the file was replaced after the proposal; not changing it")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        try:
            fst = os.fstat(fd)
            if _identity(fst) != pre:
                raise ProposalError("the file changed during approval; not changing it")
            try:
                if hasattr(os, "fchmod"):
                    os.fchmod(fd, 0o600)
                else:  # pragma: no cover - Windows has no POSIX modes
                    os.chmod(path, 0o600)
            except PermissionError:
                raise ProposalError(
                    "the file belongs to another user; ask its owner or an administrator"
                ) from None
        finally:
            os.close(fd)
        p["status"], outcome["applied"] = "applied", "mode set to 600"
    elif p["kind"] == "patch":
        _, root, base = settings.resolve(p["target"])
        p["status"] = "approved"
        command = shlex.join(["git", "-C", str(base), "apply", str(_dir() / (p["id"] + ".patch"))])
        outcome["next_step"] = f"review, then run: {command}"
    else:
        p["status"] = "acknowledged"
    p["decided"] = dt.datetime.now(dt.UTC).isoformat(timespec="seconds")
    _save(p)
    audit.record("fix-approved", id=p["id"], kind=p["kind"], status=p["status"])
    return p | outcome


def reject(proposal_id: str) -> dict:
    p = get(proposal_id)
    if p["status"] != "pending":
        raise ProposalError(f"proposal is {p['status']}")
    p["status"] = "rejected"
    p["decided"] = dt.datetime.now(dt.UTC).isoformat(timespec="seconds")
    _save(p)
    audit.record("fix-rejected", id=p["id"], kind=p["kind"])
    return p


MIGRATIONS = {
    "factoring": "replace RSA key exchange with ML-KEM-768 hybrid encryption (vfqec pqc "
    "keygen) and RSA signatures with ML-DSA-65+Ed25519 (vfqec pqc sign-keygen)",
    "discrete log": "replace finite-field DH/DSA with ML-KEM-768 or X-Wing, and ML-DSA",
    "elliptic curve": "move ECDH to X-Wing (X25519+ML-KEM-768) and ECDSA/EdDSA to "
    "ML-DSA-65+Ed25519, keeping the classical half during the transition",
}


def suggest(report: dict) -> list[dict]:
    """Rule-based suggestions from a check report. Nothing is queued."""
    out = []
    for c in report.get("checks", []):
        if c["check"] == "keys":
            for problem in c["details"].get("problems", []):
                out.append(
                    {
                        "kind": "restrict_key_permissions",
                        "target": problem["path"],
                        "reason": "; ".join(problem["issues"]),
                    }
                )
        elif c["check"] == "crypto_inventory":
            families = {}
            for f in c["details"].get("findings", []):
                if f["quantum_vulnerable"] and f["risk"] in ("high", "medium"):
                    families.setdefault(f["family"], []).append(f["path"])
            for family, paths in sorted(families.items()):
                out.append(
                    {
                        "kind": "advice",
                        "target": "",
                        "reason": f"{len(paths)} {family} findings: {MIGRATIONS[family]}",
                        "examples": sorted(set(paths))[:5],
                    }
                )
        elif c["check"] == "dependencies" and c["status"] in ("warn", "fail"):
            out.append(
                {
                    "kind": "advice",
                    "target": "",
                    "reason": "reinstall VFQEC's pinned dependencies from requirements.lock "
                    "and rerun 'vfqec ai check'",
                    "drift": c["details"].get("drift", {}),
                }
            )
        elif c["check"] in ("self_test", "integrity", "environment") and c["status"] == "fail":
            out.append(
                {
                    "kind": "advice",
                    "target": "",
                    "reason": f"{c['check']} failed ({c['summary']}); stop using this "
                    "install for real secrets until a person investigates",
                }
            )
    return out
