"""Health checks that return metadata only. Each returns a dict with ``status`` set to
``ok``, ``warn``, ``fail`` or ``skipped``, a one-line ``summary`` and ``details``."""

from __future__ import annotations

import datetime as dt
import hashlib
import os
import platform
import re
import stat
import sys
from importlib import metadata
from pathlib import Path

import vfqec
from vfqec.ai import state
from vfqec.ai.safety import clean

STATUS_ORDER = {"skipped": 0, "ok": 1, "warn": 2, "fail": 3}

# Embedded known-answer digests: SHA3-256 of keys derived from fixed seeds. They were
# produced by OpenSSL and match the readable reference, which passes NIST's ACVP vectors.
KAT = {
    "SHA3-256(abc)": "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
    "ML-KEM-768 from seed": "a24e16d8f8f9383a95b77050f4d9fd2f5733eec1d63ef3c23ebf9918173669a7",
    "ML-KEM-1024 from seed": "61349e5c131a7e116a0463861d7d18663c5627c38c7147ddaadfd48acd7a4535",
    "ML-DSA-65 from seed": "1800725067e388d837d911fe4f66101cc1961b1bb755030dc574272cfb00013f",
    "X-Wing from seed": "02ed14d55121ca47e2aa279a7fdba9867f7d9bbc3c5ab4f004f94354565c8158",
}


def _result(name: str, status: str, summary: str, **details) -> dict:
    return {"check": name, "status": status, "summary": summary, "details": details}


def environment() -> dict:
    details = {
        "vfqec": vfqec.__version__,
        "python": platform.python_version(),
        "system": platform.system(),
        "machine": platform.machine(),
    }
    try:
        import cryptography
        from cryptography.hazmat.backends.openssl.backend import backend

        details["cryptography"] = cryptography.__version__
        details["openssl"] = backend.openssl_version_text()
    except Exception:  # noqa: BLE001 - report, never raise
        return _result("environment", "fail", "cryptography is not importable", **details)
    available = {}
    for module, cls in (
        ("mlkem", "MLKEM768PrivateKey"),
        ("mldsa", "MLDSA65PrivateKey"),
        ("x25519", "X25519PrivateKey"),
        ("ed25519", "Ed25519PrivateKey"),
    ):
        try:
            mod = __import__(f"cryptography.hazmat.primitives.asymmetric.{module}", fromlist=[cls])
            getattr(mod, cls)
            available[module] = True
        except (ImportError, AttributeError):
            available[module] = False
    details["algorithms"] = available
    missing = [k for k, v in available.items() if not v]
    if missing:
        return _result("environment", "fail", "OpenSSL lacks " + ", ".join(missing), **details)
    return _result(
        "environment",
        "ok",
        f"VFQEC {vfqec.__version__} on Python {details['python']}, {details['openssl']}",
        **details,
    )


def known_answers() -> dict[str, bool]:
    from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

    from vfqec.pqc import kem

    seed64, seed32 = bytes(range(64)), bytes(range(32))
    produced = {
        "SHA3-256(abc)": b"abc",
        "ML-KEM-768 from seed": mlkem.MLKEM768PrivateKey.from_seed_bytes(seed64)
        .public_key()
        .public_bytes_raw(),
        "ML-KEM-1024 from seed": mlkem.MLKEM1024PrivateKey.from_seed_bytes(seed64)
        .public_key()
        .public_bytes_raw(),
        "ML-DSA-65 from seed": mldsa.MLDSA65PrivateKey.from_seed_bytes(seed32)
        .public_key()
        .public_bytes_raw(),
        "X-Wing from seed": kem.KEMS["X-Wing"].public_key(seed32),
    }
    return {k: hashlib.sha3_256(v).hexdigest() == KAT[k] for k, v in produced.items()}


def self_test() -> dict:
    """Known answers, OpenSSL-vs-reference interoperability, round trips, tamper checks."""
    from vfqec.pqc.cli import selftest

    try:
        results = {"KAT " + k: v for k, v in known_answers().items()} | selftest()
    except Exception as exc:  # noqa: BLE001
        return _result("self_test", "fail", "self-test crashed: " + type(exc).__name__)
    failed = sorted(k for k, ok in results.items() if not ok)
    if failed:
        return _result(
            "self_test",
            "fail",
            f"{len(failed)} of {len(results)} checks failed",
            failed=failed,
            passed=len(results) - len(failed),
        )
    return _result("self_test", "ok", f"all {len(results)} checks passed", passed=len(results))


_PIN = re.compile(r"^\s*([A-Za-z0-9_.-]+)(\[[^\]]*\])?\s*==\s*([^\s;]+)")


def _pins() -> dict[str, str]:
    try:
        requires = metadata.requires("vfqec") or []
    except metadata.PackageNotFoundError:
        requires = []
        pyproject = Path(vfqec.__file__).resolve().parents[2] / "pyproject.toml"
        if pyproject.is_file():
            import tomllib

            requires = tomllib.loads(pyproject.read_text())["project"]["dependencies"]
    pins = {}
    for req in requires:
        if "extra ==" in req:
            continue
        m = _PIN.match(req)
        if m:
            pins[m.group(1)] = m.group(3)
    return pins


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def dependencies(settings: state.Settings | None = None, *, osv=None) -> dict:
    """Installed versions against VFQEC's pins; optional OSV advisories (opt-in network)."""
    pins = _pins()
    if not pins:
        return _result("dependencies", "skipped", "no pinned requirements found")
    drift, missing, installed = {}, [], {}
    for name, want in sorted(pins.items()):
        try:
            have = metadata.version(name)
        except metadata.PackageNotFoundError:
            missing.append(name)
            continue
        installed[name] = have
        if have != want:
            drift[name] = {"pinned": want, "installed": have}
    details: dict = {"pinned": len(pins), "drift": drift, "missing": missing}
    advisories: dict = {}
    if settings is not None and settings.allow_network:
        advisories = (osv or osv_query)(installed)
        details["advisories"] = advisories
    if advisories:
        status, summary = "fail", f"{len(advisories)} installed packages have known advisories"
    elif missing:
        status, summary = "fail", f"{len(missing)} pinned packages are not installed"
    elif drift:
        status, summary = "warn", f"{len(drift)} packages differ from VFQEC's pins"
    else:
        status, summary = "ok", f"all {len(pins)} pinned packages match"
    return _result("dependencies", status, summary, **details)


def osv_query(installed: dict[str, str]) -> dict:
    """Ask api.osv.dev about exact PyPI versions. Sends only package names and versions."""
    import httpx

    names = sorted(installed)
    queries = [
        {"package": {"ecosystem": "PyPI", "name": n}, "version": installed[n]} for n in names
    ]
    try:
        with httpx.Client(timeout=20) as client:
            response = client.post("https://api.osv.dev/v1/querybatch", json={"queries": queries})
            response.raise_for_status()
            results = response.json().get("results", [])
    except (httpx.HTTPError, ValueError):
        return {"_error": "OSV unavailable"}
    out = {}
    for name, result in zip(names, results, strict=False):
        ids = [clean(v.get("id", ""), 40) for v in (result or {}).get("vulns", [])][:20]
        if ids:
            out[name] = {"version": installed[name], "ids": ids}
    return out


KEY_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}
KEY_SUFFIXES = {".key", ".sk", ".pem", ".p8", ".p12", ".pfx"}
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", ".tox"}
MAX_FILES = 50_000


def _is_private_key(path: Path) -> str | None:
    try:
        with open(path, "rb") as handle:
            head = handle.read(4096)
    except OSError:
        return None
    if head[:5] == b"VFQKS":
        return "vfqec-kem-private"
    if head[:5] == b"VFQKD":
        return "vfqec-signing-private"
    if b"PRIVATE KEY-----" in head:
        return "pem-private"
    if path.suffix.lower() in {".p12", ".pfx"}:
        return "pkcs12"
    return None


def walk(root: Path, limit: int = MAX_FILES):
    seen = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            seen += 1
            if seen > limit:
                return
            yield Path(dirpath) / name


def keys(settings: state.Settings) -> dict:
    """Private keys under the roots that others can read, or that someone else owns."""
    if not settings.roots:
        return _result("keys", "skipped", "no roots configured")
    found, problems = 0, []
    uid = os.getuid() if hasattr(os, "getuid") else None
    for label in sorted(settings.roots):
        _, root, _ = settings.resolve(label)
        for path in walk(root):
            if path.name not in KEY_NAMES and path.suffix.lower() not in KEY_SUFFIXES:
                continue
            try:
                st = path.lstat()
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                continue
            kind = _is_private_key(path)
            if kind is None:
                continue
            found += 1
            issues = []
            if os.name == "posix" and st.st_mode & 0o077:
                issues.append("readable or writable by group or others")
            if uid is not None and st.st_uid != uid:
                issues.append("owned by another user")
            if issues:
                problems.append(
                    {
                        "path": clean(settings.label_path(label, root, path)),
                        "kind": kind,
                        "mode": oct(stat.S_IMODE(st.st_mode)),
                        "issues": issues,
                    }
                )
    status = "warn" if problems else "ok"
    summary = (
        f"{len(problems)} of {found} private keys have loose permissions"
        if problems
        else f"{found} private keys, all owner-only"
    )
    return _result("keys", status, summary, private_keys=found, problems=problems[:200])


def safe_finding(settings, label, root, f) -> dict:
    """An inventory finding without source text, so nothing from the file is quoted."""
    out = {
        "path": clean(settings.label_path(label, root, root / f.path)),
        "line": f.line,
        "kind": f.kind,
        "primitive": clean(f.primitive, 40),
        "family": f.family,
        "risk": f.risk,
        "quantum_vulnerable": f.quantum_vulnerable,
    }
    for key in ("rule", "bits", "curve", "not_after"):
        if key in f.detail:
            out[key] = clean(f.detail[key], 40)
    out["note"] = "unreadable key block" if f.primitive == "unparsed" else clean(f.note, 160)
    return out


def crypto_inventory(
    settings: state.Settings,
    reference: str | None = None,
    min_risk: str = "low",
    limit: int | None = None,
) -> dict:
    from vfqec.pqc import inventory

    if not settings.roots:
        return _result("crypto_inventory", "skipped", "no roots configured")
    targets = (
        [settings.resolve(reference)]
        if reference
        else [settings.resolve(label) for label in sorted(settings.roots)]
    )
    findings, totals = [], {k: 0 for k in inventory.RISK_ORDER}
    floor = inventory.RISK_ORDER[min_risk]
    for label, root, path in targets:
        for f in inventory.scan(path):
            totals[f.risk] += 1
            if inventory.RISK_ORDER[f.risk] >= floor:
                # scan() paths are relative to ``path``; rebase them onto the root
                f.path = (
                    (path / f.path).relative_to(root).as_posix()
                    if path.is_dir()
                    else (path.relative_to(root).as_posix())
                )
                findings.append(safe_finding(settings, label, root, f))
    findings.sort(key=lambda x: (-inventory.RISK_ORDER[x["risk"]], x["path"], x["line"] or 0))
    cap = min(limit or settings.max_findings, settings.max_findings)
    status = "fail" if totals["high"] else "warn" if totals["medium"] else "ok"
    summary = (
        f"{totals['high']} high, {totals['medium']} medium, {totals['low']} low risk "
        "crypto findings"
    )
    return _result(
        "crypto_inventory",
        status,
        summary,
        by_risk=totals,
        findings=findings[:cap],
        truncated=len(findings) > cap,
    )


def integrity() -> dict:
    from vfqec.ai import manifest

    return manifest.check()


def run_all(settings: state.Settings, *, include_self_test: bool = True) -> dict:
    checks = [environment()]
    if include_self_test:
        checks.append(self_test())
    checks += [dependencies(settings), integrity(), keys(settings), crypto_inventory(settings)]
    overall = max((c["status"] for c in checks), key=STATUS_ORDER.__getitem__)
    return {
        "generated_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "vfqec": vfqec.__version__,
        "overall": overall,
        "checks": checks,
    }


def short_report(report: dict) -> str:
    lines = [f"overall: {report['overall']}"]
    for c in report["checks"]:
        lines.append(f"[{c['status']:7}] {c['check']}: {c['summary']}")
    return "\n".join(lines)


if __name__ == "__main__":  # pragma: no cover
    print(short_report(run_all(state.Settings.load())), file=sys.stderr)
