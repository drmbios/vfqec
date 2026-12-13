"""Crypto inventory: find quantum-vulnerable public-key cryptography in a source tree.

Migrating to post-quantum cryptography starts with knowing where classical public-key
crypto is used. :func:`scan` walks a directory and reports

* **certificates and keys** (PEM, DER, OpenSSH public keys), parsed with ``cryptography``:
  algorithm, size or curve, signature algorithm and expiry; and
* **source references**: API calls and configuration strings naming RSA, ECDSA, ECDH,
  EdDSA, X25519, finite-field DH or DSA, plus weak primitives
  (MD5, SHA-1, DES, RC4)  vfqec: crypto-ok
  and post-quantum algorithms already in use.

Each finding carries a risk level. Public-key algorithms based on factoring or discrete
logarithms are ``quantum-vulnerable``: Shor's algorithm breaks them on a large enough
quantum computer, and NIST IR 8547 (initial public draft, November 2024) proposes
deprecating them after 2030 and disallowing them after 2035. A certificate whose
classical key stays valid past 2030 is flagged ``high``.

The output is JSON, or a CycloneDX 1.6 cryptography bill of materials (CBOM) with
``cbom=True``. This is a defensive inventory: it reads files and reports what it finds;
it never tests or attacks the keys.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import os
import re
import stat
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed448, ed25519, rsa, x448, x25519

DEPRECATE_AFTER = dt.datetime(2031, 1, 1, tzinfo=dt.UTC)  # NIST IR 8547 draft: after 2030
DISALLOW_AFTER = dt.datetime(2036, 1, 1, tzinfo=dt.UTC)  # NIST IR 8547 draft: after 2035

RISK_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3}

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", ".tox"}
MAX_FILE_BYTES = 2_000_000
# A line containing this marker (or, for a PEM block, its BEGIN line or the line
# before) is left out of the inventory, e.g. a scanner's own rules or test fixtures.
SUPPRESS = "vfqec: crypto-ok"
SOURCE_SUFFIXES = {
    ".py", ".js", ".mjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".kt", ".scala",
    ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".rb", ".php", ".swift", ".m", ".sh",
    ".yaml", ".yml", ".toml", ".json", ".ini", ".cfg", ".conf", ".tf", ".xml", ".properties",
    ".env", ".md", ".txt",
}  # fmt: skip
KEY_SUFFIXES = {".pem", ".crt", ".cer", ".der", ".key", ".pub", ".p8", ".csr"}
DOC_SUFFIXES = {".md", ".txt"}


@dataclass(frozen=True)
class Rule:
    id: str
    primitive: str
    family: str
    risk: str
    pattern: re.Pattern
    note: str


def _rule(id, primitive, family, risk, pattern, note):
    return Rule(id, primitive, family, risk, re.compile(pattern), note)


_QV = "quantum-vulnerable public-key algorithm (Shor); plan migration to ML-KEM or ML-DSA"
RULES = (
    _rule(
        "rsa",
        "RSA",
        "factoring",
        "medium",
        r"\bRSA(?:_|-|\b)|\brsa\.generate_private_key|RSA_generate_key|ssh-rsa\b"
        r"|KeyPairGenerator\.getInstance\(\"RSA|\bRS(?:256|384|512)\b|\bPS(?:256|384|512)\b",
        _QV,
    ),
    _rule(
        "ecdsa",
        "ECDSA",
        "elliptic curve",
        "medium",
        r"\bECDSA\b|\becdsa\b|ecdsa-sha2-nistp|\bES(?:256|384|512)K?\b|ec\.ECDSA\(",
        _QV,
    ),
    _rule(
        "ecdh",
        "ECDH",
        "elliptic curve",
        "medium",
        r"\bECDHE?\b|\becdh\b|ec\.ECDH\(|ecdh-sha2-nistp",
        _QV,
    ),
    _rule(
        "curve",
        "named elliptic curve",
        "elliptic curve",
        "medium",
        r"\b(?:secp256r1|prime256v1|secp384r1|secp521r1|secp256k1|P-256|P-384|P-521"
        r"|brainpoolP\d+r1)\b|ec\.SECP\d+[RK]1",
        _QV,
    ),
    _rule(
        "eddsa",
        "EdDSA",
        "elliptic curve",
        "medium",
        r"\bEd25519\b|\bed25519\b|\bEd448\b|ssh-ed25519\b|\bEdDSA\b",
        _QV,
    ),
    _rule(
        "x25519",
        "X25519/X448",
        "elliptic curve",
        "medium",
        r"\b[Xx]25519\b|\b[Xx]448\b|curve25519",
        _QV,
    ),
    _rule(
        "ffdh",
        "Diffie-Hellman",
        "discrete log",
        "medium",
        r"\bDHE?_RSA\b|\bdh\.generate_parameters|\bDiffie-?Hellman\b|\bffdhe\d+\b|diffie-hellman-group",
        _QV,
    ),
    _rule(
        "dsa",
        "DSA",
        "discrete log",
        "medium",
        r"(?<![-_A-Za-z])DSA\b(?![-_])|\bdsa\.generate_private_key|ssh-dss\b",
        _QV,
    ),
    _rule(
        "md5",  # vfqec: crypto-ok
        "MD5",  # vfqec: crypto-ok
        "hash",
        "high",
        r"\bMD5\b|\bmd5\b|hashlib\.md5",  # vfqec: crypto-ok
        "broken hash: collisions are practical today, independent of quantum computing",
    ),
    _rule(
        "sha1",  # vfqec: crypto-ok
        "SHA-1",  # vfqec: crypto-ok
        "hash",
        "high",
        r"\bSHA-?1\b|\bsha1\b|hashlib\.sha1",  # vfqec: crypto-ok
        "broken for collision resistance today; never use for signatures",
    ),
    _rule(
        "des",
        "DES/3DES",  # vfqec: crypto-ok
        "symmetric",
        "high",
        r"\b(?:3DES|TripleDES|DES-EDE3?|DES_CBC|DES-CBC)\b",  # vfqec: crypto-ok
        "obsolete 64-bit block cipher",
    ),
    _rule(
        "rc4",
        "RC4",  # vfqec: crypto-ok
        "symmetric",
        "high",
        r"\bRC4\b|\bARC4\b|\barcfour\b",  # vfqec: crypto-ok
        "broken stream cipher",
    ),
    _rule(
        "pqc",
        "post-quantum",
        "post-quantum",
        "info",
        r"\bML-?KEM\b|\bML-?DSA\b|\bSLH-?DSA\b|\bKyber\d*\b|\bDilithium\d*\b|\bSPHINCS\+?"
        r"|\bFrodoKEM\b|\bX-?Wing\b|X25519MLKEM768|\bFalcon-?\d+\b|\bHQC\b|\bXMSS\b|\bLMS\b",
        "post-quantum algorithm already in use",
    ),
)


@dataclass
class Finding:
    path: str
    kind: str  # "certificate", "public-key", "private-key", "source"
    primitive: str
    family: str
    risk: str
    note: str
    line: int | None = None
    detail: dict = field(default_factory=dict)

    @property
    def quantum_vulnerable(self) -> bool:
        return self.family in {"factoring", "discrete log", "elliptic curve"}


def _key_info(key) -> tuple[str, str, dict]:
    """Return ``(primitive, family, detail)`` for a public or private key object."""
    if isinstance(key, rsa.RSAPublicKey | rsa.RSAPrivateKey):
        return "RSA", "factoring", {"bits": key.key_size}
    if isinstance(key, ec.EllipticCurvePublicKey | ec.EllipticCurvePrivateKey):
        return "EC", "elliptic curve", {"curve": key.curve.name, "bits": key.curve.key_size}
    if isinstance(key, ed25519.Ed25519PublicKey | ed25519.Ed25519PrivateKey):
        return "Ed25519", "elliptic curve", {}
    if isinstance(key, ed448.Ed448PublicKey | ed448.Ed448PrivateKey):
        return "Ed448", "elliptic curve", {}
    if isinstance(key, x25519.X25519PublicKey | x25519.X25519PrivateKey):
        return "X25519", "elliptic curve", {}
    if isinstance(key, x448.X448PublicKey | x448.X448PrivateKey):
        return "X448", "elliptic curve", {}
    if isinstance(key, dsa.DSAPublicKey | dsa.DSAPrivateKey):
        return "DSA", "discrete log", {"bits": key.key_size}
    if isinstance(key, dh.DHPublicKey | dh.DHPrivateKey):
        return "DH", "discrete log", {"bits": key.key_size}
    name = type(key).__name__.removeprefix("_").replace("PublicKey", "").replace("PrivateKey", "")
    if name.upper().startswith(("MLKEM", "MLDSA", "SLHDSA")):
        return name, "post-quantum", {}
    return name or "unknown", "unknown", {}


def _key_risk(primitive: str, family: str, detail: dict) -> tuple[str, str]:
    if family == "post-quantum":
        return "info", "post-quantum key"
    if family not in {"factoring", "discrete log", "elliptic curve"}:
        return "low", "unrecognised key type"
    bits = detail.get("bits")
    if primitive in {"RSA", "DSA", "DH"} and bits and bits < 2048:
        return "high", f"{bits}-bit {primitive} is below today's classical minimum of 2048 bits"
    return "medium", _QV


def _certificate_finding(path: str, cert: x509.Certificate) -> Finding:
    primitive, family, detail = _key_info(cert.public_key())
    risk, note = _key_risk(primitive, family, detail)
    not_after = cert.not_valid_after_utc
    sig = cert.signature_algorithm_oid._name
    detail |= {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "signature_algorithm": sig,
        "not_after": not_after.isoformat(),
        "sha256": hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest(),
    }
    if family in {"factoring", "discrete log", "elliptic curve"}:
        if not_after >= DISALLOW_AFTER:
            risk, note = (
                "high",
                "classical key valid past 2035, when NIST IR 8547 (draft) disallows it",
            )
        elif not_after >= DEPRECATE_AFTER:
            risk, note = (
                "high",
                "classical key valid past 2030, when NIST IR 8547 (draft) deprecates it",
            )
    if "md5" in sig.lower() or "sha1" in sig.lower():  # vfqec: crypto-ok
        risk, note = "high", f"certificate signed with {sig}, a broken hash"
    return Finding(path, "certificate", primitive, family, risk, note, detail=detail)


_PEM_BLOCK = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----\r?\n.*?-----END \1-----", re.S)
_SSH_PUB = re.compile(
    rb"^(ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp\d+|sk-[a-z0-9@.-]+) [A-Za-z0-9+/=]+", re.M
)


def _scan_key_material(path: str, data: bytes) -> list[Finding]:
    out: list[Finding] = []
    for m in _PEM_BLOCK.finditer(data):
        # A marker on the BEGIN line or the line before it suppresses the block.
        line_start = data.rfind(b"\n", 0, m.start()) + 1
        prev_start = data.rfind(b"\n", 0, max(line_start - 1, 0)) + 1
        line_end = data.find(b"\n", m.start())
        if SUPPRESS.encode() in data[prev_start : line_end if line_end >= 0 else len(data)]:
            continue
        label, block = m.group(1).decode(), m.group(0)
        try:
            if label in {"CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"}:
                out.append(_certificate_finding(path, x509.load_pem_x509_certificate(block)))
            elif label == "CERTIFICATE REQUEST":
                csr = x509.load_pem_x509_csr(block)
                p, f, d = _key_info(csr.public_key())
                r, n = _key_risk(p, f, d)
                out.append(Finding(path, "csr", p, f, r, n, detail=d))
            elif label == "PUBLIC KEY" or label.endswith(" PUBLIC KEY"):
                p, f, d = _key_info(serialization.load_pem_public_key(block))
                r, n = _key_risk(p, f, d)
                out.append(Finding(path, "public-key", p, f, r, n, detail=d))
            elif "PRIVATE KEY" in label:
                if "ENCRYPTED" in label:
                    out.append(
                        Finding(
                            path,
                            "private-key",
                            "encrypted",
                            "unknown",
                            "medium",
                            "encrypted private key; type not read",
                        )
                    )
                    continue
                p, f, d = _key_info(serialization.load_pem_private_key(block, password=None))
                r, n = _key_risk(p, f, d)
                out.append(
                    Finding(
                        path,
                        "private-key",
                        p,
                        f,
                        "high" if r != "info" else r,
                        "private key stored in the tree; " + n,
                        detail=d,
                    )
                )
        except (ValueError, TypeError, UnsupportedAlgorithm) as exc:  # unreadable block
            kind = label.lower().replace(" ", "-")
            out.append(Finding(path, kind, "unparsed", "unknown", "low", str(exc)[:120]))
    for m in _SSH_PUB.finditer(data):
        try:
            p, f, d = _key_info(serialization.load_ssh_public_key(m.group(0)))
        except (ValueError, TypeError, UnsupportedAlgorithm):
            p, f, d = m.group(1).decode(), "elliptic curve", {}
        r, n = _key_risk(p, f, d)
        out.append(
            Finding(
                path,
                "ssh-public-key",
                p,
                f,
                r,
                n,
                line=data[: m.start()].count(b"\n") + 1,
                detail=d,
            )
        )
    if not out and Path(path).suffix.lower() in {".der", ".cer", ".crt"}:
        try:
            out.append(_certificate_finding(path, x509.load_der_x509_certificate(data)))
        except ValueError:
            pass
    return out


def _scan_source(path: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    is_doc = Path(path).suffix.lower() in DOC_SUFFIXES
    for lineno, line in enumerate(text.splitlines(), 1):
        if len(line) > 2000 or SUPPRESS in line:
            continue
        for rule in RULES:
            if rule.pattern.search(line):
                risk = "low" if is_doc and rule.risk != "info" else rule.risk
                out.append(
                    Finding(
                        path,
                        "source",
                        rule.primitive,
                        rule.family,
                        risk,
                        rule.note,
                        line=lineno,
                        detail={"rule": rule.id, "text": line.strip()[:160]},
                    )
                )
    return out


def scan(root: str | os.PathLike, *, include_docs: bool = True) -> list[Finding]:
    """Scan every readable file under ``root``; return findings sorted by risk."""
    root = Path(root)
    files = [root] if root.is_file() else sorted(_walk(root))
    findings: list[Finding] = []
    for file in files:
        rel = file.name if root.is_file() else file.relative_to(root).as_posix()
        suffix = file.suffix.lower()
        if not include_docs and suffix in DOC_SUFFIXES:
            continue
        try:
            st = file.lstat()
            # Regular files only: a FIFO or device node would block read_bytes().
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
                continue
            data = file.read_bytes()
        except OSError:
            continue
        keys = (
            _scan_key_material(rel, data)
            if (suffix in KEY_SUFFIXES or b"-----BEGIN " in data)
            else []
        )
        findings += keys
        if suffix in SOURCE_SUFFIXES and b"\x00" not in data[:4096]:
            findings += _scan_source(rel, data.decode("utf-8", "replace"))
    findings.sort(key=lambda f: (-RISK_ORDER[f.risk], f.path, f.line or 0))
    return findings


def _walk(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            path = Path(dirpath) / name
            if path.is_symlink():
                continue
            if path.suffix.lower() in SOURCE_SUFFIXES | KEY_SUFFIXES or name in {
                "Dockerfile",
                "authorized_keys",
                "known_hosts",
            }:
                yield path


def summary(findings: list[Finding]) -> dict:
    by_risk = {k: 0 for k in RISK_ORDER}
    by_primitive: dict[str, int] = {}
    for f in findings:
        by_risk[f.risk] += 1
        by_primitive[f.primitive] = by_primitive.get(f.primitive, 0) + 1
    return {
        "findings": len(findings),
        "quantum_vulnerable": sum(f.quantum_vulnerable for f in findings),
        "post_quantum": sum(f.family == "post-quantum" for f in findings),
        "by_risk": by_risk,
        "by_primitive": dict(sorted(by_primitive.items())),
        "baseline": "NIST IR 8547 (initial public draft): classical public-key crypto "
        "deprecated after 2030, disallowed after 2035",
    }


def report(findings: list[Finding]) -> dict:
    return {
        "summary": summary(findings),
        "findings": [asdict(f) | {"quantum_vulnerable": f.quantum_vulnerable} for f in findings],
    }


_CBOM_PRIMITIVE = {
    "factoring": "pke",
    "discrete log": "key-agree",
    "elliptic curve": "signature",
    "hash": "hash",
    "symmetric": "block-cipher",
    "post-quantum": "kem",
}


def cbom(findings: list[Finding], *, name: str = "scan") -> dict:
    """A CycloneDX 1.6 cryptography bill of materials: one component per algorithm."""
    components: dict[str, dict] = {}
    for f in findings:
        if f.primitive in {"unparsed", "encrypted"}:
            continue
        key = f"{f.primitive}|{f.detail.get('curve') or f.detail.get('bits') or ''}"
        comp = components.get(key)
        if comp is None:
            label = f.primitive + (f"-{f.detail['curve']}" if "curve" in f.detail else "")
            label += (
                f"-{f.detail['bits']}" if "bits" in f.detail and "curve" not in f.detail else ""
            )
            props = {"primitive": _CBOM_PRIMITIVE.get(f.family, "other")}
            if f.family in {"factoring", "discrete log", "elliptic curve"}:
                props["nistQuantumSecurityLevel"] = 0
            comp = {
                "type": "cryptographic-asset",
                "bom-ref": "crypto/" + re.sub(r"[^A-Za-z0-9._-]", "-", label),
                "name": label,
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
                "evidence": {"occurrences": []},
                "properties": [{"name": "vfqec:risk", "value": f.risk}],
            }
            components[key] = comp
        occ = {"location": f.path}
        if f.line:
            occ["line"] = f.line
        comp["evidence"]["occurrences"].append(occ)
        if RISK_ORDER[f.risk] > RISK_ORDER[comp["properties"][0]["value"]]:
            comp["properties"][0]["value"] = f.risk
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": dt.datetime.now(dt.UTC).replace(microsecond=0).isoformat(),
            "tools": {"components": [{"type": "application", "name": "vfqec pqc scan"}]},
            "component": {"type": "application", "name": name},
        },
        "components": sorted(components.values(), key=lambda c: c["name"]),
    }


def fails(findings: list[Finding], threshold: str) -> bool:
    """True if any finding is at or above ``threshold`` (for CI gating)."""
    return any(RISK_ORDER[f.risk] >= RISK_ORDER[threshold] for f in findings)


__all__ = ["Finding", "RULES", "scan", "summary", "report", "cbom", "fails"]
