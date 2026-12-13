"""Rebuild the post-quantum test-vector subsets in ``tests/data`` from their sources.

Usage::

    python scripts/pqc_vectors.py ACVP_SERVER_CHECKOUT LWEKE_CHECKOUT XWING_CHECKOUT

* ``ACVP_SERVER_CHECKOUT``: https://github.com/usnistgov/ACVP-Server at the commit in
  ``tests/data/acvp/README.md``.
* ``LWEKE_CHECKOUT``: https://github.com/microsoft/PQCrypto-LWEKE (FrodoKEM KATs).
* ``XWING_CHECKOUT``: https://github.com/dconnolly/draft-connolly-cfrg-xwing-kem.

The subsets keep whole test cases, only fewer of them, and drop fields the tests never
read. Every kept value is copied unchanged.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "tests" / "data"


def _write(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    with gzip.GzipFile(path, "wb", mtime=0) as handle:
        handle.write(raw)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _acvp(root: Path, name: str, keep, drop=()) -> dict:
    src = root / "gen-val" / "json-files" / name / "internalProjection.json"
    data = json.loads(src.read_text())
    groups = []
    for group in data["testGroups"]:
        tests = [{k: v for k, v in t.items() if k not in drop} for t in keep(group)]
        if tests:
            groups.append({**{k: v for k, v in group.items() if k != "tests"}, "tests": tests})
    _write(OUT / "acvp" / f"{name}.json.gz", {"testGroups": groups})
    return {"file": name, "sha256": _sha256(src), "cases": sum(len(g["tests"]) for g in groups)}


def _first_pass_and_fail(n: int):
    def keep(group):
        passed = [t for t in group["tests"] if t.get("testPassed") is True][: (n + 1) // 2]
        failed = [t for t in group["tests"] if t.get("testPassed") is False][: n // 2]
        return passed + failed

    return keep


def acvp(root: Path) -> list[dict]:
    fast = ("128f", "192f", "256f")
    return [
        _acvp(root, "ML-DSA-keyGen-FIPS204", lambda g: g["tests"], drop=("sk",)),
        _acvp(root, "ML-DSA-sigVer-FIPS204", _first_pass_and_fail(6), drop=("sk",)),
        _acvp(
            root,
            "SLH-DSA-keyGen-FIPS205",
            lambda g: g["tests"] if g["parameterSet"].endswith(fast) else g["tests"][:1],
        ),
        _acvp(
            root,
            "SLH-DSA-sigVer-FIPS205",
            lambda g: _first_pass_and_fail(1 if g["preHash"] == "preHash" else 2)(g),
            drop=("sk",),
        ),
        _acvp(
            root,
            "SLH-DSA-sigGen-FIPS205",
            lambda g: g["tests"][:1]
            if g["parameterSet"].endswith("128f") and g.get("preHash") != "preHash"
            else [],
        ),
        _acvp(root, "LMS-keyGen-1.0", lambda g: g["tests"]),
        _acvp(root, "LMS-sigVer-1.0", lambda g: g["tests"]),
    ]


def frodo(root: Path, per_file: int = 3) -> list[dict]:
    """Keep each KAT's seed and shared secret, and SHA-256 digests of pk, sk and ct.

    Only the SHAKE variants: VFQEC implements FrodoKEM-*-SHAKE, not the AES variants.
    """
    sources = []
    cases = {}
    for path in sorted((root / "FrodoKEM" / "KAT").glob("PQCkemKAT_*_shake.rsp")):
        lines = path.read_text().splitlines()
        variant = lines[0].lstrip("# ").strip()
        records, current = [], {}
        for line in lines[1:]:
            if " = " in line:
                key, value = line.split(" = ", 1)
                current[key] = value
            elif current:
                records.append(current)
                current = {}
        if current:
            records.append(current)
        kept = []
        for rec in records[:per_file]:
            entry = {"count": int(rec["count"]), "seed": rec["seed"], "ss": rec["ss"]}
            for key in ("pk", "sk", "ct"):
                entry[f"{key}_sha256"] = hashlib.sha256(bytes.fromhex(rec[key])).hexdigest()
            kept.append(entry)
        cases[variant] = kept
        sources.append({"file": path.name, "variant": variant, "sha256": _sha256(path)})
    _write(OUT / "frodokem" / "kat.json.gz", cases)
    return sources


def xwing(root: Path) -> dict:
    src = root / "spec" / "test-vectors.json"
    _write(OUT / "xwing" / "test-vectors.json.gz", json.loads(src.read_text()))
    return {"file": "spec/test-vectors.json", "sha256": _sha256(src)}


if __name__ == "__main__":
    acvp_root, lweke_root, xwing_root = (Path(p) for p in sys.argv[1:4])
    print(
        json.dumps(
            {"acvp": acvp(acvp_root), "frodo": frodo(lweke_root), "xwing": xwing(xwing_root)},
            indent=2,
        )
    )
