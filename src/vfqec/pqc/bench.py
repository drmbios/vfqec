"""Q2 study: sizes and speeds of classical and post-quantum algorithm families.

Every measurement is a median over repeated runs on the current machine, so absolute
numbers depend on the CPU; the ratios between rows are the point. Rows marked
``reference`` run VFQEC's readable pure-Python code (FrodoKEM, SLH-DSA, LMS) and are
far slower than optimized C would be; rows marked ``OpenSSL`` use ``cryptography``.
"""

from __future__ import annotations

import os
import platform
import statistics
import time
from collections.abc import Callable

import cryptography
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, padding, rsa, x25519

from vfqec.pqc import frodokem, kem, slhdsa

# Each family's status is a cautious summary of sources checked on 2026-12-13; see
# benchmarks/Q2-pqc-families/README.md for the citations.
FAMILIES = {
    "elliptic curve": "Broken by Shor's algorithm on a large quantum computer. December "
    "2026 press reports of a classical weakness in some ECC are unconfirmed in detail.",
    "factoring": "Broken by Shor's algorithm on a large quantum computer.",
    "module lattice": "NIST standard (FIPS 203/204). November 2026 quantum results on "
    "Module-LWE are asymptotic; their authors call them not practical for ML-KEM/ML-DSA.",
    "unstructured lattice": "FrodoKEM: plain LWE, no ring or module structure; a hedge "
    "if structured lattices weaken.",
    "hash": "SLH-DSA (FIPS 205), LMS (SP 800-208): security rests only on hash functions.",
}


def _median_ms(fn: Callable[[], object], repeats: int) -> float:
    fn()  # warm up
    times = []
    for _ in range(repeats):
        start = time.perf_counter()
        fn()
        times.append(time.perf_counter() - start)
    return round(statistics.median(times) * 1000, 3)


def _kem_rows(repeats: int, quick: bool) -> list[dict]:
    rows = []

    priv = x25519.X25519PrivateKey.generate()
    peer = x25519.X25519PrivateKey.generate().public_key()
    rows.append(
        {
            "name": "X25519",
            "kind": "key exchange",
            "family": "elliptic curve",
            "impl": "OpenSSL",
            "public_key": 32,
            "ciphertext": 32,
            "keygen_ms": _median_ms(x25519.X25519PrivateKey.generate, repeats),
            "encaps_ms": _median_ms(lambda: priv.exchange(peer), repeats),
            "decaps_ms": _median_ms(lambda: priv.exchange(peer), repeats),
        }
    )
    for k in kem.KEMS.values():
        reps = 2 if (quick and "Frodo" in k.name) else repeats
        seed = k.generate_seed()
        ek = k.public_key(seed)
        _, ct = k.encapsulate(ek)
        rows.append(
            {
                "name": k.name,
                "kind": "KEM",
                "family": " + ".join(dict.fromkeys(k.families)),
                "impl": "reference + OpenSSL" if "Frodo" in k.name else "OpenSSL",
                "public_key": k.ek_bytes,
                "ciphertext": k.ct_bytes,
                "keygen_ms": _median_ms(lambda k=k: k.public_key(k.generate_seed()), reps),
                "encaps_ms": _median_ms(lambda k=k, ek=ek: k.encapsulate(ek), reps),
                "decaps_ms": _median_ms(lambda k=k, s=seed, c=ct: k.decapsulate(s, c), reps),
            }
        )
    if not quick:
        for name in ("FrodoKEM-640-SHAKE", "FrodoKEM-1344-SHAKE"):
            p = frodokem.PARAMETER_SETS[name]
            pk, sk = frodokem.keygen(p)
            ct, _ = frodokem.encaps(p, pk)
            rows.append(
                {
                    "name": name,
                    "kind": "KEM",
                    "family": "unstructured lattice",
                    "impl": "reference",
                    "public_key": p.pk_bytes,
                    "ciphertext": p.ct_bytes,
                    "keygen_ms": _median_ms(lambda p=p: frodokem.keygen(p), 3),
                    "encaps_ms": _median_ms(lambda p=p, pk=pk: frodokem.encaps(p, pk), 3),
                    "decaps_ms": _median_ms(
                        lambda p=p, sk=sk, ct=ct: frodokem.decaps(p, sk, ct), 3
                    ),
                }
            )
    return rows


def _sig_rows(repeats: int, quick: bool) -> list[dict]:
    msg = b"VFQEC Q2 benchmark message" * 4
    rows = []

    def row(name, family, impl, pk, sig, keygen, sign, verify, reps=repeats):
        rows.append(
            {
                "name": name,
                "kind": "signature",
                "family": family,
                "impl": impl,
                "public_key": pk,
                "signature": sig,
                "keygen_ms": _median_ms(keygen, reps) if keygen else None,
                "sign_ms": _median_ms(sign, reps) if sign else None,
                "verify_ms": _median_ms(verify, reps),
            }
        )

    ed = ed25519.Ed25519PrivateKey.generate()
    ed_sig = ed.sign(msg)
    row(
        "Ed25519",
        "elliptic curve",
        "OpenSSL",
        32,
        len(ed_sig),
        ed25519.Ed25519PrivateKey.generate,
        lambda: ed.sign(msg),
        lambda: ed.public_key().verify(ed_sig, msg),
    )

    p256 = ec.generate_private_key(ec.SECP256R1())
    p_sig = p256.sign(msg, ec.ECDSA(hashes.SHA256()))
    row(
        "ECDSA P-256",
        "elliptic curve",
        "OpenSSL",
        65,
        72,
        lambda: ec.generate_private_key(ec.SECP256R1()),
        lambda: p256.sign(msg, ec.ECDSA(hashes.SHA256())),
        lambda: p256.public_key().verify(p_sig, msg, ec.ECDSA(hashes.SHA256())),
    )

    r = rsa.generate_private_key(65537, 3072)
    pss = padding.PSS(padding.MGF1(hashes.SHA256()), padding.PSS.DIGEST_LENGTH)
    r_sig = r.sign(msg, pss, hashes.SHA256())
    row(
        "RSA-3072 (PSS)",
        "factoring",
        "OpenSSL",
        384,
        len(r_sig),
        lambda: rsa.generate_private_key(65537, 3072),
        lambda: r.sign(msg, pss, hashes.SHA256()),
        lambda: r.public_key().verify(r_sig, msg, pss, hashes.SHA256()),
        reps=min(repeats, 3) if quick else repeats,
    )

    for name, cls in (
        ("ML-DSA-44", mldsa.MLDSA44PrivateKey),
        ("ML-DSA-65", mldsa.MLDSA65PrivateKey),
        ("ML-DSA-87", mldsa.MLDSA87PrivateKey),
    ):
        key = cls.generate()
        sig = key.sign(msg)
        pub = key.public_key()
        row(
            name,
            "module lattice",
            "OpenSSL",
            len(pub.public_bytes_raw()),
            len(sig),
            cls.generate,
            lambda key=key: key.sign(msg),
            lambda pub=pub, sig=sig: pub.verify(sig, msg),
        )

    slh_sets = (
        ("SLH-DSA-SHAKE-128f",)
        if quick
        else (
            "SLH-DSA-SHAKE-128s",
            "SLH-DSA-SHAKE-128f",
            "SLH-DSA-SHA2-128f",
            "SLH-DSA-SHAKE-256f",
        )
    )
    for name in slh_sets:
        p = slhdsa.PARAMETER_SETS[name]
        sk, pk = slhdsa.keygen(p)
        sig = slhdsa.sign(p, msg, sk)
        reps = 1 if p.name.endswith("s") else (2 if quick else 3)
        row(
            name,
            "hash",
            "reference",
            p.pk_bytes,
            p.sig_bytes,
            lambda p=p: slhdsa.keygen(p),
            lambda p=p, sk=sk: slhdsa.sign(p, msg, sk),
            lambda p=p, sig=sig, pk=pk: slhdsa.verify(p, msg, sig, pk),
            reps=reps,
        )
    return rows


def run_bench(*, repeats: int = 20, quick: bool = False) -> dict:
    if quick:
        repeats = min(repeats, 3)
    return {
        "study": "Q2",
        "environment": {
            "python": platform.python_version(),
            "machine": platform.machine(),
            "cryptography": cryptography.__version__,
            "openssl": _openssl_version(),
            "cpus": os.cpu_count(),
        },
        "repeats": repeats,
        "quick": quick,
        "families": FAMILIES,
        "kems": _kem_rows(repeats, quick),
        "signatures": _sig_rows(repeats, quick),
    }


def _openssl_version() -> str:
    from cryptography.hazmat.backends.openssl.backend import backend

    return backend.openssl_version_text()


def _fmt(value) -> str:
    if value is None:
        return "–"
    if isinstance(value, float):
        return f"{value:.3f}" if value < 10 else f"{value:,.0f}"
    return f"{value:,}"


def markdown_table(result: dict) -> str:
    lines = [
        "### Key exchange and KEMs",
        "",
        "| Algorithm | Family | Implementation | Public key (B) | Ciphertext (B) "
        "| Keygen ms | Encaps ms | Decaps ms |",
        "|---|---|---|--:|--:|--:|--:|--:|",
    ]
    for r in result["kems"]:
        lines.append(
            f"| {r['name']} | {r['family']} | {r['impl']} | {_fmt(r['public_key'])} | "
            f"{_fmt(r['ciphertext'])} | {_fmt(r['keygen_ms'])} | {_fmt(r['encaps_ms'])} | "
            f"{_fmt(r['decaps_ms'])} |"
        )
    lines += [
        "",
        "### Signatures",
        "",
        "| Algorithm | Family | Implementation | Public key (B) | Signature (B) "
        "| Keygen ms | Sign ms | Verify ms |",
        "|---|---|---|--:|--:|--:|--:|--:|",
    ]
    for r in result["signatures"]:
        lines.append(
            f"| {r['name']} | {r['family']} | {r['impl']} | {_fmt(r['public_key'])} | "
            f"{_fmt(r['signature'])} | {_fmt(r['keygen_ms'])} | {_fmt(r['sign_ms'])} | "
            f"{_fmt(r['verify_ms'])} |"
        )
    env = result["environment"]
    lines += [
        "",
        f"Median of {result['repeats']} runs (fewer for slow reference rows) on {env['machine']}, "
        f"Python {env['python']}, {env['openssl']}.",
    ]
    return "\n".join(lines) + "\n"
