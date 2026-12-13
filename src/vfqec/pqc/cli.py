"""``vfqec pqc`` commands: encryption, signatures, a crypto inventory, studies, a self-test."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path


def add_parser(commands) -> None:
    pqc = commands.add_parser(
        "pqc", help="Post-quantum encryption, signatures and a crypto inventory"
    )
    sub = pqc.add_subparsers(dest="pqc_command", required=True)

    keygen = sub.add_parser("keygen", help="Create NAME.pub and NAME.key for encryption")
    keygen.add_argument("name", type=Path)
    keygen.add_argument(
        "--kem",
        choices=sorted(KEM_CHOICES),
        help="mlkem768 (default), mlkem1024, xwing (X25519+ML-KEM-768) "
        "or mlkem1024+frodo976 (two lattice families)",
    )
    keygen.add_argument(
        "--level", choices=["768", "1024"], help="shorthand for --kem mlkem768/1024"
    )

    enc = sub.add_parser("encrypt", help="Encrypt a file to a public key")
    enc.add_argument("--to", type=Path, required=True, help="recipient NAME.pub")
    enc.add_argument("--aead", choices=["aes", "chacha"], default="aes")
    enc.add_argument("--aad", default="", help="context string authenticated with the data")
    enc.add_argument("input", type=Path)
    enc.add_argument("output", type=Path)

    dec = sub.add_parser("decrypt", help="Decrypt a file with a private key")
    dec.add_argument("--key", type=Path, required=True, help="your NAME.key")
    dec.add_argument("--aad", default="")
    dec.add_argument("input", type=Path)
    dec.add_argument("output", type=Path)

    fp = sub.add_parser("fingerprint", help="Show a public key's SHA3-256 fingerprint")
    fp.add_argument("public_key", type=Path)

    skg = sub.add_parser("sign-keygen", help="Create NAME.vk and NAME.sk for signing")
    skg.add_argument("name", type=Path)
    skg.add_argument("--alg", choices=sorted(SIG_CHOICES), default="mldsa65+slhdsa128f")

    sgn = sub.add_parser("sign", help="Sign a file; writes FILE.sig unless --output is given")
    sgn.add_argument("--key", type=Path, required=True, help="your NAME.sk")
    sgn.add_argument("--context", default="", help="context string bound into the signature")
    sgn.add_argument("--output", type=Path)
    sgn.add_argument("input", type=Path)

    ver = sub.add_parser("verify", help="Verify a signature; exit status 1 if invalid")
    ver.add_argument("--key", type=Path, required=True, help="signer's NAME.vk")
    ver.add_argument("--context", default="")
    ver.add_argument("--signature", type=Path, help="defaults to INPUT.sig")
    ver.add_argument("input", type=Path)

    lmsv = sub.add_parser("lms-verify", help="Verify an RFC 8554 HSS/LMS signature")
    lmsv.add_argument("--key", type=Path, required=True, help="raw HSS public key")
    lmsv.add_argument("--signature", type=Path, required=True, help="raw HSS signature")
    lmsv.add_argument("input", type=Path)

    scan = sub.add_parser("scan", help="Inventory quantum-vulnerable crypto in a directory")
    scan.add_argument("path", type=Path)
    scan.add_argument("--format", choices=["text", "json", "cbom"], default="text")
    scan.add_argument("--output", type=Path, help="write the report here instead of stdout")
    scan.add_argument("--no-docs", action="store_true", help="skip .md and .txt files")
    scan.add_argument(
        "--fail-on", choices=["low", "medium", "high"], help="exit 1 if any finding is this risky"
    )

    bench = sub.add_parser("bench", help="Run the Q2 size and speed study")
    bench.add_argument("--output", type=Path, default=Path("results/Q2-pqc-families"))
    bench.add_argument("--repeats", type=int, default=20)
    bench.add_argument("--quick", action="store_true", help="Small smoke run")

    sub.add_parser("selftest", help="Check OpenSSL against the reference and round-trip")

    study = sub.add_parser("study", help="Run the Q1 decryption-failure study")
    study.add_argument("--output", type=Path, default=Path("results/Q1-mlkem"))
    study.add_argument("--encryptions", type=int, default=2000)
    study.add_argument("--quick", action="store_true", help="Small smoke run")


KEM_CHOICES = {
    "mlkem768": "ML-KEM-768",
    "mlkem1024": "ML-KEM-1024",
    "xwing": "X-Wing",
    "mlkem1024+frodo976": "ML-KEM-1024+FrodoKEM-976",
}
SIG_CHOICES = {
    "mldsa44": "ML-DSA-44",
    "mldsa65": "ML-DSA-65",
    "mldsa87": "ML-DSA-87",
    "slhdsa128s": "SLH-DSA-SHAKE-128s",
    "slhdsa128f": "SLH-DSA-SHAKE-128f",
    "slhdsa256f": "SLH-DSA-SHAKE-256f",
    "mldsa65+ed25519": "ML-DSA-65+Ed25519",
    "mldsa65+slhdsa128f": "ML-DSA-65+SLH-DSA-SHAKE-128f",
    "mldsa87+slhdsa256f": "ML-DSA-87+SLH-DSA-SHAKE-256f",
}


def _write_new(path: Path, data: bytes) -> None:
    """Create a new file readable only by its owner; never overwrite an existing one."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def selftest() -> dict:
    """OpenSSL vs reference interoperability, every suite's round trip, tamper checks."""
    from cryptography.hazmat.primitives.asymmetric import mlkem as ossl

    from vfqec.pqc import hybrid, mlkem

    checks = {}
    for ref, cls in (
        (mlkem.ML_KEM_768, ossl.MLKEM768PrivateKey),
        (mlkem.ML_KEM_1024, ossl.MLKEM1024PrivateKey),
    ):
        seed = os.urandom(64)
        ek, dk = mlkem.keygen(ref, seed)
        sk = cls.from_seed_bytes(seed)
        same_key = sk.public_key().public_bytes_raw() == ek
        k1, c1 = mlkem.encaps(ref, ek)
        k2, c2 = sk.public_key().encapsulate()
        checks[ref.name] = same_key and sk.decapsulate(c1) == k1 and mlkem.decaps(ref, dk, c2) == k2
    for suite in hybrid.SUITES.values():
        key = hybrid.PrivateKey.generate(suite.level)
        message = os.urandom(1000)
        env = hybrid.encrypt(key.public_key(), message, b"ctx", suite.aead)
        ok = hybrid.decrypt(key, env, b"ctx") == message
        for bad_env, aad in (
            (env[:-1] + bytes([env[-1] ^ 1]), b"ctx"),
            (env[:10] + bytes([env[10] ^ 1]) + env[11:], b"ctx"),
            (env, b"other"),
        ):
            try:
                hybrid.decrypt(key, bad_env, aad)
                ok = False
            except hybrid.DecryptionError:
                pass
        checks[suite.name] = ok

    from cryptography.hazmat.primitives.asymmetric import mldsa as ossl_dsa

    from vfqec.pqc import frodokem, kem, sign

    p = frodokem.PARAMETER_SETS["FrodoKEM-640-SHAKE"]
    pk, sk = frodokem.keygen(p)
    ct, ss = frodokem.encaps(p, pk)
    bad = ct[:-1] + bytes([ct[-1] ^ 1])
    checks[p.name] = frodokem.decaps(p, sk, ct) == ss and frodokem.decaps(p, sk, bad) != ss
    xw = kem.KEMS["X-Wing"]
    seed = xw.generate_seed()
    ss, ct = xw.encapsulate(xw.public_key(seed))
    checks["X-Wing"] = xw.decapsulate(seed, ct) == ss
    # ML-DSA: OpenSSL's signature verifies through the external-mu path too.
    dsa_key = ossl_dsa.MLDSA65PrivateKey.generate()
    dsa_pub = dsa_key.public_key().public_bytes_raw()
    dsa_sig = dsa_key.sign(b"vfqec", b"ctx")
    mu = sign.mldsa_mu(dsa_pub, sign.mldsa_external_message(b"vfqec", b"ctx", None))
    checks["ML-DSA-65 mu"] = sign.mldsa_verify_mu("ML-DSA-65", dsa_pub, mu, dsa_sig)
    for name in ("ML-DSA-65", "SLH-DSA-SHAKE-128f", "ML-DSA-65+Ed25519"):
        key = sign.SigningKey.generate(name)
        sig = key.sign(b"vfqec", b"ctx")
        vk = key.verify_key()
        checks[f"sign {name}"] = (
            vk.verify(b"vfqec", sig, b"ctx")
            and not vk.verify(b"vfqeC", sig, b"ctx")
            and not vk.verify(b"vfqec", sig, b"")
        )
    return checks


def _scan_text(findings, summary) -> str:
    lines = [
        f"{summary['findings']} findings, {summary['quantum_vulnerable']} quantum-vulnerable, "
        f"{summary['post_quantum']} post-quantum",
        "risk: " + ", ".join(f"{k} {v}" for k, v in summary["by_risk"].items()),
        "",
    ]
    for f in findings:
        if f.risk == "info":
            continue
        where = f"{f.path}:{f.line}" if f.line else f.path
        extra = f.detail.get("curve") or f.detail.get("bits") or f.detail.get("not_after", "")
        lines.append(f"[{f.risk:6}] {where}  {f.primitive} {extra}  {f.note}".rstrip())
    return "\n".join(lines) + "\n"


def run(args: argparse.Namespace) -> None:
    from vfqec.pqc import hybrid

    if args.pqc_command == "keygen":
        if args.kem and args.level:
            sys.exit("use --kem or --level, not both")
        choice = args.kem or f"mlkem{args.level or 768}"
        key = hybrid.PrivateKey.generate(KEM_CHOICES[choice])
        pub = key.public_key()
        _write_new(args.name.with_suffix(".key"), key.to_bytes())
        _write_new(args.name.with_suffix(".pub"), pub.to_bytes())
        print(json.dumps({"level": pub.level.name, "fingerprint": pub.fingerprint()}))
    elif args.pqc_command == "encrypt":
        pub = hybrid.PublicKey.from_bytes(args.to.read_bytes())
        aead = "AES-256-GCM" if args.aead == "aes" else "ChaCha20-Poly1305"
        env = hybrid.encrypt(pub, args.input.read_bytes(), args.aad.encode(), aead)
        _write_new(args.output, env)
        print(json.dumps({"suite": hybrid.parse_header(env).name, "bytes": len(env)}))
    elif args.pqc_command == "decrypt":
        key = hybrid.PrivateKey.from_bytes(args.key.read_bytes())
        try:
            data = hybrid.decrypt(key, args.input.read_bytes(), args.aad.encode())
        except hybrid.DecryptionError:
            sys.exit("decryption failed: wrong key, wrong context, or tampered data")
        _write_new(args.output, data)
        print(json.dumps({"bytes": len(data)}))
    elif args.pqc_command == "fingerprint":
        print(hybrid.PublicKey.from_bytes(args.public_key.read_bytes()).fingerprint())
    elif args.pqc_command == "sign-keygen":
        from vfqec.pqc import sign

        key = sign.SigningKey.generate(SIG_CHOICES[args.alg])
        vk = key.verify_key()
        _write_new(args.name.with_suffix(".sk"), key.to_bytes())
        _write_new(args.name.with_suffix(".vk"), vk.to_bytes())
        print(json.dumps({"algorithm": vk.algorithm.name, "fingerprint": vk.fingerprint()}))
    elif args.pqc_command == "sign":
        from vfqec.pqc import sign

        key = sign.SigningKey.from_bytes(args.key.read_bytes())
        signature = key.sign(args.input.read_bytes(), args.context.encode())
        output = args.output or args.input.with_name(args.input.name + ".sig")
        _write_new(output, signature)
        print(json.dumps({"algorithm": key.algorithm.name, "bytes": len(signature)}))
    elif args.pqc_command == "verify":
        from vfqec.pqc import sign

        vk = sign.VerifyKey.from_bytes(args.key.read_bytes())
        sig_path = args.signature or args.input.with_name(args.input.name + ".sig")
        ok = vk.verify(args.input.read_bytes(), sig_path.read_bytes(), args.context.encode())
        print(json.dumps({"valid": ok, "algorithm": vk.algorithm.name}))
        if not ok:
            sys.exit(1)
    elif args.pqc_command == "lms-verify":
        from vfqec.pqc import lms

        ok = lms.hss_verify(
            args.key.read_bytes(), args.input.read_bytes(), args.signature.read_bytes()
        )
        print(json.dumps({"valid": ok}))
        if not ok:
            sys.exit(1)
    elif args.pqc_command == "scan":
        from vfqec.pqc import inventory

        findings = inventory.scan(args.path, include_docs=not args.no_docs)
        if args.format == "json":
            text = json.dumps(inventory.report(findings), indent=2) + "\n"
        elif args.format == "cbom":
            text = (
                json.dumps(inventory.cbom(findings, name=args.path.resolve().name), indent=2) + "\n"
            )
        else:
            text = _scan_text(findings, inventory.summary(findings))
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(text)
        else:
            sys.stdout.write(text)
        if args.fail_on and inventory.fails(findings, args.fail_on):
            sys.exit(1)
    elif args.pqc_command == "bench":
        from vfqec.pqc.bench import markdown_table, run_bench

        result = run_bench(repeats=args.repeats, quick=args.quick)
        args.output.mkdir(parents=True, exist_ok=True)
        (args.output / "summary.json").write_text(json.dumps(result, indent=2) + "\n")
        (args.output / "table.md").write_text(markdown_table(result))
        print(args.output.resolve())
    elif args.pqc_command == "selftest":
        checks = selftest()
        print(json.dumps(checks, indent=2))
        if not all(checks.values()):
            sys.exit(1)
    elif args.pqc_command == "study":
        from vfqec.pqc.report import write_study
        from vfqec.pqc.study import run_study

        if args.quick:
            result = run_study(real_encryptions=40, toy_etas=(16,), toy_encryptions=40)
        else:
            result = run_study(args.encryptions, toy_encryptions=args.encryptions)
        print(write_study(result, args.output).resolve())
