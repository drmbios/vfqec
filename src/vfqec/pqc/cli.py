"""``vfqec pqc`` commands: keys, encryption, a self-test and the Q1 study."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path


def add_parser(commands) -> None:
    pqc = commands.add_parser("pqc", help="Post-quantum encryption with ML-KEM (FIPS 203)")
    sub = pqc.add_subparsers(dest="pqc_command", required=True)

    keygen = sub.add_parser("keygen", help="Create NAME.pub and NAME.key")
    keygen.add_argument("name", type=Path)
    keygen.add_argument("--level", choices=["768", "1024"], default="768")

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

    sub.add_parser("selftest", help="Check OpenSSL against the reference and round-trip")

    study = sub.add_parser("study", help="Run the Q1 decryption-failure study")
    study.add_argument("--output", type=Path, default=Path("results/Q1-mlkem"))
    study.add_argument("--encryptions", type=int, default=2000)
    study.add_argument("--quick", action="store_true", help="Small smoke run")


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
    return checks


def run(args: argparse.Namespace) -> None:
    from vfqec.pqc import hybrid

    if args.pqc_command == "keygen":
        key = hybrid.PrivateKey.generate(f"ML-KEM-{args.level}")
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
