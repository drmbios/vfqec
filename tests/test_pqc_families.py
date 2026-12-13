"""New post-quantum families: official vectors, hybrids, signatures, the scanner and CLI."""

import gzip
import hashlib
import json
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import mldsa as ossl_dsa

from vfqec.pqc import frodokem, hybrid, inventory, kem, lms, sign, slhdsa
from vfqec.pqc.drbg import KatDrbg

DATA = Path(__file__).parent / "data"
_b = bytes.fromhex


def _load(path):
    with gzip.open(DATA / path) as handle:
        return json.load(handle)


def _groups(name):
    return _load(f"acvp/{name}.json.gz")["testGroups"]


def _cases(name, label):
    for group in _groups(name):
        for case in group["tests"]:
            yield pytest.param(group, case, id=f"{group[label]}-{case['tcId']}")


# --- ML-DSA (FIPS 204) through OpenSSL, NIST ACVP ---------------------------------------

_MLDSA_PRIV = {
    "ML-DSA-44": ossl_dsa.MLDSA44PrivateKey,
    "ML-DSA-65": ossl_dsa.MLDSA65PrivateKey,
    "ML-DSA-87": ossl_dsa.MLDSA87PrivateKey,
}


@pytest.mark.parametrize("group,case", list(_cases("ML-DSA-keyGen-FIPS204", "parameterSet")))
def test_acvp_mldsa_keygen(group, case):
    key = _MLDSA_PRIV[group["parameterSet"]].from_seed_bytes(_b(case["seed"]))
    assert key.public_key().public_bytes_raw() == _b(case["pk"])


@pytest.mark.parametrize("group,case", list(_cases("ML-DSA-sigVer-FIPS204", "parameterSet")))
def test_acvp_mldsa_sigver(group, case):
    name, pk, sig = group["parameterSet"], _b(case["pk"]), _b(case["signature"])
    if group["externalMu"]:
        mu = _b(case["mu"])
    elif group["signatureInterface"] == "internal":
        mu = sign.mldsa_mu(pk, _b(case["message"]))
    else:
        prehash = None if group["preHash"] == "pure" else case["hashAlg"]
        message = sign.mldsa_external_message(_b(case["message"]), _b(case["context"]), prehash)
        mu = sign.mldsa_mu(pk, message)
    assert sign.mldsa_verify_mu(name, pk, mu, sig) is case["testPassed"]


def test_mldsa_external_interface_matches_openssl():
    key = ossl_dsa.MLDSA65PrivateKey.generate()
    pk = key.public_key().public_bytes_raw()
    sig = key.sign(b"message", b"context")
    mu = sign.mldsa_mu(pk, sign.mldsa_external_message(b"message", b"context", None))
    assert sign.mldsa_verify_mu("ML-DSA-65", pk, mu, sig)
    assert not sign.mldsa_verify_mu("ML-DSA-65", pk, bytes(64), sig)


# --- SLH-DSA (FIPS 205) reference, NIST ACVP -------------------------------------------


@pytest.mark.parametrize("group,case", list(_cases("SLH-DSA-keyGen-FIPS205", "parameterSet")))
def test_acvp_slhdsa_keygen(group, case):
    p = slhdsa.PARAMETER_SETS[group["parameterSet"]]
    sk, pk = slhdsa.keygen_internal(p, _b(case["skSeed"]), _b(case["skPrf"]), _b(case["pkSeed"]))
    assert sk == _b(case["sk"])
    assert pk == _b(case["pk"])


@pytest.mark.parametrize("group,case", list(_cases("SLH-DSA-sigVer-FIPS205", "parameterSet")))
def test_acvp_slhdsa_sigver(group, case):
    p = slhdsa.PARAMETER_SETS[group["parameterSet"]]
    msg, sig, pk = _b(case["message"]), _b(case["signature"]), _b(case["pk"])
    if group["signatureInterface"] == "internal":
        result = slhdsa.verify_internal(p, msg, sig, pk)
    else:
        prehash = None if group["preHash"] == "pure" else case["hashAlg"]
        result = slhdsa.verify(p, msg, sig, pk, _b(case["context"]), prehash=prehash)
    assert result is case["testPassed"]


@pytest.mark.parametrize("group,case", list(_cases("SLH-DSA-sigGen-FIPS205", "parameterSet")))
def test_acvp_slhdsa_siggen(group, case):
    p = slhdsa.PARAMETER_SETS[group["parameterSet"]]
    rnd = None if group["deterministic"] else _b(case["additionalRandomness"])
    if group["signatureInterface"] == "internal":
        sig = slhdsa.sign_internal(p, _b(case["message"]), _b(case["sk"]), rnd)
    else:
        sig = slhdsa.sign(
            p,
            _b(case["message"]),
            _b(case["sk"]),
            _b(case["context"]),
            deterministic=group["deterministic"],
            addrnd=rnd,
        )
    assert sig == _b(case["signature"])


def test_slhdsa_sizes_match_fips205_table_2():
    sizes = {
        "SLH-DSA-SHA2-128s": (32, 7856),
        "SLH-DSA-SHAKE-128f": (32, 17088),
        "SLH-DSA-SHA2-192s": (48, 16224),
        "SLH-DSA-SHAKE-192f": (48, 35664),
        "SLH-DSA-SHA2-256s": (64, 29792),
        "SLH-DSA-SHAKE-256f": (64, 49856),
    }
    for name, (pk, sig) in sizes.items():
        p = slhdsa.PARAMETER_SETS[name]
        assert (p.pk_bytes, p.sig_bytes) == (pk, sig)


# --- LMS / HSS (RFC 8554, SP 800-208), NIST ACVP ----------------------------------------

_LMS_BY_NAME = {p.name: p for p in lms.LMS.values()}
_OTS_BY_NAME = {o.name: o for o in lms.OTS.values()}


@pytest.mark.parametrize("group,case", list(_cases("LMS-keyGen-1.0", "lmsMode")))
def test_acvp_lms_keygen(group, case):
    pub = lms.public_key_from_seed(
        _LMS_BY_NAME[group["lmsMode"]],
        _OTS_BY_NAME[group["lmOtsMode"]],
        _b(case["i"]),
        _b(case["seed"]),
    )
    assert pub == _b(case["publicKey"])


@pytest.mark.parametrize("group,case", list(_cases("LMS-sigVer-1.0", "lmsMode")))
def test_acvp_lms_sigver(group, case):
    pub = _b(group["publicKey"])
    result = lms.verify(pub, _b(case["message"]), _b(case["signature"]))
    assert result is case["testPassed"]


def _lms_sign_for_test(lms_p, ots, ident, seed, q, msg):
    """Test-only LMS signer (RFC 8554 Algorithms 3 and 5), to build HSS chains.

    The library deliberately has no signer; this one exists only so the tests can
    exercise multi-level HSS verification.
    """
    n, prefix = ots.n, ident + q.to_bytes(4, "big")
    c = hashlib.sha256(b"test randomizer" + prefix).digest()[:n]
    digest = lms._hash(ots.hash, n, prefix + lms.D_MESG + c + msg)
    full = digest + lms._checksum(ots, digest)
    ys = []
    for i in range(ots.p):
        tmp = lms._hash(ots.hash, n, prefix + i.to_bytes(2, "big") + b"\xff" + seed)
        for j in range(lms._coef(full, i, ots.w)):
            tmp = lms._hash(ots.hash, n, prefix + i.to_bytes(2, "big") + bytes([j]) + tmp)
        ys.append(tmp)
    ots_sig = ots.code.to_bytes(4, "big") + c + b"".join(ys)
    # Authentication path from the full tree.
    leaves = 1 << lms_p.h
    nodes = {}
    for leaf in range(leaves):
        pre = ident + leaf.to_bytes(4, "big")
        tops = []
        for i in range(ots.p):
            tmp = lms._hash(ots.hash, n, pre + i.to_bytes(2, "big") + b"\xff" + seed)
            for j in range((1 << ots.w) - 1):
                tmp = lms._hash(ots.hash, n, pre + i.to_bytes(2, "big") + bytes([j]) + tmp)
            tops.append(tmp)
        key = lms._hash(ots.hash, n, pre + lms.D_PBLC + b"".join(tops))
        r = leaves + leaf
        nodes[r] = lms._hash(lms_p.hash, lms_p.m, ident + r.to_bytes(4, "big") + lms.D_LEAF + key)
    for r in range(leaves - 1, 0, -1):
        nodes[r] = lms._hash(
            lms_p.hash,
            lms_p.m,
            ident + r.to_bytes(4, "big") + lms.D_INTR + nodes[2 * r] + nodes[2 * r + 1],
        )
    path, node = [], leaves + q
    while node > 1:
        path.append(nodes[node ^ 1])
        node //= 2
    pub = lms_p.code.to_bytes(4, "big") + ots.code.to_bytes(4, "big") + ident + nodes[1]
    sig = q.to_bytes(4, "big") + ots_sig + lms_p.code.to_bytes(4, "big") + b"".join(path)
    return pub, sig


def test_hss_two_levels():
    lms_p, ots = _LMS_BY_NAME["LMS_SHA256_M24_H5"], _OTS_BY_NAME["LMOTS_SHA256_N24_W4"]
    id0, id1 = bytes(range(16)), bytes(range(16, 32))
    seed0, seed1 = b"\x01" * 24, b"\x02" * 24
    child_pub, msg_sig = _lms_sign_for_test(lms_p, ots, id1, seed1, 3, b"firmware image")
    root_pub, child_sig = _lms_sign_for_test(lms_p, ots, id0, seed0, 7, child_pub)
    assert root_pub == lms.public_key_from_seed(lms_p, ots, id0, seed0)
    hss_pub = (2).to_bytes(4, "big") + root_pub
    hss_sig = (1).to_bytes(4, "big") + child_sig + child_pub + msg_sig
    assert lms.hss_verify(hss_pub, b"firmware image", hss_sig)
    assert not lms.hss_verify(hss_pub, b"firmware imagE", hss_sig)
    for index in (10, len(child_sig) + 30, len(hss_sig) - 1):
        bad = bytearray(hss_sig)
        bad[index] ^= 1
        assert not lms.hss_verify(hss_pub, b"firmware image", bytes(bad))
    # One level: a plain LMS key wrapped as HSS.
    one = (1).to_bytes(4, "big") + child_pub
    assert lms.hss_verify(one, b"firmware image", (0).to_bytes(4, "big") + msg_sig)
    assert not lms.hss_verify(one, b"firmware image", hss_sig)


# --- FrodoKEM (NIST round 3 / ISO KATs) and X-Wing (draft vectors) ----------------------


def _frodo_cases():
    for name, cases in _load("frodokem/kat.json.gz").items():
        for case in cases:
            yield pytest.param(name, case, id=f"{name}-{case['count']}")


@pytest.mark.parametrize("name,case", list(_frodo_cases()))
def test_frodokem_kat(name, case):
    p = frodokem.PARAMETER_SETS[name]
    rng = KatDrbg(_b(case["seed"]))
    pk, sk = frodokem.keygen(p, rng.random_bytes(p.sec_bytes + p.len_seed_se + frodokem.LEN_Z))
    ct, ss = frodokem.encaps(p, pk, rng.random_bytes(p.sec_bytes + p.len_salt))
    assert hashlib.sha256(pk).hexdigest() == case["pk_sha256"]
    assert hashlib.sha256(sk).hexdigest() == case["sk_sha256"]
    assert hashlib.sha256(ct).hexdigest() == case["ct_sha256"]
    assert ss == _b(case["ss"])
    assert frodokem.decaps(p, sk, ct) == ss


def test_frodokem_implicit_rejection():
    p = frodokem.PARAMETER_SETS["FrodoKEM-640-SHAKE"]
    pk, sk = frodokem.keygen(p)
    ct, ss = frodokem.encaps(p, pk)
    for index in (0, len(ct) // 2, len(ct) - 1):
        bad = bytearray(ct)
        bad[index] ^= 1
        assert frodokem.decaps(p, sk, bytes(bad)) != ss
    assert (len(pk), len(sk), len(ct)) == (p.pk_bytes, p.sk_bytes, p.ct_bytes)


@pytest.mark.parametrize("index", range(3))
def test_xwing_vectors(index):
    v = _load("xwing/test-vectors.json.gz")[index]
    xw = kem.KEMS["X-Wing"]
    assert xw.public_key(_b(v["seed"])) == _b(v["pk"])
    ss, ct = kem.xwing_encapsulate_derand(_b(v["pk"]), _b(v["eseed"]))
    assert ct == _b(v["ct"])
    assert ss == _b(v["ss"])
    assert xw.decapsulate(_b(v["seed"]), ct) == ss


@pytest.mark.parametrize("name", sorted(kem.KEMS))
def test_every_kem_round_trips(name):
    k = kem.KEMS[name]
    seed = k.generate_seed()
    ek = k.public_key(seed)
    ss, ct = k.encapsulate(ek)
    assert (len(seed), len(ek), len(ct), len(ss)) == (k.seed_bytes, k.ek_bytes, k.ct_bytes, 32)
    assert k.decapsulate(seed, ct) == ss
    bad = bytearray(ct)
    bad[-1] ^= 1
    assert k.decapsulate(seed, bytes(bad)) != ss


def test_combination_needs_both_secrets():
    """Changing either half of the ciphertext changes the combined secret."""
    k = kem.KEMS["ML-KEM-1024+FrodoKEM-976"]
    seed = k.generate_seed()
    ss, ct = k.encapsulate(k.public_key(seed))
    for index in (5, 1568 + 5):
        bad = bytearray(ct)
        bad[index] ^= 1
        assert k.decapsulate(seed, bytes(bad)) != ss


def test_new_hybrid_suites_round_trip():
    for level in ("X-Wing", "ML-KEM-1024+FrodoKEM-976"):
        key = hybrid.PrivateKey.generate(level)
        restored = hybrid.PrivateKey.from_bytes(key.to_bytes())
        pub = hybrid.PublicKey.from_bytes(key.public_key().to_bytes())
        for aead in ("AES-256-GCM", "ChaCha20-Poly1305"):
            env = hybrid.encrypt(pub, b"secret", b"ctx", aead)
            assert hybrid.decrypt(restored, env, b"ctx") == b"secret"
            with pytest.raises(hybrid.DecryptionError):
                hybrid.decrypt(restored, env[:-1] + bytes([env[-1] ^ 1]), b"ctx")


# --- Signatures: single and composite ---------------------------------------------------

_FAST = [n for n in sign.ALGORITHMS if "128s" not in n]


@pytest.mark.parametrize("name", _FAST)
def test_sign_round_trip_and_rejections(name):
    key = sign.SigningKey.generate(name)
    vk = sign.VerifyKey.from_bytes(key.verify_key().to_bytes())
    restored = sign.SigningKey.from_bytes(key.to_bytes())
    assert restored.verify_key().raw == vk.raw
    sig = restored.sign(b"release-1.2.tar.gz", b"releases")
    assert len(sig) == 6 + vk.algorithm.sig_bytes
    assert vk.verify(b"release-1.2.tar.gz", sig, b"releases")
    assert not vk.verify(b"release-1.3.tar.gz", sig, b"releases")
    assert not vk.verify(b"release-1.2.tar.gz", sig, b"")
    assert not vk.verify(b"release-1.2.tar.gz", sig[:-1], b"releases")
    other = sign.SigningKey.generate(name).verify_key()
    assert not other.verify(b"release-1.2.tar.gz", sig, b"releases")


def test_composite_fails_if_any_component_fails():
    key = sign.SigningKey.generate("ML-DSA-65+Ed25519")
    vk = key.verify_key()
    sig = key.sign(b"data")
    mldsa_len = sign.PARTS["ML-DSA-65"].sig_bytes
    for index in (6 + 100, 6 + mldsa_len + 10):  # inside ML-DSA, then inside Ed25519
        bad = bytearray(sig)
        bad[index] ^= 1
        assert not vk.verify(b"data", bytes(bad))


def test_component_cannot_be_stripped_from_composite():
    """An ML-DSA signature lifted out of a composite does not verify on its own."""
    composite = sign.SigningKey.generate("ML-DSA-65+Ed25519")
    sig = composite.sign(b"data")
    mldsa_secret = composite._parts[0]
    alone = sign.SigningKey("ML-DSA-65", mldsa_secret).verify_key()
    stripped = sign.SIG_MAGIC + bytes([sign.VERSION, 2]) + sig[6 : 6 + 3309]
    assert not alone.verify(b"data", stripped)


def test_signature_sizes():
    expected = {"ML-DSA-65": 3309, "ML-DSA-65+Ed25519": 3373, "SLH-DSA-SHAKE-128s": 7856}
    for name, size in expected.items():
        assert sign.ALGORITHMS[name].sig_bytes == size
    assert not any(a.code == 9 for a in sign.ALGORITHMS.values())


def test_bad_key_files_rejected():
    with pytest.raises(ValueError):
        sign.VerifyKey.from_bytes(b"VFQKV\x01\x63" + bytes(10))
    with pytest.raises(ValueError):
        sign.SigningKey.from_bytes(b"not a key")
    with pytest.raises(ValueError):
        sign.VerifyKey("ML-DSA-65", bytes(100))


# --- Crypto inventory -------------------------------------------------------------------


# A fixed 1024-bit RSA public key, so the scanner has a too-short key to flag. It is only
# ever read as test input; nothing generates or uses a weak key. vfqec: crypto-ok
WEAK_RSA_1024_PUBLIC_KEY = """-----BEGIN PUBLIC KEY-----
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDrbBmyW2HkBmjFEkhDyRrdo9P/
0+oJFThCIpv9ZkJKNK5AY9//77+/jjQJeVOtbb5B9w+n62AzZtvGMajKfaJapaOG
niZQHizuAOpcwtKAE8aQA8lGrMLr1Wj45dAwK6fNjUqaVUZhIj04eU81/BUa23rJ
rFCQo1ogG6dEkKwBkQIDAQAB
-----END PUBLIC KEY-----
"""


@pytest.fixture
def sample_tree(tmp_path):
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(dt.datetime(2037, 1, 1, tzinfo=dt.UTC))
        .sign(key, hashes.SHA256())
    )
    (tmp_path / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "weak.pub").write_text(WEAK_RSA_1024_PUBLIC_KEY)
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import ec\n"
        "key = ec.generate_private_key(ec.SECP384R1())\n"
        "digest = hashlib.md5(data)\n"  # vfqec: crypto-ok (fixture)
        "kem = 'ML-KEM-768'\n"
    )
    (src / "nginx.conf").write_text("ssl_ecdh_curve X25519:prime256v1;\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text("RSA")
    return tmp_path


def test_scan_finds_certificates_keys_and_code(sample_tree):
    findings = inventory.scan(sample_tree)
    by_path = {}
    for f in findings:
        by_path.setdefault(f.path, []).append(f)
    cert = by_path["cert.pem"][0]
    assert cert.kind == "certificate"
    assert cert.detail["curve"] == "secp256r1"
    assert cert.risk == "high"  # classical key valid past 2035
    weak = by_path["weak.pub"][0]
    assert weak.risk == "high" and weak.detail["bits"] == 1024
    app = {f.primitive for f in by_path["src/app.py"]}
    assert {"named elliptic curve", "MD5", "post-quantum"} <= app  # vfqec: crypto-ok
    conf = {f.primitive for f in by_path["src/nginx.conf"]}
    assert {"X25519/X448", "named elliptic curve"} <= conf
    assert not any(p.startswith("node_modules") for p in by_path)
    assert findings[0].risk == "high"  # sorted by risk


def test_scan_does_not_flag_ml_dsa_as_dsa(tmp_path):
    (tmp_path / "a.py").write_text("alg = 'ML-DSA-65'\nother = 'SLH-DSA'\n")
    primitives = {f.primitive for f in inventory.scan(tmp_path)}
    assert primitives == {"post-quantum"}


def test_scan_reports_and_cbom(sample_tree):
    findings = inventory.scan(sample_tree)
    report = inventory.report(findings)
    assert report["summary"]["quantum_vulnerable"] >= 4
    json.dumps(report)
    bom = inventory.cbom(findings, name="sample")
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
    names = {c["name"] for c in bom["components"]}
    assert "EC-secp256r1" in names and "RSA-1024" in names
    for c in bom["components"]:
        assert c["type"] == "cryptographic-asset"
        assert c["evidence"]["occurrences"]
    assert inventory.fails(findings, "high")
    assert not inventory.fails([], "low")


# --- CLI ---------------------------------------------------------------------------------


def _cli(monkeypatch, *argv):
    from vfqec.cli import main

    monkeypatch.setattr(sys, "argv", ["vfqec", "pqc", *argv])
    main()


def test_cli_sign_and_verify(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    Path("doc.txt").write_text("hello")
    _cli(monkeypatch, "sign-keygen", "alice", "--alg", "mldsa65+ed25519")
    _cli(monkeypatch, "sign", "--key", "alice.sk", "--context", "v1", "doc.txt")
    _cli(monkeypatch, "verify", "--key", "alice.vk", "--context", "v1", "doc.txt")
    assert '"valid": true' in capsys.readouterr().out
    Path("doc.txt").write_text("hellO")
    with pytest.raises(SystemExit):
        _cli(monkeypatch, "verify", "--key", "alice.vk", "--context", "v1", "doc.txt")
    with pytest.raises(FileExistsError):
        _cli(monkeypatch, "sign-keygen", "alice")


def test_cli_keygen_kem_choices(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    _cli(monkeypatch, "keygen", "bob", "--kem", "xwing")
    assert '"level": "X-Wing"' in capsys.readouterr().out
    Path("m").write_bytes(b"msg")
    _cli(monkeypatch, "encrypt", "--to", "bob.pub", "m", "m.enc")
    _cli(monkeypatch, "decrypt", "--key", "bob.key", "m.enc", "m.out")
    assert Path("m.out").read_bytes() == b"msg"
    with pytest.raises(SystemExit):
        _cli(monkeypatch, "keygen", "carol", "--kem", "xwing", "--level", "768")


def test_cli_scan_formats_and_gate(sample_tree, monkeypatch, capsys):
    _cli(monkeypatch, "scan", str(sample_tree))
    assert "quantum-vulnerable" in capsys.readouterr().out
    out = sample_tree / "bom.json"
    _cli(monkeypatch, "scan", str(sample_tree), "--format", "cbom", "--output", str(out))
    assert json.loads(out.read_text())["bomFormat"] == "CycloneDX"
    with pytest.raises(SystemExit):
        _cli(monkeypatch, "scan", str(sample_tree), "--fail-on", "high")


def test_cli_bench_quick(tmp_path, monkeypatch):
    _cli(monkeypatch, "bench", "--quick", "--output", str(tmp_path / "q2"))
    summary = json.loads((tmp_path / "q2" / "summary.json").read_text())
    names = {r["name"] for r in summary["kems"] + summary["signatures"]}
    assert {"X25519", "ML-KEM-768", "X-Wing", "ML-DSA-65", "Ed25519"} <= names
    assert "| Algorithm |" in (tmp_path / "q2" / "table.md").read_text()
