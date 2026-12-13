"""ML-KEM reference vs NIST vectors and OpenSSL; hybrid encryption; the Q1 model."""

import gzip
import hashlib
import hmac
import json
import os
import stat
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import mlkem as ossl

from vfqec.pqc import hybrid, mlkem, study

DATA = Path(__file__).parent / "data" / "acvp"


def _vectors(name):
    with gzip.open(DATA / f"{name}.json.gz") as handle:
        return json.load(handle)["testGroups"]


def _cases(name, function=None):
    for group in _vectors(name):
        if function is None or group.get("function") == function:
            p = mlkem.PARAMETER_SETS[group["parameterSet"]]
            for case in group["tests"]:
                yield pytest.param(p, case, id=f"{p.name}-{case['tcId']}")


def _b(case, key):
    return bytes.fromhex(case[key])


# --- NIST ACVP known-answer tests (FIPS 203) ----------------------------------------


@pytest.mark.parametrize("p,case", list(_cases("ML-KEM-keyGen-FIPS203")))
def test_acvp_keygen(p, case):
    ek, dk = mlkem.keygen_internal(p, _b(case, "d"), _b(case, "z"))
    assert ek == _b(case, "ek")
    assert dk == _b(case, "dk")


@pytest.mark.parametrize("p,case", list(_cases("ML-KEM-encapDecap-FIPS203", "encapsulation")))
def test_acvp_encapsulation(p, case):
    key, c = mlkem.encaps(p, _b(case, "ek"), _b(case, "m"))
    assert c == _b(case, "c")
    assert key == _b(case, "k")
    assert mlkem.decaps(p, _b(case, "dk"), c) == key


@pytest.mark.parametrize("p,case", list(_cases("ML-KEM-encapDecap-FIPS203", "decapsulation")))
def test_acvp_decapsulation_including_implicit_rejection(p, case):
    assert mlkem.decaps(p, _b(case, "dk"), _b(case, "c")) == _b(case, "k")


@pytest.mark.parametrize(
    "p,case", list(_cases("ML-KEM-encapDecap-FIPS203", "encapsulationKeyCheck"))
)
def test_acvp_encapsulation_key_check(p, case):
    assert mlkem.check_encapsulation_key(p, _b(case, "ek")) is case["testPassed"]
    if not case["testPassed"]:
        with pytest.raises(ValueError):
            mlkem.encaps(p, _b(case, "ek"))


@pytest.mark.parametrize(
    "p,case", list(_cases("ML-KEM-encapDecap-FIPS203", "decapsulationKeyCheck"))
)
def test_acvp_decapsulation_key_check(p, case):
    assert mlkem.check_decapsulation_key(p, _b(case, "dk")) is case["testPassed"]


OSSL = {"ML-KEM-768": ossl.MLKEM768PrivateKey, "ML-KEM-1024": ossl.MLKEM1024PrivateKey}


@pytest.mark.parametrize(
    "p,case",
    [c for c in _cases("ML-KEM-keyGen-FIPS203") if c.values[0].name in OSSL],
)
def test_acvp_keygen_openssl(p, case):
    sk = OSSL[p.name].from_seed_bytes(_b(case, "d") + _b(case, "z"))
    assert sk.public_key().public_bytes_raw() == _b(case, "ek")


@pytest.mark.parametrize("name", sorted(OSSL))
def test_reference_and_openssl_interoperate(name):
    p = mlkem.PARAMETER_SETS[name]
    for _ in range(3):
        seed = os.urandom(64)
        ek, dk = mlkem.keygen(p, seed)
        sk = OSSL[name].from_seed_bytes(seed)
        assert sk.public_key().public_bytes_raw() == ek
        key, c = mlkem.encaps(p, ek)
        assert sk.decapsulate(c) == key
        key2, c2 = sk.public_key().encapsulate()
        assert mlkem.decaps(p, dk, c2) == key2


def test_ntt_round_trip_and_product():
    f = list(range(256))
    assert mlkem.ntt_inverse(mlkem.ntt(f)) == f
    # X * X^255 = X^256 = -1 in Z_q[X]/(X^256 + 1).
    x = [0] * 256
    x[1] = 1
    x255 = [0] * 256
    x255[255] = 1
    product = mlkem.ntt_inverse(mlkem.multiply_ntts(mlkem.ntt(x), mlkem.ntt(x255)))
    assert product == [mlkem.Q - 1] + [0] * 255


def test_compression_rounding():
    for d in (1, 4, 5, 10, 11):
        for x in range(mlkem.Q):
            y = mlkem.compress(x, d)
            assert 0 <= y < 2**d
            assert y == round(x * 2**d / mlkem.Q) % 2**d


# --- Hybrid encryption -------------------------------------------------------------


@pytest.fixture(scope="module", params=sorted(hybrid.SUITES))
def suite(request):
    return hybrid.SUITES[request.param]


def test_round_trip(suite):
    key = hybrid.PrivateKey.generate(suite.level)
    for message in (b"", b"x", os.urandom(70_000)):
        env = hybrid.encrypt(key.public_key(), message, b"label", suite.aead)
        assert len(env) == len(message) + hybrid.overhead(suite.level)
        assert hybrid.parse_header(env) == suite
        assert hybrid.decrypt(key, env, b"label") == message


def test_every_byte_is_authenticated(suite):
    key = hybrid.PrivateKey.generate(suite.level)
    env = hybrid.encrypt(key.public_key(), b"post-quantum hello", aead=suite.aead)
    kem_end = hybrid.HEADER_BYTES + hybrid.LEVELS[suite.level].ct_bytes
    for pos in (0, 4, 5, 6, 500, kem_end - 1, kem_end, len(env) - 1):
        tampered = bytearray(env)
        tampered[pos] ^= 0x01
        with pytest.raises(hybrid.DecryptionError):
            hybrid.decrypt(key, bytes(tampered))
    for cut in (0, 3, hybrid.HEADER_BYTES + 10, len(env) - 1):
        with pytest.raises(hybrid.DecryptionError):
            hybrid.decrypt(key, env[:cut])
    with pytest.raises(hybrid.DecryptionError):
        hybrid.decrypt(key, env, b"wrong context")


def test_wrong_keys_fail():
    alice, bob = hybrid.PrivateKey.generate(), hybrid.PrivateKey.generate()
    big = hybrid.PrivateKey.generate("ML-KEM-1024")
    env = hybrid.encrypt(alice.public_key(), b"secret")
    for other in (bob, big):
        with pytest.raises(hybrid.DecryptionError):
            hybrid.decrypt(other, env)


def test_encryptions_are_randomized():
    key = hybrid.PrivateKey.generate()
    a = hybrid.encrypt(key.public_key(), b"same")
    b = hybrid.encrypt(key.public_key(), b"same")
    assert a != b


def test_key_serialization():
    for level in hybrid.LEVELS:
        key = hybrid.PrivateKey.generate(level)
        again = hybrid.PrivateKey.from_bytes(key.to_bytes())
        assert again.public_key().raw == key.public_key().raw
        pub = hybrid.PublicKey.from_bytes(key.public_key().to_bytes())
        assert pub.fingerprint() == hashlib.sha3_256(pub.raw).hexdigest()
        assert "secret" in repr(key) and key.to_bytes().hex() not in repr(key)
    with pytest.raises(ValueError):
        hybrid.PublicKey.from_bytes(b"VFQKS\x01\x01" + bytes(1184))
    with pytest.raises(ValueError):
        hybrid.PrivateKey.from_bytes(b"VFQKS\x01\x09" + bytes(64))


def test_public_key_modulus_check():
    group = next(
        g
        for g in _vectors("ML-KEM-encapDecap-FIPS203")
        if g.get("function") == "encapsulationKeyCheck" and g["parameterSet"] == "ML-KEM-768"
    )
    bad = next(bytes.fromhex(c["ek"]) for c in group["tests"] if not c["testPassed"])
    with pytest.raises(ValueError):
        hybrid.PublicKey("ML-KEM-768", bad)


def _hkdf_sha256(ikm, info, length):
    # Independent RFC 5869 implementation to check the key schedule.
    prk = hmac.new(bytes(32), ikm, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def test_key_schedule_matches_rfc5869():
    shared, ek, ct = os.urandom(32), os.urandom(1184), os.urandom(1088)
    header = hybrid.MAGIC + bytes([1, 1])
    key, nonce = hybrid._schedule(shared, header, ek, ct)
    info = hybrid.KEY_LABEL + header + hashlib.sha3_256(ek).digest() + hashlib.sha3_256(ct).digest()
    expected = _hkdf_sha256(shared, info, 44)
    assert key == expected[:32] and nonce == expected[32:]


def test_cli_round_trip(tmp_path, monkeypatch):
    from vfqec import cli

    def run(*argv):
        monkeypatch.setattr(sys, "argv", ["vfqec", "pqc", *argv])
        cli.main()

    (tmp_path / "msg.txt").write_bytes(b"hello from the post-quantum side")
    run("keygen", str(tmp_path / "alice"), "--level", "1024")
    for name in ("alice.key", "alice.pub"):
        assert stat.S_IMODE((tmp_path / name).stat().st_mode) == 0o600
    with pytest.raises(FileExistsError):
        run("keygen", str(tmp_path / "alice"))
    run(
        "encrypt",
        "--to",
        str(tmp_path / "alice.pub"),
        "--aead",
        "chacha",
        "--aad",
        "v1",
        str(tmp_path / "msg.txt"),
        str(tmp_path / "msg.vfqk"),
    )
    run(
        "decrypt",
        "--key",
        str(tmp_path / "alice.key"),
        "--aad",
        "v1",
        str(tmp_path / "msg.vfqk"),
        str(tmp_path / "out.txt"),
    )
    assert (tmp_path / "out.txt").read_bytes() == b"hello from the post-quantum side"
    with pytest.raises(SystemExit):
        run(
            "decrypt",
            "--key",
            str(tmp_path / "alice.key"),
            str(tmp_path / "msg.vfqk"),
            str(tmp_path / "out2.txt"),
        )
    assert not (tmp_path / "out2.txt").exists()


def test_selftest_passes():
    from vfqec.pqc.cli import selftest

    assert all(selftest().values())


# --- Q1 study model ----------------------------------------------------------------


@pytest.mark.parametrize(
    "name,published", [("ML-KEM-512", -138.8), ("ML-KEM-768", -164.8), ("ML-KEM-1024", -174.8)]
)
def test_model_reproduces_published_failure_rates(name, published):
    result = study.analytic(mlkem.PARAMETER_SETS[name])
    assert result["message_failure_log2"] == pytest.approx(published, abs=0.5)


def test_distributions_are_normalized():
    for dist in (study.cbd(3), study.compression_error(10), study.compression_error(4)):
        assert dist.p.sum() == pytest.approx(1)
    assert study.cbd(2).std() == pytest.approx(1.0)


def test_toy_measurement_agrees_with_model():
    p = study.toy_parameter_set(16)
    model = study.analytic(p)["coefficient_failure_probability"]
    measured = study.sample_noise(p, 60, seed=3)
    lo, hi = study._wilson(measured["bit_errors"], measured["coefficients"], z=4)
    assert lo <= model <= hi * 1.3
    real = study.sample_noise(mlkem.ML_KEM_768, 8, seed=3)
    assert real["bit_errors"] == 0 and real["margin_to_threshold"] > 0
