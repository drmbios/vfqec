"""Implicit rejection and the branch-free Fujisaki-Okamoto check in the reference KEMs."""

import hashlib
import inspect

import pytest
from cryptography.hazmat.primitives.asymmetric import mlkem as ossl

from vfqec.pqc import ct, frodokem, kem, mlkem

SEED = bytes(range(64))
OPENSSL = {"ML-KEM-768": ossl.MLKEM768PrivateKey, "ML-KEM-1024": ossl.MLKEM1024PrivateKey}


def _flip(data: bytes, index: int) -> bytes:
    out = bytearray(data)
    out[index] ^= 0x01
    return bytes(out)


def test_bytes_eq():
    assert ct.bytes_eq(b"abc", b"abc")
    assert not ct.bytes_eq(b"abc", b"abd")
    assert not ct.bytes_eq(b"abc", b"abcd")


@pytest.mark.parametrize("choose_a", [True, False])
def test_select(choose_a):
    a, b = bytes(range(32)), bytes(range(100, 132))
    assert ct.select(choose_a, a, b) == (a if choose_a else b)


def test_select_rejects_unequal_lengths():
    with pytest.raises(ValueError):
        ct.select(True, b"ab", b"abc")


@pytest.mark.parametrize("p", [mlkem.ML_KEM_512, mlkem.ML_KEM_768, mlkem.ML_KEM_1024])
def test_reference_mlkem_returns_rejection_key_for_modified_ciphertext(p):
    ek, dk = mlkem.keygen(p, SEED)
    key, c = mlkem.encaps(p, ek, bytes(32))
    z = dk[-32:]
    for index in (0, len(c) // 2, len(c) - 1):
        bad = _flip(c, index)
        got = mlkem.decaps(p, dk, bad)
        assert got == mlkem.J(z + bad)  # FIPS 203 Algorithm 18, step 8
        assert got != key
        assert mlkem.decaps(p, dk, bad) == got
    assert mlkem.decaps(p, dk, c) == key


@pytest.mark.parametrize("name", sorted(OPENSSL))
def test_openssl_and_reference_agree_on_implicit_rejection(name):
    p = mlkem.PARAMETER_SETS[name]
    ek, dk = mlkem.keygen(p, SEED)
    _, c = mlkem.encaps(p, ek, bytes(32))
    private = OPENSSL[name].from_seed_bytes(SEED)
    for index in (0, len(c) - 1):
        bad = _flip(c, index)
        assert private.decapsulate(bad) == mlkem.decaps(p, dk, bad)


def test_frodokem_rejection_key_is_shake_of_ciphertext_and_s():
    p = frodokem.PARAMETER_SETS["FrodoKEM-640-SHAKE"]
    pk, sk = frodokem.keygen(p, bytes(p.sec_bytes + p.len_seed_se + frodokem.LEN_Z))
    c, ss = frodokem.encaps(p, pk)
    s = sk[: p.sec_bytes]
    for index in (0, len(c) // 2, len(c) - p.len_salt - 1, len(c) - 1):
        bad = _flip(c, index)
        expected = hashlib.shake_128(bad + s).digest(p.ss_bytes)
        assert frodokem.decaps(p, sk, bad) == expected
        assert expected != ss
    assert frodokem.decaps(p, sk, c) == ss


@pytest.mark.parametrize("name", sorted(kem.KEMS))
def test_every_kem_rejects_implicitly_and_deterministically(name):
    k = kem.KEMS[name]
    seed = k.generate_seed()
    ss, c = k.encapsulate(k.public_key(seed))
    for index in (0, len(c) - 1):
        bad = _flip(c, index)
        first = k.decapsulate(seed, bad)
        assert first != ss
        assert k.decapsulate(seed, bad) == first
    assert k.decapsulate(seed, c) == ss


@pytest.mark.parametrize("func", [mlkem.decaps_internal, frodokem.decaps])
def test_fo_check_uses_branch_free_helpers(func):
    source = inspect.getsource(func)
    assert "_ct.bytes_eq(" in source
    assert "_ct.select(" in source
    assert " if same else " not in source
