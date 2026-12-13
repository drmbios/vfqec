"""Key-encapsulation mechanisms that :mod:`vfqec.pqc.hybrid` can encrypt to.

Every KEM here is stored as a short secret seed, so a private key file is small and the
full key is re-derived when needed.

=========================  ==========  ===============================================
Name                       Wire code   What it is
=========================  ==========  ===============================================
ML-KEM-768                 1           FIPS 203, OpenSSL
ML-KEM-1024                2           FIPS 203, OpenSSL
X-Wing                     3           X25519 + ML-KEM-768, draft-connolly-cfrg-xwing-kem
ML-KEM-1024+FrodoKEM-976   4           both lattice families; secure if either holds
=========================  ==========  ===============================================

X-Wing is the hybrid most protocols are converging on: it stays secure while *either*
X25519 or ML-KEM-768 is unbroken. ``ML-KEM-1024+FrodoKEM-976`` is the conservative
choice: FrodoKEM uses unstructured lattices, so it does not share ML-KEM's module
structure. Its FrodoKEM half is VFQEC's own pure-Python reference (KAT-checked but not
constant-time); the OpenSSL ML-KEM-1024 half is always mixed into the shared secret.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import mlkem as ossl
from cryptography.hazmat.primitives.asymmetric import x25519

from vfqec.pqc import frodokem
from vfqec.pqc import mlkem as ref_mlkem

XWING_LABEL = bytes.fromhex("5c2e2f2f5e5c")  # "\.//^\", the X-Wing domain separator
COMBO_LABEL = b"vfqec ML-KEM-1024+FrodoKEM-976-SHAKE v1"
FRODO = frodokem.PARAMETER_SETS["FrodoKEM-976-SHAKE"]
_FRODO_SEED = FRODO.sec_bytes + FRODO.len_seed_se + frodokem.LEN_Z


@dataclass(frozen=True)
class Kem:
    name: str
    code: int
    ek_bytes: int
    ct_bytes: int
    seed_bytes: int
    families: tuple[str, ...]
    note: str

    def generate_seed(self) -> bytes:
        return os.urandom(self.seed_bytes)

    def public_key(self, seed: bytes) -> bytes:
        return _IMPL[self.name][0](seed)

    def check_public_key(self, ek: bytes) -> None:
        """Raise ValueError for a malformed encapsulation key."""
        if len(ek) != self.ek_bytes:
            raise ValueError("wrong encapsulation key length")
        _CHECK[self.name](ek)

    def encapsulate(self, ek: bytes) -> tuple[bytes, bytes]:
        """Return ``(shared_secret, ciphertext)``."""
        return _IMPL[self.name][1](ek)

    def decapsulate(self, seed: bytes, ct: bytes) -> bytes:
        if len(ct) != self.ct_bytes:
            raise ValueError("wrong ciphertext length")
        return _IMPL[self.name][2](seed, ct)


# --- ML-KEM on OpenSSL ---------------------------------------------------------------


def _mlkem(private_cls, public_cls):
    def public(seed):
        return private_cls.from_seed_bytes(seed).public_key().public_bytes_raw()

    def encaps(ek):
        return public_cls.from_public_bytes(ek).encapsulate()

    def decaps(seed, ct):
        return private_cls.from_seed_bytes(seed).decapsulate(ct)

    return public, encaps, decaps


def _mlkem_check(public_cls):
    def check(ek):
        public_cls.from_public_bytes(ek)  # performs the FIPS 203 modulus check

    return check


# --- X-Wing (draft-connolly-cfrg-xwing-kem) ------------------------------------------


def _x25519(private: bytes, public: bytes) -> bytes:
    try:
        return x25519.X25519PrivateKey.from_private_bytes(private).exchange(
            x25519.X25519PublicKey.from_public_bytes(public)
        )
    except ValueError:
        # Low-order peer points give the all-zero output (RFC 7748), which OpenSSL
        # reports as an error. X-Wing does not reject them, so neither does this.
        return bytes(32)


def _x25519_base(private: bytes) -> bytes:
    return x25519.X25519PrivateKey.from_private_bytes(private).public_key().public_bytes_raw()


def xwing_expand(seed: bytes) -> tuple[bytes, bytes, bytes]:
    """Return ``(ML-KEM-768 seed d||z, X25519 secret, X25519 public)`` from a 32-byte seed."""
    if len(seed) != 32:
        raise ValueError("X-Wing seed must be 32 bytes")
    expanded = hashlib.shake_256(seed).digest(96)
    sk_x = expanded[64:]
    return expanded[:64], sk_x, _x25519_base(sk_x)


def xwing_combiner(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL).digest()


def _xwing_public(seed):
    seed_m, _, pk_x = xwing_expand(seed)
    return ossl.MLKEM768PrivateKey.from_seed_bytes(seed_m).public_key().public_bytes_raw() + pk_x


def _xwing_check(ek):
    ossl.MLKEM768PublicKey.from_public_bytes(ek[:1184])


def _xwing_encaps(ek):
    pk_m, pk_x = ek[:1184], ek[1184:]
    ss_m, ct_m = ossl.MLKEM768PublicKey.from_public_bytes(pk_m).encapsulate()
    ek_x = os.urandom(32)
    ct_x = _x25519_base(ek_x)
    return xwing_combiner(ss_m, _x25519(ek_x, pk_x), ct_x, pk_x), ct_m + ct_x


def xwing_encapsulate_derand(ek: bytes, eseed: bytes) -> tuple[bytes, bytes]:
    """Deterministic X-Wing encapsulation for test vectors, via the reference ML-KEM."""
    pk_m, pk_x = ek[:1184], ek[1184:]
    ct_x = _x25519_base(eseed[32:])
    ss_m, ct_m = ref_mlkem.encaps(ref_mlkem.ML_KEM_768, pk_m, eseed[:32])
    return xwing_combiner(ss_m, _x25519(eseed[32:], pk_x), ct_x, pk_x), ct_m + ct_x


def _xwing_decaps(seed, ct):
    seed_m, sk_x, pk_x = xwing_expand(seed)
    ct_m, ct_x = ct[:1088], ct[1088:]
    ss_m = ossl.MLKEM768PrivateKey.from_seed_bytes(seed_m).decapsulate(ct_m)
    return xwing_combiner(ss_m, _x25519(sk_x, ct_x), ct_x, pk_x)


# --- ML-KEM-1024 + FrodoKEM-976 -------------------------------------------------------


def _combo_split(seed):
    return seed[:64], seed[64:]


def _combo_public(seed):
    seed_m, seed_f = _combo_split(seed)
    pk_m = ossl.MLKEM1024PrivateKey.from_seed_bytes(seed_m).public_key().public_bytes_raw()
    return pk_m + frodokem.keygen(FRODO, seed_f)[0]


def _combo_check(ek):
    ossl.MLKEM1024PublicKey.from_public_bytes(ek[:1568])


def combo_combiner(ss_m: bytes, ss_f: bytes, ct_m: bytes, ct_f: bytes) -> bytes:
    """Hash both secrets with both ciphertexts: secure while either KEM is IND-CCA."""
    return hashlib.sha3_256(
        COMBO_LABEL
        + ss_m
        + ss_f
        + hashlib.sha3_256(ct_m).digest()
        + hashlib.sha3_256(ct_f).digest()
    ).digest()


def _combo_encaps(ek):
    pk_m, pk_f = ek[:1568], ek[1568:]
    ss_m, ct_m = ossl.MLKEM1024PublicKey.from_public_bytes(pk_m).encapsulate()
    ct_f, ss_f = frodokem.encaps(FRODO, pk_f)
    return combo_combiner(ss_m, ss_f, ct_m, ct_f), ct_m + ct_f


def _combo_decaps(seed, ct):
    seed_m, seed_f = _combo_split(seed)
    ct_m, ct_f = ct[:1568], ct[1568:]
    ss_m = ossl.MLKEM1024PrivateKey.from_seed_bytes(seed_m).decapsulate(ct_m)
    ss_f = frodokem.decaps(FRODO, frodokem.keygen(FRODO, seed_f)[1], ct_f)
    return combo_combiner(ss_m, ss_f, ct_m, ct_f)


_IMPL = {
    "ML-KEM-768": _mlkem(ossl.MLKEM768PrivateKey, ossl.MLKEM768PublicKey),
    "ML-KEM-1024": _mlkem(ossl.MLKEM1024PrivateKey, ossl.MLKEM1024PublicKey),
    "X-Wing": (_xwing_public, _xwing_encaps, _xwing_decaps),
    "ML-KEM-1024+FrodoKEM-976": (_combo_public, _combo_encaps, _combo_decaps),
}
_CHECK = {
    "ML-KEM-768": _mlkem_check(ossl.MLKEM768PublicKey),
    "ML-KEM-1024": _mlkem_check(ossl.MLKEM1024PublicKey),
    "X-Wing": _xwing_check,
    "ML-KEM-1024+FrodoKEM-976": _combo_check,
}

KEMS = {
    k.name: k
    for k in (
        Kem("ML-KEM-768", 1, 1184, 1088, 64, ("module lattice",), "FIPS 203 (OpenSSL)"),
        Kem("ML-KEM-1024", 2, 1568, 1568, 64, ("module lattice",), "FIPS 203 (OpenSSL)"),
        Kem(
            "X-Wing",
            3,
            1216,
            1120,
            32,
            ("elliptic curve", "module lattice"),
            "X25519 + ML-KEM-768 (OpenSSL), draft-connolly-cfrg-xwing-kem",
        ),
        Kem(
            "ML-KEM-1024+FrodoKEM-976",
            4,
            1568 + FRODO.pk_bytes,
            1568 + FRODO.ct_bytes,
            64 + _FRODO_SEED,
            ("module lattice", "unstructured lattice"),
            "ML-KEM-1024 (OpenSSL) + FrodoKEM-976-SHAKE (VFQEC reference)",
        ),
    )
}
KEM_BY_CODE = {k.code: k for k in KEMS.values()}
