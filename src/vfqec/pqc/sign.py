"""Post-quantum digital signatures, single and composite.

=============================  ====  =================================================
Algorithm                      Code  Implementation
=============================  ====  =================================================
ML-DSA-44 / -65 / -87          1-3   FIPS 204, OpenSSL (``cryptography``)
SLH-DSA-SHAKE-128s / -128f     4-5   FIPS 205, VFQEC reference (:mod:`.slhdsa`)
SLH-DSA-SHAKE-256f             6     FIPS 205, VFQEC reference
ML-DSA-65+Ed25519              10    lattice + elliptic curve (migration hybrid)
ML-DSA-65+SLH-DSA-SHAKE-128f   11    lattice + hash: two unrelated assumptions
ML-DSA-87+SLH-DSA-SHAKE-256f   12    the same at the highest security category
=============================  ====  =================================================

A composite signature is valid only if **every** component verifies, so forging one
needs a break of every family in it. ``ML-DSA-65+Ed25519`` keeps today's classical
guarantee while adding a post-quantum one; the ``+SLH-DSA`` pairs hedge the lattice
assumption itself with a hash-only one.

Every algorithm signs the same encoded message::

    M' = "VFQS-v1" || code (1) || len(context) (1) || context || SHA3-512(data)

Binding the algorithm code means a component cannot be lifted out of a composite and
accepted on its own, and pre-hashing lets large files be signed in one pass. These
composites are VFQEC's own construction in the spirit of the IETF composite-signature
drafts; they are not wire-compatible with them.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

from vfqec.pqc import slhdsa

MAGIC = b"VFQK"
SIG_MAGIC = b"VFQS"
VERSION = 1
DOMAIN = b"VFQS-v1"


@dataclass(frozen=True)
class _Part:
    """One component scheme: sizes and how to keygen, sign and verify with it."""

    name: str
    secret_bytes: int
    public_bytes: int
    sig_bytes: int
    family: str


_MLDSA = {
    "ML-DSA-44": (mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey, 1312, 2420),
    "ML-DSA-65": (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey, 1952, 3309),
    "ML-DSA-87": (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey, 2592, 4627),
}
PARTS = {
    name: _Part(name, 32, pk, sig, "module lattice") for name, (_, _, pk, sig) in _MLDSA.items()
}
PARTS["Ed25519"] = _Part("Ed25519", 32, 32, 64, "elliptic curve")
for _name in ("SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-256f"):
    _p = slhdsa.PARAMETER_SETS[_name]
    PARTS[_name] = _Part(_name, _p.sk_bytes, _p.pk_bytes, _p.sig_bytes, "hash")


def _part_keygen(part: str) -> tuple[bytes, bytes]:
    """Return ``(secret, public)``."""
    if part in _MLDSA:
        key = _MLDSA[part][0].generate()
        return key.private_bytes_raw(), key.public_key().public_bytes_raw()
    if part == "Ed25519":
        key = ed25519.Ed25519PrivateKey.generate()
        return key.private_bytes_raw(), key.public_key().public_bytes_raw()
    return slhdsa.keygen(slhdsa.PARAMETER_SETS[part])


def _part_public(part: str, secret: bytes) -> bytes:
    if part in _MLDSA:
        return _MLDSA[part][0].from_seed_bytes(secret).public_key().public_bytes_raw()
    if part == "Ed25519":
        return ed25519.Ed25519PrivateKey.from_private_bytes(secret).public_key().public_bytes_raw()
    return secret[len(secret) // 2 :]  # an SLH-DSA secret key ends with its public key


def _part_sign(part: str, secret: bytes, message: bytes) -> bytes:
    if part in _MLDSA:
        return _MLDSA[part][0].from_seed_bytes(secret).sign(message)
    if part == "Ed25519":
        return ed25519.Ed25519PrivateKey.from_private_bytes(secret).sign(message)
    return slhdsa.sign(slhdsa.PARAMETER_SETS[part], message, secret)


def _part_verify(part: str, public: bytes, message: bytes, signature: bytes) -> bool:
    try:
        if part in _MLDSA:
            _MLDSA[part][1].from_public_bytes(public).verify(signature, message)
            return True
        if part == "Ed25519":
            ed25519.Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
            return True
    except (InvalidSignature, ValueError):
        return False
    return slhdsa.verify(slhdsa.PARAMETER_SETS[part], message, signature, public)


@dataclass(frozen=True)
class Algorithm:
    name: str
    code: int
    parts: tuple[str, ...]

    @property
    def secret_bytes(self) -> int:
        return sum(PARTS[p].secret_bytes for p in self.parts)

    @property
    def public_bytes(self) -> int:
        return sum(PARTS[p].public_bytes for p in self.parts)

    @property
    def sig_bytes(self) -> int:
        return sum(PARTS[p].sig_bytes for p in self.parts)

    @property
    def families(self) -> tuple[str, ...]:
        return tuple(PARTS[p].family for p in self.parts)

    @property
    def quantum_safe(self) -> bool:
        return any(f != "elliptic curve" for f in self.families)


ALGORITHMS = {
    a.name: a
    for a in (
        Algorithm("ML-DSA-44", 1, ("ML-DSA-44",)),
        Algorithm("ML-DSA-65", 2, ("ML-DSA-65",)),
        Algorithm("ML-DSA-87", 3, ("ML-DSA-87",)),
        Algorithm("SLH-DSA-SHAKE-128s", 4, ("SLH-DSA-SHAKE-128s",)),
        Algorithm("SLH-DSA-SHAKE-128f", 5, ("SLH-DSA-SHAKE-128f",)),
        Algorithm("SLH-DSA-SHAKE-256f", 6, ("SLH-DSA-SHAKE-256f",)),
        Algorithm("ML-DSA-65+Ed25519", 10, ("ML-DSA-65", "Ed25519")),
        Algorithm("ML-DSA-65+SLH-DSA-SHAKE-128f", 11, ("ML-DSA-65", "SLH-DSA-SHAKE-128f")),
        Algorithm("ML-DSA-87+SLH-DSA-SHAKE-256f", 12, ("ML-DSA-87", "SLH-DSA-SHAKE-256f")),
    )
}
_BY_CODE = {a.code: a for a in ALGORITHMS.values()}
DEFAULT = "ML-DSA-65+SLH-DSA-SHAKE-128f"


def _split(blob: bytes, sizes: list[int]) -> list[bytes]:
    out, offset = [], 0
    for size in sizes:
        out.append(blob[offset : offset + size])
        offset += size
    return out


def encode_message(alg: Algorithm, data: bytes, context: bytes = b"") -> bytes:
    if len(context) > 255:
        raise ValueError("context longer than 255 bytes")
    return DOMAIN + bytes([alg.code, len(context)]) + context + hashlib.sha3_512(data).digest()


class VerifyKey:
    def __init__(self, algorithm: str, raw: bytes):
        self.algorithm = ALGORITHMS[algorithm]
        if len(raw) != self.algorithm.public_bytes:
            raise ValueError("wrong public key length")
        self.raw = raw
        self._parts = _split(raw, [PARTS[p].public_bytes for p in self.algorithm.parts])
        for part, public in zip(self.algorithm.parts, self._parts, strict=True):
            if part in _MLDSA:
                _MLDSA[part][1].from_public_bytes(public)
            elif part == "Ed25519":
                ed25519.Ed25519PublicKey.from_public_bytes(public)

    def fingerprint(self) -> str:
        return hashlib.sha3_256(self.raw).hexdigest()

    def to_bytes(self) -> bytes:
        return MAGIC + b"V" + bytes([VERSION, self.algorithm.code]) + self.raw

    @classmethod
    def from_bytes(cls, data: bytes) -> VerifyKey:
        if len(data) < 7 or data[:5] != MAGIC + b"V" or data[5] != VERSION:
            raise ValueError("not a vfqec verification key")
        alg = _BY_CODE.get(data[6])
        if alg is None:
            raise ValueError("unknown signature algorithm")
        return cls(alg.name, data[7:])

    def verify(self, data: bytes, signature: bytes, context: bytes = b"") -> bool:
        """True only if the signature is well formed and every component verifies."""
        alg = self.algorithm
        if (
            len(signature) != 6 + alg.sig_bytes
            or signature[:4] != SIG_MAGIC
            or signature[4] != VERSION
            or signature[5] != alg.code
            or len(context) > 255
        ):
            return False
        message = encode_message(alg, data, context)
        sigs = _split(signature[6:], [PARTS[p].sig_bytes for p in alg.parts])
        results = [
            _part_verify(part, public, message, sig)
            for part, public, sig in zip(alg.parts, self._parts, sigs, strict=True)
        ]
        return all(results)


class SigningKey:
    def __init__(self, algorithm: str, secret: bytes):
        self.algorithm = ALGORITHMS[algorithm]
        if len(secret) != self.algorithm.secret_bytes:
            raise ValueError("wrong secret key length")
        self._secret = secret
        self._parts = _split(secret, [PARTS[p].secret_bytes for p in self.algorithm.parts])
        public = b"".join(
            _part_public(p, s) for p, s in zip(self.algorithm.parts, self._parts, strict=True)
        )
        self._verify_key = VerifyKey(algorithm, public)

    @classmethod
    def generate(cls, algorithm: str = DEFAULT) -> SigningKey:
        alg = ALGORITHMS[algorithm]
        return cls(algorithm, b"".join(_part_keygen(p)[0] for p in alg.parts))

    def verify_key(self) -> VerifyKey:
        return self._verify_key

    def sign(self, data: bytes, context: bytes = b"") -> bytes:
        alg = self.algorithm
        message = encode_message(alg, data, context)
        body = b"".join(
            _part_sign(p, s, message) for p, s in zip(alg.parts, self._parts, strict=True)
        )
        return SIG_MAGIC + bytes([VERSION, alg.code]) + body

    def to_bytes(self) -> bytes:
        return MAGIC + b"D" + bytes([VERSION, self.algorithm.code]) + self._secret

    @classmethod
    def from_bytes(cls, data: bytes) -> SigningKey:
        if len(data) < 7 or data[:5] != MAGIC + b"D" or data[5] != VERSION:
            raise ValueError("not a vfqec signing key")
        alg = _BY_CODE.get(data[6])
        if alg is None:
            raise ValueError("unknown signature algorithm")
        return cls(alg.name, data[7:])

    def __repr__(self) -> str:
        return f"SigningKey({self.algorithm.name}, <secret>)"


# --- NIST ACVP helpers for ML-DSA (FIPS 204) ---------------------------------------------


def mldsa_mu(public: bytes, message_prime: bytes) -> bytes:
    """mu = H(H(pk, 64) || M', 64), the message representative of FIPS 204 Algorithm 7."""
    tr = hashlib.shake_256(public).digest(64)
    return hashlib.shake_256(tr + message_prime).digest(64)


def mldsa_external_message(message: bytes, context: bytes, prehash: str | None) -> bytes:
    """M' for ML-DSA.Sign (pure) or HashML-DSA.Sign, per FIPS 204 Algorithms 2 and 4."""
    if prehash is None:
        return b"\x00" + bytes([len(context)]) + context + message
    oid, fn = slhdsa.PREHASH[prehash]
    return b"\x01" + bytes([len(context)]) + context + oid + fn(message)


def mldsa_verify_mu(parameter_set: str, public: bytes, mu: bytes, signature: bytes) -> bool:
    try:
        _MLDSA[parameter_set][1].from_public_bytes(public).verify_mu(signature, mu)
        return True
    except (InvalidSignature, ValueError):
        return False
