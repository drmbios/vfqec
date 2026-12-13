"""Post-quantum hybrid public-key encryption: ML-KEM + HKDF-SHA256 + an AEAD.

This is a KEM/DEM construction in the style of HPKE base mode (RFC 9180):

1. ML-KEM (FIPS 203) encapsulates a fresh 32-byte shared secret to the recipient.
2. HKDF-SHA256 derives a one-time AEAD key and nonce from that secret, bound to the
   envelope header, the recipient's public key and the KEM ciphertext.
3. AES-256-GCM (default) or ChaCha20-Poly1305 encrypts and authenticates the data.

All primitives come from ``cryptography`` (OpenSSL). Nothing here is a new cipher, and
ML-KEM's parameters are the standard ones. Because every message gets a fresh KEM
secret, the derived key and nonce are never reused.

Envelope layout (all lengths fixed by the suite)::

    "VFQK" | version (1) | suite id (1) | ML-KEM ciphertext | AEAD ciphertext + tag
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"VFQK"
VERSION = 1
KEY_LABEL = b"vfqec-pqc-v1 aead key+nonce"
MAX_PLAINTEXT = (1 << 31) - 1  # limit of the cryptography AEAD interface


@dataclass(frozen=True)
class KemLevel:
    name: str
    code: int
    private_cls: type
    public_cls: type
    ek_bytes: int
    ct_bytes: int


LEVELS = {
    "ML-KEM-768": KemLevel(
        "ML-KEM-768", 1, mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey, 1184, 1088
    ),
    "ML-KEM-1024": KemLevel(
        "ML-KEM-1024", 2, mlkem.MLKEM1024PrivateKey, mlkem.MLKEM1024PublicKey, 1568, 1568
    ),
}
_LEVEL_BY_CODE = {lv.code: lv for lv in LEVELS.values()}


@dataclass(frozen=True)
class Suite:
    suite_id: int
    level: str
    aead: str

    @property
    def name(self) -> str:
        return f"{self.level}+HKDF-SHA256+{self.aead}"


SUITES = {
    s.suite_id: s
    for s in (
        Suite(1, "ML-KEM-768", "AES-256-GCM"),
        Suite(2, "ML-KEM-1024", "AES-256-GCM"),
        Suite(3, "ML-KEM-768", "ChaCha20-Poly1305"),
        Suite(4, "ML-KEM-1024", "ChaCha20-Poly1305"),
    )
}
AEADS = ("AES-256-GCM", "ChaCha20-Poly1305")
HEADER_BYTES = len(MAGIC) + 2
TAG_BYTES = 16


class DecryptionError(Exception):
    """Raised for every decryption failure, without saying which check failed."""


def find_suite(level: str, aead: str = "AES-256-GCM") -> Suite:
    for suite in SUITES.values():
        if suite.level == level and suite.aead == aead:
            return suite
    raise ValueError(f"no suite for {level} with {aead}")


class PublicKey:
    """A recipient's ML-KEM encapsulation key."""

    def __init__(self, level: str, encapsulation_key: bytes):
        self.level = LEVELS[level]
        if len(encapsulation_key) != self.level.ek_bytes:
            raise ValueError("wrong encapsulation key length")
        # from_public_bytes performs the FIPS 203 modulus check.
        self._key = self.level.public_cls.from_public_bytes(encapsulation_key)
        self.raw = encapsulation_key

    def fingerprint(self) -> str:
        """SHA3-256 of the encapsulation key, shown as hex."""
        return hashlib.sha3_256(self.raw).hexdigest()

    def to_bytes(self) -> bytes:
        return MAGIC + b"P" + bytes([VERSION, self.level.code]) + self.raw

    @classmethod
    def from_bytes(cls, data: bytes) -> PublicKey:
        if len(data) < 7 or data[:5] != MAGIC + b"P" or data[5] != VERSION:
            raise ValueError("not a vfqec public key")
        level = _LEVEL_BY_CODE.get(data[6])
        if level is None:
            raise ValueError("unknown ML-KEM level")
        return cls(level.name, data[7:])


class PrivateKey:
    """A recipient's ML-KEM decapsulation key, stored as its 64-byte FIPS 203 seed."""

    def __init__(self, level: str, seed: bytes):
        self.level = LEVELS[level]
        if len(seed) != 64:
            raise ValueError("seed must be 64 bytes")
        self._key = self.level.private_cls.from_seed_bytes(seed)
        self._seed = seed

    @classmethod
    def generate(cls, level: str = "ML-KEM-768") -> PrivateKey:
        key = LEVELS[level].private_cls.generate()
        seed = key.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
        return cls(level, seed)

    def public_key(self) -> PublicKey:
        return PublicKey(self.level.name, self._key.public_key().public_bytes_raw())

    def to_bytes(self) -> bytes:
        return MAGIC + b"S" + bytes([VERSION, self.level.code]) + self._seed

    @classmethod
    def from_bytes(cls, data: bytes) -> PrivateKey:
        if len(data) != 71 or data[:5] != MAGIC + b"S" or data[5] != VERSION:
            raise ValueError("not a vfqec private key")
        level = _LEVEL_BY_CODE.get(data[6])
        if level is None:
            raise ValueError("unknown ML-KEM level")
        return cls(level.name, data[7:])

    def __repr__(self) -> str:
        return f"PrivateKey({self.level.name}, <secret>)"


def _aead(name: str, key: bytes):
    return AESGCM(key) if name == "AES-256-GCM" else ChaCha20Poly1305(key)


def _schedule(shared: bytes, header: bytes, ek: bytes, kem_ct: bytes) -> tuple[bytes, bytes]:
    info = KEY_LABEL + header + hashlib.sha3_256(ek).digest() + hashlib.sha3_256(kem_ct).digest()
    okm = HKDF(algorithm=hashes.SHA256(), length=44, salt=None, info=info).derive(shared)
    return okm[:32], okm[32:]


def encrypt(
    recipient: PublicKey, plaintext: bytes, aad: bytes = b"", aead: str = "AES-256-GCM"
) -> bytes:
    """Encrypt ``plaintext`` to ``recipient``; ``aad`` is authenticated but not stored."""
    if len(plaintext) > MAX_PLAINTEXT:
        raise ValueError("plaintext too large for one envelope")
    suite = find_suite(recipient.level.name, aead)
    header = MAGIC + bytes([VERSION, suite.suite_id])
    shared, kem_ct = recipient._key.encapsulate()
    key, nonce = _schedule(shared, header, recipient.raw, kem_ct)
    body = _aead(suite.aead, key).encrypt(nonce, plaintext, header + aad)
    return header + kem_ct + body


def parse_header(envelope: bytes) -> Suite:
    if len(envelope) < HEADER_BYTES or envelope[:4] != MAGIC or envelope[4] != VERSION:
        raise DecryptionError("not a vfqec envelope")
    suite = SUITES.get(envelope[5])
    if suite is None:
        raise DecryptionError("unknown suite")
    return suite


def decrypt(recipient: PrivateKey, envelope: bytes, aad: bytes = b"") -> bytes:
    """Decrypt an envelope made by :func:`encrypt`. Raises :class:`DecryptionError`."""
    suite = parse_header(envelope)
    level = LEVELS[suite.level]
    if level is not recipient.level:
        raise DecryptionError("envelope is for a different key type")
    header = envelope[:HEADER_BYTES]
    kem_ct = envelope[HEADER_BYTES : HEADER_BYTES + level.ct_bytes]
    body = envelope[HEADER_BYTES + level.ct_bytes :]
    if len(kem_ct) != level.ct_bytes or len(body) < TAG_BYTES:
        raise DecryptionError("truncated envelope")
    # A tampered KEM ciphertext yields ML-KEM's implicit-rejection key, so the AEAD
    # tag check below fails instead of decapsulation raising.
    shared = recipient._key.decapsulate(kem_ct)
    key, nonce = _schedule(shared, header, recipient.public_key().raw, kem_ct)
    try:
        return _aead(suite.aead, key).decrypt(nonce, body, header + aad)
    except InvalidTag:
        raise DecryptionError("authentication failed") from None


def overhead(level: str = "ML-KEM-768") -> int:
    """Bytes an envelope adds to the plaintext."""
    return HEADER_BYTES + LEVELS[level].ct_bytes + TAG_BYTES
