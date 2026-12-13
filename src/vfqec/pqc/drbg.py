"""NIST's AES-256 CTR_DRBG as used by the PQC competition's ``PQCgenKAT`` programs.

Only for reproducing published known-answer tests (FrodoKEM's ``.rsp`` files). It is
deterministic by design and must never generate real keys.
"""

from __future__ import annotations

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


class KatDrbg:
    """``randombytes_init`` / ``randombytes`` from NIST's ``rng.c``, without reseeding."""

    def __init__(self, entropy_input: bytes):
        if len(entropy_input) != 48:
            raise ValueError("entropy input must be 48 bytes")
        self._key = bytes(32)
        self._v = bytes(16)
        self._update(entropy_input)

    def _block(self) -> bytes:
        counter = (int.from_bytes(self._v, "big") + 1) % (1 << 128)
        self._v = counter.to_bytes(16, "big")
        # One AES block per call is the CTR_DRBG definition, not ECB encryption of data.
        enc = Cipher(algorithms.AES(self._key), modes.ECB()).encryptor()  # nosec B305
        return enc.update(self._v) + enc.finalize()

    def _update(self, provided: bytes | None) -> None:
        temp = b"".join(self._block() for _ in range(3))
        if provided is not None:
            temp = bytes(a ^ b for a, b in zip(temp, provided, strict=True))
        self._key, self._v = temp[:32], temp[32:]

    def random_bytes(self, length: int) -> bytes:
        out = bytearray()
        while len(out) < length:
            out += self._block()
        self._update(None)
        return bytes(out[:length])
