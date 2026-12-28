"""Branch-free helpers for the Fujisaki-Okamoto check in VFQEC's reference KEMs.

ML-KEM and FrodoKEM decapsulate by re-encrypting the recovered message and comparing
the result with the received ciphertext. Whether they match must not show in timing:
on a match the real key is returned, otherwise the implicit-rejection key. These two
helpers remove the obvious leaks of a plain ``==`` and ``x if same else y``: the
comparison never stops at the first differing byte and the choice of key takes no
data-dependent branch.

CPython itself gives no constant-time guarantee (object allocation, the interpreter
loop and the garbage collector all add noise), so the reference modules stay
study-only. Production paths in :mod:`vfqec.pqc.kem` use OpenSSL, which performs this
check and the implicit rejection in its own constant-time code.
"""

from __future__ import annotations

import hmac


def bytes_eq(a: bytes, b: bytes) -> bool:
    """Compare two byte strings without an early exit (``hmac.compare_digest``)."""
    return hmac.compare_digest(a, b)


def select(choose_a: bool, a: bytes, b: bytes) -> bytes:
    """Return ``a`` if ``choose_a`` else ``b``, touching every byte of both either way."""
    if len(a) != len(b):
        raise ValueError("select needs equal-length inputs")
    mask = -int(bool(choose_a)) & 0xFF  # 0xFF or 0x00, computed without a branch
    return bytes(y ^ (mask & (x ^ y)) for x, y in zip(a, b, strict=True))
