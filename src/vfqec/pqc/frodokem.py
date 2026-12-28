"""Readable reference implementation of FrodoKEM, the conservative unstructured-lattice KEM.

FrodoKEM rests on plain Learning With Errors over an n x n integer matrix, with no ring
or module structure. That costs size (a FrodoKEM-976 public key is 15,632 bytes against
1,184 for ML-KEM-768) and buys a security argument that does not depend on the algebraic
structure that the 2026 "galactic" quantum algorithm for module lattices exploits.

This module follows the FrodoKEM specification (the salted version submitted to ISO,
as in https://github.com/microsoft/PQCrypto-LWEKE) step by step, vectorised with numpy.
It is checked against the official known-answer tests in ``tests/test_pqc_families.py``.
Only the SHAKE variants are implemented: the AES variants exist for hardware AES
acceleration, which pure Python cannot use, and they offer the same security levels.

It is **not** constant-time and Python cannot erase secrets from memory, though the
Fujisaki-Okamoto ciphertext check and the implicit-rejection select in :func:`decaps`
go through :mod:`vfqec.pqc.ct` (no early exit, no data-dependent branch). VFQEC only uses
it inside :mod:`vfqec.pqc.kem`'s ``ML-KEM-1024+FrodoKEM-976`` combination, where the
OpenSSL ML-KEM-1024 secret is always mixed in, so a leak in this code can at worst fall
back to ML-KEM-1024's security.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field

import numpy as np

from vfqec.pqc import ct as _ct

NBAR = 8
MBAR = 8
LEN_SEED_A = 16
LEN_Z = 16


@dataclass(frozen=True)
class FrodoParams:
    """One FrodoKEM parameter set (specification Table 1 and the KAT sizes)."""

    name: str
    n: int
    log_q: int
    b: int
    shake_bits: int  # 128 for FrodoKEM-640, 256 otherwise
    sec_bytes: int  # len_mu = len_s = len_k = len_pkh = len_ss, in bytes
    matrix_gen: str  # always "SHAKE" here
    error_cdf_table: tuple[int, ...] = field(repr=False)

    @property
    def q(self) -> int:
        return 1 << self.log_q

    @property
    def len_seed_se(self) -> int:
        return 2 * self.sec_bytes

    @property
    def len_salt(self) -> int:
        return 2 * self.sec_bytes

    @property
    def pk_bytes(self) -> int:
        return LEN_SEED_A + self.log_q * self.n * NBAR // 8

    @property
    def sk_bytes(self) -> int:
        return self.sec_bytes + self.pk_bytes + 2 * self.n * NBAR + self.sec_bytes

    @property
    def ct_bytes(self) -> int:
        return self.log_q * (MBAR * self.n + MBAR * NBAR) // 8 + self.len_salt

    @property
    def ss_bytes(self) -> int:
        return self.sec_bytes


def _cdf(chi: tuple[int, ...]) -> tuple[int, ...]:
    """T_chi from the probability table, as in the specification's Section 2.2.4."""
    table = [chi[0] // 2 - 1]
    for z in range(1, len(chi)):
        table.append(table[0] + sum(chi[1 : z + 1]))
    return tuple(table)


_CHI_640 = _cdf((9288, 8720, 7216, 5264, 3384, 1918, 958, 422, 164, 56, 17, 4, 1))
_CHI_976 = _cdf((11278, 10277, 7774, 4882, 2545, 1101, 396, 118, 29, 6, 1))
_CHI_1344 = _cdf((18286, 14320, 6876, 2023, 364, 40, 2))

PARAMETER_SETS = {
    p.name: p
    for gen in ("SHAKE",)
    for p in (
        FrodoParams(f"FrodoKEM-640-{gen}", 640, 15, 2, 128, 16, gen, _CHI_640),
        FrodoParams(f"FrodoKEM-976-{gen}", 976, 16, 3, 256, 24, gen, _CHI_976),
        FrodoParams(f"FrodoKEM-1344-{gen}", 1344, 16, 4, 256, 32, gen, _CHI_1344),
    )
}


def _shake(p: FrodoParams, data: bytes, length: int) -> bytes:
    h = hashlib.shake_128(data) if p.shake_bits == 128 else hashlib.shake_256(data)
    return h.digest(length)


def gen_a(p: FrodoParams, seed_a: bytes) -> np.ndarray:
    """Expand the public matrix A with SHAKE128 (specification Algorithm 8)."""
    n = p.n
    if p.matrix_gen != "SHAKE":
        raise ValueError("only FrodoKEM-*-SHAKE is implemented")
    rows = [hashlib.shake_128(i.to_bytes(2, "little") + seed_a).digest(2 * n) for i in range(n)]
    a = np.frombuffer(b"".join(rows), dtype="<u2").reshape(n, n)
    return a.astype(np.int64) & (p.q - 1)


def sample(p: FrodoParams, r: np.ndarray) -> np.ndarray:
    """Map 16-bit uniform values to the error distribution (Algorithm 5)."""
    t = (r >> 1).astype(np.int64)
    e = np.zeros(r.shape, dtype=np.int64)
    for bound in p.error_cdf_table[:-1]:
        e += t > bound
    return np.where(r & 1, -e, e)


def _uniform16(data: bytes) -> np.ndarray:
    return np.frombuffer(data, dtype="<u2").astype(np.int64)


def pack(p: FrodoParams, c: np.ndarray) -> bytes:
    """Pack log_q-bit values most significant bit first (Algorithm 3)."""
    d = p.log_q
    values = (c.astype(np.int64) & (p.q - 1)).reshape(-1)
    shifts = np.arange(d - 1, -1, -1)
    bits = ((values[:, None] >> shifts) & 1).astype(np.uint8)
    return np.packbits(bits.reshape(-1)).tobytes()


def unpack(p: FrodoParams, data: bytes, rows: int, cols: int) -> np.ndarray:
    """Inverse of :func:`pack` (Algorithm 4)."""
    d = p.log_q
    bits = np.unpackbits(np.frombuffer(data, dtype=np.uint8))[: rows * cols * d]
    weights = 1 << np.arange(d - 1, -1, -1, dtype=np.int64)
    return (bits.reshape(-1, d).astype(np.int64) @ weights).reshape(rows, cols)


def encode(p: FrodoParams, k: bytes) -> np.ndarray:
    """Message bytes to an mbar x nbar matrix (Algorithm 1)."""
    bits = np.unpackbits(np.frombuffer(k, dtype=np.uint8), bitorder="little").astype(np.int64)
    chunks = bits.reshape(MBAR * NBAR, p.b)
    values = chunks @ (1 << np.arange(p.b, dtype=np.int64))
    return (values * (p.q >> p.b)).reshape(MBAR, NBAR)


def decode(p: FrodoParams, k: np.ndarray) -> bytes:
    """Round each entry to its nearest multiple of q / 2^B (Algorithm 2)."""
    values = (((k.astype(np.int64) & (p.q - 1)) << p.b) + (p.q >> 1)) >> p.log_q
    values = values.reshape(-1) & ((1 << p.b) - 1)
    bits = (values[:, None] >> np.arange(p.b)) & 1
    return np.packbits(bits.reshape(-1).astype(np.uint8), bitorder="little").tobytes()


def keygen(p: FrodoParams, randomness: bytes | None = None) -> tuple[bytes, bytes]:
    """FrodoKEM.KeyGen (Algorithm 12). ``randomness`` is s || seedSE || z."""
    if randomness is None:
        randomness = os.urandom(p.sec_bytes + p.len_seed_se + LEN_Z)
    s = randomness[: p.sec_bytes]
    seed_se = randomness[p.sec_bytes : p.sec_bytes + p.len_seed_se]
    z = randomness[p.sec_bytes + p.len_seed_se :]
    seed_a = _shake(p, z, LEN_SEED_A)
    a = gen_a(p, seed_a)
    r = _uniform16(_shake(p, b"\x5f" + seed_se, 4 * p.n * NBAR))
    s_t = sample(p, r[: p.n * NBAR]).reshape(NBAR, p.n)
    e = sample(p, r[p.n * NBAR :]).reshape(p.n, NBAR)
    b = (a @ s_t.T + e) & (p.q - 1)
    pk = seed_a + pack(p, b)
    pkh = _shake(p, pk, p.sec_bytes)
    sk = s + pk + s_t.astype("<i2").tobytes() + pkh
    return pk, sk


def _encrypt_core(p: FrodoParams, seed_a: bytes, b_bytes: bytes, mu: bytes, seed_se: bytes):
    r = _uniform16(_shake(p, b"\x96" + seed_se, 2 * (2 * MBAR * p.n + MBAR * NBAR)))
    s1 = sample(p, r[: MBAR * p.n]).reshape(MBAR, p.n)
    e1 = sample(p, r[MBAR * p.n : 2 * MBAR * p.n]).reshape(MBAR, p.n)
    e2 = sample(p, r[2 * MBAR * p.n :]).reshape(MBAR, NBAR)
    b1 = (s1 @ gen_a(p, seed_a) + e1) & (p.q - 1)
    v = s1 @ unpack(p, b_bytes, p.n, NBAR) + e2
    c = (v + encode(p, mu)) & (p.q - 1)
    return b1, c


def encaps(p: FrodoParams, pk: bytes, randomness: bytes | None = None) -> tuple[bytes, bytes]:
    """FrodoKEM.Encaps (Algorithm 13). Returns ``(ciphertext, shared_secret)``."""
    if len(pk) != p.pk_bytes:
        raise ValueError("wrong FrodoKEM public key length")
    if randomness is None:
        randomness = os.urandom(p.sec_bytes + p.len_salt)
    mu, salt = randomness[: p.sec_bytes], randomness[p.sec_bytes :]
    pkh = _shake(p, pk, p.sec_bytes)
    seeds = _shake(p, pkh + mu + salt, p.len_seed_se + p.sec_bytes)
    seed_se, k = seeds[: p.len_seed_se], seeds[p.len_seed_se :]
    b1, c = _encrypt_core(p, pk[:LEN_SEED_A], pk[LEN_SEED_A:], mu, seed_se)
    ct = pack(p, b1) + pack(p, c) + salt
    return ct, _shake(p, ct[: len(ct) - p.len_salt] + salt + k, p.ss_bytes)


def decaps(p: FrodoParams, sk: bytes, ct: bytes) -> bytes:
    """FrodoKEM.Decaps (Algorithm 14), with implicit rejection to the secret value s."""
    if len(sk) != p.sk_bytes or len(ct) != p.ct_bytes:
        raise ValueError("wrong FrodoKEM key or ciphertext length")
    c1_len = p.log_q * MBAR * p.n // 8
    c2_len = p.log_q * MBAR * NBAR // 8
    c1, c2, salt = ct[:c1_len], ct[c1_len : c1_len + c2_len], ct[c1_len + c2_len :]
    s = sk[: p.sec_bytes]
    pk = sk[p.sec_bytes : p.sec_bytes + p.pk_bytes]
    offset = p.sec_bytes + p.pk_bytes
    s_t = np.frombuffer(sk[offset : offset + 2 * p.n * NBAR], dtype="<i2").astype(np.int64)
    s_t = s_t.reshape(NBAR, p.n)
    pkh = sk[offset + 2 * p.n * NBAR :]
    b1 = unpack(p, c1, MBAR, p.n)
    c = unpack(p, c2, MBAR, NBAR)
    mu = decode(p, (c - b1 @ s_t.T) & (p.q - 1))
    seeds = _shake(p, pkh + mu + salt, p.len_seed_se + p.sec_bytes)
    seed_se, k = seeds[: p.len_seed_se], seeds[p.len_seed_se :]
    b2, c_check = _encrypt_core(p, pk[:LEN_SEED_A], pk[LEN_SEED_A:], mu, seed_se)
    # Compare the re-encryption with the received ciphertext as packed bytes (pack is
    # the exact inverse of unpack here) without early exit, then select k or s without
    # a branch. CPython still gives no timing guarantee; see the module docstring.
    same = _ct.bytes_eq(pack(p, b2) + pack(p, c_check), c1 + c2)
    return _shake(p, c1 + c2 + salt + _ct.select(same, k, s), p.ss_bytes)
