"""Readable reference implementation of ML-KEM (FIPS 203, the standardized Kyber).

This module follows FIPS 203 algorithm by algorithm so it can be read next to the
standard, studied and instrumented. It is checked against NIST's ACVP known-answer
vectors and against the OpenSSL implementation shipped with ``cryptography``.

It is **not** constant-time and Python cannot erase secrets from memory, so it must
not protect real data. Use :mod:`vfqec.pqc.hybrid`, which runs on OpenSSL, for that.
Decapsulation still avoids the plainest leak: the Fujisaki-Okamoto ciphertext check and
the choice between the real and the implicit-rejection key go through
:mod:`vfqec.pqc.ct`, with no early exit and no data-dependent branch.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass

from vfqec.pqc import ct as _ct

N = 256
Q = 3329
ZETA = 17
INV_128 = 3303  # 128^-1 mod q


@dataclass(frozen=True)
class ParameterSet:
    """One of the three FIPS 203 parameter sets (Table 2)."""

    name: str
    k: int
    eta1: int
    eta2: int
    du: int
    dv: int
    security_category: int

    @property
    def ek_bytes(self) -> int:
        return 384 * self.k + 32

    @property
    def dk_bytes(self) -> int:
        return 768 * self.k + 96

    @property
    def ct_bytes(self) -> int:
        return 32 * (self.du * self.k + self.dv)


ML_KEM_512 = ParameterSet("ML-KEM-512", 2, 3, 2, 10, 4, 1)
ML_KEM_768 = ParameterSet("ML-KEM-768", 3, 2, 2, 10, 4, 3)
ML_KEM_1024 = ParameterSet("ML-KEM-1024", 4, 2, 2, 11, 5, 5)
PARAMETER_SETS = {p.name: p for p in (ML_KEM_512, ML_KEM_768, ML_KEM_1024)}


def _bitrev7(i: int) -> int:
    return int(f"{i:07b}"[::-1], 2)


ZETAS = [pow(ZETA, _bitrev7(i), Q) for i in range(128)]
GAMMAS = [pow(ZETA, 2 * _bitrev7(i) + 1, Q) for i in range(128)]


# --- Hash functions and XOFs (FIPS 203 section 4.1) -------------------------------


def H(s: bytes) -> bytes:
    return hashlib.sha3_256(s).digest()


def J(s: bytes) -> bytes:
    return hashlib.shake_256(s).digest(32)


def G(c: bytes) -> tuple[bytes, bytes]:
    digest = hashlib.sha3_512(c).digest()
    return digest[:32], digest[32:]


def PRF(eta: int, s: bytes, b: int) -> bytes:
    return hashlib.shake_256(s + bytes([b])).digest(64 * eta)


# --- Encoding and compression (section 4.2.1) -------------------------------------


def byte_encode(f: list[int], d: int) -> bytes:
    """Algorithm 5: pack 256 d-bit integers, least significant bit first."""
    acc = 0
    for i, a in enumerate(f):
        acc |= a << (i * d)
    return acc.to_bytes(32 * d, "little")


def byte_decode(b: bytes, d: int) -> list[int]:
    """Algorithm 6: unpack 256 d-bit integers; for d = 12 values are reduced mod q."""
    if len(b) != 32 * d:
        raise ValueError("wrong encoding length")
    acc = int.from_bytes(b, "little")
    mask = (1 << d) - 1
    m = Q if d == 12 else 1 << d
    return [((acc >> (i * d)) & mask) % m for i in range(N)]


def compress(x: int, d: int) -> int:
    """round(2^d / q * x) mod 2^d, with ties rounded up (q is odd, so no exact ties)."""
    return ((x << (d + 1)) + Q) // (2 * Q) % (1 << d)


def decompress(y: int, d: int) -> int:
    """round(q / 2^d * y), ties rounded up."""
    return (y * Q + (1 << (d - 1))) >> d


# --- Sampling (section 4.2.2) ------------------------------------------------------


def sample_ntt(seed: bytes) -> list[int]:
    """Algorithm 7: uniform polynomial in NTT form by rejection sampling SHAKE128."""
    xof = hashlib.shake_128(seed)
    length = 504
    stream = xof.digest(length)
    out: list[int] = []
    pos = 0
    while len(out) < N:
        if pos + 3 > length:
            length *= 2
            stream = xof.digest(length)
        c0, c1, c2 = stream[pos], stream[pos + 1], stream[pos + 2]
        pos += 3
        d1 = c0 + 256 * (c1 & 15)
        d2 = (c1 >> 4) + 16 * c2
        if d1 < Q:
            out.append(d1)
        if d2 < Q and len(out) < N:
            out.append(d2)
    return out


def sample_poly_cbd(b: bytes, eta: int) -> list[int]:
    """Algorithm 8: centered binomial distribution with parameter eta."""
    bits = int.from_bytes(b, "little")
    f = []
    for i in range(N):
        x = sum((bits >> (2 * i * eta + j)) & 1 for j in range(eta))
        y = sum((bits >> (2 * i * eta + eta + j)) & 1 for j in range(eta))
        f.append((x - y) % Q)
    return f


# --- Number-theoretic transform (section 4.3) --------------------------------------


def ntt(f: list[int]) -> list[int]:
    """Algorithm 9."""
    f = list(f)
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def ntt_inverse(f: list[int]) -> list[int]:
    """Algorithm 10."""
    f = list(f)
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = zeta * (f[j + length] - t) % Q
        length *= 2
    return [x * INV_128 % Q for x in f]


def multiply_ntts(f: list[int], g: list[int]) -> list[int]:
    """Algorithms 11 and 12: products of degree-one residues mod X^2 - gamma."""
    h = [0] * N
    for i in range(128):
        a0, a1 = f[2 * i], f[2 * i + 1]
        b0, b1 = g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * GAMMAS[i]) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def _add(f: list[int], g: list[int]) -> list[int]:
    return [(a + b) % Q for a, b in zip(f, g, strict=True)]


def _sub(f: list[int], g: list[int]) -> list[int]:
    return [(a - b) % Q for a, b in zip(f, g, strict=True)]


def _dot(row: list[list[int]], col: list[list[int]]) -> list[int]:
    acc = [0] * N
    for a, b in zip(row, col, strict=True):
        acc = _add(acc, multiply_ntts(a, b))
    return acc


def _matrix(rho: bytes, k: int) -> list[list[list[int]]]:
    """A_hat[i][j] = SampleNTT(rho || j || i)."""
    return [[sample_ntt(rho + bytes([j, i])) for j in range(k)] for i in range(k)]


# --- K-PKE (section 5) -------------------------------------------------------------


def kpke_keygen(p: ParameterSet, d: bytes) -> tuple[bytes, bytes]:
    """Algorithm 13."""
    rho, sigma = G(d + bytes([p.k]))
    a_hat = _matrix(rho, p.k)
    n = 0
    s = []
    for _ in range(p.k):
        s.append(sample_poly_cbd(PRF(p.eta1, sigma, n), p.eta1))
        n += 1
    e = []
    for _ in range(p.k):
        e.append(sample_poly_cbd(PRF(p.eta1, sigma, n), p.eta1))
        n += 1
    s_hat = [ntt(x) for x in s]
    e_hat = [ntt(x) for x in e]
    t_hat = [_add(_dot(a_hat[i], s_hat), e_hat[i]) for i in range(p.k)]
    ek = b"".join(byte_encode(t, 12) for t in t_hat) + rho
    dk = b"".join(byte_encode(x, 12) for x in s_hat)
    return ek, dk


def _encrypt_terms(p: ParameterSet, ek: bytes, m: bytes, r: bytes) -> dict:
    """K-PKE.Encrypt (Algorithm 14), returning intermediate polynomials as well."""
    t_hat = [byte_decode(ek[384 * i : 384 * (i + 1)], 12) for i in range(p.k)]
    rho = ek[384 * p.k :]
    a_hat = _matrix(rho, p.k)
    n = 0
    y = []
    for _ in range(p.k):
        y.append(sample_poly_cbd(PRF(p.eta1, r, n), p.eta1))
        n += 1
    e1 = []
    for _ in range(p.k):
        e1.append(sample_poly_cbd(PRF(p.eta2, r, n), p.eta2))
        n += 1
    e2 = sample_poly_cbd(PRF(p.eta2, r, n), p.eta2)
    y_hat = [ntt(x) for x in y]
    u = [
        _add(ntt_inverse(_dot([a_hat[j][i] for j in range(p.k)], y_hat)), e1[i]) for i in range(p.k)
    ]
    mu = [decompress(bit, 1) for bit in byte_decode(m, 1)]
    v = _add(_add(ntt_inverse(_dot(t_hat, y_hat)), e2), mu)
    c1 = b"".join(byte_encode([compress(x, p.du) for x in poly], p.du) for poly in u)
    c2 = byte_encode([compress(x, p.dv) for x in v], p.dv)
    return {"c": c1 + c2, "mu": mu}


def kpke_encrypt(p: ParameterSet, ek: bytes, m: bytes, r: bytes) -> bytes:
    return _encrypt_terms(p, ek, m, r)["c"]


def kpke_decrypt_noisy(p: ParameterSet, dk: bytes, c: bytes) -> list[int]:
    """Algorithm 15 up to (not including) the final rounding: w = v' - s^T u'."""
    step = 32 * p.du
    u = [
        [decompress(x, p.du) for x in byte_decode(c[step * i : step * (i + 1)], p.du)]
        for i in range(p.k)
    ]
    v = [decompress(x, p.dv) for x in byte_decode(c[step * p.k :], p.dv)]
    s_hat = [byte_decode(dk[384 * i : 384 * (i + 1)], 12) for i in range(p.k)]
    return _sub(v, ntt_inverse(_dot(s_hat, [ntt(x) for x in u])))


def kpke_decrypt(p: ParameterSet, dk: bytes, c: bytes) -> bytes:
    """Algorithm 15."""
    return byte_encode([compress(x, 1) for x in kpke_decrypt_noisy(p, dk, c)], 1)


# --- ML-KEM (sections 6 and 7) -----------------------------------------------------


def keygen_internal(p: ParameterSet, d: bytes, z: bytes) -> tuple[bytes, bytes]:
    """Algorithm 16: deterministic key generation from the 64-byte seed d || z."""
    if len(d) != 32 or len(z) != 32:
        raise ValueError("d and z must be 32 bytes")
    ek, dk_pke = kpke_keygen(p, d)
    return ek, dk_pke + ek + H(ek) + z


def encaps_internal(p: ParameterSet, ek: bytes, m: bytes) -> tuple[bytes, bytes]:
    """Algorithm 17: returns (shared_key, ciphertext)."""
    if len(m) != 32:
        raise ValueError("m must be 32 bytes")
    key, r = G(m + H(ek))
    return key, kpke_encrypt(p, ek, m, r)


def decaps_internal(p: ParameterSet, dk: bytes, c: bytes) -> bytes:
    """Algorithm 18, including implicit rejection."""
    k = p.k
    dk_pke = dk[: 384 * k]
    ek = dk[384 * k : 768 * k + 32]
    h = dk[768 * k + 32 : 768 * k + 64]
    z = dk[768 * k + 64 :]
    m = kpke_decrypt(p, dk_pke, c)
    key, r = G(m + h)
    rejection_key = J(z + c)
    # Compare and select without early exit or branch (see vfqec.pqc.ct). CPython still
    # gives no timing guarantee, so this reference stays study-only.
    same = _ct.bytes_eq(kpke_encrypt(p, ek, m, r), c)
    return _ct.select(same, key, rejection_key)


def check_encapsulation_key(p: ParameterSet, ek: bytes) -> bool:
    """Section 7.2 type and modulus checks."""
    if len(ek) != p.ek_bytes:
        return False
    return all(
        byte_encode(byte_decode(ek[384 * i : 384 * (i + 1)], 12), 12) == ek[384 * i : 384 * (i + 1)]
        for i in range(p.k)
    )


def check_decapsulation_key(p: ParameterSet, dk: bytes) -> bool:
    """Section 7.3 type and hash checks."""
    if len(dk) != p.dk_bytes:
        return False
    k = p.k
    return _ct.bytes_eq(H(dk[384 * k : 768 * k + 32]), dk[768 * k + 32 : 768 * k + 64])


def keygen(p: ParameterSet = ML_KEM_768, seed: bytes | None = None) -> tuple[bytes, bytes]:
    """Algorithm 19. ``seed`` is the 64-byte FIPS 203 seed d || z (random if omitted)."""
    seed = os.urandom(64) if seed is None else seed
    if len(seed) != 64:
        raise ValueError("seed must be 64 bytes")
    return keygen_internal(p, seed[:32], seed[32:])


def encaps(p: ParameterSet, ek: bytes, m: bytes | None = None) -> tuple[bytes, bytes]:
    """Algorithm 20 with input checking. ``m`` may be fixed only for tests."""
    if not check_encapsulation_key(p, ek):
        raise ValueError("invalid encapsulation key")
    return encaps_internal(p, ek, os.urandom(32) if m is None else m)


def decaps(p: ParameterSet, dk: bytes, c: bytes) -> bytes:
    """Algorithm 21 with input checking."""
    if len(c) != p.ct_bytes:
        raise ValueError("invalid ciphertext length")
    if not check_decapsulation_key(p, dk):
        raise ValueError("invalid decapsulation key")
    return decaps_internal(p, dk, c)
