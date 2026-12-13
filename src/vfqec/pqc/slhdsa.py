"""Readable reference implementation of SLH-DSA (FIPS 205, the standardized SPHINCS+).

SLH-DSA is a stateless hash-based signature. Its security rests only on the hash
function (SHA-2 or SHAKE), so it shares no assumption with lattices or elliptic curves.
That makes it the natural second signature in a defence-in-depth pair with ML-DSA.

The code follows FIPS 205's algorithms by number and is checked against NIST's ACVP
vectors (key generation, signing and verification, all twelve parameter sets).

Speed: verification takes milliseconds, signing with the "f" (fast) sets well under a
second and with the "s" (small) sets several seconds, because this is pure Python.
The secret only enters through PRF calls; every branch and memory index depends on
public values (the message digest), so the timing risk of a Python implementation is
much lower than for lattice code. Python still cannot erase secrets from memory.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass

# Address types (FIPS 205 Section 4.2).
WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)
LG_W = 4
W = 16


@dataclass(frozen=True)
class SlhParams:
    name: str
    n: int
    h: int
    d: int
    hp: int  # h' = h / d
    a: int
    k: int
    m: int
    shake: bool
    security_category: int

    @property
    def len1(self) -> int:
        return 2 * self.n

    @property
    def len2(self) -> int:
        return 3  # floor(log2(len1 * 15) / 4) + 1 for every standard n

    @property
    def wots_len(self) -> int:
        return self.len1 + self.len2

    @property
    def pk_bytes(self) -> int:
        return 2 * self.n

    @property
    def sk_bytes(self) -> int:
        return 4 * self.n

    @property
    def sig_bytes(self) -> int:
        return (1 + self.k * (1 + self.a) + self.h + self.d * self.wots_len) * self.n


_TABLE = {
    "128s": (16, 63, 7, 9, 12, 14, 30, 1),
    "128f": (16, 66, 22, 3, 6, 33, 34, 1),
    "192s": (24, 63, 7, 9, 14, 17, 39, 3),
    "192f": (24, 66, 22, 3, 8, 33, 42, 3),
    "256s": (32, 64, 8, 8, 14, 22, 47, 5),
    "256f": (32, 68, 17, 4, 9, 35, 49, 5),
}
PARAMETER_SETS = {
    f"SLH-DSA-{fam}-{size}": SlhParams(f"SLH-DSA-{fam}-{size}", *v[:7], fam == "SHAKE", v[7])
    for fam in ("SHA2", "SHAKE")
    for size, v in _TABLE.items()
}

# DER-encoded OIDs for HashSLH-DSA pre-hashing (FIPS 205 Section 10.2.2).
_NIST_HASH = bytes.fromhex("06096086480165030402")
PREHASH = {
    "SHA2-256": (_NIST_HASH + b"\x01", lambda m: hashlib.sha256(m).digest()),
    "SHA2-384": (_NIST_HASH + b"\x02", lambda m: hashlib.sha384(m).digest()),
    "SHA2-512": (_NIST_HASH + b"\x03", lambda m: hashlib.sha512(m).digest()),
    "SHA2-224": (_NIST_HASH + b"\x04", lambda m: hashlib.sha224(m).digest()),
    "SHA2-512/224": (_NIST_HASH + b"\x05", lambda m: hashlib.new("sha512_224", m).digest()),
    "SHA2-512/256": (_NIST_HASH + b"\x06", lambda m: hashlib.new("sha512_256", m).digest()),
    "SHA3-224": (_NIST_HASH + b"\x07", lambda m: hashlib.sha3_224(m).digest()),
    "SHA3-256": (_NIST_HASH + b"\x08", lambda m: hashlib.sha3_256(m).digest()),
    "SHA3-384": (_NIST_HASH + b"\x09", lambda m: hashlib.sha3_384(m).digest()),
    "SHA3-512": (_NIST_HASH + b"\x0a", lambda m: hashlib.sha3_512(m).digest()),
    "SHAKE-128": (_NIST_HASH + b"\x0b", lambda m: hashlib.shake_128(m).digest(32)),
    "SHAKE-256": (_NIST_HASH + b"\x0c", lambda m: hashlib.shake_256(m).digest(64)),
}


class Adrs:
    """The 32-byte hash address (FIPS 205 Section 4.2)."""

    __slots__ = ("b",)

    def __init__(self, raw: bytes = bytes(32)):
        self.b = bytearray(raw)

    def copy(self) -> Adrs:
        return Adrs(self.b)

    def _set(self, offset: int, value: int, size: int = 4) -> None:
        self.b[offset : offset + size] = value.to_bytes(size, "big")

    def set_layer(self, x: int) -> None:
        self._set(0, x)

    def set_tree(self, x: int) -> None:
        self._set(4, x, 12)

    def set_type_and_clear(self, t: int) -> None:
        self._set(16, t)
        self.b[20:32] = bytes(12)

    def set_key_pair(self, x: int) -> None:
        self._set(20, x)

    def key_pair(self) -> int:
        return int.from_bytes(self.b[20:24], "big")

    def set_chain(self, x: int) -> None:
        self._set(24, x)

    set_tree_height = set_chain

    def set_hash(self, x: int) -> None:
        self._set(28, x)

    set_tree_index = set_hash

    def tree_index(self) -> int:
        return int.from_bytes(self.b[28:32], "big")

    def compressed(self) -> bytes:
        """ADRSc for the SHA-2 instances (Section 11.2)."""
        b = self.b
        return bytes(b[3:4] + b[8:16] + b[19:20] + b[20:32])


class _Hashes:
    """PRF, PRF_msg, H_msg, F, H and T_l for one parameter set and one PK.seed."""

    def __init__(self, p: SlhParams, pk_seed: bytes):
        self.p = p
        self.pk_seed = pk_seed
        n = p.n
        if p.shake:
            return
        self._sha256 = hashlib.sha256(pk_seed + bytes(64 - n))
        if p.security_category == 1:
            self._big = self._sha256
        else:
            self._big = hashlib.sha512(pk_seed + bytes(128 - n))

    def _shake(self, *parts: bytes) -> bytes:
        return hashlib.shake_256(b"".join(parts)).digest(self.p.n)

    def prf(self, sk_seed: bytes, adrs: Adrs) -> bytes:
        if self.p.shake:
            return self._shake(self.pk_seed, adrs.b, sk_seed)
        h = self._sha256.copy()
        h.update(adrs.compressed() + sk_seed)
        return h.digest()[: self.p.n]

    def f(self, adrs: Adrs, m: bytes) -> bytes:
        if self.p.shake:
            return self._shake(self.pk_seed, adrs.b, m)
        h = self._sha256.copy()
        h.update(adrs.compressed() + m)
        return h.digest()[: self.p.n]

    def h(self, adrs: Adrs, m: bytes) -> bytes:
        if self.p.shake:
            return self._shake(self.pk_seed, adrs.b, m)
        h = self._big.copy()
        h.update(adrs.compressed() + m)
        return h.digest()[: self.p.n]

    t = h

    def prf_msg(self, sk_prf: bytes, opt_rand: bytes, m: bytes) -> bytes:
        if self.p.shake:
            return self._shake(sk_prf, opt_rand, m)
        algo = hashlib.sha256 if self.p.security_category == 1 else hashlib.sha512
        return hmac.new(sk_prf, opt_rand + m, algo).digest()[: self.p.n]

    def h_msg(self, r: bytes, pk_root: bytes, m: bytes) -> bytes:
        p = self.p
        if p.shake:
            return hashlib.shake_256(r + self.pk_seed + pk_root + m).digest(p.m)
        algo = hashlib.sha256 if p.security_category == 1 else hashlib.sha512
        seed = r + self.pk_seed + algo(r + self.pk_seed + pk_root + m).digest()
        out, counter = b"", 0
        while len(out) < p.m:  # MGF1
            out += algo(seed + counter.to_bytes(4, "big")).digest()
            counter += 1
        return out[: p.m]


def base_2b(x: bytes, b: int, out_len: int) -> list[int]:
    """Algorithm 4."""
    out, total, bits, i = [], 0, 0, 0
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) + x[i]
            i += 1
            bits += 8
        bits -= b
        out.append((total >> bits) & ((1 << b) - 1))
    return out


# --- WOTS+ (Section 5) -----------------------------------------------------------------


def _chain(hs: _Hashes, x: bytes, start: int, steps: int, adrs: Adrs) -> bytes:
    for j in range(start, start + steps):
        adrs.set_hash(j)
        x = hs.f(adrs, x)
    return x


def _wots_digits(p: SlhParams, m: bytes) -> list[int]:
    msg = base_2b(m, LG_W, p.len1)
    csum = sum(W - 1 - v for v in msg) << ((8 - (p.len2 * LG_W) % 8) % 8)
    return msg + base_2b(csum.to_bytes((p.len2 * LG_W + 7) // 8, "big"), LG_W, p.len2)


def _wots_secret(hs: _Hashes, sk_seed: bytes, adrs: Adrs, i: int) -> bytes:
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(WOTS_PRF)
    sk_adrs.set_key_pair(adrs.key_pair())
    sk_adrs.set_chain(i)
    return hs.prf(sk_seed, sk_adrs)


def _wots_compress(hs: _Hashes, adrs: Adrs, tops: list[bytes]) -> bytes:
    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(WOTS_PK)
    pk_adrs.set_key_pair(adrs.key_pair())
    return hs.t(pk_adrs, b"".join(tops))


def wots_pkgen(hs: _Hashes, sk_seed: bytes, adrs: Adrs) -> bytes:
    """Algorithm 6."""
    tops = []
    for i in range(hs.p.wots_len):
        sk = _wots_secret(hs, sk_seed, adrs, i)
        adrs.set_chain(i)
        tops.append(_chain(hs, sk, 0, W - 1, adrs))
    return _wots_compress(hs, adrs, tops)


def wots_sign(hs: _Hashes, m: bytes, sk_seed: bytes, adrs: Adrs) -> bytes:
    """Algorithm 7."""
    sig = []
    for i, digit in enumerate(_wots_digits(hs.p, m)):
        sk = _wots_secret(hs, sk_seed, adrs, i)
        adrs.set_chain(i)
        sig.append(_chain(hs, sk, 0, digit, adrs))
    return b"".join(sig)


def wots_pk_from_sig(hs: _Hashes, sig: bytes, m: bytes, adrs: Adrs) -> bytes:
    """Algorithm 8."""
    n = hs.p.n
    tops = []
    for i, digit in enumerate(_wots_digits(hs.p, m)):
        adrs.set_chain(i)
        tops.append(_chain(hs, sig[i * n : (i + 1) * n], digit, W - 1 - digit, adrs))
    return _wots_compress(hs, adrs, tops)


# --- XMSS and the hypertree (Sections 6 and 7) -----------------------------------------


def xmss_node(hs: _Hashes, sk_seed: bytes, i: int, z: int, adrs: Adrs) -> bytes:
    """Algorithm 9."""
    if z == 0:
        adrs.set_type_and_clear(WOTS_HASH)
        adrs.set_key_pair(i)
        return wots_pkgen(hs, sk_seed, adrs)
    left = xmss_node(hs, sk_seed, 2 * i, z - 1, adrs)
    right = xmss_node(hs, sk_seed, 2 * i + 1, z - 1, adrs)
    adrs.set_type_and_clear(TREE)
    adrs.set_tree_height(z)
    adrs.set_tree_index(i)
    return hs.h(adrs, left + right)


def xmss_sign(hs: _Hashes, m: bytes, sk_seed: bytes, idx: int, adrs: Adrs) -> bytes:
    """Algorithm 10."""
    auth = [xmss_node(hs, sk_seed, (idx >> j) ^ 1, j, adrs) for j in range(hs.p.hp)]
    adrs.set_type_and_clear(WOTS_HASH)
    adrs.set_key_pair(idx)
    return wots_sign(hs, m, sk_seed, adrs) + b"".join(auth)


def _climb(hs: _Hashes, node: bytes, idx: int, auth: bytes, adrs: Adrs, height: int) -> bytes:
    n = hs.p.n
    for k in range(height):
        adrs.set_tree_height(k + 1)
        sibling = auth[k * n : (k + 1) * n]
        if (idx >> k) & 1 == 0:
            adrs.set_tree_index(adrs.tree_index() // 2)
            node = hs.h(adrs, node + sibling)
        else:
            adrs.set_tree_index((adrs.tree_index() - 1) // 2)
            node = hs.h(adrs, sibling + node)
    return node


def xmss_pk_from_sig(hs: _Hashes, idx: int, sig: bytes, m: bytes, adrs: Adrs) -> bytes:
    """Algorithm 11."""
    p = hs.p
    adrs.set_type_and_clear(WOTS_HASH)
    adrs.set_key_pair(idx)
    wots_bytes = p.wots_len * p.n
    node = wots_pk_from_sig(hs, sig[:wots_bytes], m, adrs)
    adrs.set_type_and_clear(TREE)
    adrs.set_tree_index(idx)
    return _climb(hs, node, idx, sig[wots_bytes:], adrs, p.hp)


def _xmss_bytes(p: SlhParams) -> int:
    return (p.wots_len + p.hp) * p.n


def ht_sign(hs: _Hashes, m: bytes, sk_seed: bytes, idx_tree: int, idx_leaf: int) -> bytes:
    """Algorithm 12."""
    p = hs.p
    adrs = Adrs()
    adrs.set_tree(idx_tree)
    sig = xmss_sign(hs, m, sk_seed, idx_leaf, adrs)
    parts = [sig]
    root = xmss_pk_from_sig(hs, idx_leaf, sig, m, adrs)
    for j in range(1, p.d):
        idx_leaf = idx_tree & ((1 << p.hp) - 1)
        idx_tree >>= p.hp
        adrs.set_layer(j)
        adrs.set_tree(idx_tree)
        sig = xmss_sign(hs, root, sk_seed, idx_leaf, adrs)
        parts.append(sig)
        if j < p.d - 1:
            root = xmss_pk_from_sig(hs, idx_leaf, sig, root, adrs)
    return b"".join(parts)


def ht_verify(hs, m: bytes, sig: bytes, idx_tree: int, idx_leaf: int, pk_root: bytes) -> bool:
    """Algorithm 13."""
    p = hs.p
    size = _xmss_bytes(p)
    adrs = Adrs()
    adrs.set_tree(idx_tree)
    node = xmss_pk_from_sig(hs, idx_leaf, sig[:size], m, adrs)
    for j in range(1, p.d):
        idx_leaf = idx_tree & ((1 << p.hp) - 1)
        idx_tree >>= p.hp
        adrs.set_layer(j)
        adrs.set_tree(idx_tree)
        node = xmss_pk_from_sig(hs, idx_leaf, sig[j * size : (j + 1) * size], node, adrs)
    return hmac.compare_digest(node, pk_root)


# --- FORS (Section 8) -------------------------------------------------------------------


def _fors_sk(hs: _Hashes, sk_seed: bytes, adrs: Adrs, idx: int) -> bytes:
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(FORS_PRF)
    sk_adrs.set_key_pair(adrs.key_pair())
    sk_adrs.set_tree_index(idx)
    return hs.prf(sk_seed, sk_adrs)


def fors_node(hs: _Hashes, sk_seed: bytes, i: int, z: int, adrs: Adrs) -> bytes:
    """Algorithm 15."""
    if z == 0:
        sk = _fors_sk(hs, sk_seed, adrs, i)
        adrs.set_tree_height(0)
        adrs.set_tree_index(i)
        return hs.f(adrs, sk)
    left = fors_node(hs, sk_seed, 2 * i, z - 1, adrs)
    right = fors_node(hs, sk_seed, 2 * i + 1, z - 1, adrs)
    adrs.set_tree_height(z)
    adrs.set_tree_index(i)
    return hs.h(adrs, left + right)


def fors_sign(hs: _Hashes, md: bytes, sk_seed: bytes, adrs: Adrs) -> bytes:
    """Algorithm 16."""
    p = hs.p
    parts = []
    for i, index in enumerate(base_2b(md, p.a, p.k)):
        parts.append(_fors_sk(hs, sk_seed, adrs, (i << p.a) + index))
        for j in range(p.a):
            s = (index >> j) ^ 1
            parts.append(fors_node(hs, sk_seed, (i << (p.a - j)) + s, j, adrs))
    return b"".join(parts)


def fors_pk_from_sig(hs: _Hashes, sig: bytes, md: bytes, adrs: Adrs) -> bytes:
    """Algorithm 17."""
    p, n = hs.p, hs.p.n
    roots = []
    for i, index in enumerate(base_2b(md, p.a, p.k)):
        block = sig[i * (p.a + 1) * n : (i + 1) * (p.a + 1) * n]
        adrs.set_tree_height(0)
        adrs.set_tree_index((i << p.a) + index)
        node = hs.f(adrs, block[:n])
        roots.append(_climb(hs, node, index, block[n:], adrs, p.a))
    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(FORS_ROOTS)
    pk_adrs.set_key_pair(adrs.key_pair())
    return hs.t(pk_adrs, b"".join(roots))


# --- SLH-DSA (Sections 9 and 10) --------------------------------------------------------


def keygen_internal(p: SlhParams, sk_seed: bytes, sk_prf: bytes, pk_seed: bytes):
    """Algorithm 18. Returns ``(sk, pk)``."""
    adrs = Adrs()
    adrs.set_layer(p.d - 1)
    pk_root = xmss_node(_Hashes(p, pk_seed), sk_seed, 0, p.hp, adrs)
    return sk_seed + sk_prf + pk_seed + pk_root, pk_seed + pk_root


def keygen(p: SlhParams) -> tuple[bytes, bytes]:
    """Algorithm 21: a fresh ``(sk, pk)``."""
    return keygen_internal(p, os.urandom(p.n), os.urandom(p.n), os.urandom(p.n))


def _digest_split(p: SlhParams, digest: bytes) -> tuple[bytes, int, int]:
    md_len = (p.k * p.a + 7) // 8
    tree_len = (p.h - p.hp + 7) // 8
    leaf_len = (p.hp + 7) // 8
    md = digest[:md_len]
    idx_tree = int.from_bytes(digest[md_len : md_len + tree_len], "big")
    idx_leaf = int.from_bytes(digest[md_len + tree_len : md_len + tree_len + leaf_len], "big")
    return md, idx_tree % (1 << (p.h - p.hp)), idx_leaf % (1 << p.hp)


def sign_internal(p: SlhParams, m: bytes, sk: bytes, addrnd: bytes | None) -> bytes:
    """Algorithm 19. ``addrnd=None`` is the deterministic variant."""
    n = p.n
    sk_seed, sk_prf, pk_seed, pk_root = (sk[i * n : (i + 1) * n] for i in range(4))
    hs = _Hashes(p, pk_seed)
    r = hs.prf_msg(sk_prf, pk_seed if addrnd is None else addrnd, m)
    md, idx_tree, idx_leaf = _digest_split(p, hs.h_msg(r, pk_root, m))
    adrs = Adrs()
    adrs.set_tree(idx_tree)
    adrs.set_type_and_clear(FORS_TREE)
    adrs.set_key_pair(idx_leaf)
    sig_fors = fors_sign(hs, md, sk_seed, adrs)
    pk_fors = fors_pk_from_sig(hs, sig_fors, md, adrs)
    return r + sig_fors + ht_sign(hs, pk_fors, sk_seed, idx_tree, idx_leaf)


def verify_internal(p: SlhParams, m: bytes, sig: bytes, pk: bytes) -> bool:
    """Algorithm 20."""
    n = p.n
    if len(sig) != p.sig_bytes or len(pk) != p.pk_bytes:
        return False
    pk_seed, pk_root = pk[:n], pk[n:]
    hs = _Hashes(p, pk_seed)
    r = sig[:n]
    fors_len = p.k * (1 + p.a) * n
    sig_fors, sig_ht = sig[n : n + fors_len], sig[n + fors_len :]
    md, idx_tree, idx_leaf = _digest_split(p, hs.h_msg(r, pk_root, m))
    adrs = Adrs()
    adrs.set_tree(idx_tree)
    adrs.set_type_and_clear(FORS_TREE)
    adrs.set_key_pair(idx_leaf)
    pk_fors = fors_pk_from_sig(hs, sig_fors, md, adrs)
    return ht_verify(hs, pk_fors, sig_ht, idx_tree, idx_leaf, pk_root)


def _encode(m: bytes, ctx: bytes, prehash: str | None) -> bytes:
    if len(ctx) > 255:
        raise ValueError("context string longer than 255 bytes")
    if prehash is None:
        return b"\x00" + bytes([len(ctx)]) + ctx + m
    oid, fn = PREHASH[prehash]
    return b"\x01" + bytes([len(ctx)]) + ctx + oid + fn(m)


def sign(
    p: SlhParams,
    m: bytes,
    sk: bytes,
    ctx: bytes = b"",
    *,
    prehash: str | None = None,
    deterministic: bool = False,
    addrnd: bytes | None = None,
) -> bytes:
    """Algorithms 22 and 23 (slh_sign and hash_slh_sign); hedged unless deterministic."""
    if not deterministic and addrnd is None:
        addrnd = os.urandom(p.n)
    return sign_internal(p, _encode(m, ctx, prehash), sk, None if deterministic else addrnd)


def verify(
    p: SlhParams, m: bytes, sig: bytes, pk: bytes, ctx: bytes = b"", *, prehash=None
) -> bool:
    """Algorithms 24 and 25 (slh_verify and hash_slh_verify)."""
    if len(ctx) > 255:
        return False
    return verify_internal(p, _encode(m, ctx, prehash), sig, pk)
