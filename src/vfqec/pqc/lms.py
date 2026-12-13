"""LMS and HSS signature *verification* (RFC 8554, NIST SP 800-208).

LMS is a stateful hash-based signature. CNSA 2.0 and SP 800-208 name it (with XMSS)
for signing firmware and software, where the signer is a guarded device that can keep
track of its one-time keys. Verifiers are everywhere: boot loaders, update agents, CI.

This module verifies LMS and HSS signatures for every SHA-256 and SHAKE256 parameter
set (32- and 24-byte outputs) and recomputes a public key from SP 800-208's seed-based
key generation, which is what NIST's ACVP vectors test. It deliberately has **no
signing function**: reusing a one-time key breaks LMS, and safe state handling needs
hardware, not a Python file.
"""

from __future__ import annotations

import hashlib
import hmac
import math
from dataclasses import dataclass

D_PBLC = b"\x80\x80"
D_MESG = b"\x81\x81"
D_LEAF = b"\x82\x82"
D_INTR = b"\x83\x83"


@dataclass(frozen=True)
class OtsParams:
    name: str
    code: int
    hash: str  # "sha256" or "shake256"
    n: int
    w: int

    @property
    def u(self) -> int:
        return math.ceil(8 * self.n / self.w)

    @property
    def v(self) -> int:
        return math.ceil((math.floor(math.log2(((1 << self.w) - 1) * self.u)) + 1) / self.w)

    @property
    def ls(self) -> int:
        return 16 - self.v * self.w

    @property
    def p(self) -> int:
        return self.u + self.v

    @property
    def sig_bytes(self) -> int:
        return 4 + self.n * (self.p + 1)


@dataclass(frozen=True)
class LmsParams:
    name: str
    code: int
    hash: str
    m: int
    h: int

    def sig_bytes(self, ots: OtsParams) -> int:
        return 4 + ots.sig_bytes + 4 + self.h * self.m


def _ots_table():
    table = []
    for base, hash_name, n, label in (
        (1, "sha256", 32, "SHA256_N32"),
        (5, "sha256", 24, "SHA256_N24"),
        (9, "shake256", 32, "SHAKE_N32"),
        (13, "shake256", 24, "SHAKE_N24"),
    ):
        for i, w in enumerate((1, 2, 4, 8)):
            table.append(OtsParams(f"LMOTS_{label}_W{w}", base + i, hash_name, n, w))
    return {o.code: o for o in table}


def _lms_table():
    table = []
    for base, hash_name, m, label in (
        (5, "sha256", 32, "SHA256_M32"),
        (10, "sha256", 24, "SHA256_M24"),
        (15, "shake256", 32, "SHAKE_M32"),
        (20, "shake256", 24, "SHAKE_M24"),
    ):
        for i, h in enumerate((5, 10, 15, 20, 25)):
            table.append(LmsParams(f"LMS_{label}_H{h}", base + i, hash_name, m, h))
    return {p.code: p for p in table}


OTS = _ots_table()
LMS = _lms_table()


def _hash(name: str, n: int, data: bytes) -> bytes:
    if name == "sha256":
        return hashlib.sha256(data).digest()[:n]
    return hashlib.shake_256(data).digest(n)


def _u32(x: int) -> bytes:
    return x.to_bytes(4, "big")


def _coef(s: bytes, i: int, w: int) -> int:
    return ((1 << w) - 1) & (s[(i * w) // 8] >> (8 - (w * (i % (8 // w)) + w)))


def _checksum(ots: OtsParams, q: bytes) -> bytes:
    total = sum((1 << ots.w) - 1 - _coef(q, i, ots.w) for i in range(ots.n * 8 // ots.w))
    return ((total << ots.ls) & 0xFFFF).to_bytes(2, "big")


def ots_candidate_key(ots: OtsParams, ident: bytes, q: int, sig: bytes, msg: bytes) -> bytes:
    """RFC 8554 Algorithm 4b: the public key a valid one-time signature implies."""
    n = ots.n
    c, ys = sig[4 : 4 + n], sig[4 + n :]
    prefix = ident + _u32(q)
    digest = _hash(ots.hash, n, prefix + D_MESG + c + msg)
    digits = digest + _checksum(ots, digest)
    tops = []
    for i in range(ots.p):
        tmp = ys[i * n : (i + 1) * n]
        for j in range(_coef(digits, i, ots.w), (1 << ots.w) - 1):
            tmp = _hash(ots.hash, n, prefix + i.to_bytes(2, "big") + bytes([j]) + tmp)
        tops.append(tmp)
    return _hash(ots.hash, n, prefix + D_PBLC + b"".join(tops))


def parse_public_key(pub: bytes) -> tuple[LmsParams, OtsParams, bytes, bytes]:
    if len(pub) < 8:
        raise ValueError("LMS public key too short")
    lms, ots = LMS.get(int.from_bytes(pub[:4], "big")), OTS.get(int.from_bytes(pub[4:8], "big"))
    if lms is None or ots is None:
        raise ValueError("unknown LMS or LM-OTS type")
    if len(pub) != 8 + 16 + lms.m:
        raise ValueError("wrong LMS public key length")
    return lms, ots, pub[8:24], pub[24:]


def verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    """Verify one LMS signature (RFC 8554 Algorithm 6a)."""
    try:
        lms, ots, ident, root = parse_public_key(pub)
    except ValueError:
        return False
    if len(sig) != lms.sig_bytes(ots):
        return False
    q = int.from_bytes(sig[:4], "big")
    if int.from_bytes(sig[4:8], "big") != ots.code or q >= (1 << lms.h):
        return False
    ots_sig = sig[4 : 4 + ots.sig_bytes]
    rest = sig[4 + ots.sig_bytes :]
    if int.from_bytes(rest[:4], "big") != lms.code:
        return False
    path = rest[4:]
    node_num = (1 << lms.h) + q
    key = ots_candidate_key(ots, ident, q, ots_sig, msg)
    tmp = _hash(lms.hash, lms.m, ident + _u32(node_num) + D_LEAF + key)
    for i in range(lms.h):
        sibling = path[i * lms.m : (i + 1) * lms.m]
        parent = _u32(node_num // 2) + D_INTR
        if node_num % 2:
            tmp = _hash(lms.hash, lms.m, ident + parent + sibling + tmp)
        else:
            tmp = _hash(lms.hash, lms.m, ident + parent + tmp + sibling)
        node_num //= 2
    return hmac.compare_digest(tmp, root)


def _lms_sig_length(sig: bytes) -> int:
    """Length of the LMS signature at the start of ``sig``, read from its type codes."""
    ots = OTS.get(int.from_bytes(sig[4:8], "big"))
    if ots is None:
        raise ValueError("unknown LM-OTS type")
    lms = LMS.get(int.from_bytes(sig[4 + ots.sig_bytes : 8 + ots.sig_bytes], "big"))
    if lms is None:
        raise ValueError("unknown LMS type")
    return lms.sig_bytes(ots)


def hss_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    """Verify an HSS signature (RFC 8554 Algorithm 6): a chain of signed LMS keys."""
    if len(pub) < 4 or len(sig) < 4:
        return False
    levels = int.from_bytes(pub[:4], "big")
    nspk = int.from_bytes(sig[:4], "big")
    if not 1 <= levels <= 8 or nspk != levels - 1:
        return False
    key, rest = pub[4:], sig[4:]
    try:
        for _ in range(nspk):
            length = _lms_sig_length(rest)
            lms_sig, rest = rest[:length], rest[length:]
            lms = LMS.get(int.from_bytes(rest[:4], "big"))
            if lms is None:
                return False
            next_key, rest = rest[: 24 + lms.m], rest[24 + lms.m :]
            if not verify(key, next_key, lms_sig):
                return False
            key = next_key
    except (ValueError, IndexError):
        return False
    return verify(key, msg, rest)


def public_key_from_seed(lms: LmsParams, ots: OtsParams, ident: bytes, seed: bytes) -> bytes:
    """Recompute T[1] from SP 800-208's pseudorandom key generation (RFC 8554 App. A).

    Cost grows as 2^h one-time keys, so this is practical for test vectors and small h.
    """
    if lms.hash != ots.hash or lms.m != ots.n:
        raise ValueError("LMS and LM-OTS types must use the same hash and output size")
    n, leaves = ots.n, 1 << lms.h
    nodes = {}
    for q in range(leaves):
        prefix = ident + _u32(q)
        tops = []
        for i in range(ots.p):
            tmp = _hash(ots.hash, n, prefix + i.to_bytes(2, "big") + b"\xff" + seed)
            for j in range((1 << ots.w) - 1):
                tmp = _hash(ots.hash, n, prefix + i.to_bytes(2, "big") + bytes([j]) + tmp)
            tops.append(tmp)
        key = _hash(ots.hash, n, prefix + D_PBLC + b"".join(tops))
        nodes[leaves + q] = _hash(lms.hash, lms.m, ident + _u32(leaves + q) + D_LEAF + key)
    for r in range(leaves - 1, 0, -1):
        nodes[r] = _hash(
            lms.hash, lms.m, ident + _u32(r) + D_INTR + nodes[2 * r] + nodes[2 * r + 1]
        )
    return _u32(lms.code) + _u32(ots.code) + ident + nodes[1]
