"""Q1 study: ML-KEM decryption read as an error-correction problem.

ML-KEM hides a message bit in a coefficient that is buried in small noise, and
decryption "decodes" it by rounding to 0 or q/2. A bit fails when the noise passes
q/4, exactly like a syndrome decoder failing when an error is too heavy. This study

* computes each coefficient's noise distribution analytically (the standard
  independence model used in the Kyber design papers, done with exact convolutions),
* measures the same noise empirically with the reference implementation, and
* runs clearly labelled **toy, insecure** variations that enlarge the noise (eta) so
  that failures become frequent enough to count and to check the model against.

Only the three FIPS 203 parameter sets are real. The toy sets exist for analysis only
and must never be used to protect data.
"""

from __future__ import annotations

import math
import os
import platform
import time
from dataclasses import asdict

import numpy as np
from scipy.signal import fftconvolve

from vfqec.pqc import mlkem
from vfqec.pqc.mlkem import ParameterSet, Q

THRESHOLD = Q // 4  # 832


def toy_parameter_set(eta: int, k: int = 3) -> ParameterSet:
    """Same shape as ML-KEM-768 but with larger noise. Insecure; analysis only."""
    return ParameterSet(f"TOY-k{k}-eta{eta} (insecure)", k, eta, eta, 10, 4, 0)


# --- Analytic model ------------------------------------------------------------------


def _convolve(a: np.ndarray, b: np.ndarray) -> np.ndarray:
    # Direct convolution keeps tiny tail probabilities exact to float precision, which
    # the real parameter sets need (~2^-160). FFT is only used for the wide toy sets,
    # whose failure probabilities are large enough that FFT rounding (~1e-16) is moot.
    if len(a) * len(b) <= 2e8:
        return np.convolve(a, b)
    out = fftconvolve(a, b)
    return np.clip(out, 0.0, None)


class Dist:
    """A probability mass function on the integers lo .. lo + len(p) - 1."""

    def __init__(self, lo: int, p: np.ndarray):
        self.lo = lo
        self.p = p

    def __add__(self, other: Dist) -> Dist:
        return Dist(self.lo + other.lo, _convolve(self.p, other.p))

    def power(self, n: int) -> Dist:
        result = Dist(0, np.array([1.0]))
        base = self
        while n:
            if n & 1:
                result = result + base
            n >>= 1
            if n:
                base = base + base
        return result

    def values(self) -> np.ndarray:
        return np.arange(self.lo, self.lo + len(self.p))

    def std(self) -> float:
        v = self.values()
        mean = float(np.dot(v, self.p))
        return math.sqrt(float(np.dot((v - mean) ** 2, self.p)))


def cbd(eta: int) -> Dist:
    p = np.array([math.comb(2 * eta, eta + i) for i in range(-eta, eta + 1)], dtype=float)
    return Dist(-eta, p / p.sum())


def compression_error(d: int) -> Dist:
    """Decompress(Compress(x)) - x, centered, for x uniform in Z_q."""
    errors = {}
    for x in range(Q):
        e = (mlkem.decompress(mlkem.compress(x, d), d) - x) % Q
        e = e - Q if e > Q // 2 else e
        errors[e] = errors.get(e, 0) + 1
    lo, hi = min(errors), max(errors)
    p = np.zeros(hi - lo + 1)
    for e, c in errors.items():
        p[e - lo] = c / Q
    return Dist(lo, p)


def product(a: Dist, b: Dist) -> Dist:
    out: dict[int, float] = {}
    for x, px in zip(a.values(), a.p, strict=True):
        for y, py in zip(b.values(), b.p, strict=True):
            out[int(x * y)] = out.get(int(x * y), 0.0) + px * py
    lo, hi = min(out), max(out)
    p = np.zeros(hi - lo + 1)
    for v, pv in out.items():
        p[v - lo] = pv
    return Dist(lo, p)


def noise_distribution(p: ParameterSet) -> Dist:
    """Coefficient noise e^T y - s^T (e1 + c_u) + e2 + c_v, terms taken independent."""
    s_e = cbd(p.eta1)
    y = cbd(p.eta1)
    e1_cu = cbd(p.eta2) + compression_error(p.du)
    terms = p.k * mlkem.N
    return (
        product(s_e, y).power(terms)
        + product(s_e, e1_cu).power(terms)
        + cbd(p.eta2)
        + compression_error(p.dv)
    )


def coefficient_failure_probability(dist: Dist) -> float:
    """Average over message bits 0 and 1 of the exact rounding-failure event."""
    v = dist.values()
    # Bit 0 decodes wrong when noise mod q lands in [833, 2496].
    w0 = np.mod(v, Q)
    fail0 = (w0 >= 833) & (w0 <= 2496)
    # Bit 1 is encoded as 1665 and decodes wrong when 1665 + noise leaves [833, 2496].
    w1 = np.mod(v + 1665, Q)
    fail1 = (w1 < 833) | (w1 > 2496)
    return 0.5 * float(dist.p[fail0].sum() + dist.p[fail1].sum())


def analytic(p: ParameterSet) -> dict:
    dist = noise_distribution(p)
    per_coeff = coefficient_failure_probability(dist)
    per_message = min(1.0, mlkem.N * per_coeff)  # union bound over 256 coefficients
    return {
        "noise_std": dist.std(),
        "coefficient_failure_probability": per_coeff,
        "message_failure_bound": per_message,
        "message_failure_log2": math.log2(per_message) if per_message > 0 else None,
        # Treating the 256 coefficients as independent (useful for the toy sets).
        "message_failure_independent": -math.expm1(mlkem.N * math.log1p(-per_coeff)),
    }


# --- Empirical measurement -----------------------------------------------------------


def _centered(x: int) -> int:
    x %= Q
    return x - Q if x > Q // 2 else x


def sample_noise(p: ParameterSet, encryptions: int, seed: int) -> dict:
    """Encrypt random messages under fresh keys and record each coefficient's noise."""
    rng = np.random.default_rng(seed)
    noise: list[int] = []
    bit_errors = 0
    message_errors = 0
    for i in range(encryptions):
        if i % 8 == 0:  # a fresh key pair every 8 encryptions
            ek, dk = mlkem.kpke_keygen(p, rng.bytes(32))
        m = rng.bytes(32)
        terms = mlkem._encrypt_terms(p, ek, m, rng.bytes(32))
        w = mlkem.kpke_decrypt_noisy(p, dk, terms["c"])
        decoded = mlkem.byte_encode([mlkem.compress(x, 1) for x in w], 1)
        wrong = sum(
            1 for a, b in zip(mlkem.byte_decode(decoded, 1), mlkem.byte_decode(m, 1)) if a != b
        )
        bit_errors += wrong
        message_errors += wrong > 0
        noise.extend(_centered(a - b) for a, b in zip(w, terms["mu"], strict=True))
    arr = np.array(noise)
    coefficients = encryptions * mlkem.N
    return {
        "encryptions": encryptions,
        "coefficients": coefficients,
        "noise_std": float(arr.std()),
        "max_abs_noise": int(np.abs(arr).max()),
        "margin_to_threshold": THRESHOLD - int(np.abs(arr).max()),
        "bit_errors": bit_errors,
        "coefficient_error_rate": bit_errors / coefficients,
        "message_errors": message_errors,
        "histogram": np.histogram(arr, bins=np.arange(-Q // 2, Q // 2 + 2, 16))[0].tolist(),
    }


def _wilson(k: int, n: int, z: float = 1.96) -> list[float]:
    if n == 0:
        return [0.0, 1.0]
    phat = k / n
    denom = 1 + z * z / n
    centre = (phat + z * z / (2 * n)) / denom
    half = z * math.sqrt(phat * (1 - phat) / n + z * z / (4 * n * n)) / denom
    return [max(0.0, centre - half), min(1.0, centre + half)]


def time_operations(repeats: int = 20) -> dict:
    """Keygen/encaps/decaps timings: readable reference vs OpenSSL. Machine-dependent."""
    from cryptography.hazmat.primitives.asymmetric import mlkem as ossl

    out = {}
    for p, cls in (
        (mlkem.ML_KEM_512, None),
        (mlkem.ML_KEM_768, ossl.MLKEM768PrivateKey),
        (mlkem.ML_KEM_1024, ossl.MLKEM1024PrivateKey),
    ):
        seed = os.urandom(64)
        t0 = time.perf_counter()
        for _ in range(repeats):
            ek, dk = mlkem.keygen(p, seed)
        t1 = time.perf_counter()
        for _ in range(repeats):
            key, ct = mlkem.encaps(p, ek)
        t2 = time.perf_counter()
        for _ in range(repeats):
            mlkem.decaps(p, dk, ct)
        t3 = time.perf_counter()
        row = {
            "ek_bytes": p.ek_bytes,
            "dk_bytes": p.dk_bytes,
            "ciphertext_bytes": p.ct_bytes,
            "reference_ms": {
                "keygen": 1000 * (t1 - t0) / repeats,
                "encaps": 1000 * (t2 - t1) / repeats,
                "decaps": 1000 * (t3 - t2) / repeats,
            },
        }
        if cls is not None:
            n = repeats * 50
            t0 = time.perf_counter()
            for _ in range(n):
                sk = cls.from_seed_bytes(seed)
            t1 = time.perf_counter()
            pk = sk.public_key()
            for _ in range(n):
                _, c = pk.encapsulate()
            t2 = time.perf_counter()
            for _ in range(n):
                sk.decapsulate(c)
            t3 = time.perf_counter()
            row["openssl_ms"] = {
                "keygen": 1000 * (t1 - t0) / n,
                "encaps": 1000 * (t2 - t1) / n,
                "decaps": 1000 * (t3 - t2) / n,
            }
        out[p.name] = row
    return out


def run_study(
    real_encryptions: int = 2000,
    toy_etas: tuple[int, ...] = (10, 12, 14, 16),
    toy_encryptions: int = 2000,
    seed: int = 20261213,
) -> dict:
    rows = []
    for i, p in enumerate((mlkem.ML_KEM_512, mlkem.ML_KEM_768, mlkem.ML_KEM_1024)):
        emp = sample_noise(p, real_encryptions, seed + i)
        rows.append(
            {"parameters": asdict(p), "real": True} | {"analytic": analytic(p)} | {"empirical": emp}
        )
    for j, eta in enumerate(toy_etas):
        p = toy_parameter_set(eta)
        emp = sample_noise(p, toy_encryptions, seed + 100 + j)
        emp["coefficient_error_rate_95ci"] = _wilson(emp["bit_errors"], emp["coefficients"])
        emp["message_error_rate_95ci"] = _wilson(emp["message_errors"], emp["encryptions"])
        rows.append(
            {"parameters": asdict(p), "real": False, "analytic": analytic(p)} | {"empirical": emp}
        )
    return {
        "study": "Q1-mlkem",
        "seed": seed,
        "threshold": THRESHOLD,
        "model": "independent-terms convolution of e^T y - s^T(e1+c_u) + e2 + c_v",
        "rows": rows,
        "timings": time_operations(),
        "machine": {"python": platform.python_version(), "platform": platform.platform()},
    }
