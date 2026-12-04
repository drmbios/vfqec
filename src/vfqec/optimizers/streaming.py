"""Streaming field tracking from the live memory's own syndromes.

The tracker never stops the memory and spends no dedicated probe shots. The
ensemble is split into two control groups that run at ``centre +/- c * Delta``
with a fresh random sign vector ``Delta`` each round. A residual rotation ``u``
on a qubit flips it with probability ``sin^2(u / 2)``, so the per-check
difference between the groups' syndrome rates is approximately

    d_c = sum_{i in c} [sin^2((theta+_i - x_i)/2) - sin^2((theta-_i - x_i)/2)],

where ``x`` is the unknown field. Rate offsets from stochastic or measurement
noise cancel in the difference. An extended Kalman filter with a random-walk
field model tracks ``x``; its estimate becomes the new control centre after a
feedback latency of ``latency`` rounds. A plain syndrome rate cannot reveal the
sign of a residual, which is why the dither is necessary; it costs logical
error, and the study measures that cost.

This is dithered extremum seeking with a Kalman estimator. In-situ calibration
from detection-event rates during repeated error detection is established prior
art (Kelly et al., Phys. Rev. A 94, 032321, 2016); this module is a bounded,
syndrome-only implementation for this simulator, not a new principle.

Inputs are the public check/control incidence matrix and per-group check counts.
The tracker has no access to the plant, logical readouts or configured rates.
"""

import numpy as np


class StreamingTracker:
    groups = 2

    def __init__(
        self,
        incidence: np.ndarray,
        initial: np.ndarray,
        seed: int,
        dither: float = 0.05,
        process: float = 0.005,
        prior: float = 0.05,
        latency: int = 2,
        bound: float = 0.7,
        smoothing: float = 0.1,
    ):
        incidence = np.asarray(incidence, dtype=float)
        initial = np.asarray(initial, dtype=float)
        if incidence.ndim != 2 or initial.shape != (incidence.shape[1],):
            raise ValueError("incidence must be (checks, D) and initial must have length D")
        if not np.isfinite(initial).all() or np.any(np.abs(initial) > bound):
            raise ValueError("initial controls must be finite and inside the bound")
        for name, value in (("dither", dither), ("prior", prior), ("bound", bound)):
            if not np.isfinite(value) or value <= 0:
                raise ValueError(f"{name} must be positive")
        if not np.isfinite(process) or process < 0 or not 0 < smoothing <= 1:
            raise ValueError("process must be nonnegative and smoothing in (0, 1]")
        if not isinstance(latency, int) or latency < 0:
            raise ValueError("latency must be a nonnegative integer")
        self.A, self.dimensions = incidence, incidence.shape[1]
        self.dither, self.process, self.latency = dither, process, latency
        self.bound, self.smoothing = bound, smoothing
        self.rng = np.random.default_rng(seed)
        self.estimate = initial.copy()
        self.covariance = np.eye(self.dimensions) * prior**2
        self.schedule = [(0, initial.copy())]  # (first effective round, centre)
        self.rates = None
        self.pending: dict[int, np.ndarray] = {}
        self.history: list[dict] = []
        self.last = -1

    def centre(self, t: int) -> np.ndarray:
        return next(c for start, c in reversed(self.schedule) if start <= t).copy()

    def controls(self, t: int) -> np.ndarray:
        if t != self.last + 1:
            raise ValueError("Rounds must be requested in order")
        centre = self.centre(t)
        delta = self.rng.choice([-1.0, 1.0], self.dimensions)
        plus = np.clip(centre + self.dither * delta, -self.bound, self.bound)
        minus = np.clip(centre - self.dither * delta, -self.bound, self.bound)
        self.pending[t] = np.stack([plus, minus])
        self.last = t
        return self.pending[t].copy()

    def observe(self, t: int, counts: np.ndarray, trials: np.ndarray) -> None:
        """Syndrome-only update: ``counts`` is (2, checks) fired bits, ``trials`` shots."""
        counts, trials = np.asarray(counts, dtype=float), np.asarray(trials, dtype=float)
        if counts.shape != (2, self.A.shape[0]) or trials.shape != (2,) or np.any(trials < 1):
            raise ValueError("Expected per-group check counts and positive shot counts")
        if np.any(counts < 0) or np.any(counts > trials[:, None]):
            raise ValueError("Counts must lie between zero and the number of shots")
        plus, minus = self.pending.pop(t)
        observed = counts / trials[:, None]
        if self.rates is None:
            self.rates = observed.copy()
        else:
            self.rates += self.smoothing * (observed - self.rates)
        # Random-walk prediction for one round of drift.
        self.covariance += np.eye(self.dimensions) * self.process**2
        x = self.estimate
        predicted = self.A @ (np.sin((plus - x) / 2) ** 2 - np.sin((minus - x) / 2) ** 2)
        jacobian = -self.A * ((np.sin(plus - x) - np.sin(minus - x)) / 2)[None, :]
        floor = 1 / trials
        variance = sum(
            np.maximum(self.rates[g] * (1 - self.rates[g]), floor[g]) / trials[g] for g in (0, 1)
        )
        innovation = observed[0] - observed[1] - predicted
        S = jacobian @ self.covariance @ jacobian.T + np.diag(variance)
        gain = self.covariance @ jacobian.T @ np.linalg.inv(S)
        self.estimate = x + gain @ innovation
        identity = np.eye(self.dimensions)
        self.covariance = (identity - gain @ jacobian) @ self.covariance
        self.covariance = (self.covariance + self.covariance.T) / 2
        centre = np.clip(self.estimate, -self.bound, self.bound)
        self.schedule.append((t + 1 + self.latency, centre))
        self.history.append(
            {
                "round": t,
                "estimate": self.estimate.tolist(),
                "uncertainty": np.sqrt(np.diag(self.covariance)).tolist(),
                "applied_from": t + 1 + self.latency,
            }
        )
