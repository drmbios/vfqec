"""Lockstep live memories with per-group controls, for in-loop (streaming) studies.

The shots form a lockstep ensemble of identically prepared memories split into
contiguous control groups. Each group may receive its own compensation vector at
every round, so a controller can dither groups around a common centre while the
memory keeps running. Two recovery conventions are supported:

``recover=True``
    Each round's noisy syndrome is decoded spatially and the Pauli correction is
    applied physically. With one group and common controls this reproduces
    ``TrajectoryEngine`` exactly, including its random-number consumption.

``recover=False``
    Pauli-frame memory: nothing is applied physically. Every observed syndrome is
    recorded so a spacetime decoder can decode the complete history afterwards,
    as memory experiments commonly do. At every round the engine also samples a
    hypothetical destructive terminal readout without collapsing the memory.

Controllers receive only per-group, per-check syndrome counts (raw syndromes with
recovery, detection events in a Pauli frame). Logical readouts are kept in the
returned record for evaluation and must not be routed to a controller.
"""

from dataclasses import dataclass

import numpy as np

from vfqec.decoders.matching import decoder_for
from vfqec.physics.operators import hadamard_all, initial_state, pauli


def memory_sector(code) -> tuple[np.ndarray, np.ndarray, tuple[int, ...]]:
    """Check indices, sector check matrix and logical support decoded by a memory."""
    nx = len(code.x_checks)
    if code.basis == "Z":
        return np.arange(nx, code.m), code.check_matrix("Z"), code.logical_z
    return np.arange(nx), code.check_matrix("X"), code.logical_x


def control_incidence(code) -> np.ndarray:
    """Public code structure: which checks detect each control coordinate (m x D)."""
    n = code.n
    dimensions = 2 * n if code.name == "surface" else n
    matrix = np.zeros((code.m, dimensions))
    for row, (axis, support) in enumerate(code.checks):
        for qubit in support:
            if code.name == "surface":
                # X controls are detected by Z checks; Z controls by X checks.
                matrix[row, qubit if axis == "Z" else n + qubit] = 1
            elif (axis == "Z") == (code.basis == "Z"):
                matrix[row, qubit] = 1
    return matrix


@dataclass
class RoundRecord:
    """One round. ``counts``/``trials`` are controller-safe; the rest is evaluation data."""

    counts: np.ndarray  # (groups, m) syndrome bits (recover) or detection events (frame)
    trials: np.ndarray  # (groups,) shots per group
    failures: np.ndarray  # (groups,) sampled endpoint failures (recover mode only)
    observed: np.ndarray | None  # (shots, m_sector) noisy sector syndrome (frame mode)
    final_syndrome: np.ndarray | None  # (shots, m_sector) terminal-readout syndrome
    raw_parity: np.ndarray | None  # (shots,) undecoded terminal logical parity


class LiveMemory:
    """State-vector ensemble driven round by round; the plant stays inside this engine."""

    def __init__(self, code, plant, backend, shots: int, groups: int = 1, recover: bool = True):
        if groups < 1 or shots < groups:
            raise ValueError("Need at least one shot per control group")
        self.code, self.plant, self.backend = code, plant, backend
        self.shots, self.groups, self.recover = shots, groups, recover
        self.states = np.tile(initial_state(code), (shots, 1))
        self.decoder = decoder_for(code)
        bounds = np.linspace(0, shots, groups + 1).round().astype(int)
        self.slices = [slice(int(a), int(b)) for a, b in zip(bounds[:-1], bounds[1:])]
        self.trials = np.array([s.stop - s.start for s in self.slices])
        self.previous = np.zeros((shots, code.m), dtype=np.uint8)
        self.sector, self.sector_matrix, self.logical = memory_sector(code)
        indices = np.arange(2**code.n)
        bits = ((indices[:, None] >> np.arange(code.n)) & 1).astype(np.uint8)
        self.index_syndrome = (bits @ self.sector_matrix.T) % 2
        self.index_parity = bits[:, list(self.logical)].sum(axis=1) % 2
        if recover:
            # Same terminal decoding table as TrajectoryEngine.
            synd = np.zeros((len(indices), code.m), dtype=np.uint8)
            synd[:, self.sector] = self.index_syndrome
            cx, cz = self.decoder.decode(synd)
            corrected = bits ^ (cx if code.basis == "Z" else cz)
            self.readout_errors = corrected[:, list(self.logical)].sum(axis=1) % 2

    def step(self, thetas: np.ndarray, t: int, rng: np.random.Generator) -> RoundRecord:
        c, n, code = self.plant.config, self.code.n, self.code
        thetas = np.asarray(thetas, dtype=float)
        if thetas.ndim == 1:
            thetas = np.tile(thetas, (self.groups, 1))
        if thetas.shape[0] != self.groups:
            raise ValueError("Provide one control vector per group")
        for group, part in enumerate(self.slices):
            self.states[part] = self.backend.evolve_states(
                self.states[part], self.plant.gates(thetas[group], t), n, rng
            )
        for i in range(n):
            event = rng.random(self.shots) < c.p
            kinds = (
                rng.integers(0, 3, self.shots)
                if code.name == "surface"
                else np.full(self.shots, 0 if c.basis == "Z" else 2)
            )
            for k, axis in enumerate("XYZ"):
                take = event & (kinds == k)
                if take.any():
                    self.states[take] = pauli(self.states[take], n, axis, (i,))
        observed = np.zeros((self.shots, code.m), dtype=np.uint8)
        for j, (axis, support) in enumerate(code.checks):
            transformed = pauli(self.states, n, axis, support)
            expectation = np.einsum("ij,ij->i", self.states.conj(), transformed).real
            pminus = np.clip((1 - expectation) / 2, 0, 1)
            outcome = rng.random(self.shots) < pminus
            sign = 1 - 2 * outcome.astype(int)
            self.states += sign[:, None] * transformed
            self.states /= np.linalg.norm(self.states, axis=1)[:, None]
            observed[:, j] = outcome ^ (rng.random(self.shots) < c.q)
        if self.recover:
            signal = observed
            cx, cz = self.decoder.decode(observed)
            for i in range(n):
                for axis, corrections in (("X", cx), ("Z", cz)):
                    take = corrections[:, i].astype(bool)
                    if take.any():
                        self.states[take] = pauli(self.states[take], n, axis, (i,))
        else:
            signal = observed ^ self.previous
            self.previous = observed
        counts = np.array([signal[part].sum(axis=0) for part in self.slices], dtype=np.int64)
        final = hadamard_all(self.states, n) if c.basis == "X" else self.states
        weights = np.abs(final) ** 2
        if self.recover:
            probabilities = np.einsum("ij,j->i", weights, self.readout_errors)
            failed = rng.random(self.shots) < np.clip(probabilities, 0, 1)
            failures = np.array([failed[part].sum() for part in self.slices])
            return RoundRecord(counts, self.trials.copy(), failures, None, None, None)
        # Sample a terminal readout per shot; the ongoing memory is not collapsed.
        cumulative = np.cumsum(weights, axis=1)
        draws = rng.random(self.shots)[:, None] * cumulative[:, -1:]
        index = np.minimum((cumulative < draws).sum(axis=1), weights.shape[1] - 1)
        return RoundRecord(
            counts,
            self.trials.copy(),
            np.zeros(self.groups, dtype=np.int64),
            observed[:, self.sector].copy(),
            self.index_syndrome[index].astype(np.uint8),
            self.index_parity[index].astype(np.uint8),
        )
