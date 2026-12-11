"""Spacetime minimum-weight matching for Pauli-frame memories.

A memory of ``r`` noisy rounds is decoded from ``r + 1`` detector layers: the
detection events ``s_t XOR s_{t-1}`` of each noisy round and a final layer
computed from the terminal data readout. Data errors connect detectors in one
layer; a measurement error at round ``t`` connects the same check in layers
``t`` and ``t + 1``. In this phenomenological model data errors occur before
each syndrome measurement, so the final layer has measurement edges only.

Two weightings are provided:

``uniform``
    Every edge has weight one; the decoder uses no noise knowledge.

``learned``
    Edge probabilities are estimated from detection events alone, with the
    two-point correlation (p_ij) estimator used in repetition- and surface-code
    experiments. Statistics are pooled over a sliding window of layers, using
    only rounds up to the decoded endpoint. Besides the structural edges of
    single-qubit errors, a same-round pair of detectors whose excess
    correlation is significant gets its own edge, so correlated errors such as
    ZZ crosstalk can be represented. A learned edge inherits the logical effect
    of a minimum-weight data error with that syndrome. Detection events are the
    only input: no logical readouts, true fields or configured rates.
"""

from dataclasses import dataclass

import numpy as np
import pymatching

FLOOR = 1e-6


@dataclass(frozen=True)
class LayerPattern:
    detectors: tuple[int, ...]
    weight: int
    logical: int

    @property
    def structural(self) -> bool:
        return self.weight == 1


def layer_patterns(matrix: np.ndarray, logical: tuple[int, ...]) -> dict:
    """Minimum-weight data error for each one- or two-detector syndrome of one layer."""
    checks, n = matrix.shape
    if n > 16:
        raise ValueError("Brute-force pattern table is limited to 16 data qubits")
    errors = np.arange(2**n)
    bits = ((errors[:, None] >> np.arange(n)) & 1).astype(np.int64)
    syndromes = (bits @ matrix.T.astype(np.int64)) % 2
    weights = bits.sum(axis=1)
    parities = bits[:, list(logical)].sum(axis=1) % 2
    table = {}
    for index in np.lexsort((errors, weights)):
        fired = tuple(int(c) for c in np.flatnonzero(syndromes[index]))
        if 1 <= len(fired) <= 2 and fired not in table:
            table[fired] = LayerPattern(fired, int(weights[index]), int(parities[index]))
    return table


def correlation_probability(xi, xj, xij) -> np.ndarray:
    """Independent-edge probability from two-point detection statistics (NaN if undefined)."""
    xi, xj, xij = np.broadcast_arrays(*(np.asarray(v, dtype=float) for v in (xi, xj, xij)))
    numerator = xij - xi * xj
    denominator = 1 - 2 * xi - 2 * xj + 4 * xij
    with np.errstate(divide="ignore", invalid="ignore"):
        argument = 1 - 4 * numerator / denominator
        result = 0.5 - 0.5 * np.sqrt(argument)
    bad = (denominator <= 0) | (argument < 0) | ~np.isfinite(result)
    return np.where(bad, np.nan, np.maximum(result, 0.0))


def detection_events(observed: np.ndarray) -> np.ndarray:
    """(rounds, shots, checks) noisy syndromes to detection events, starting in code space."""
    previous = np.concatenate([np.zeros_like(observed[:1]), observed[:-1]])
    return observed ^ previous


class SpacetimeDecoder:
    def __init__(
        self,
        matrix: np.ndarray,
        logical: tuple[int, ...],
        weighting: str = "uniform",
        window: int = 10,
        significance: float = 3.0,
    ):
        if weighting not in ("uniform", "learned"):
            raise ValueError("weighting must be uniform or learned")
        if window < 1:
            raise ValueError("window must be positive")
        self.checks = matrix.shape[0]
        self.patterns = layer_patterns(matrix, logical)
        self.structural = [p for p in self.patterns.values() if p.structural]
        self.pairs = [p for p in self.patterns.values() if len(p.detectors) == 2]
        self.weighting, self.half, self.significance = weighting, window // 2, significance

    def _moments(self, events: np.ndarray) -> dict:
        """Per-layer first and second moments, accumulated for windowed pooling."""
        events = events.astype(float)
        same = np.einsum("tsa,tsb->tab", events, events) / events.shape[1]
        across = (events[:-1] * events[1:]).mean(axis=1)
        cumulative = {
            "m1": events.mean(axis=1),
            "same": same,
            "lo": events[:-1].mean(axis=1),
            "hi": events[1:].mean(axis=1),
            "across": across,
        }
        return {
            k: np.concatenate([np.zeros((1, *v.shape[1:])), np.cumsum(v, axis=0)])
            for k, v in cumulative.items()
        }

    @staticmethod
    def _mean(prefix: np.ndarray, lo: int, hi: int) -> np.ndarray:
        return (prefix[hi + 1] - prefix[lo]) / (hi - lo + 1)

    def _learned(self, prefix: dict, rounds: int, shots: int, closed: bool = False) -> dict:
        """Edge probabilities for an endpoint after ``rounds`` noisy layers (causal).

        ``closed`` marks the last layer as a noisy terminal readout with no later
        measurement, so it has no outgoing measurement-error edge.
        """
        edges = {"pair": {}, "time": {}, "boundary": {}}
        for t in range(rounds):
            lo, hi = max(0, t - self.half), min(rounds - 1, t + self.half)
            x = self._mean(prefix["m1"], lo, hi)
            xx = self._mean(prefix["same"], lo, hi)
            samples = shots * (hi - lo + 1)
            for pattern in self.pairs:
                a, b = pattern.detectors
                p = correlation_probability(x[a], x[b], xx[a, b])
                excess = xx[a, b] - x[a] * x[b]
                noise = np.sqrt(max(x[a] * x[b], 1e-12) / samples)
                if pattern.structural or (np.isfinite(p) and excess > self.significance * noise):
                    edges["pair"][(t, a, b)] = float(p)
            if closed and t == rounds - 1:
                continue
            centre = min(t, rounds - 2)
            if centre >= 0:
                lo, hi = max(0, centre - self.half), min(rounds - 2, centre + self.half)
                p = correlation_probability(
                    self._mean(prefix["lo"], lo, hi),
                    self._mean(prefix["hi"], lo, hi),
                    self._mean(prefix["across"], lo, hi),
                )
                for c in range(self.checks):
                    edges["time"][(t, c)] = float(p[c])
            else:
                for c in range(self.checks):
                    edges["time"][(t, c)] = np.nan
        known = [v for group in edges.values() for v in group.values() if np.isfinite(v)]
        fallback = float(np.median(known)) if known else 0.01
        for group in ("pair", "time"):
            for key, value in edges[group].items():
                edges[group][key] = fallback if not np.isfinite(value) else value
        for t in range(rounds):
            lo, hi = max(0, t - self.half), min(rounds - 1, t + self.half)
            x = self._mean(prefix["m1"], lo, hi)
            for pattern in self.structural:
                if len(pattern.detectors) != 1:
                    continue
                (c,) = pattern.detectors
                product = 1.0
                for (layer, a, b), p in edges["pair"].items():
                    if layer == t and c in (a, b):
                        product *= 1 - 2 * p
                for layer in (t - 1, t):
                    if 0 <= layer < rounds and (layer, c) in edges["time"]:
                        product *= 1 - 2 * edges["time"][(layer, c)]
                value = 0.5 - 0.5 * (1 - 2 * x[c]) / product if product > 0 else np.nan
                edges["boundary"][(t, c)] = fallback if not np.isfinite(value) else max(value, 0)
        return edges

    def _matching(self, rounds: int, edges: dict | None) -> pymatching.Matching:
        def weight(p: float) -> float:
            if edges is None:
                return 1.0
            p = min(max(p, FLOOR), 0.499)
            return float(np.log((1 - p) / p))

        matching = pymatching.Matching()
        node = self.checks
        for t in range(rounds):
            if edges is None:
                for pattern in self.structural:
                    ids = {0} if pattern.logical else set()
                    if len(pattern.detectors) == 2:
                        a, b = pattern.detectors
                        matching.add_edge(t * node + a, t * node + b, fault_ids=ids, weight=1.0)
                    else:
                        (a,) = pattern.detectors
                        matching.add_boundary_edge(t * node + a, fault_ids=ids, weight=1.0)
            else:
                for (layer, a, b), p in edges["pair"].items():
                    if layer == t:
                        ids = {0} if self.patterns[(a, b)].logical else set()
                        matching.add_edge(
                            t * node + a, t * node + b, fault_ids=ids, weight=weight(p)
                        )
                for (layer, a), p in edges["boundary"].items():
                    if layer == t:
                        ids = {0} if self.patterns[(a,)].logical else set()
                        matching.add_boundary_edge(t * node + a, fault_ids=ids, weight=weight(p))
            for c in range(self.checks):
                if edges is not None and (t, c) not in edges["time"]:
                    continue
                p = edges["time"][(t, c)] if edges is not None else None
                matching.add_edge(
                    t * node + c, (t + 1) * node + c, fault_ids=set(), weight=weight(p)
                )
        return matching

    def decode_noisy_readout(
        self, observed: np.ndarray, final_syndrome: np.ndarray, raw_parity: np.ndarray
    ) -> tuple[np.ndarray, dict]:
        """Decode one endpoint whose terminal data readout is itself noisy (hardware).

        The final readout becomes an ordinary layer with data edges, so a readout
        flip on a data qubit is a data fault in that layer; only an extra all-zero
        layer closes the graph. Learned statistics include the readout layer.
        Returns per-shot failure indicators and a description of the weights.
        """
        rounds, shots, _ = observed.shape
        layers = rounds + 1
        events = detection_events(np.concatenate([observed, final_syndrome[None]], axis=0))
        edges = (
            self._learned(self._moments(events), layers, shots, closed=True)
            if self.weighting == "learned"
            else None
        )
        matching = self._matching(layers, edges)
        padded = np.concatenate([events, np.zeros_like(events[:1])], axis=0)
        detectors = padded.transpose(1, 0, 2).reshape(shots, -1).astype(np.uint8)
        real = layers * events.shape[2]
        if matching.num_nodes < real:
            raise ValueError("Matching graph lacks nodes for observed detection events")
        # Only the all-zero padding layer may be cut away.
        detectors = detectors[:, : matching.num_nodes]
        failed = raw_parity ^ matching.decode_batch(detectors)[:, 0]
        summary = {}
        if edges is not None:
            summary = {
                "pair": {f"{k[0]}:{k[1]}-{k[2]}": v for k, v in edges["pair"].items()},
                "time": {f"{k[0]}:{k[1]}": v for k, v in edges["time"].items()},
                "boundary": {f"{k[0]}:{k[1]}": v for k, v in edges["boundary"].items()},
            }
        return failed.astype(np.uint8), summary

    def failures(
        self, observed: np.ndarray, final_syndrome: np.ndarray, raw_parity: np.ndarray
    ) -> tuple[np.ndarray, list[dict]]:
        """Decode every endpoint 1..R of one control group.

        ``observed`` and ``final_syndrome`` are (R, shots, checks) arrays in the memory
        sector and ``raw_parity`` is (R, shots). Returns failure counts per endpoint and
        a compact description of the learned edges (empty for uniform weighting).
        """
        rounds_total, shots, _ = observed.shape
        events = detection_events(observed)
        prefix = self._moments(events) if self.weighting == "learned" else None
        counts, summaries = np.zeros(rounds_total, dtype=np.int64), []
        for rounds in range(1, rounds_total + 1):
            edges = self._learned(prefix, rounds, shots) if prefix is not None else None
            matching = self._matching(rounds, edges)
            final = final_syndrome[rounds - 1] ^ observed[rounds - 1]
            layers = np.concatenate([events[:rounds], final[None]], axis=0)
            detectors = layers.transpose(1, 0, 2).reshape(shots, -1).astype(np.uint8)
            prediction = matching.decode_batch(detectors)[:, 0]
            counts[rounds - 1] = int(np.sum(raw_parity[rounds - 1] ^ prediction))
            if edges is not None and rounds == rounds_total:
                extra = [k for k in edges["pair"] if not self.patterns[k[1:]].structural]
                summaries.append(
                    {
                        "rounds": rounds,
                        "median_pair": float(np.median(list(edges["pair"].values()))),
                        "median_time": float(np.median(list(edges["time"].values()))),
                        "median_boundary": float(np.median(list(edges["boundary"].values())))
                        if edges["boundary"]
                        else None,
                        "correlated_edges": len(extra),
                        "correlated_edge_types": sorted({k[1:] for k in extra}),
                    }
                )
        return counts, summaries
