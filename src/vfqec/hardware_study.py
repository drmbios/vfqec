"""H1: syndrome-only calibration and learned spacetime decoding on quantum hardware.

A 3-qubit bit-flip repetition memory runs on a BlueQubit ``quantum`` device. A
known coherent X-rotation "field" is injected on each data qubit every round,
followed by a compensating rotation. The hardware does not support mid-circuit
reset, so each round uses two fresh ancillas and every qubit is measured once at
the end. This is equivalent to measuring the stabilizers each round and keeps the
full syndrome history.

Calibration sees only ancilla (syndrome) bits of one-round probe circuits. The
field values are used to build circuits and for evaluation only. A barrier
separates the injected field from its compensation, but the provider's compiler
is not visible, so it may still merge them: this tests closed-loop syndrome-only
learning under real hardware noise, not the physical cancellation of a native
error. The streaming tracker is not
run here, because a cloud queue cannot feed syndromes back within a memory.
"""

import argparse
import hashlib
import json
import os
from math import pi
from pathlib import Path

import numpy as np

from vfqec.codes.stabilizer import repetition
from vfqec.decoders.spacetime import SpacetimeDecoder

ROOT = Path("results/H1-hardware")


def make_protocol() -> dict:
    return {
        "name": "H1 syndrome-only calibration and learned decoding on quantum hardware",
        "date": "2026-12-04",
        "version": 1,
        "device": "quantum",
        "code": "3-qubit bit-flip repetition, Z memory, fresh ancillas, deferred readout",
        "field_rad": [0.45, -0.35, 0.40],
        "memory_rounds": 3,
        "shots_per_job": 1000,
        "calibration": {
            "circuit_rounds": 1,
            "anchors": [-0.7, 0.0, 0.7],
            "bound": 0.7,
            "rule": "first-harmonic fit per control from syndrome bits; others held at 0",
        },
        "evaluation": {
            "settings": ["no_field", "standard", "calibrated", "oracle"],
            "replicates": 3,
            "order": "replicate-major, so an early stop leaves complete comparisons",
        },
        "budget": {"cap_usd": "20", "max_jobs": 21, "quoted_usd_per_job": "0.72"},
        "decoders": ["final_readout", "spacetime_uniform", "spacetime_learned"],
        "analysis": {
            "primary": [
                "calibrated vs standard logical failure, learned spacetime decoding",
                "learned spacetime vs final-readout decoding, paired on the same shots",
            ],
            "intervals": "Wilson per proportion; Newcombe for independent differences; "
            "exact McNemar for paired decoder comparisons",
        },
        "notes": [
            "Injected field and compensation may be merged by compilation.",
            "Separable one-round syndrome cost justifies fitting all controls in parallel.",
            "No streaming on hardware: cloud latency exceeds a memory's lifetime.",
            "One small code on one device; no threshold or advantage claim.",
        ],
    }


def protocol_digest(protocol: dict) -> str:
    return hashlib.sha256(json.dumps(protocol, sort_keys=True).encode()).hexdigest()


def memory_circuit(field, theta, rounds: int):
    from qiskit import QuantumCircuit

    width = 3 + 2 * rounds
    circuit = QuantumCircuit(width, width)
    for r in range(rounds):
        for q in range(3):
            if field[q]:
                circuit.rx(float(field[q]), q)
        circuit.barrier(range(3))
        for q in range(3):
            if theta[q]:
                circuit.rx(-float(theta[q]), q)
        a, b = 3 + 2 * r, 4 + 2 * r
        circuit.cx(0, a)
        circuit.cx(1, a)
        circuit.cx(1, b)
        circuit.cx(2, b)
    circuit.measure(range(width), range(width))
    return circuit


def jobs(protocol: dict, theta: list[float] | None = None) -> list[tuple[str, object]]:
    """Ordered (label, circuit) plan. Evaluation of 'calibrated' needs the learned theta."""
    field = protocol["field_rad"]
    plan = []
    for coordinate in range(3):
        for k, anchor in enumerate(protocol["calibration"]["anchors"]):
            controls = [0.0, 0.0, 0.0]
            controls[coordinate] = anchor
            plan.append((f"cal-q{coordinate}-a{k}", memory_circuit(field, controls, 1)))
    if theta is None:
        return plan
    thetas = {
        "no_field": ([0.0] * 3, [0.0] * 3),
        "standard": (field, [0.0] * 3),
        "calibrated": (field, theta),
        "oracle": (field, field),
    }
    for replicate in range(protocol["evaluation"]["replicates"]):
        for setting in protocol["evaluation"]["settings"]:
            f, t = thetas[setting]
            plan.append(
                (f"eval-{setting}-r{replicate}", memory_circuit(f, t, protocol["memory_rounds"]))
            )
    return plan


def bit_table(counts: dict, width: int, shots: int) -> np.ndarray:
    """Expand provider counts into one row of measured bits per shot (column k = qubit k).

    BlueQubit's quantum device returns keys with qubit 0 as the leftmost character,
    the reverse of Qiskit's little-endian convention. This was verified on hardware
    data: a large rotation on qubit 0 yields ``10010`` (qubit 0 and its check ancilla).
    """
    total = sum(counts.values())
    scale = shots / total if total and abs(total - 1) < 1e-6 else 1
    rows = []
    for key, value in counts.items():
        key = key.replace(" ", "")
        if len(key) != width:
            raise ValueError("Provider bitstring width differs from the circuit")
        rows.extend([[int(b) for b in key]] * int(round(value * scale)))
    return np.array(rows, dtype=np.uint8).reshape(-1, width)


def syndrome_cost(bits: np.ndarray) -> float:
    """Calibration cost: fraction of fired checks. Uses ancilla bits only."""
    return float(bits[:, 3:5].mean())


def fit_controls(costs: dict, protocol: dict) -> tuple[list[float], list[dict]]:
    anchors = np.array(protocol["calibration"]["anchors"])
    bound = protocol["calibration"]["bound"]
    design = np.column_stack([np.ones(3), np.cos(anchors), np.sin(anchors)])
    theta, fits = [], []
    for coordinate in range(3):
        values = [costs[f"cal-q{coordinate}-a{k}"] for k in range(3)]
        _, cosine, sine = np.linalg.solve(design, values)
        minimum = float(np.arctan2(sine, cosine) + pi)
        choices = [-bound, bound, *[minimum + 2 * pi * k for k in range(-2, 2)]]
        choices = [x for x in choices if -bound <= x <= bound]
        best = min(choices, key=lambda x: cosine * np.cos(x) + sine * np.sin(x))
        theta.append(float(best))
        fits.append({"costs": values, "cosine": float(cosine), "sine": float(sine)})
    return theta, fits


def decode_memory(bits: np.ndarray, rounds: int) -> dict:
    """Per-shot failure indicators for three decoders, plus learned weights."""
    observed = np.stack([bits[:, [3 + 2 * r, 4 + 2 * r]] for r in range(rounds)])
    data = bits[:, :3]
    final = np.stack([data[:, 0] ^ data[:, 1], data[:, 1] ^ data[:, 2]], axis=1)
    raw = data[:, 0]  # logical Z of the repetition memory is Z on data qubit 0
    majority = (data.sum(axis=1) >= 2).astype(np.uint8)
    code = repetition(3)
    matrix, logical = code.check_matrix("Z"), code.logical_z
    uniform, _ = SpacetimeDecoder(matrix, logical, "uniform").decode_noisy_readout(
        observed, final, raw
    )
    learned, weights = SpacetimeDecoder(matrix, logical, "learned").decode_noisy_readout(
        observed, final, raw
    )
    return {
        "final_readout": majority,
        "spacetime_uniform": uniform,
        "spacetime_learned": learned,
        "weights": weights,
    }


def wilson(failures: int, shots: int) -> list[float]:
    if shots == 0:
        return [0.0, 1.0]
    z, p = 1.96, failures / shots
    centre = (p + z * z / (2 * shots)) / (1 + z * z / shots)
    half = z * np.sqrt(p * (1 - p) / shots + z * z / (4 * shots * shots)) / (1 + z * z / shots)
    return [float(max(0, centre - half)), float(min(1, centre + half))]


def newcombe(a: tuple[int, int], b: tuple[int, int]) -> list[float]:
    """95% interval for p_a - p_b from two independent proportions."""
    pa, pb = a[0] / a[1], b[0] / b[1]
    la, ua = wilson(*a)
    lb, ub = wilson(*b)
    d = pa - pb
    return [
        float(d - np.sqrt((pa - la) ** 2 + (ub - pb) ** 2)),
        float(d + np.sqrt((ua - pa) ** 2 + (pb - lb) ** 2)),
    ]


def mcnemar(first: np.ndarray, second: np.ndarray) -> dict:
    from scipy.stats import binomtest

    only_first = int(np.sum((first == 1) & (second == 0)))
    only_second = int(np.sum((first == 0) & (second == 1)))
    n = only_first + only_second
    p = binomtest(only_first, n, 0.5).pvalue if n else 1.0
    return {"only_first_failed": only_first, "only_second_failed": only_second, "p_value": float(p)}


def analyze(protocol: dict, records: dict, calibration: dict) -> dict:
    rounds = protocol["memory_rounds"]
    settings = {}
    for setting in protocol["evaluation"]["settings"]:
        tables = [
            records[label]["bits"]
            for label in sorted(records)
            if label.startswith(f"eval-{setting}-r") and records[label].get("bits") is not None
        ]
        if not tables:
            continue
        bits = np.concatenate(tables)
        decoded = decode_memory(bits, rounds)
        decoders = {}
        for name in protocol["decoders"]:
            failures = int(decoded[name].sum())
            decoders[name] = {
                "failures": failures,
                "shots": len(bits),
                "rate": failures / len(bits),
                "wilson95": wilson(failures, len(bits)),
            }
        settings[setting] = {
            "replicates": len(tables),
            "decoders": decoders,
            "syndrome_fraction": float(bits[:, 3 : 3 + 2 * rounds].mean()),
            "learned_weights": decoded["weights"],
            "paired": {
                "learned_vs_final_readout": mcnemar(
                    decoded["spacetime_learned"], decoded["final_readout"]
                ),
                "learned_vs_uniform": mcnemar(
                    decoded["spacetime_learned"], decoded["spacetime_uniform"]
                ),
            },
        }
    contrasts = {}
    for a, b in (("calibrated", "standard"), ("calibrated", "oracle"), ("standard", "no_field")):
        if a in settings and b in settings:
            for name in protocol["decoders"]:
                x, y = settings[a]["decoders"][name], settings[b]["decoders"][name]
                contrasts[f"{a}-{b}:{name}"] = {
                    "difference": x["rate"] - y["rate"],
                    "newcombe95": newcombe(
                        (x["failures"], x["shots"]), (y["failures"], y["shots"])
                    ),
                }
    return {
        "protocol_sha256": protocol_digest(protocol),
        "calibration": calibration,
        "field_rad_evaluation_only": protocol["field_rad"],
        "settings": settings,
        "contrasts": contrasts,
    }


def _client():
    import logging

    import bluequbit
    from dotenv import load_dotenv

    load_dotenv()
    credential = os.getenv("BLUEQUBIT_API_TOKEN")
    if not credential:
        raise ValueError("Configure the BlueQubit credential in the environment")
    logging.getLogger("bluequbit-python-sdk").setLevel(logging.CRITICAL)
    return bluequbit.init(api_token=credential, execution_mode="cloud")


def run(root: Path, timeout: float, client=None) -> dict:
    from vfqec.backends.campaign_budget import CampaignBudgetError
    from vfqec.backends.qpu_budget import TERMINAL_STATES, QuantumBudgetClient

    protocol = json.loads((root / "protocol.json").read_text())
    if protocol != make_protocol():
        raise ValueError("Stored protocol differs from this code's frozen protocol")
    budget = protocol["budget"]
    guard = QuantumBudgetClient(
        client if client is not None else _client(),
        root / "qpu-budget.sqlite3",
        cap_usd=budget["cap_usd"],
        max_jobs=budget["max_jobs"],
    )
    store = root / "records.json"
    records = json.loads(store.read_text()) if store.exists() else {}
    widths = {label: circuit.num_qubits for label, circuit in jobs(protocol, [0.0] * 3)}

    def final(label):
        return records.get(label, {}).get("status") in TERMINAL_STATES

    def execute(plan):
        """Submit every pending job of a phase, then settle them in plan order."""
        stopped = False
        for label, circuit in plan:
            if final(label) or guard.job_id(label):
                continue
            try:
                job_id = guard.submit(label, circuit, protocol["shots_per_job"])
            except CampaignBudgetError as error:
                print(json.dumps({"event": "stopped", "label": label, "reason": str(error)}))
                stopped = True
                break
            print(json.dumps({"event": "submitted", "label": label, "job_id": job_id}))
        for label, circuit in plan:
            job_id = guard.job_id(label)
            if job_id is None or final(label):
                continue
            try:
                result = guard.settle(job_id, timeout=timeout)
            except CampaignBudgetError as error:
                print(json.dumps({"event": "stopped", "label": label, "reason": str(error)}))
                stopped = True
                break
            entry = {
                "job_id": job_id,
                "status": result.run_status,
                "cost": result.cost,
                "device": result.device,
                "num_qubits": result.num_qubits,
                "queue_time_ms": result.queue_time_ms,
                "error": "present" if result.error_message else None,
            }
            if result.run_status == "COMPLETED":
                # Keep the provider's raw counts: bits are always re-derived from them.
                counts = {str(k): v for k, v in result.get_counts().items()}
                bit_table(counts, circuit.num_qubits, protocol["shots_per_job"])
                entry["counts"] = counts
            records[label] = entry
            store.write_text(json.dumps(records))
            print(
                json.dumps(
                    {
                        "event": "settled",
                        "label": label,
                        "status": result.run_status,
                        "cost": result.cost,
                    }
                )
            )
        return not stopped and all(
            records.get(label, {}).get("status") == "COMPLETED" for label, _ in plan
        )

    def bits(label):
        return _bits(records[label], widths[label], protocol["shots_per_job"])

    complete = execute(jobs(protocol))
    calibration = None
    if complete:
        costs = {label: syndrome_cost(bits(label)) for label, _ in jobs(protocol)}
        theta, fits = fit_controls(costs, protocol)
        # The compensation that evaluation circuits run with is fixed at first submission.
        theta_store = root / "executed-theta.json"
        if theta_store.exists():
            executed = json.loads(theta_store.read_text())
        else:
            executed = theta
            theta_store.write_text(json.dumps(executed))
        calibration = {"theta": executed, "theta_refit": theta, "fits": fits, "costs": costs}
        if not np.allclose(theta, executed, rtol=0, atol=1e-12):
            print(json.dumps({"event": "warning", "reason": "refit differs from executed theta"}))
        execute(jobs(protocol, executed)[9:])
    analysed = {
        label: {**entry, "bits": bits(label)}
        for label, entry in records.items()
        if entry.get("status") == "COMPLETED"
    }
    summary = analyze(protocol, analysed, calibration) if calibration else {"settings": {}}
    summary["budget"] = guard.summary()
    summary["jobs"] = {
        label: {k: v for k, v in entry.items() if k not in ("bits", "counts")}
        for label, entry in records.items()
    }
    (root / "summary.json").write_text(json.dumps(summary, indent=2, allow_nan=False))
    return summary


def _bits(entry: dict, width: int, shots: int) -> np.ndarray:
    """Shot-by-qubit bits from stored provider counts (or a legacy stored bit table)."""
    if entry.get("counts") is not None:
        return bit_table(entry["counts"], width, shots)
    table = np.asarray(entry["bits"], dtype=np.uint8)
    if table.ndim != 2 or table.shape[1] != width:
        raise ValueError("Stored bit table has the wrong width")
    return table


def analyze_records(protocol: dict, records: dict, executed_theta: list[float]) -> dict:
    """Rebuild every table from stored provider counts; no submission, no budget."""
    widths = {label: circuit.num_qubits for label, circuit in jobs(protocol, [0.0] * 3)}
    records = {
        label: {**entry, "bits": _bits(entry, widths[label], protocol["shots_per_job"])}
        for label, entry in records.items()
        if entry.get("status", "COMPLETED") == "COMPLETED"
    }
    costs = {label: syndrome_cost(records[label]["bits"]) for label, _ in jobs(protocol)}
    theta, fits = fit_controls(costs, protocol)
    calibration = {
        "theta_refit_correct_parsing": theta,
        "theta_executed_in_calibrated_evaluation": executed_theta,
        "fits": fits,
        "costs": costs,
    }
    return analyze(protocol, records, calibration)


def reanalyze(root: Path, executed_theta: list[float]) -> dict:
    """Re-run the analysis from ``records.json`` and attach the persistent budget ledger.

    ``executed_theta`` is the compensation the ``calibrated`` evaluation actually ran
    with. In this campaign it came from the first, misparsed calibration fit.
    """
    from vfqec.backends.qpu_budget import QuantumBudgetClient

    protocol = json.loads((root / "protocol.json").read_text())
    if protocol != make_protocol():
        raise ValueError("Stored protocol differs from this code's frozen protocol")
    records = json.loads((root / "records.json").read_text())
    summary = analyze_records(protocol, records, executed_theta)
    budget = protocol["budget"]
    guard = QuantumBudgetClient(
        None, root / "qpu-budget.sqlite3", cap_usd=budget["cap_usd"], max_jobs=budget["max_jobs"]
    )
    summary["budget"] = guard.summary()
    summary["jobs"] = {
        label: {k: v for k, v in entry.items() if k not in ("bits", "counts")}
        for label, entry in records.items()
    }
    (root / "summary.json").write_text(json.dumps(summary, indent=2, allow_nan=False))
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=["protocol", "run"])
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--timeout", type=float, default=3 * 3600)
    args = parser.parse_args()
    args.root.mkdir(parents=True, exist_ok=True)
    if args.stage == "protocol":
        path = args.root / "protocol.json"
        if path.exists():
            raise ValueError("Protocol exists; preserve frozen settings")
        path.write_text(json.dumps(make_protocol(), indent=2))
        print(protocol_digest(make_protocol()))
        return
    summary = run(args.root, args.timeout)
    print(json.dumps({k: summary[k] for k in ("budget",)}, indent=2, default=str))


if __name__ == "__main__":
    main()
