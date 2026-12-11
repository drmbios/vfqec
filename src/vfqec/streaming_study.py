"""S1: streaming field tracking and learned spacetime decoding, as a frozen study.

Every controller is blinded: the Fourier calibrations see probe syndromes through
``ExecutionAgent.syndrome_oracle`` and the streaming tracker sees per-group check
counts from the live memory. Logical outcomes and true fields are attached only
after all controllers and decoders have finished.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path

import numpy as np

from vfqec.agents.orchestrator import ExecutionAgent
from vfqec.backends.local import LocalBackend
from vfqec.codes.stabilizer import make_code
from vfqec.config import Config
from vfqec.decoders.spacetime import SpacetimeDecoder
from vfqec.ledger.store import Ledger
from vfqec.noise.model import HiddenPlant
from vfqec.optimizers.fourier import FourierOptimizer
from vfqec.optimizers.streaming import StreamingTracker
from vfqec.physics.stream import LiveMemory, control_incidence, memory_sector

STAGES = {
    "development": ("development",),
    "heldout": ("heldout_drift", "heldout_noisy", "heldout_drift_noisy"),
    "extensions": ("static_control", "latency", "distance_5", "phase_memory", "surface"),
}

# Recovery-mode runs (physical spatial correction each round).
RECOVERY = ("standard", "calibrated", "periodic", "streaming", "oracle")
# Pauli-frame runs, each decoded with uniform and learned spacetime weights.
FRAME = ("calibrated", "streaming", "oracle")


def default_streaming() -> dict:
    """Tracker and decoder settings. Tuned on development cases only, then frozen."""
    return {
        "dither": 0.04,
        "process": 0.04,
        "prior": 0.05,
        "latency": 2,
        "decoder_window": 10,
        "decoder_significance": 3.0,
    }


def make_protocol(streaming: dict | None = None) -> dict:
    """Fixed cases, seeds and settings, generated before examining held-out outcomes."""
    streaming = streaming or default_streaming()
    cases = []

    def case(group, seed, tracker=None, **changes):
        distance = changes.get("distance", 3)
        rng = np.random.default_rng(seed + 900_000)
        fields = rng.uniform(-0.35, 0.35, distance).tolist()
        settings = dict(
            experiment="S1",
            window=1,
            rounds=60,
            shots=1000,
            evaluation_shots=4000,
            iterations=20,
            cadence=20,
            seed=seed,
            eps_x=fields,
            max_shots=10_000_000,
        )
        settings.update(changes)
        if settings.get("basis") == "X" and settings.get("code", "repetition") == "repetition":
            settings.update(eps_x=[0], eps_z=fields)
        config = Config.model_validate(settings)
        cases.append(
            {
                "id": f"{group}-{seed}" + (f"-L{tracker['latency']}" if tracker else ""),
                "group": group,
                "seed": seed,
                "config": config.model_dump(),
                "streaming": streaming | (tracker or {}),
            }
        )

    drift = dict(drift_amplitude=0.15, drift_slope=0.001, drift_period=60)
    for seed in (101, 102):
        case("development", seed, **drift)
    for seed in (103, 104):
        case("development", seed, p=0.005, q=0.01, **drift)
    for seed in range(2001, 2017):
        case("heldout_drift", seed, **drift)
    for seed in range(2101, 2117):
        case("heldout_noisy", seed, p=0.005, q=0.02)
    for seed in range(2201, 2213):
        case("heldout_drift_noisy", seed, p=0.005, q=0.01, **drift)
    for seed in range(3001, 3009):
        case("static_control", seed)
    for seed in range(3101, 3105):
        for latency in (0, 5, 10):
            case("latency", seed, tracker={"latency": latency}, **drift)
    for seed in range(3201, 3205):
        case("distance_5", seed, distance=5, evaluation_shots=2000, p=0.005, q=0.01, **drift)
    for seed in range(3301, 3305):
        case("phase_memory", seed, basis="X", **drift)
    for basis in ("Z", "X"):
        for seed in (3401, 3402):
            case(
                f"surface_{basis}",
                seed + (basis == "X") * 10,
                code="surface",
                basis=basis,
                eps_x=[0.12],
                eps_z=[-0.08],
                zz=0.08,
                p=0.002,
                q=0.01,
                shots=128,
                evaluation_shots=512,
                rounds=20,
                cadence=10,
                iterations=30,
                drift_amplitude=0.1,
                drift_period=20,
            )
    for c in cases:
        if c["group"].startswith("surface_"):
            c["group"] = "surface"
    return {
        "name": "S1 streaming field tracking and learned spacetime decoding",
        "date": "2026-12-04",
        "version": 1,
        "primary": [
            {
                "id": "P1",
                "group": "heldout_drift",
                "candidate": "streaming",
                "reference": "periodic",
                "question": "Does live tracking beat periodic probe recalibration under drift?",
            },
            {
                "id": "P2",
                "group": "heldout_noisy",
                "candidate": "calibrated_learned",
                "reference": "calibrated",
                "question": "Does learned spacetime decoding beat spatial decoding with q>0?",
            },
            {
                "id": "P3",
                "group": "heldout_drift_noisy",
                "candidate": "streaming_learned",
                "reference": "periodic",
                "question": "Does the combination beat periodic recalibration + spatial decoding?",
            },
        ],
        "secondary": [
            {
                "id": "S1",
                "group": "heldout_noisy",
                "candidate": "calibrated_learned",
                "reference": "calibrated_spacetime",
            },
            {
                "id": "S2",
                "group": "heldout_drift_noisy",
                "candidate": "streaming_learned",
                "reference": "streaming",
            },
            {
                "id": "S3",
                "group": "heldout_drift_noisy",
                "candidate": "streaming_learned",
                "reference": "calibrated_learned",
            },
            {
                "id": "S4",
                "group": "static_control",
                "candidate": "streaming",
                "reference": "calibrated",
                "noninferiority_margin_absolute": 0.001,
            },
        ],
        "endpoint": "observed logical failure fraction after the final round",
        "familywise_alpha": 0.05,
        "primary_interval": "Bonferroni two-sided 1 - 0.05/3 case bootstrap interval",
        "bootstrap_seed": 20261204,
        "bootstrap_replicates": 10000,
        "development_tuning": {
            "cases": ["development-101", "development-102", "development-103", "development-104"],
            "criterion": "total final failures of streaming and streaming_learned",
            "grid": {"dither": [0.02, 0.03, 0.04, 0.07], "process": [0.01, 0.02, 0.04, 0.06]},
            "initial_untuned": {"dither": 0.05, "process": 0.005},
            "selected": {"dither": 0.04, "process": 0.04},
            "note": "Development used true fields only as a tracking diagnostic.",
        },
        "fourier": {"passes": 4, "surface_passes": 1, "probe_radius": 0.7},
        "cases": cases,
        "notes": [
            "Shots are a lockstep ensemble of identical memories split into two control groups.",
            "Streaming feedback uses ensemble syndrome counts with a modeled latency in rounds.",
            "Periodic recalibration freezes memory time during probes, which favours it.",
            "Spacetime methods keep a Pauli frame; spatial methods correct physically each round.",
            "Learned decoder weights use detection events only, causally up to each endpoint.",
            "Local simulation only: no hardware, cloud, threshold or quantum-advantage claim.",
        ],
    }


def protocol_digest(protocol: dict) -> str:
    return hashlib.sha256(json.dumps(protocol, sort_keys=True).encode()).hexdigest()


def _evaluate(memory_args, schedule, tracker, recover, rounds, seed, decoders):
    """Run one live memory. The tracker receives only syndrome counts."""
    memory = LiveMemory(*memory_args, groups=2, recover=recover)
    rng = np.random.default_rng(seed)
    failures = np.zeros(rounds, dtype=np.int64)
    frame = {"observed": [], "final": [], "parity": []}
    centres = []
    for t in range(rounds):
        thetas = tracker.controls(t) if tracker else np.tile(schedule(t), (2, 1))
        # The tracker's own centre: the midpoint of the clipped dither pair is biased
        # within one dither step of the control bound.
        centres.append((tracker.centre(t) if tracker else thetas[0]).tolist())
        record = memory.step(thetas, t, rng)
        if tracker:
            tracker.observe(t, record.counts, record.trials)
        if recover:
            failures[t] = int(record.failures.sum())
        else:
            frame["observed"].append(record.observed)
            frame["final"].append(record.final_syndrome)
            frame["parity"].append(record.raw_parity)
    if recover:
        return {"spatial": (failures, [])}, centres
    arrays = {k: np.stack(v) for k, v in frame.items()}
    decoded = {}
    for name, decoder in decoders.items():
        total, summaries = np.zeros(rounds, dtype=np.int64), []
        for part in memory.slices:
            counts, summary = decoder.failures(
                arrays["observed"][:, part], arrays["final"][:, part], arrays["parity"][:, part]
            )
            total += counts
            summaries.extend(summary)
        decoded[name] = (total, summaries)
    return decoded, centres


# Declared after the local campaign and before any cloud run (see CLOUD-ADDENDUM.md).
# Cloud reproductions verify execution; they never enter the frozen contrasts.
CLOUD_CASES = ("heldout_drift-2001", "heldout_noisy-2101")


def run_case(case: dict, protocol: dict, cloud_client=None) -> dict:
    cloud = cloud_client is not None
    overrides = {"backend": "bluequbit", "max_remote_jobs": 1500} if cloud else {"backend": "local"}
    config = Config.model_validate(case["config"] | overrides)
    settings = case["streaming"]
    ledger = Ledger()
    run_id = ledger.create(config.model_dump())
    ledger.finish(run_id, "running")
    try:
        if cloud:
            from vfqec.backends.bluequbit import BlueQubitBackend

            backend = BlueQubitBackend(config, ledger, run_id, client=cloud_client)
        else:
            backend = LocalBackend()
        code, plant = make_code(config), HiddenPlant(config)
        executor = ExecutionAgent(config, code, plant, backend, ledger, run_id)
        surface = config.code == "surface"
        budget = (1 + 3 * config.iterations) * config.shots
        # Fourier calibration at round 0 (shared by calibrated/streaming) and every cadence.
        calibrations = []
        for index, start in enumerate(range(0, config.rounds, config.cadence)):
            optimizer = FourierOptimizer(
                config.dimensions,
                config.shots,
                budget,
                config.seed + 100 + 10_000 * index,
                passes=protocol["fourier"]["surface_passes" if surface else "passes"],
                probe_radius=protocol["fourier"]["probe_radius"],
            )
            initial = np.array(calibrations[-1]["theta"]) if calibrations else None
            fit = optimizer.fit(executor.syndrome_oracle(start), initial)
            calibrations.append(
                {"round": start, "theta": fit.theta.tolist(), "shots_used": fit.shots_used}
            )
        initial_theta = np.array(calibrations[0]["theta"])
        zeros = np.zeros(config.dimensions)
        schedules = {
            "standard": lambda _: zeros,
            "calibrated": lambda _: initial_theta,
            "periodic": lambda t: np.array(calibrations[t // config.cadence]["theta"]),
            "oracle": plant.oracle_theta,
        }
        _, matrix, logical = memory_sector(code)
        decoders = {
            "spacetime": SpacetimeDecoder(matrix, logical, "uniform"),
            "learned": SpacetimeDecoder(
                matrix,
                logical,
                "learned",
                settings["decoder_window"],
                settings["decoder_significance"],
            ),
        }
        incidence = control_incidence(code)
        memory_args = (code, plant, backend, config.evaluation_shots)
        methods, trackers, edges = {}, {}, {}
        runs = [(name, True) for name in RECOVERY] + [(name, False) for name in FRAME]
        for index, (name, recover) in enumerate(runs):
            seed = config.seed + 60_000 + index
            tracker = None
            if name == "streaming":
                tracker = StreamingTracker(
                    incidence,
                    np.clip(initial_theta, -0.7, 0.7),
                    config.seed + 70_000 + index,
                    dither=settings["dither"],
                    process=settings["process"],
                    prior=settings["prior"],
                    latency=settings["latency"],
                )
            executor.reserve(config.evaluation_shots * config.rounds)
            decoded, centres = _evaluate(
                memory_args, schedules.get(name), tracker, recover, config.rounds, seed, decoders
            )
            for decoder_name, (errors, summary) in decoded.items():
                label = name if recover else f"{name}_{decoder_name}"
                methods[label] = {
                    "errors": errors.tolist(),
                    "shots": config.evaluation_shots,
                    "logical_error": (errors / config.evaluation_shots).tolist(),
                    "exact_probability": None,
                    "engine": "sampled state-vector live memories",
                    "recovery": "spatial physical" if recover else "Pauli frame",
                    "decoder": "spatial per round" if recover else decoder_name,
                    "seed": seed,
                }
                if summary:
                    edges[label] = summary
            if tracker:
                trackers["streaming" if recover else "streaming_frame"] = {
                    "centres": centres,
                    "uncertainty": [h["uncertainty"] for h in tracker.history],
                    "dedicated_probe_shots": 0,
                }
        # Evaluation-only diagnostics, attached after every controller and decoder finished.
        result = {
            "case": case,
            "run_id": run_id,
            "commit": ledger.get(run_id)["commit"],
            "protocol_sha256": protocol_digest(protocol),
            "backend": backend.label,
            "executed_config": config.model_dump(),
            "calibrations": calibrations,
            "probe_shots": {
                "calibrated": calibrations[0]["shots_used"],
                "streaming": calibrations[0]["shots_used"],
                "periodic": sum(c["shots_used"] for c in calibrations),
            },
            "trackers": trackers,
            "learned_edges": edges,
            "methods": methods,
            "true_fields": [plant.oracle_theta(t).tolist() for t in range(config.rounds)],
            "shots_used": executor.used,
            "remote_jobs": ledger.run_jobs(run_id) if cloud else [],
        }
        ledger.finish(run_id, "complete", {"case": case["id"]})
        return result
    except Exception as exc:
        ledger.finish(
            run_id,
            "failed",
            {"error_type": type(exc).__name__, "message": "S1 case stopped; inspect log"},
        )
        raise


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=["protocol", *STAGES, "cloud", "report"])
    parser.add_argument("--root", type=Path, default=Path("results/S1-campaign"))
    parser.add_argument("--group", help="Run only this group within the stage")
    parser.add_argument("--case", help="Run only this case id (cloud stage)")
    args = parser.parse_args()
    root = args.root
    root.mkdir(parents=True, exist_ok=True)
    protocol_path = root / "protocol.json"
    if args.stage == "protocol":
        if protocol_path.exists():
            raise ValueError("Protocol exists; preserve frozen settings")
        protocol = make_protocol()
        protocol_path.write_text(json.dumps(protocol, indent=2, allow_nan=False))
        print(protocol_digest(protocol), flush=True)
        return
    protocol = json.loads(protocol_path.read_text())
    if args.stage == "report":
        from vfqec.streaming_analysis import write_report

        results = [json.loads(p.read_text()) for p in sorted((root / "local").glob("*.json"))]
        print(json.dumps(write_report(results, protocol, root)["primary"], indent=2), flush=True)
        return
    cloud_client = None
    if args.stage == "cloud":
        import logging

        import bluequbit
        from dotenv import load_dotenv

        from vfqec.backends.campaign_budget import CampaignBudgetClient

        load_dotenv()
        credential = os.getenv("BLUEQUBIT_API_TOKEN")
        if not credential:
            raise ValueError("Configure the BlueQubit credential in the environment")
        logging.getLogger("bluequbit-python-sdk").setLevel(logging.CRITICAL)
        raw = bluequbit.init(api_token=credential, execution_mode="cloud")
        raw._set_api_min_request_interval(0.3)
        cloud_client = CampaignBudgetClient(
            raw, path=root / "cloud-budget.sqlite3", cap_usd="10", max_jobs=2500
        )
    directory = root / ("cloud" if cloud_client else "local")
    directory.mkdir(exist_ok=True)
    for case in protocol["cases"]:
        if cloud_client is not None:
            if case["id"] not in CLOUD_CASES or (args.case and case["id"] != args.case):
                continue
        elif case["group"] not in STAGES[args.stage]:
            continue
        if args.group and case["group"] != args.group:
            continue
        path = directory / (case["id"] + ".json")
        if path.exists():
            previous = json.loads(path.read_text())
            if previous["protocol_sha256"] != protocol_digest(protocol) or previous["case"] != case:
                raise ValueError("Completed case differs from the frozen protocol; use a new root")
            continue
        print(json.dumps({"event": "started", "case": case["id"]}), flush=True)
        result = run_case(case, protocol, cloud_client)
        path.write_text(json.dumps(result, allow_nan=False))
        if cloud_client is not None:
            (root / "cloud-budget.json").write_text(json.dumps(cloud_client.summary(), indent=2))
        print(
            json.dumps(
                {
                    "event": "complete",
                    "case": case["id"],
                    "final": {k: v["errors"][-1] for k, v in result["methods"].items()},
                }
            ),
            flush=True,
        )


if __name__ == "__main__":
    main()
