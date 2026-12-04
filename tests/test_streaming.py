import json

import numpy as np
import pytest

from vfqec.backends.local import LocalBackend
from vfqec.codes.stabilizer import make_code, repetition, surface
from vfqec.config import Config
from vfqec.decoders.spacetime import SpacetimeDecoder, correlation_probability, layer_patterns
from vfqec.noise.model import HiddenPlant
from vfqec.optimizers.streaming import StreamingTracker
from vfqec.physics.stream import LiveMemory, control_incidence, memory_sector
from vfqec.physics.trajectories import TrajectoryEngine


def _parts(config):
    return make_code(config), HiddenPlant(config), LocalBackend()


@pytest.mark.parametrize(
    "changes",
    [
        {},
        {"q": 0.03, "p": 0.01, "drift_amplitude": 0.1},
        {
            "code": "surface",
            "basis": "X",
            "eps_x": [0.12],
            "eps_z": [-0.08],
            "zz": 0.05,
            "q": 0.02,
        },
    ],
)
def test_live_memory_reproduces_trajectory_engine(changes):
    config = Config(**changes)
    code, plant, backend = _parts(config)
    theta = np.full(config.dimensions, 0.03)
    reference = TrajectoryEngine(code, plant, backend, 200)
    live = LiveMemory(code, plant, backend, 200)
    first, second = np.random.default_rng(4), np.random.default_rng(4)
    for t in range(8):
        probability, fired, _ = reference.step(theta, t, first)
        record = live.step(theta, t, second)
        assert record.counts.sum() == fired
        assert record.failures.sum() == round(probability * 200)


def test_frame_memory_without_noise_is_silent():
    config = Config(eps_x=[0], p=0)
    code, plant, backend = _parts(config)
    live = LiveMemory(code, plant, backend, 50, groups=2, recover=False)
    rng = np.random.default_rng(0)
    for t in range(5):
        record = live.step(np.zeros((2, config.dimensions)), t, rng)
        assert record.counts.sum() == 0
        assert not record.observed.any() and not record.final_syndrome.any()
        assert not record.raw_parity.any()
    assert list(live.trials) == [25, 25]


def test_spacetime_decoding_removes_pure_measurement_noise():
    config = Config(eps_x=[0], p=0, q=0.05)
    code, plant, backend = _parts(config)
    rounds, shots = 12, 600
    spatial = LiveMemory(code, plant, backend, shots, recover=True)
    frame = LiveMemory(code, plant, backend, shots, recover=False)
    first, second = np.random.default_rng(1), np.random.default_rng(1)
    spatial_failures = sum(
        spatial.step(np.zeros(3), t, first).failures.sum() for t in range(rounds)
    )
    records = [frame.step(np.zeros(3), t, second) for t in range(rounds)]
    _, matrix, logical = memory_sector(code)
    counts, summary = SpacetimeDecoder(matrix, logical, "learned").failures(
        np.stack([r.observed for r in records]),
        np.stack([r.final_syndrome for r in records]),
        np.stack([r.raw_parity for r in records]),
    )
    assert spatial_failures > 0
    assert counts[-1] == 0
    assert summary[0]["median_time"] == pytest.approx(0.05, abs=0.02)


def test_correlation_estimator_recovers_independent_edges():
    rng = np.random.default_rng(7)
    shots, p_shared, p_a, p_b = 400_000, 0.03, 0.02, 0.05
    shared = rng.random(shots) < p_shared
    a = shared ^ (rng.random(shots) < p_a)
    b = shared ^ (rng.random(shots) < p_b)
    estimate = correlation_probability(a.mean(), b.mean(), (a & b).mean())
    assert estimate == pytest.approx(p_shared, abs=0.003)
    assert np.isnan(correlation_probability(0.6, 0.6, 0.0))


def test_layer_patterns_mark_structural_edges_and_logicals():
    rep = repetition(3)
    table = layer_patterns(rep.check_matrix("Z"), rep.logical_z)
    assert table[(0, 1)].structural and table[(0, 1)].logical == 0
    assert table[(0,)].structural and table[(0,)].logical == 1
    patch = surface("X")
    table = layer_patterns(patch.check_matrix("X"), patch.logical_x)
    assert not table[(0, 1)].structural  # reachable only through a weight-2 error
    assert all(len(k) in (1, 2) for k in table)


def test_control_incidence_matches_detecting_checks():
    assert control_incidence(repetition(3)).tolist() == [[1, 1, 0], [0, 1, 1]]
    assert control_incidence(repetition(3, "X")).tolist() == [[1, 1, 0], [0, 1, 1]]
    matrix = control_incidence(surface())
    assert matrix.shape == (8, 18)
    assert matrix[4:, 9:].sum() == 0 and matrix[:4, :9].sum() == 0  # Z checks see X controls


def _synthetic_counts(incidence, controls, field, shots, rng):
    flips = np.sin((controls - field) / 2) ** 2
    rate = incidence @ flips.T  # (checks, groups) in the small-angle regime
    return rng.binomial(shots, np.clip(rate.T, 0, 1))


def test_streaming_tracker_follows_drift_from_counts_only():
    incidence = control_incidence(repetition(3))
    rng = np.random.default_rng(3)
    tracker = StreamingTracker(incidence, np.zeros(3), seed=5, dither=0.04, process=0.02)
    field = np.array([0.1, -0.15, 0.2])
    errors = []
    for t in range(120):
        truth = field + 0.002 * t
        controls = tracker.controls(t)
        counts = _synthetic_counts(incidence, controls, truth, 2000, rng)
        tracker.observe(t, counts, np.array([2000, 2000]))
        errors.append(np.abs(tracker.centre(t + 1) - truth).max())
    assert max(errors[-30:]) < 0.06
    assert errors[-1] < errors[0]


def test_streaming_tracker_validates_inputs_and_order():
    tracker = StreamingTracker(np.eye(2), np.zeros(2), seed=0, latency=1)
    with pytest.raises(ValueError):
        tracker.controls(1)
    tracker.controls(0)
    with pytest.raises(ValueError):
        tracker.observe(0, np.array([[5, 0], [0, 0]]), np.array([4, 4]))
    tracker.observe(0, np.array([[1, 0], [0, 0]]), np.array([4, 4]))
    assert np.array_equal(tracker.centre(1), np.zeros(2))  # latency delays the update
    with pytest.raises(ValueError):
        StreamingTracker(np.eye(2), np.array([0.9, 0]), seed=0)


def test_protocol_separates_development_and_heldout():
    from vfqec.streaming_study import STAGES, make_protocol, protocol_digest

    protocol = make_protocol()
    assert protocol_digest(protocol) == protocol_digest(json.loads(json.dumps(protocol)))
    seeds = {}
    for case in protocol["cases"]:
        seeds.setdefault(case["group"] == "development", set()).add(case["seed"])
    assert not seeds[True] & seeds[False]
    groups = {c["group"] for c in protocol["cases"]}
    assert groups == {g for stage in STAGES.values() for g in stage}
    for contrast in protocol["primary"] + protocol["secondary"]:
        assert contrast["group"] in groups
    assert len({c["id"] for c in protocol["cases"]}) == len(protocol["cases"])


def test_run_case_smoke(tmp_path, monkeypatch):
    from vfqec.streaming_study import make_protocol, run_case

    monkeypatch.setenv("RESULTS_DIR", str(tmp_path))
    protocol = make_protocol()
    case = next(c for c in protocol["cases"] if c["group"] == "development")
    case = json.loads(json.dumps(case))
    case["config"].update(rounds=4, cadence=2, evaluation_shots=64, shots=40, iterations=2)
    result = run_case(case, protocol)
    expected = {
        "standard",
        "calibrated",
        "periodic",
        "streaming",
        "oracle",
        *(
            f"{a}_{b}"
            for a in ("calibrated", "streaming", "oracle")
            for b in ("spacetime", "learned")
        ),
    }
    assert set(result["methods"]) == expected
    assert result["probe_shots"]["streaming"] == result["probe_shots"]["calibrated"]
    assert result["probe_shots"]["periodic"] > result["probe_shots"]["calibrated"]
    assert result["trackers"]["streaming"]["dedicated_probe_shots"] == 0
    assert all(len(m["errors"]) == 4 for m in result["methods"].values())


def test_analysis_runs_on_published_campaign_and_rejects_gaps():
    import gzip
    from pathlib import Path

    from vfqec.streaming_analysis import analyze

    root = Path(__file__).resolve().parents[1] / "benchmarks" / "S1-streaming"
    protocol = json.loads((root / "protocol.json").read_text())
    with gzip.open(root / "results.json.gz") as handle:
        results = json.load(handle)
    summary = analyze(results, protocol)
    published = json.loads((root / "summary.json").read_text())
    assert summary["primary"] == published["primary"]
    assert [c["id"] for c in summary["primary"]] == ["P1", "P2", "P3"]
    with pytest.raises(ValueError, match="Incomplete"):
        analyze(results[1:], protocol)
    tampered = json.loads(json.dumps(results[0]))
    tampered["case"]["seed"] += 1
    with pytest.raises(ValueError):
        analyze([tampered, *results[1:]], protocol)
