import json
from types import SimpleNamespace

import numpy as np
import pytest
from qiskit_aer import AerSimulator
from qiskit_aer.noise import NoiseModel, ReadoutError, depolarizing_error

from vfqec.backends.campaign_budget import CampaignBudgetError
from vfqec.backends.qpu_budget import QuantumBudgetClient
from vfqec.hardware_study import (
    bit_table,
    decode_memory,
    fit_controls,
    make_protocol,
    memory_circuit,
    run,
)


class FakeQPU:
    """Noisy Aer stand-in for the provider: quotes 0.72 USD, charges until funds run out."""

    __module__ = "tests.fake"

    def __init__(self, funds_jobs: int = 100, seed: int = 3):
        noise = NoiseModel()
        noise.add_all_qubit_quantum_error(depolarizing_error(0.01, 2), ["cx"])
        noise.add_all_qubit_readout_error(ReadoutError([[0.98, 0.02], [0.02, 0.98]]))
        self.simulator = AerSimulator(noise_model=noise, seed_simulator=seed)
        self.funds_jobs, self.jobs, self.submitted = funds_jobs, {}, 0

    def estimate(self, circuit, device="quantum"):
        return SimpleNamespace(estimated_cost=0.72, error_message=None)

    def run(self, circuit, device, shots, asynchronous, job_name):
        assert device == "quantum" and asynchronous
        self.submitted += 1
        job_id = f"job-{self.submitted}"
        if self.submitted > self.funds_jobs:
            self.jobs[job_id] = SimpleNamespace(run_status="NOT_ENOUGH_FUNDS", counts=None)
        else:
            counts = self.simulator.run(circuit, shots=shots).result().get_counts()
            # The provider returns qubit 0 leftmost, the reverse of Qiskit's keys.
            counts = {k.replace(" ", "")[::-1]: v for k, v in counts.items()}
            self.jobs[job_id] = SimpleNamespace(run_status="COMPLETED", counts=counts)
        return SimpleNamespace(job_id=job_id, run_status="QUEUED")

    def wait(self, job_id, timeout=None):
        job = self.jobs[job_id]
        completed = job.run_status == "COMPLETED"
        return SimpleNamespace(
            job_id=job_id,
            run_status=job.run_status,
            cost=0.72 if completed else None,
            device="quantum",
            num_qubits=None,
            queue_time_ms=1,
            error_message=None if completed else "funds",
            get_counts=lambda: job.counts,
        )


def _root(tmp_path):
    (tmp_path / "protocol.json").write_text(json.dumps(make_protocol()))
    return tmp_path


def test_bit_table_reads_provider_keys_with_qubit_zero_leftmost():
    table = bit_table({"10 0": 2, "001": 1}, 3, 3)
    assert table.tolist() == [[1, 0, 0], [1, 0, 0], [0, 0, 1]]
    assert bit_table({"001": 0.5, "000": 0.5}, 3, 4).shape == (4, 3)
    with pytest.raises(ValueError):
        bit_table({"0001": 1}, 3, 1)


def test_fit_recovers_minimum_of_a_sinusoidal_cost():
    protocol = make_protocol()
    anchors = protocol["calibration"]["anchors"]
    truth = [0.3, -0.2, 0.5]
    costs = {
        f"cal-q{q}-a{k}": 0.1 + 0.4 * np.sin((a - truth[q]) / 2) ** 2
        for q in range(3)
        for k, a in enumerate(anchors)
    }
    theta, _ = fit_controls(costs, protocol)
    assert theta == pytest.approx(truth, abs=1e-9)


def test_decoders_correct_single_readout_flip():
    circuit = memory_circuit([0, 0, 0], [0, 0, 0], 3)
    bits = np.zeros((4, circuit.num_qubits), dtype=np.uint8)
    bits[0, 0] = 1  # readout flip on data qubit 0 only: final syndrome fires check 0
    decoded = decode_memory(bits, 3)
    for name in ("final_readout", "spacetime_uniform", "spacetime_learned"):
        assert decoded[name].sum() == 0


def test_full_campaign_with_fake_hardware(tmp_path):
    summary = run(_root(tmp_path), timeout=10, client=FakeQPU())
    assert summary["budget"]["provider_calls_admitted"] == 21
    assert summary["budget"]["actual_usd"] == "15.12"
    assert np.allclose(summary["calibration"]["theta"], make_protocol()["field_rad"], atol=0.12)
    settings = summary["settings"]
    assert set(settings) == {"no_field", "standard", "calibrated", "oracle"}
    learned = {k: v["decoders"]["spacetime_learned"]["rate"] for k, v in settings.items()}
    assert learned["calibrated"] < learned["standard"]
    # Resuming a completed campaign submits nothing new.
    client = FakeQPU()
    again = run(tmp_path, timeout=10, client=client)
    assert client.submitted == 0 and again["budget"]["provider_calls_admitted"] == 21


def test_campaign_stops_when_funds_run_out(tmp_path):
    summary = run(_root(tmp_path), timeout=10, client=FakeQPU(funds_jobs=5))
    assert summary["budget"]["halted_reason"] == "insufficient_funds"
    assert summary["settings"] == {}
    assert summary["budget"]["actual_usd"] == "3.60"


def test_guard_refuses_over_cap_and_duplicate_labels(tmp_path):
    guard = QuantumBudgetClient(FakeQPU(), tmp_path / "b.sqlite3", cap_usd="1", max_jobs=5)
    circuit = memory_circuit([0, 0, 0], [0, 0, 0], 1)
    guard.submit("a", circuit, 10)
    with pytest.raises(CampaignBudgetError):
        guard.submit("a", circuit, 10)
    with pytest.raises(CampaignBudgetError, match="authorization"):
        guard.submit("b", circuit, 10)
    with pytest.raises(CampaignBudgetError):
        QuantumBudgetClient(FakeQPU(), tmp_path / "c.sqlite3", cap_usd="30", max_jobs=5)


def test_published_hardware_counts_reproduce_summary():
    import gzip
    from pathlib import Path

    from vfqec.hardware_study import analyze_records

    root = Path(__file__).resolve().parents[1] / "benchmarks" / "H1-hardware"
    published = json.loads((root / "summary.json").read_text())
    with gzip.open(root / "raw-counts.json.gz") as handle:
        records = json.load(handle)
    summary = analyze_records(make_protocol(), records, [0.372, -0.305, -0.7])
    assert summary["calibration"]["theta_refit_correct_parsing"] == pytest.approx(
        published["calibration"]["theta_refit_correct_parsing"]
    )
    for setting, values in published["settings"].items():
        for name, decoder in values["decoders"].items():
            assert summary["settings"][setting]["decoders"][name]["failures"] == decoder["failures"]
    assert published["budget"]["actual_usd"] == "9.36"


def test_reconcile_only_closes_refused_uncertain_jobs(tmp_path):
    from vfqec.backends.qpu_budget import reconcile_uncertain

    class Ambiguous(FakeQPU):
        def run(self, *args, **kwargs):
            raise TimeoutError("lost response")

    guard = QuantumBudgetClient(Ambiguous(), tmp_path / "b.sqlite3", cap_usd="5", max_jobs=5)
    with pytest.raises(CampaignBudgetError, match="uncertain"):
        guard.submit("x", memory_circuit([0, 0, 0], [0, 0, 0], 1), 10)
    assert guard.halted() == "ambiguous_submission"
    with pytest.raises(CampaignBudgetError):
        reconcile_uncertain(guard, "x", "id-1", "COMPLETED")
    reconcile_uncertain(guard, "x", "id-1", "NOT_ENOUGH_FUNDS")
    assert guard.halted().startswith("insufficient_funds")
    assert guard.summary()["actual_usd"] == "0"


def test_run_stores_raw_counts_so_reanalysis_works(tmp_path):
    from vfqec.hardware_study import reanalyze

    summary = run(_root(tmp_path), timeout=10, client=FakeQPU())
    records = json.loads((tmp_path / "records.json").read_text())
    assert all("counts" in entry and "bits" not in entry for entry in records.values())
    executed = json.loads((tmp_path / "executed-theta.json").read_text())
    assert summary["calibration"]["theta"] == executed
    again = reanalyze(tmp_path, executed)
    for setting, values in summary["settings"].items():
        for name, decoder in values["decoders"].items():
            assert again["settings"][setting]["decoders"][name]["failures"] == decoder["failures"]


def test_resume_keeps_the_executed_theta(tmp_path):
    run(_root(tmp_path), timeout=10, client=FakeQPU(funds_jobs=12))
    executed = json.loads((tmp_path / "executed-theta.json").read_text())
    (tmp_path / "executed-theta.json").write_text(json.dumps([0.1, 0.2, 0.3]))
    records = json.loads((tmp_path / "records.json").read_text())
    assert "eval-calibrated-r0" in records
    assert executed != [0.1, 0.2, 0.3]
    summary = run(tmp_path, timeout=10, client=FakeQPU())
    # The guard froze on insufficient funds, so nothing is resubmitted, and the
    # summary reports the stored executed theta rather than the refit.
    assert summary["calibration"]["theta"] == [0.1, 0.2, 0.3]
    assert summary["calibration"]["theta_refit"] == pytest.approx(executed)


def test_settle_freezes_on_unknown_charge_of_a_failed_job(tmp_path):
    class Failing(FakeQPU):
        def wait(self, job_id, timeout=None):
            result = super().wait(job_id, timeout)
            result.run_status, result.cost = "TERMINATED", None
            return result

    guard = QuantumBudgetClient(Failing(), tmp_path / "b.sqlite3", cap_usd="5", max_jobs=5)
    job = guard.submit("x", memory_circuit([0, 0, 0], [0, 0, 0], 1), 10)
    with pytest.raises(CampaignBudgetError, match="Unknown actual charge"):
        guard.settle(job)
    assert guard.halted() == "unknown_actual_cost"
    assert guard.summary()["unsettled_jobs"] == 1


def test_settle_keeps_a_pending_job_reserved(tmp_path):
    class Slow(FakeQPU):
        def wait(self, job_id, timeout=None):
            result = super().wait(job_id, timeout)
            result.run_status, result.cost = "RUNNING", None
            return result

    guard = QuantumBudgetClient(Slow(), tmp_path / "b.sqlite3", cap_usd="1", max_jobs=5)
    circuit = memory_circuit([0, 0, 0], [0, 0, 0], 1)
    guard.settle(guard.submit("a", circuit, 10))
    assert guard.halted() is None and guard.summary()["unsettled_jobs"] == 1
    # The pending job's 0.72 quote still counts, so a second job exceeds the USD 1 cap.
    with pytest.raises(CampaignBudgetError, match="authorization"):
        guard.submit("b", circuit, 10)


def test_run_stops_cleanly_when_a_charge_is_unknown(tmp_path):
    class NoCost(FakeQPU):
        def wait(self, job_id, timeout=None):
            result = super().wait(job_id, timeout)
            if job_id == "job-3":
                result.cost = None
            return result

    summary = run(_root(tmp_path), timeout=10, client=NoCost())
    assert summary["budget"]["halted_reason"] == "unknown_actual_cost"
    assert summary["settings"] == {}
    assert (tmp_path / "summary.json").exists()
