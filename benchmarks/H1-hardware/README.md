# H1: syndrome-only calibration and learned decoding on real quantum hardware

Run on December 4, 2026 on the BlueQubit `quantum` device. The [frozen protocol](PROTOCOL.md)
was committed at `23f4161`, before the first submission. The study stopped early
when the account balance ran out. **This is a partial, partly compromised
hardware run, reported in full.**

## Spend and stop

| | |
|---|---|
| Jobs completed | 13 of 21 planned: all 9 calibration jobs, plus replicate 1 of the 4 evaluation settings |
| Charged | **USD 9.36**: 13 × 0.72; every actual charge equalled its quote |
| Stop | The 14th submission (`eval-no_field-r1`) returned an ambiguous response, so the guard froze without resubmitting. Checking with the provider showed the job had been refused with `NOT_ENOUGH_FUNDS` and was never charged. |
| Queue time | under 1 minute per job |

Job IDs, quotes and charges are in [summary.json](summary.json) (`budget`).
The raw provider counts of every job are in [raw-counts.json.gz](raw-counts.json.gz).

## A parsing bug, found and corrected

The analysis code assumed Qiskit's bit order. BlueQubit's quantum device returns
bitstrings with **qubit 0 leftmost**. The data proved this: a large rotation on
qubit 0 produces the outcome `10010`, meaning qubit 0 flipped and its check
ancilla fired. The first analysis therefore read data bits as syndrome bits.

Consequences:

- **The executed `calibrated` evaluation used a wrong compensation**,
  (0.372, −0.305, −0.700) rad, fitted from misread bits. It is kept and labelled as
  such: [summary-as-executed-misparsed.json](summary-as-executed-misparsed.json).
- All tables below were rebuilt from the provider's raw counts after the parser
  was fixed (`hardware_study.reanalyze`, regression-tested). The corrected
  compensation **was never run on hardware**: the balance was exhausted.

The fake-hardware tests had used Qiskit's convention for both the simulator and
the parser, so they could not catch this. They now mimic the provider's order.

## Results (corrected parsing)

**Syndrome-only calibration works on hardware data.** From syndrome bits alone,
with data bits never used, the fit recovered the injected field. All three signs
are correct, despite a noise floor of about 20% fired checks:

| | qubit 0 | qubit 1 | qubit 2 |
|---|---:|---:|---:|
| Injected field (evaluation only) | 0.450 | −0.350 | 0.400 |
| Learned from syndromes | 0.369 | −0.332 | 0.243 |

**3-round memory, 1,000 shots per setting (one replicate), logical failure rate:**

| Setting | Final readout (majority) | Uniform spacetime | Learned spacetime |
|---|---:|---:|---:|
| `no_field` | 15.6% | 30.8% | **8.3%** |
| `standard` (field, no compensation) | 24.7% | 35.4% | 25.2% |
| `oracle` (exact compensation) | 28.0% | 38.8% | **18.8%** |
| `calibrated`, misparsed θ | 39.7% | 38.6% | 51.6% |

Paired decoder comparisons on the same shots (exact McNemar test):

- **Learned spacetime vs majority:** better for `no_field` (30 vs 103 discordant
  shots, p = 1.5e-10) and `oracle` (57 vs 149, p = 1.1e-10). No difference for
  `standard` (p = 0.79). **Worse** for the misparsed `calibrated` run (211 vs 92).
- **Uniform-weight spacetime matching is worst in every setting.** On this
  hardware, treating all faults as equally likely is a poor model.

## Honest reading

- **Primary 1 (`calibrated` vs `standard`) could not be evaluated as intended.** The
  executed compensation came from the parsing bug and was worse than none
  (+26 pp with learned decoding). This is evidence of the bug, not of the method.
- **Primary 2 (learned vs majority decoding) is mixed:** a large gain in two
  settings, none in one, and a loss in one.
- **The device is very noisy for this circuit.** About 47% of syndrome bits fire in
  the 3-round memory (9 qubits, 12 CNOTs, connectivity unknown). The learned edge
  probabilities sit near the estimator's breakdown point (about 0.46), so the
  learned weights are fragile. This regime is far from where QEC helps.
- **Exact compensation was worse than no field** (28.0% vs 15.6% with majority
  decoding). A barrier separates the field from its compensation. The
  provider's compiled circuit is not visible, but the result suggests they ran
  as separate rotations, and every extra physical rotation adds error. On hardware, compensation must
  replace gates, not add them.
- **No unencoded comparator was run,** so this run does not show that the code
  protects information better than a bare qubit.
- **Streaming tracking was not attempted:** cloud queue latency exceeds a memory's lifetime.

## What would make a decisive hardware run

1. Run the corrected compensation (0.369, −0.332, 0.243) against `standard`, with replicates.
2. Merge the compensation into the field rotation, instead of adding gates.
3. Use 1–2 rounds and add an unencoded qubit as a baseline.
4. Use a device whose layout fits the 3 + 2R qubits without routing.

At the observed price, a run like that costs about USD 10–15.

## Code fixes after the run (December 11, 2026)

A later review found three defects in the runner and budget guard. None changes a
published number:

- The runner saved parsed bits, not the provider's raw counts, so a parsing bug
  could not be corrected from stored data. The raw counts published here were
  re-fetched from the provider at no cost. The runner now stores raw counts and
  derives bits from them.
- The compensation used by the `calibrated` evaluation was not stored; a resumed
  run would report a refit instead. It is now saved when first submitted and
  reused on resume.
- The guard recorded USD 0 for a job that ended without a reported charge, such
  as a failed or timed-out one. It now freezes on any unknown charge and keeps a
  pending job's quote reserved. In this run every completed job reported its
  charge, and the refused job was reconciled with the provider.

## Reproduce the analysis

The published raw counts reproduce every table above. The test suite checks
this (`tests/test_hardware.py`):

```python
import gzip, json
from vfqec.hardware_study import analyze_records, make_protocol

records = json.load(gzip.open("benchmarks/H1-hardware/raw-counts.json.gz"))
summary = analyze_records(make_protocol(), records, [0.372, -0.305, -0.7])
```

New hardware jobs need `BLUEQUBIT_API_TOKEN` and are capped by `QuantumBudgetClient`.
