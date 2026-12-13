# S1: real-time field tracking and learned spacetime decoding

Study date: December 4, 2026. The [frozen protocol](PROTOCOL.md) was committed
at `20170a6` before any held-out case ran, and every case ran from that commit.
All 80 planned cases are retained: 4 development, 44 held-out, 32 exploratory.

## What was added

1. **Streaming tracking.** The memory never pauses for calibration. The shot
   ensemble is split into two groups that run at `centre ± 0.04 rad` along a random
   sign vector. An extended Kalman filter turns the per-check difference in the
   groups' live syndrome rates into a field estimate. That estimate becomes the new
   control centre after a 2-round feedback latency. After the shared round-0
   calibration, the tracker uses **zero dedicated probe shots**. Code:
   [`optimizers/streaming.py`](../../src/vfqec/optimizers/streaming.py).
2. **Learned spacetime decoding.** In this mode the memory keeps a Pauli frame
   instead of correcting physically, and the complete syndrome history is decoded
   by minimum-weight matching across rounds. Edge weights are learned from
   detection events alone, with the two-point p_ij estimator. Estimates are causal
   and use a 10-round window. Significant same-round correlations become extra
   edges, so correlated errors can be represented. Code:
   [`decoders/spacetime.py`](../../src/vfqec/decoders/spacetime.py).

Both are syndrome-only. The tracker sees per-group check counts. The decoder sees
detection events. Neither sees logical readouts, true fields or configured noise
rates. As an internal check, the learned measurement-error edges recover the
simulated q = 0.02: the median estimate is 0.0200.

## Primary results (all three pre-specified primary contrasts supported)

Final observed logical error after the last round, mean over held-out cases.
Intervals are case-bootstrap intervals for the paired difference.

| ID | Held-out group | Candidate | Reference | Change | Bonferroni interval (pp) | Wins |
|---|---|---|---|---:|---|---:|
| P1 | drift, q=0 (16) | `streaming` 0.15% | `periodic` 0.65% | **−77%** | [−0.61, −0.38] | 16/16 |
| P2 | static, q=0.02 (16) | `calibrated_learned` 1.60% | `calibrated` 8.59% | **−81%** | [−7.16, −6.82] | 16/16 |
| P3 | drift, q=0.01 (12) | `streaming_learned` 2.61% | `periodic` 5.75% | **−55%** | [−3.46, −2.79] | 12/12 |

| ID | Secondary | Change | 95% interval (pp) | Result |
|---|---|---:|---|---|
| S1 | learned vs uniform spacetime weights, q=0.02 | −57% | [−2.24, −1.99] | learning the weights matters |
| S2 | adding learned decoding to streaming, drift+q | −46% | [−2.43, −1.89] | the two parts combine |
| S3 | streaming vs static calibration, both learned decoding | −19% | [−0.89, −0.39] | 11 wins, 1 loss |
| S4 | streaming vs calibrated, **static** fields, q=0 | **+21%** | [−0.02, +0.05] | noninferior at 0.1 pp, but worse on average |

![Contrasts and method comparison](comparison.png)

Evaluation-only RMS control error under drift was 0.054 rad for streaming, versus
0.101 rad for one calibration and 0.115 rad for periodic recalibration. Per
repetition case, periodic recalibration spent 180,000 dedicated probe shots.
Streaming spent the same 60,000 as one calibration.

## Negative and limiting results

- **Without drift, streaming costs accuracy.** The dither adds a small residual
  rotation that a static field does not need. Static, q=0: +21% (S4). Static,
  q=0.02: 6,119 versus 5,496 failures with spatial decoding, and 1,404 versus
  1,027 with learned decoding. A deployment should turn tracking on only when
  drift is present, or adapt the dither. This study did not test either.
- **Latency matters.** Exploratory, 4 seeds per setting, total final failures:
  latency 0 → 23, 5 → 53, 10 → 127, versus 68 for one calibration. With a
  10-round feedback delay, streaming is worse than not tracking at all.
- **Spacetime decoding helps only when syndrome measurement is noisy.** With q=0
  and drift, the Pauli-frame learned decoder had 294 failures versus 259 for
  spatial correction, and uniform weights had 571.
- **P2's reference is weak by design.** With q=0.02, spatial correction applies
  wrong physical corrections every round. It is the repository's existing
  baseline, not a fault-tolerant one. S1 (−57% against uniform spacetime
  matching) is the fairer measure of what learning adds.
- **Periodic recalibration is a weak drift comparator here.** As in F1/E4, it did
  worse than calibrating once (414 versus 259 failures). Streaming also beats the
  single calibration (96 versus 259, descriptive).
- **Surface code (exploratory, 4 cases): little benefit.** With 18 controls,
  256 shots per group and 20 rounds, tracking barely moved the control error
  (0.180 versus 0.183 rad, corrected; see below). Learned edges detected the ZZ correlations in 4 of 8
  decodes but changed X-memory failures only from 231 to 224. ZZ crosstalk stays
  outside single-qubit control. Even the oracle has 262 failures.
- **Distance 5 (exploratory):** spatial correction with q=0.01 fails badly
  (640/8,000 for calibrated), while spacetime decoding gives 15–19. Streaming
  improves on periodic only slightly (600 versus 642).

## What this does and does not show

These are local phenomenological simulations: ideal gates apart from the modeled
coherent fields, data noise and measurement flips. The shots are a lockstep
ensemble of identical memories, so feedback pools syndromes across parallel
copies. Real hardware runs shots one after another, so this tests the estimator
and controller, not hardware timing, wall-clock drift or decoder speed. Periodic
recalibration freezes memory time while probing, which favours it. All held-out
fields and seeds are new, but the drift model is the same family used during
development. No hardware, threshold or quantum-advantage claim is made.

Prior art: in-situ calibration from detection-event rates during repeated error
detection (Kelly et al., Phys. Rev. A 94, 032321, 2016); the p_ij detection-event
estimator (Google Quantum AI, Nature 595, 383, 2021); adaptive, time-dependent
decoder weights (Spitz et al., Adv. Quantum Technol. 1, 1800012, 2018). This study
contributes a bounded syndrome-only implementation and its pre-registered
evaluation in this simulator, not new principles.

## Correction (December 11, 2026)

The stored streaming control trajectory (`trackers.*.centres`) was the midpoint of
the two dithered controls after clipping to ±0.7 rad, not the tracker's centre.
The two differ only when the centre is within one dither step (0.04 rad) of the
bound: 107 of 31,200 stored values, each off by at most 0.02 rad. The tracker
itself and every failure count are unaffected. The tracker's centre can be
recovered exactly from the stored midpoint, and recomputing the evaluation-only
RMS control error changes only the surface panel: streaming 0.1787 → 0.1801 rad
and `streaming_frame` 0.1833 → 0.1850 rad. The published `summary.json` and raw
results keep the original values; the code now records the tracker's centre.

## Cloud execution cross-check: bit-identical

As declared in the [cloud addendum](CLOUD-ADDENDUM.md) before any cloud job, two
held-out cases were re-executed with BlueQubit's CPU simulator computing every
coherent gate layer. Noise, syndromes, decoding and control stayed local.

| Case | Cloud jobs | Methods with identical counts in every round | Calibration / tracker difference |
|---|---:|---:|---:|
| `heldout_drift-2001` (P1) | 566 | 11 of 11 | 0.0 rad / 0.0 rad |
| `heldout_noisy-2101` (P2) | 338 | 11 of 11 | 0.0 rad / 0.0 rad |

Every logical-failure count matched the local run in all 60 rounds: the Fourier
calibrations, the streaming tracker's control trajectory and the learned decoder
weights. This verifies execution, not physics: the cloud computes the same ideal
gates. All 1,019 admitted jobs were quoted and charged USD 0. That includes 115
jobs from a first attempt that was stopped and restarted for running too slowly.
One of those was never settled; its quote was USD 0. Details and job IDs:
[cloud-verification.json](cloud-verification.json).

## Evidence and reproduction

- [Frozen protocol](PROTOCOL.md) and [machine-readable protocol](protocol.json)
- [Summary with every contrast and paired difference](summary.json)
- [All 80 raw cases](results.json.gz), a gzip-compressed JSON array
- [Cloud execution cross-check](cloud-verification.json)
- [SHA-256 manifest](manifest.json)

```bash
python -m vfqec.streaming_study protocol      # refuses to overwrite a frozen protocol
python -m vfqec.streaming_study development
python -m vfqec.streaming_study heldout
python -m vfqec.streaming_study extensions
python -m vfqec.streaming_study report
```

A completed case resumes only if its protocol digest and case definition match.
The full campaign takes about 10 minutes on 4 CPU cores. It uses 156,179,840
conceptual shots, local only, at no cost.
