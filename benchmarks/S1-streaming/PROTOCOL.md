# S1 frozen protocol: streaming field tracking and learned spacetime decoding

Frozen on December 4, 2026, before any held-out case was executed. The
machine-readable version is [protocol.json](protocol.json) (SHA-256 of its
canonical JSON: `ce133eb04011aedbe22af7940020ec358b4298f1bb635eb4fede2949b9cdd10a`).
Every listed case is retained in the results, whatever its outcome.

## Questions

1. **Streaming tracking.** Can a controller that learns from the live memory's own
   syndromes, with no dedicated probe shots, track a drifting field better than
   periodic Fourier recalibration with dedicated probes?
2. **Learned spacetime decoding.** With noisy syndrome measurement, does decoding the
   full syndrome history with weights learned from detection events beat
   round-by-round spatial correction?
3. **Combination.** Do both together beat periodic recalibration with spatial decoding?

## Methods (all evaluated in every case)

| Name | Control | Recovery / decoder |
|---|---|---|
| `standard` | none | spatial, physical correction each round |
| `calibrated` | one Fourier calibration at round 0 | spatial |
| `periodic` | Fourier recalibration every `cadence` rounds (dedicated probes, memory time frozen) | spatial |
| `streaming` | warm start from the round-0 calibration, then live EKF tracking | spatial |
| `oracle` | true single-qubit field each round | spatial |
| `*_spacetime` | calibrated / streaming / oracle | Pauli frame, uniform-weight spacetime matching |
| `*_learned` | calibrated / streaming / oracle | Pauli frame, spacetime matching with learned p_ij weights |

Each `*_spacetime`/`*_learned` pair decodes the same simulated Pauli-frame run.

## Pre-specified analysis

Endpoint: observed logical failure fraction after the final round. A contrast is
the case-wise difference candidate − reference (negative favours the candidate),
summarised by its mean with a case-bootstrap percentile interval (seed
20261204, 10,000 replicates).

| ID | Group | Candidate − reference | Role |
|---|---|---|---|
| P1 | `heldout_drift` (16) | `streaming` − `periodic` | primary |
| P2 | `heldout_noisy` (16) | `calibrated_learned` − `calibrated` | primary |
| P3 | `heldout_drift_noisy` (12) | `streaming_learned` − `periodic` | primary |
| S1 | `heldout_noisy` | `calibrated_learned` − `calibrated_spacetime` | secondary |
| S2 | `heldout_drift_noisy` | `streaming_learned` − `streaming` | secondary |
| S3 | `heldout_drift_noisy` | `streaming_learned` − `calibrated_learned` | secondary |
| S4 | `static_control` (8) | `streaming` − `calibrated`, noninferiority margin 0.001 | secondary |

A primary superiority claim requires the Bonferroni interval (two-sided
1 − 0.05/3) to lie below zero. 95% intervals are also reported. Extension groups
(`latency`, `distance_5`, `phase_memory`, `surface`) are exploratory and
descriptive only.

## Development and tuning (disclosed)

The four development cases (seeds 101–104) were the only cases run before
freezing. They were used to tune the tracker's dither amplitude and process
noise over the grid recorded in `protocol.json`. The selected values were
dither = 0.04 rad and process noise = 0.04 rad/round. The criterion was the
total final failures of `streaming` and `streaming_learned`. Development cases
are excluded from every contrast. The learned-decoder window (10 rounds) and
significance level (3σ) were fixed before any run and were not tuned.

## Model and limits

- Shots form a lockstep ensemble of identical memories in two control groups. The
  tracker sees only per-group, per-check syndrome counts with a feedback latency of
  2 rounds, or 0/5/10 rounds in the latency extension. Real hardware runs shots
  sequentially, so this models the estimator and controller, not hardware timing.
- Periodic recalibration freezes memory time while it probes. This favours the comparator.
- Spatial methods correct physically each round; spacetime methods keep a Pauli
  frame and decode the history at every endpoint, causally.
- Phenomenological noise, local NumPy simulation, d=3 surface or repetition codes.
  No hardware, threshold, or quantum-advantage claim.
- Prior art: in-situ calibration from detection-event rates (Kelly et al., PRA 94,
  032321, 2016); p_ij weight estimation (Google Quantum AI, Nature 595, 383, 2021);
  time-dependent adaptive decoder weights (Spitz et al., Adv. Quantum Technol. 2018).
  This study contributes a bounded syndrome-only implementation and its evaluation,
  not new principles.
