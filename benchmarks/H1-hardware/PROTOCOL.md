# H1 frozen protocol: syndrome-only calibration and learned decoding on quantum hardware

Frozen on December 4, 2026, before any hardware job was submitted. The
machine-readable version is [protocol.json](protocol.json).

**Device.** The BlueQubit `quantum` device, quoted at USD 0.72 per 1,000-shot job.
It does not support mid-circuit reset.

**Circuit.** A 3-qubit bit-flip repetition memory (Z basis). Each round:

1. A known X rotation, the "field" (0.45, −0.35, 0.40) rad, is applied to the data qubits.
2. A barrier follows, then the compensation Rx(−θ).
3. Two fresh ancillas extract the stabilizers Z0Z1 and Z1Z2.

All qubits are measured once at the end. With fresh ancillas this equals
measuring the stabilizers each round, and it keeps the full syndrome history.

**Calibration (syndrome-only).** Each control is probed at θ_i ∈ {−0.7, 0, +0.7}
with the other controls at 0, using one-round circuits: 9 jobs. The cost is the
fraction of fired syndrome bits. Data bits are never used. A first-harmonic fit
gives each control's minimum in [−0.7, 0.7]. The one-round cost is separable, so
all controls are fitted in parallel.

**Evaluation.** 3-round memories under four settings, 3 replicates each
(12 jobs, 3,000 shots per setting), submitted replicate by replicate:

- `no_field`: no field, no compensation
- `standard`: field, no compensation
- `calibrated`: field, learned compensation
- `oracle`: field, exact compensation

**Decoders, all on the same shots.**

- `final_readout`: majority vote of the data bits
- `spacetime_uniform`: matching across rounds, all weights 1
- `spacetime_learned`: matching across rounds, with weights learned from detection
  events. The noisy final readout is treated as an ordinary layer with data edges.

**Analysis.**

- Primary 1: `calibrated` vs `standard` with learned decoding (Newcombe 95% interval).
- Primary 2: learned spacetime vs final-readout decoding, paired on the same shots
  (exact McNemar test).
- Also reported: learned vs uniform decoding, `calibrated` vs `oracle`, learned
  θ vs field (evaluation only), learned hardware edge probabilities, queue times
  and costs.

**Budget.** The user authorized spending the account balance. The guard adds its
own USD 20 cap and a 21-job limit. It admits only single asynchronous `quantum`
jobs that fit the remaining cap. It stops without resubmitting on insufficient
funds, an ambiguous submission, or a charge above the quote. The planned cost is
21 × 0.72 = USD 15.12.

**Limits.**

- The injected field and its compensation may be merged by the compiler, so this
  tests closed-loop learning under real hardware noise, not physical cancellation
  of a native error.
- Streaming tracking is not run: cloud queue latency exceeds a memory's lifetime.
- One small code, on one device, at one time. No threshold or advantage claim.
