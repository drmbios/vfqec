# S1 cloud addendum (declared before any S1 cloud run)

Declared on December 4, 2026, after the local S1 campaign and before any S1 cloud
job was submitted. The frozen protocol and its contrasts are unchanged.

Two cases are re-executed with BlueQubit's CPU simulator supplying the coherent
gate layers, while noise, syndromes, decoding and control stay local, exactly as
in the F1 cross-check:

- `heldout_drift-2001` (P1: streaming vs periodic recalibration)
- `heldout_noisy-2101` (P2: learned spacetime vs spatial decoding)

The purpose is execution verification only. These runs repeat local physical cases
and never enter primary inference. Admission control is the existing persistent
guard: single asynchronous CPU jobs freshly quoted at USD 0, at most 2,500 jobs,
and a USD 10 maximum. The guard freezes on any nonzero or unknown actual charge.
The comparison reports, per method, the final failure counts, the streaming
tracker's control trajectories and the Fourier calibrations against the local
results.
