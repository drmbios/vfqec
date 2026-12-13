# Q1 — ML-KEM decryption read as error correction

ML-KEM (FIPS 203, the standardized Kyber) hides each message bit in a polynomial
coefficient as 0 or ⌈q/2⌉ = 1665, buried in small noise. Decryption decodes each bit by
rounding, so a bit fails exactly when the noise passes q/4 ≈ 832. This is the same
question VFQEC asks of a syndrome decoder: how far is the error from the decision
boundary, and how often does it cross it?

This study answers it two ways and checks them against each other:

- **Model.** Each coefficient's noise is `eᵀy − sᵀ(e₁ + c_u) + e₂ + c_v`. Treating the
  terms as independent (the model used in the Kyber design papers), its distribution is
  computed with exact convolutions, including the exact rounding error of compression.
- **Measurement.** The readable reference implementation (`vfqec.pqc.mlkem`) encrypts
  random messages under fresh keys and records the noise of every coefficient.

Real parameter sets never fail in any practical sample, so the model is tested on
**toy variations** that keep ML-KEM-768's shape but raise the noise parameter η until
failures are common. The toy sets are insecure and exist only for this analysis.

## Results (seed 20261213, 2000 encryptions = 512,000 coefficients per row)

| Parameter set | Noise std (model / measured) | Max abs noise seen | Bit errors / coefficients | Message failure (model) |
|---|---|---|---|---|
| ML-KEM-512 | 79.0 / 79.0 | 322 (threshold 832) | 0 / 512000 | 2^-139.0 (FIPS 203: 2^-138.8) |
| ML-KEM-768 | 76.5 / 76.5 | 292 (threshold 832) | 0 / 512000 | 2^-165.1 (FIPS 203: 2^-164.8) |
| ML-KEM-1024 | 57.8 / 57.8 | 263 (threshold 832) | 0 / 512000 | 2^-175.1 (FIPS 203: 2^-174.8) |
| TOY-k3-eta10 (insecure) | 213.4 / 213.3 | 995 (threshold 832) | 39 / 512000 | 0.0237 vs measured 0.0185 [0.0135, 0.0254] |
| TOY-k3-eta12 (insecure) | 251.3 / 251.5 | 1255 (threshold 832) | 435 / 512000 | 0.211 vs measured 0.196 [0.179, 0.213] |
| TOY-k3-eta14 (insecure) | 289.6 / 289.1 | 1361 (threshold 832) | 2065 / 512000 | 0.647 vs measured 0.637 [0.616, 0.658] |
| TOY-k3-eta16 (insecure) | 328.0 / 327.4 | 1585 (threshold 832) | 5771 / 512000 | 0.944 vs measured 0.939 [0.927, 0.948] |

Message-failure brackets are 95% Wilson intervals over the 2000 messages.

![Noise against the decision threshold, and toy-set failure rates](noise.png)

What this shows:

- The model's noise spread matches the measured spread to within 0.3% in every row.
- For the real sets, the model reproduces the failure rates published in FIPS 203
  (Table 1) to within 0.3 bits. The largest noise seen in 512,000 coefficients was
  under 40% of the threshold.
- For the toy sets, every measured per-coefficient error rate falls inside or at the
  edge of its 95% interval around the model, across two orders of magnitude
  (7.6·10⁻⁵ to 1.1·10⁻²). The model is slightly pessimistic at the low end
  (η = 10: 9.4·10⁻⁵ predicted, 7.6·10⁻⁵ measured), which is the safe direction.

Limits: 512,000 coefficients cannot observe a 2⁻¹⁶⁵ event, so the real-set failure
rates rest on the model, validated where failures are observable. The independence
assumption is the standard one, not a proof.

## Speed (one cloud container, Python 3.11; machine-dependent)

| Parameter set | Reference keygen / encaps / decaps | OpenSSL keygen / encaps / decaps |
|---|---|---|
| ML-KEM-512 | 2.0 / 2.6 / 3.1 ms | not offered by `cryptography` |
| ML-KEM-768 | 2.8 / 3.6 / 4.4 ms | 0.075 / 0.018 / 0.027 ms |
| ML-KEM-1024 | 4.0 / 4.9 / 5.6 ms | 0.097 / 0.023 / 0.036 ms |

The reference is for reading and instrumenting; real encryption uses OpenSSL.

## Reproduce

```bash
vfqec pqc study --output benchmarks/Q1-mlkem   # about 2.5 minutes
vfqec pqc study --quick --output results/q1    # smoke run
```

Files: `summary.json` (all numbers, histograms and timings), `table.md`, `noise.png`.

The site build checks `manifest.json` (SHA-256 of each file here). After regenerating,
refresh it: `python scripts/build_demo.py --refresh-manifest Q1-mlkem`.
