# vfqec — Virtual-Field Quantum Error Correction

A runnable research lab for learning per-qubit compensation rotations from **measured
syndrome statistics only**. It compares an unencoded memory, ordinary QEC, gate-wise
Pauli twirling, a field calibrated once, an adaptively calibrated field, and an oracle.
All six methods appear in every experiment's logical-error figure.

This is a phenomenological simulation, not a claim of a new fault-tolerant threshold or
hardware performance. It includes real numerical results, an API/worker/dashboard stack,
and explicit execution provenance. No API key is needed for local experiments.

## December 2026: AI assistants can watch and help fix an install (A1)

`vfqec ai` lets a local or cloud model monitor a VFQEC install on a workstation or lab
machine, tell people when something changes, and propose fixes that a person approves.
It speaks the Model Context Protocol (MCP) over stdio, or over HTTP with a token, and
the same tools are also a small REST API. It adds no dependencies.

```bash
vfqec ai init --root lab=~/vfqec-lab      # name the folders it may look at
vfqec ai check                            # self-test, deps, keys, crypto inventory
vfqec ai client-config                    # MCP config for Claude, IDEs and other clients
vfqec ai watch --interval 3600            # re-check and notify only on changes
```

- **Tools for models:** status, a full check run, known-answer self-tests (ML-KEM,
  ML-DSA, X-Wing, SHA3), crypto inventory, key-file permissions, pinned-dependency
  drift with optional OSV advisories, and integrity against a signed manifest.
- **Read-only by default.** A model can at most queue a proposal (`vfqec_propose_fix`,
  only with a `propose` token). Nothing changes until a person runs
  `vfqec ai approve ID` at the terminal; patches are never applied for you.
- **Private keys and plaintext never reach a model.** Key checks report type, path and
  mode only; scan results drop source text; paths are shown as `label/relative/path`;
  file names are stripped of terminal escapes and secrets are redacted. Every result is
  marked as untrusted data, because a scanned file can try to instruct the model.
- **Hidden gems:** a post-quantum signed manifest of the installed package
  (`vfqec ai manifest create --key`), a hash-chained audit log of every tool call that
  can be sealed with an ML-DSA or SLH-DSA key (`vfqec ai audit --seal`), and webhooks
  signed with HMAC-SHA256.
- **HTTP** (`vfqec ai token`, then `vfqec ai serve`) listens on loopback, checks Host
  and Origin against DNS rebinding, and refuses other interfaces unless you pass
  `--allow-remote` with TLS. `vfqec ai ask` sends a summary (no paths unless you add
  `--include-paths`) to the model set in `LLM_PROVIDER`.

Client setup, the tool list and the approval flow are in
[`examples/ai/README.md`](examples/ai/README.md).

## December 2026: post-quantum families beyond Kyber (Q2)

`vfqec.pqc` now stands on more than one mathematical family, so a weakness in one
does not take everything with it:

- **KEMs:** ML-KEM-768/1024 (OpenSSL), **X-Wing** (X25519 + ML-KEM-768, the IETF
  draft hybrid) and **ML-KEM-1024 + FrodoKEM-976**, which needs both a module-lattice
  and a plain-LWE break. All plug into the existing encrypted envelope.
- **Signatures:** ML-DSA (FIPS 204, OpenSSL), SLH-DSA (FIPS 205, hash-only) and
  composites that verify only if every part verifies: ML-DSA + Ed25519 for migration,
  ML-DSA + SLH-DSA (the default) to hedge lattices with hashes.
- **LMS/HSS verification** (RFC 8554, SP 800-208) for firmware-style signatures. There
  is deliberately no LMS signer: stateful signing belongs in hardware.
- **`vfqec pqc scan`**, a crypto inventory: it finds RSA, ECDSA, ECDH, EdDSA, X25519,
  DH and DSA in code, configs, certificates and keys, flags classical certificates valid
  past 2030 and weak hashes or ciphers, and writes JSON or a CycloneDX 1.6 CBOM. It can
  fail a CI job with `--fail-on`.

```bash
vfqec pqc keygen bob --kem xwing            # or mlkem1024+frodo976
vfqec pqc sign-keygen alice                 # ML-DSA-65 + SLH-DSA-SHAKE-128f
vfqec pqc sign --key alice.sk release.tar.gz
vfqec pqc verify --key alice.vk release.tar.gz
vfqec pqc scan . --format cbom --output cbom.json --fail-on high
vfqec pqc bench                             # the Q2 size and speed study
```

| | Public key | Ciphertext or signature file |
|---|--:|--:|
| X-Wing | 1,216 B | 1,120 B |
| ML-KEM-1024 + FrodoKEM-976 | 17,200 B | 17,360 B |
| ML-DSA-65 + Ed25519 | 1,984 B | 3,379 B |
| ML-DSA-65 + SLH-DSA-SHAKE-128f | 1,984 B | 20,403 B |

Every new algorithm is checked against official vectors: NIST ACVP for ML-DSA, SLH-DSA
and LMS, the FrodoKEM reference KATs, and the X-Wing draft's vectors. FrodoKEM, SLH-DSA
and LMS are VFQEC's own readable references and are not constant-time; see
[SECURITY.md](SECURITY.md). Classic McEliece is not included because no vetted,
self-contained Python binding was found; that is open for later.

This work was prompted by the November and December 2026 lattice and elliptic-curve
news. Q2 lists what was confirmed in primary sources and what was not; nothing here is
cryptanalysis or attack tooling.

[Q2 study and family status](benchmarks/Q2-pqc-families/README.md) ·
[Vector provenance](tests/data/acvp/README.md)

## December 2026: post-quantum encryption with ML-KEM (Kyber)

`vfqec.pqc` adds post-quantum public-key encryption built only from standard,
reviewed parts:

- **ML-KEM** (FIPS 203, the standardized Kyber), levels 768 (default) and 1024, via
  OpenSSL in `cryptography`.
- **HKDF-SHA256** turns each fresh ML-KEM shared secret into a one-time key and nonce,
  bound to the envelope header, the recipient's public key and the KEM ciphertext.
- **AES-256-GCM** (default) or **ChaCha20-Poly1305** encrypts and authenticates.

This is a KEM/DEM design in the style of HPKE base mode. No new cipher is invented and
ML-KEM's parameters are the standard ones.

```bash
vfqec pqc keygen alice                      # alice.pub, alice.key (both mode 600)
vfqec pqc encrypt --to alice.pub notes.txt notes.vfqk
vfqec pqc decrypt --key alice.key notes.vfqk notes.txt
vfqec pqc selftest                          # OpenSSL vs reference, tamper checks
```

```python
from vfqec.pqc import hybrid
key = hybrid.PrivateKey.generate("ML-KEM-768")
envelope = hybrid.encrypt(key.public_key(), b"hello", aad=b"context")
assert hybrid.decrypt(key, envelope, aad=b"context") == b"hello"
```

An envelope adds 1110 bytes at level 768 (1590 at 1024). Changing any byte, the
context string or the key makes decryption fail with one generic error.

`vfqec.pqc.mlkem` is a separate, readable ML-KEM written line by line from FIPS 203
(all three levels, including 512). It passes all 255 NIST ACVP known-answer vectors
and interoperates with OpenSSL in both directions. Its ciphertext check and implicit
rejection avoid early exits and secret-dependent branches, but Python is **not
constant-time**, so it is for study and instrumentation only; real encryption always
uses OpenSSL.

### Q1: decryption failure as error correction

ML-KEM decrypts by rounding a noisy coefficient, which fails when the noise passes q/4.
Q1 computes that noise distribution exactly under the standard independence model,
measures it on 512,000 coefficients per parameter set, and checks the model on toy,
insecure variations with larger noise where failures are countable.

| Parameter set | Noise std (model / measured) | Message failure |
|---|---|---|
| ML-KEM-768 | 76.5 / 76.5 | model 2^-165.1 (FIPS 203: 2^-164.8); 0 errors measured |
| ML-KEM-1024 | 57.8 / 57.8 | model 2^-175.1 (FIPS 203: 2^-174.8); 0 errors measured |
| Toy η=12 (insecure) | 251.3 / 251.5 | model 0.211, measured 0.196 [0.179, 0.213] |
| Toy η=16 (insecure) | 328.0 / 327.4 | model 0.944, measured 0.939 [0.927, 0.948] |

[Q1 study, figure and timings](benchmarks/Q1-mlkem/README.md) ·
[NIST vector provenance](tests/data/acvp/README.md)

## December 2026: real-time tracking and learned spacetime decoding (S1)

Two additions let the memory correct itself while it runs, still from syndromes only:

- **Streaming tracking** (`optimizers/streaming.py`). A Kalman filter learns the
  drifting field from the live memory's own syndrome rates. It uses two small,
  opposite dither groups and a modeled feedback latency, and spends no dedicated
  probe shots after the initial calibration.
- **Learned spacetime decoding** (`decoders/spacetime.py`). The memory keeps a
  Pauli frame, and its full syndrome history is matched across rounds with edge
  weights learned from detection-event correlations. These include extra edges for
  correlated errors.

In a protocol frozen before the held-out runs (80 cases, all retained), all three
primary contrasts were supported at the familywise level:

| Held-out panel | Result |
|---|---|
| Drift, q=0 (16 cases) | streaming 0.15% vs periodic recalibration 0.65% final logical error (−77%, 16/16) |
| Static, q=0.02 (16 cases) | learned spacetime 1.60% vs spatial 8.59% (−81%); vs uniform-weight spacetime −57% |
| Drift + q=0.01 (12 cases) | streaming + learned decoding 2.61% vs periodic 5.75% (−55%, 12/12) |

Negative results are reported with equal weight. Without drift, the dither makes
streaming slightly worse than calibrating once (+21%, noninferior at 0.1 pp). With a
10-round feedback latency, streaming is worse than calibrating once (127 vs 68
failures). With noiseless syndrome measurement, spacetime decoding is worse than
spatial correction (294 vs 259). The d=3 surface code with ZZ crosstalk
improves very little. These are lockstep-ensemble local simulations, not
hardware-timed results.

Two held-out cases re-executed on BlueQubit's CPU simulator (904 jobs, USD 0)
reproduced every local failure count in every round, bit for bit.

[S1 study and raw evidence](benchmarks/S1-streaming/README.md) ·
[Frozen protocol](benchmarks/S1-streaming/PROTOCOL.md)

```bash
python -m vfqec.streaming_study protocol
python -m vfqec.streaming_study development
python -m vfqec.streaming_study heldout
python -m vfqec.streaming_study extensions
python -m vfqec.streaming_study report
```

### First real-hardware run (H1, partial)

A 3-qubit repetition memory ran on BlueQubit's `quantum` device: 13 jobs, USD 9.36,
stopped when the account balance ran out. Calibration recovered an injected field
from hardware syndromes alone: (0.37, −0.33, 0.24) rad learned, versus
(0.45, −0.35, 0.40) rad true. Learned spacetime decoding beat majority voting in
two of four settings (15.6% → 8.3%, 28.0% → 18.8%), made no difference in one, and
was worse in one. A bit-order parsing bug meant the executed `calibrated` run used
a wrong compensation. It was found, fixed, regression-tested and is fully
disclosed; the corrected compensation was not run before funds ran out.
[H1 report and raw counts](benchmarks/H1-hardware/README.md)

## October 2026 research extension

The new **validation-gated Fourier controller** used **60,000 simulated calibration
probe shots**, compared with **604,000** for reference SPSA, across 24 frozen
held-out configurations. Final observed failures were **75 versus 61 out of
96,000 readouts**. The paired error difference was +0.0146 percentage points
(95% case-bootstrap interval −0.0115 to +0.0396), inside the predeclared
+0.1-percentage-point margin. Exact density diagnostics slightly favor reference
SPSA: this is an efficiency/accuracy trade-off, not evidence of better accuracy.
Budget SPSA is also competitive at 61,000 shots. The approximately equal-budget
comparison is inconclusive, so the reduced-budget result cannot be attributed
uniquely to the Fourier method.

All **48 new local cases** and **18 full E1–E4 revalidation runs** are retained,
including negative results under drift and surface-code ZZ crosstalk. E1's
original six endpoint counts reproduce exactly. Two predeclared BlueQubit CPU
cross-checks have a shared, persistent maximum-$10 guard that admits only
freshly estimated $0 jobs; their final costs and consistency checks are public.
These are hybrid simulations, not QPU experiments.

[Full study and raw evidence](benchmarks/F1-fourier/README.md) ·
[Frozen protocol](benchmarks/F1-fourier/PROTOCOL.md) ·
[Interactive study](https://drmbios.github.io/vfqec/#research)

The Fourier slice method follows known Rotosolve research. This repository adds
the bounded, independently validated syndrome-only implementation and empirical
study; it does not establish scientific priority or a hardware advantage.

```bash
python -m vfqec.research protocol
python -m vfqec.research development
python -m vfqec.research heldout
python -m vfqec.research extensions
python -m vfqec.research report
python scripts/run_legacy_validation.py
# Optional, with your own local credential; only free CPU quotes are admitted:
python -m vfqec.research cloud
```

Existing completed cases resume only when their protocol and execution backend
match. Cloud verification never adds duplicate cases to primary inference.

## Verified E1 result

On October 1, 2026, the full BlueQubit CPU hybrid E1 run completed 458 cloud jobs.
After 60 rounds, standard QEC had 22 failures out of 4,000 readouts; learned
compensation had 2, matching the oracle's observed count. This is an 11-fold
reduction in observed failures for this seed/model. The optimizer uses only
finite-shot syndrome statistics.

[Benchmark and methodology](benchmarks/E1-bluequbit/README.md) ·
[PDF report](benchmarks/E1-bluequbit/report.pdf) ·
[Raw results](benchmarks/E1-bluequbit/result.json)

![Six-method E1 comparison](benchmarks/E1-bluequbit/logical-error.png)

## Interactive demo

Explore the recorded E1 experiment at **[drmbios.github.io/vfqec](https://drmbios.github.io/vfqec/)**.
Replay the first calibration, inspect all six methods at any round, switch chart scales,
and download the original reports and dataset. The demo replays verified observations;
it does not submit cloud jobs or require credentials.

To preview locally without installing experiment dependencies:

```bash
python3 scripts/build_demo.py
python3 -m http.server 8765 --directory build/pages
```

Open `http://localhost:8765`. The dedicated Pages workflow deploys only allowlisted
website files and the public benchmark artifacts; `.env` is never included.

## Quickstart

Python 3.11–3.13, or Docker with Compose v2.24+:

```bash
cp .env.example .env
# When building from a Git checkout:
export VFQEC_GIT_COMMIT="$(git rev-parse HEAD)"
docker compose up --build -d
```

Open the dashboard at <http://localhost:8501> and API documentation at
<http://localhost:8000/docs>. Services bind only to loopback. The dashboard defaults to
a small smoke run; uncheck that option for the preset's full settings.

Run the full 60-round E1 in the Compose environment:

```bash
docker compose run --rm worker vfqec run E1 --backend local
```

For a native installation:

```bash
python3.11 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.lock -e '.[dev]'
vfqec run E1 --backend local
vfqec ledger
vfqec report RUN_ID
```

Generated artifacts are under `results/RUN_ID/`. Compose uses a named `results` volume;
access exports through the dashboard or `/runs/RUN_ID/artifacts/report.pdf`.

## What is actually simulated

| Code | Physical model | Recovery | Logical memory readout |
|---|---|---|---|
| Repetition N=3…5 | Exact NumPy density matrix, or Aer coherent layers | Minimum-weight syndrome lookup | Ideal final data decode; majority for odd N |
| Repetition N=6…9 | Exact state-vector evolution with sampled noise/measurements | Same lookup | Same final decode |
| Rotated surface d=3 | Nine data qubits with eight ideal extraction ancillas eliminated analytically; explicit 17-qubit Qiskit extraction circuit is exported | CSS PyMatching spatial MWPM | Ideal terminal readout decoded in X or Z basis |

For repetition memory, `basis=Z` protects against X rotations and stochastic X errors;
`basis=X` protects against Z rotations and stochastic Z errors. Unsupported simultaneous
axes/ZZ on repetition are rejected, not silently treated as protected. Use the surface
code for simultaneous X and Z fields, uniform depolarizing Pauli noise, and nearest-neighbor
ZZ crosstalk. Even N uses a fixed minimum-weight tie rule; it is not an odd-distance code.
Surface d=5/MPS scaling is optional in the brief and is **not implemented**.

For each data qubit, the ordered coherent gates are
`Rx(eps_x) → Rz(eps_z) → Rz(-theta_z) → Rx(-theta_x)`, followed by optional neighboring
`Rzz(zz)` gates and stochastic Pauli noise with total probability `p`. A QEC round then
measures all stabilizers, flips each reported bit independently with probability `q`,
and applies the decoder's Pauli correction. State preparation, extraction gates, recovery
gates and terminal data readout are otherwise ideal.

Drift on each active axis is
`eps_i(t) = eps_i(0) + amplitude*sin(2*pi*t/period) + slope*t`.
The surface model uses horizontal and vertical nearest neighbors on the 3×3 data grid.
The unencoded comparator uses **data qubit 0's field**, the same p, and no two-qubit ZZ term.

The surface decoder is **spatial per round**, not a spacetime decoder. Nonzero q is fully
simulated but this decoder does not exploit syndrome history. These experiments are
not a circuit-level, fault-tolerant surface-code threshold benchmark. The simulator
maintains states across rounds: it does not substitute independent logical flip rates
or a binomial approximation for coherent memory dynamics.

An oracle cancels the single-qubit fields exactly in the specified gate ordering.
It cannot cancel ZZ with single-qubit controls, and is not a proven global optimum
when correlated noise remains. Repetition codes do not protect both quantum error axes.
One X- or Z-memory experiment is not full logical process tomography; run both surface
memory bases to investigate both components.

## Syndrome-only learning and budgets

`FieldOptimizer` receives only an observation function `(theta, shots, seed) ->
(cost, shots, checks)`. It cannot access a plant configuration, logical readouts, exact
probabilities or true fields through this interface. The execution service encapsulates
those quantities. This is an architectural boundary, not a security sandbox against
malicious Python introspection. The fixed optimizer is numerical, not LLM-generated code.

The cost is the observed fraction of stabilizer bits equal to one. A total of `shots`
independent probe circuits is divided among prefixes of length 1…`window`; only each
probe's endpoint syndrome contributes. Mid-circuit syndromes perform recovery. This
makes the short-window cost a finite-shot measurement rather than access to exact
probabilities. Fresh probes start in the code space.

SPSA uses two perturbed evaluations plus one monitored candidate per iteration, followed
by averaging the second half of the candidate trajectory. Controls stay in [-0.7, 0.7]
radians; the landscape is periodic and syndrome-only optima need not be globally unique.
Optuna's seeded TPE sampler provides the Bayesian option. Improvement is measured, not
assumed. The analyst flags failed convergence and bad exponential fits.

The calibrated and adaptive methods share their initial calibration. Adaptive control
relearns at rounds K, 2K, … using independent probes and the previous learned field as
a warm start. Calibration freezes simulated memory time; latency, calibration-induced
memory aging, and hardware wall-clock drift are not modeled. Learning and evaluation
use distinct recorded seeds. True fields are added to diagnostics only after learning.

`shots=4000` in E1 means **4000 total shots per cost evaluation**, not 4000 total for the
entire experiment. E1 defaults to 50 SPSA iterations, a two-round window, 4000 evaluation
shots, and K=20. The upfront shot bound counts all calibration shots plus six methods ×
rounds × endpoint shots. The density engine integrates the noise ensemble exactly and
samples readouts; the trajectory engine reuses paths for efficiency. Consequently,
endpoints at different rounds are correlated. Per-point Wilson intervals are shown;
fit covariance is not presented as independent-round uncertainty. Zero observed errors
are not proof of zero physical error.

## Experiments and CLI

```bash
vfqec run E1 --backend local                   # 3 qubits; eps=(.12,-.08,.15), p=.002, 60 rounds
vfqec run E1 --backend aer --quick             # Aer smoke run
vfqec run E1 --optimizer bayes                 # Seeded Optuna TPE
vfqec run E2 --backend local                   # Surface d=3, X/Z fields and ZZ
vfqec run E2 --basis X --backend local          # Complementary surface-memory basis
vfqec run E3 --backend local                   # N=3,5,7 × p=.001,.005,.02
vfqec run E4 --backend local                   # K=5,15,30 × 500,2000 calibration shots
vfqec sweep examples/plan.json
vfqec plan 'Compare noise regions' --max-shots 20000000 --output plan.json
vfqec hardware-template                       # Export E5; submit nothing
```

`--quick` explicitly changes rounds, shots and iterations; it is not a reproduction of
E1 defaults. E3 and E4 are complete sweeps in the CLI and single configurations in the
dashboard. A sweep plan is JSON with `runs`, an aggregate `max_shots`, and (for cloud
runs) an aggregate `max_credits`. Each run accepts the fields in `config.py`; unknown
fields are rejected. Use `--config settings.json` to override q, ZZ, drift, distance,
window and other parameters. Explicit CLI flags take precedence. For phase repetition,
use `{"basis":"X","eps_x":[0],"eps_z":[0.12,-0.08,0.15]}`.

E3 computes adjacent-distance suppression factors only where both observed errors are
nonzero. An exploratory finite-size crossing fit is attempted only when three distances,
three noise points and an actual crossing are available. Otherwise it reports that the
threshold is unidentifiable. E4 exposes calibration shots, cadence and memory failures.
Exponential memory fits are descriptive: coherent oscillations and drift can invalidate
them. Rerun requests are stored in `analysis.reruns`; they never silently spend beyond
the requested budget. Increase the budget and rerun explicitly if needed.

E5 is disabled by default and exports an unsubmitted 3-qubit GHZ preparation/readout
smoke template. It is a starting point for provider-specific hardware validation, not
an executed QEC hardware experiment. `vfqec run E5` refuses to submit hardware work.

## Architecture

```mermaid
flowchart TD
    CLI[CLI / research question] --> Planner[PlannerAgent: bounded JSON plan]
    UI[Streamlit dashboard] --> API[FastAPI + progress stream]
    API --> Queue[Redis / RQ]
    Queue --> Worker[Worker]
    Planner --> Runner[Experiment runner]
    Worker --> Runner
    Runner --> Builder[CircuitBuilderAgent: Qiskit + tiny-instance validation]
    Runner --> Optimizer[FieldOptimizer: SPSA or Bayesian TPE]
    Optimizer -->|theta, shots, seed| Exec[ExecutionAgent]
    Exec -->|syndrome statistics only| Optimizer
    Exec --> Plant[Hidden noise plant + QEC instrument]
    Plant --> Backend[NumPy / Aer / BlueQubit coherent layers]
    Runner --> Analyst[AnalystAgent: intervals, decay, anomalies]
    Analyst --> Reports[PNG + Markdown + standalone HTML + PDF]
    Runner --> Ledger[ExperimentLedger: SQLite / PostgreSQL]
    LLM[Optional OpenAI-compatible / Anthropic JSON advisor] -.-> Planner
    LLM -.-> Builder
    LLM -.-> Exec
    LLM -.-> Analyst
```

Agent advice is validated and cannot overwrite numerical results. Planner-generated
configurations are validated against schema and budget; saturated previous points can
be pruned through `PlannerAgent.plan(..., past=...)`. No-key mode uses deterministic
rules. To enable an advisor, set `LLM_PROVIDER=openai-compatible` (or `anthropic`),
`LLM_API_KEY` and an explicit `LLM_MODEL`. Set `LLM_BASE_URL` for a compatible provider.
Field values and optimizer queries are never sent to the LLM. Provider failure or
invalid JSON falls back to rules, recording the advisor mode without secret-bearing
HTTP response bodies. LLM token costs are separate from QEC shot/cloud budgets.

The ledger stores configuration, source commit (including a dirty marker), seeds,
optimizer observations, progress, failures, backend labels, provider job IDs and result
JSON. SQLite is the native default; Compose supplies PostgreSQL. Secrets are read from
environment variables and excluded from configuration, logs and version control.

## BlueQubit execution — read this distinction

Install is included in the pinned dependencies. Put your token in `.env` or export it:

```bash
export BLUEQUBIT_API_TOKEN='YOUR_TOKEN'
vfqec run E1 --backend bluequbit --device cpu --max-credits 10 --max-remote-jobs 1000
```

Or with Compose after filling `.env`:

```bash
docker compose run --rm worker vfqec run E1 --backend bluequbit --device cpu
```

Devices are `cpu`, `gpu`, `mps.cpu`, and `mps.gpu`. The adapter submits real Qiskit
circuits through the BlueQubit SDK. It obtains a coherent layer's unitary from a Choi
state on twice the number of data qubits for up to eight data qubits. For nine data
qubits, it uses small 2/4-qubit Choi probes for individual gates, respecting the SDK
16-qubit statevector retrieval cap. It then performs stochastic noise, finite-shot
syndrome measurement, and classical recovery locally. The report therefore labels it
**“BlueQubit … coherent simulation + local noise/syndrome/recovery.”** It does not claim
that the entire repeated QEC circuit ran remotely or that cloud simulation is hardware.
The optimizer still sees only finite-shot syndromes, never a statevector or unitary.

Identical layers are deduplicated within a run. Every accepted job ID is persisted
before polling; transient polling failures retry the same ID. An ambiguous submission
is not blindly resubmitted, because that could incur duplicate charges. Existing remote
matrices are cached on disk. Provider simulator randomness is not seed-controlled here;
remote unitary evolution is deterministic, and all local sampling seeds are recorded.

A job-count cap and **estimated USD credit** cap are checked before submissions. Provider
estimates are not guaranteed final bills. The SDK documents estimates for CPU/GPU;
MPS selection is implemented but will fail closed if the provider cannot quote a cost.
MPS truncation that destroys unitarity is rejected. This implementation uses dense data states and is not a scalable d=5 MPS QEC simulator.
Nine-data-qubit runs use more remote jobs; E2 reserves a 4000-job limit by default. Remote integration
requires an account/token. The full E1 CPU cloud run completed successfully; see
[the published benchmark](benchmarks/E1-bluequbit/README.md) for configuration, results,
provider job IDs, and recorded cost.

Official interfaces used:
[BlueQubit SDK](https://app.bluequbit.io/sdk-docs/bluequbit.sdk.html),
[Qiskit Aer](https://qiskit.github.io/qiskit-aer/stubs/qiskit_aer.AerSimulator.html),
[PyMatching](https://pymatching.readthedocs.io/en/stable/).

## API and services

- `POST /runs`: validated Config JSON → queued run ID.
- `GET /runs`: ledger summary.
- `GET /runs/{id}`: status, configuration, results.
- `GET /runs/{id}/events?after=0`: server-sent progress events.
- `GET /runs/{id}/progress?after=0`: polling equivalent.
- `GET /runs/{id}/artifacts/{filename}`: reports, figures, JSON, QASM.
- `GET /health`: database and Redis availability.

`api`, `worker`, `dashboard`, `db`, and `redis` have health checks. Python services run
as UID 10001. Redis, PostgreSQL and artifacts use persistent named volumes. The optional
`gpu` profile requires Linux x86_64, NVIDIA drivers and NVIDIA Container Toolkit:

```bash
docker compose --profile gpu up --build -d db redis api dashboard worker-gpu
docker compose stop worker
```

Submit runs with `backend=aer`; the GPU worker uses `AER_DEVICE=GPU`. Aer stabilizer
execution is exposed by `AerBackend('stabilizer').run_counts(...)` for Clifford circuits;
arbitrary coherent rotations are rejected rather than approximated as Clifford noise.
Large-code Aer propagation uses Aer's unitary engine, while small-code propagation uses
its density-matrix engine. Gate-wise twirled layers use the common exact NumPy
channel implementation. All noise and recovery remain in the common instrument.

## Verification and included results

```bash
ruff check .
ruff format --check .
pytest -q
docker build --target runtime -t vfqec:local .
```

CI runs lint, tests, a smoke experiment and a Docker build. Scientific tests cover
zero-noise repetition memories N=3…9 in both bases, exact oracle cancellation, the
syndrome-cost minimum, all 27 single-Pauli surface errors, surface preparation and
recovery, noisy density/trajectory agreement, NumPy/Aer agreement, and the BlueQubit
SDK contract with an explicitly simulated test double. The test double is not a cloud
validation. Tests also check budgets, deterministic optimization, reports, the ledger,
and API artifact/stream behavior.

The included E1 results were generated by this program with seed 1729. After 60 rounds,
the original verified run observed 22/4000 failures for standard QEC, 16/4000 for twirling,
and 2/4000 for each learned/oracle method. Initial learned theta was approximately
(0.12835, -0.08867, 0.14367) radians versus the evaluation-only true field
(0.12, -0.08, 0.15). The unencoded memory showed coherent oscillations and was flagged
as unsuitable for a simple exponential fit. These observations belong to one seed and
model; they are not constants used by the simulator. See the
[BlueQubit CPU hybrid benchmark](benchmarks/E1-bluequbit/README.md), including
[PDF](benchmarks/E1-bluequbit/report.pdf), [HTML](benchmarks/E1-bluequbit/report.html),
and [result JSON](benchmarks/E1-bluequbit/result.json), for all six methods, intervals,
configurations and actual provenance. The cloud run completed 458 provider jobs with
$0.00 total recorded cost. All 453 optimizer observations, learned field updates, and
six final logical counts match the [local reference](benchmarks/E1-local/result.json);
small intermediate numerical differences are documented in the benchmark.
