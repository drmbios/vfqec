# Security policy

Security fixes target the latest commit on `main`. Older snapshots, including
the recorded scientific benchmarks, are retained for provenance rather than
maintained as supported application releases.

## Report a vulnerability privately

Use [GitHub private vulnerability reporting](https://github.com/drmbios/vfqec/security/advisories/new).
Include the affected commit, reproduction steps, and impact. Do not post API
keys, credentials, or exploit details in public issues or pull requests.

## Deployment boundaries

The GitHub Pages demo only replays public, recorded data. It does not contain
API credentials or submit cloud jobs. The Python API and dashboard are intended
for local use: keep the Compose loopback bindings. They have no authentication
and must not be exposed directly to an untrusted network.

Redis and Postgres are internal services; do not publish their ports. Redis is
trusted infrastructure because RQ workers deserialize queued jobs. Set a private
Postgres password for shared installations. Configure provider credentials in
an ignored `.env` or environment variables; never commit them or store them in
Actions variables. Revoke and replace a credential if it becomes exposed.

## Known dependency advisories

- **Pillow GHSA-rr9w-vmjp-9cg9 / CVE-2026-137940** (medium, all versions up to 13.0.0):
  ImageMath integer divide or modulo of `INT32_MIN` by `-1` crashes the process. No
  fixed Pillow release exists yet; the upstream fix is merged but unreleased. VFQEC
  pins Pillow only for its plotting and dashboard dependencies and never calls
  `ImageMath`; `tests/test_dependency_exposure.py` fails if any VFQEC module starts to.
  The dependency audit ignores this one advisory until a fixed Pillow is released, at
  which point the pin is bumped and the ignore removed.

## Post-quantum encryption scope

`vfqec.pqc.hybrid` uses OpenSSL (through `cryptography`) for ML-KEM, HKDF, AES-GCM
and ChaCha20-Poly1305. `vfqec.pqc.mlkem` is a readable reference that is not
constant-time and must not protect real secrets; the Q1 toy parameter sets are
insecure by design. Python cannot reliably erase key material from memory, and key
files are stored unencrypted with mode 600, so protect the machine that holds them.
The envelope format has not had an independent audit.

Every ML-KEM decapsulation that protects data (ML-KEM-768, ML-KEM-1024, and the ML-KEM
halves of X-Wing and ML-KEM-1024+FrodoKEM-976) runs in OpenSSL, which performs the
Fujisaki-Okamoto ciphertext comparison and the implicit rejection in its own
constant-time code. The Python references (`vfqec.pqc.mlkem` and `vfqec.pqc.frodokem`)
do the same check through `vfqec.pqc.ct`, which compares with `hmac.compare_digest` and
selects the real or rejection key without a data-dependent branch. That removes the
plainest timing leak, but CPython gives no constant-time guarantee, so the references
remain study-only (FrodoKEM's place in the combined suite is covered below).
`tests/test_pqc_ct.py` checks that a modified ciphertext always yields the FIPS 203 or
FrodoKEM rejection key, and that OpenSSL and the reference agree on it.

The post-quantum families follow the same rule. ML-KEM, ML-DSA, X25519, Ed25519 and
the AEADs always come from OpenSSL. `vfqec.pqc.frodokem`, `vfqec.pqc.slhdsa` and
`vfqec.pqc.lms` are readable references checked against official vectors; they are
not constant-time and have not been audited. FrodoKEM is only used combined with
OpenSSL's ML-KEM-1024, so that suite is at least as strong as ML-KEM-1024 alone.
SLH-DSA signing runs in the reference, so prefer `ML-DSA-65+Ed25519` or plain ML-DSA
where signing happens on a shared or hostile machine. The composite signature and KEM
formats are VFQEC's own and are not wire-compatible with IETF composite drafts.
`vfqec.pqc.drbg` is NIST's KAT generator and must never produce real keys. `vfqec pqc
scan` reads files and parses keys only to report their type; it never prints key
material, but its JSON output names file paths, so treat reports as internal.

## AI assistant integration

`vfqec ai` exposes read-only checks to language models over MCP (stdio or HTTP) and a
REST API. Treat any connected model, and anything it reads, as untrusted:

- Results contain metadata only. Key material, plaintext, source lines and absolute
  paths are never returned; paths are relative to roots you name with `vfqec ai init`.
  Output is stripped of control and bidirectional characters and known secret
  formats, and is labelled as untrusted data for the model.
- A model cannot change the system. With a `propose` token it can only queue a
  proposal; `vfqec ai approve` runs at a terminal, re-checks that the target is the
  same file and not a symlink, and patches are never applied automatically.
- HTTP requires a bearer token (only its SHA-256 is stored), binds to loopback,
  validates Host and Origin, caps request size, and refuses non-loopback interfaces
  without `--allow-remote` and TLS. The older `vfqec.api` app remains unauthenticated.
- State lives in `~/.vfqec-ai` (or `VFQEC_AI_HOME`) with mode 700. Every tool call is
  written to a hash-chained audit log; seal it with a VFQEC signing key to make later
  edits detectable. Network lookups (OSV advisories, webhooks) are off until enabled,
  webhooks must use HTTPS except on loopback and are signed when
  `VFQEC_AI_WEBHOOK_SECRET` is set.
- `vfqec ai ask` sends a summary to the provider in `LLM_PROVIDER`; it includes file
  paths only with `--include-paths`. Use a local model for sensitive machines.

## Automated checks

- GitHub secret scanning and push protection guard supported credential types.
- Gitleaks scans Git history, including a custom BlueQubit assignment rule.
- CodeQL scans Python, JavaScript, and Actions using the extended query suite.
- Dependabot alerts and security updates track vulnerable dependencies; weekly
  update proposals cover Python, Actions, and Docker manifests.
- Security CI audits the complete dependency lock and build tools with
  `pip-audit`, and checks Python for medium/high severity defects with Bandit.

Keep exact versions in `pyproject.toml` and `requirements.lock` synchronized
when updating dependencies. Validate with tests, a local E1 smoke run, and the
runtime Docker build. Action references and container images are pinned by
commit or digest; review updates before merging them.
