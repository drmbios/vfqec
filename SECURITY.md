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

## Post-quantum encryption scope

`vfqec.pqc.hybrid` uses OpenSSL (through `cryptography`) for ML-KEM, HKDF, AES-GCM
and ChaCha20-Poly1305. `vfqec.pqc.mlkem` is a readable reference that is not
constant-time and must not protect real secrets; the Q1 toy parameter sets are
insecure by design. Python cannot reliably erase key material from memory, and key
files are stored unencrypted with mode 600, so protect the machine that holds them.
The envelope format has not had an independent audit.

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
