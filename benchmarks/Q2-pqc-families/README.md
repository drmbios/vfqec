# Q2: post-quantum algorithm families side by side

Q1 looked inside one algorithm, ML-KEM. Q2 asks a migration question: if one
mathematical family weakens, what does it cost to stand on a different one? It measures
sizes and speeds for every key exchange, KEM and signature that `vfqec.pqc` offers,
next to the classical algorithms they replace.

Regenerate with `vfqec pqc bench --output benchmarks/Q2-pqc-families` (about 30
seconds). Numbers are medians on one machine, so compare rows, not absolute times.
Rows marked **reference** are VFQEC's readable pure-Python code (FrodoKEM, SLH-DSA)
and are much slower than an optimized C implementation would be. Their sizes are exact.

The site build checks `manifest.json` (SHA-256 of each file here). After regenerating,
refresh it: `python scripts/build_demo.py --refresh-manifest Q2-pqc-families`.

## Results

See [table.md](table.md) for the full table and [summary.json](summary.json) for the
raw data and environment. Highlights:

| | Public key | Ciphertext / signature | Note |
|---|--:|--:|---|
| X25519 | 32 B | 32 B | classical baseline |
| ML-KEM-768 | 1,184 B | 1,088 B | about as fast as X25519 in OpenSSL |
| X-Wing (X25519 + ML-KEM-768) | 1,216 B | 1,120 B | only 32 B more than ML-KEM-768 alone |
| ML-KEM-1024 + FrodoKEM-976 | 17,200 B | 17,360 B | about 11× ML-KEM-1024; secure if either lattice family holds |
| Ed25519 | 32 B | 64 B | classical baseline |
| ML-DSA-65 | 1,952 B | 3,309 B | signing and verifying in well under a millisecond |
| SLH-DSA-SHAKE-128s | 32 B | 7,856 B | hash-only security; slow to sign |
| SLH-DSA-SHAKE-128f | 32 B | 17,088 B | hash-only security; faster signing, bigger signature |

What this shows:

- **A hybrid KEM is nearly free.** X-Wing costs 32 extra bytes over ML-KEM-768 and
  keeps X25519's guarantee while adding a post-quantum one.
- **Leaving structured lattices is expensive but possible.** FrodoKEM's keys and
  ciphertexts are about ten times larger than ML-KEM's. That is the price of not relying
  on module structure, which is where the November 2026 quantum results apply.
- **Hash-based signatures trade size and signing time for the most conservative
  assumption.** SLH-DSA needs only a secure hash function. Its public keys are tiny, but
  signatures are 8–50 kB. For firmware, LMS (verify-only here) gives smaller signatures
  at the cost of a stateful signer.

## Assumption families and their status (checked 2026-12-13)

| Family | Algorithms here | Status |
|---|---|---|
| Elliptic curve | X25519, Ed25519, ECDSA P-256 | Broken by Shor's algorithm on a large quantum computer. Early-December 2026 press reports (BleepingComputer, citing the New York Times) describe a classical weakness in some elliptic-curve cryptography, but the algorithm was not named and no details are public. |
| Factoring | RSA | Broken by Shor's algorithm on a large quantum computer. |
| Module lattice | ML-KEM (FIPS 203), ML-DSA (FIPS 204) | NIST standards. Anthropic's November 2026 formalized lattice papers give a quantum algorithm for Module-LWE whose cost is asymptotic; the project's own README says it is not practical for the ML-KEM and ML-DSA parameter sets, and reports quote outside reviewers calling the cost "galactic". |
| Unstructured lattice | FrodoKEM | Plain LWE with no ring or module structure. Anthropic's companion papers are reported to raise confidence in this family. |
| Hash | SLH-DSA (FIPS 205), LMS (SP 800-208) | Security rests only on the hash function. |

Sources read for this table: the `anthropics/formal-math` repository's lattice README;
Quantum Transition Labs' write-up of 2026-11-30; TechCrunch on the joint OpenAI and
Anthropic statement, 2026-12-05; BleepingComputer, 2026-12-08. Claims in the text that
prompted this work which could not be confirmed (an NCSC advisory, exact page counts,
Cloudflare's 2027 target being new in December) are not used here. Timelines follow
NIST IR 8547 (initial public draft): classical public-key algorithms deprecated after
2030 and disallowed after 2035.

## Caveats

- The FrodoKEM, SLH-DSA, LMS and ML-KEM references are not constant-time. FrodoKEM only
  ever runs combined with OpenSSL's ML-KEM-1024 in `vfqec.pqc.hybrid`, so the combined
  secret stays protected by ML-KEM if FrodoKEM's code leaks timing. SLH-DSA signing
  also runs in the reference. In the default `mldsa65+slhdsa128f` signature a forgery
  still needs OpenSSL's ML-DSA-65 half too, but standalone SLH-DSA keys
  (`--alg slhdsa128s|slhdsa128f|slhdsa256f`) have no such backstop against timing leaks.
- RSA-3072 key generation varies widely between runs because it searches for primes.
- ECDSA signatures are DER-encoded and vary between 70 and 72 bytes; the table gives
  the maximum.
