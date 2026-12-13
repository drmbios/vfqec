"""Post-quantum cryptography for VFQEC.

* :mod:`vfqec.pqc.hybrid` — hybrid encryption: a KEM + HKDF-SHA256 + AES-256-GCM or
  ChaCha20-Poly1305. KEMs (:mod:`vfqec.pqc.kem`): ML-KEM-768/1024 (FIPS 203, OpenSSL),
  X-Wing (X25519 + ML-KEM-768) and ML-KEM-1024 + FrodoKEM-976, which needs both a module
  lattice and a plain-LWE break.
* :mod:`vfqec.pqc.sign` — signatures: ML-DSA (FIPS 204, OpenSSL), SLH-DSA (FIPS 205) and
  composites that need every component broken (ML-DSA + Ed25519, ML-DSA + SLH-DSA).
* :mod:`vfqec.pqc.lms` — verification of stateful hash-based HSS/LMS signatures
  (RFC 8554, SP 800-208). No signer: stateful signing belongs in hardware.
* :mod:`vfqec.pqc.inventory` — finds quantum-vulnerable crypto in a tree; JSON or
  CycloneDX CBOM output.
* :mod:`vfqec.pqc.mlkem`, :mod:`vfqec.pqc.frodokem`, :mod:`vfqec.pqc.slhdsa` — readable
  references checked against official test vectors. Not constant-time; never use them
  alone for real secrets (FrodoKEM only ever runs combined with OpenSSL's ML-KEM).
* :mod:`vfqec.pqc.study` and :mod:`vfqec.pqc.bench` — the Q1 and Q2 studies.
"""
