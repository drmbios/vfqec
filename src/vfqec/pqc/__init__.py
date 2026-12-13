"""Post-quantum cryptography for VFQEC.

* :mod:`vfqec.pqc.hybrid` — usable hybrid encryption: ML-KEM (FIPS 203, the
  standardized Kyber) + HKDF-SHA256 + AES-256-GCM or ChaCha20-Poly1305, on OpenSSL.
* :mod:`vfqec.pqc.mlkem` — a readable, test-vector-checked reference of ML-KEM for
  study and instrumentation. Not constant-time; never use it for real secrets.
* :mod:`vfqec.pqc.study` — the Q1 study: decryption failure as error correction.
"""
