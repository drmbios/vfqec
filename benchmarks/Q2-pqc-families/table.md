### Key exchange and KEMs

| Algorithm | Family | Implementation | Public key (B) | Ciphertext (B) | Keygen ms | Encaps ms | Decaps ms |
|---|---|---|--:|--:|--:|--:|--:|
| X25519 | elliptic curve | OpenSSL | 32 | 32 | 0.034 | 0.042 | 0.044 |
| ML-KEM-768 | module lattice | OpenSSL | 1,184 | 1,088 | 0.131 | 0.036 | 0.111 |
| ML-KEM-1024 | module lattice | OpenSSL | 1,568 | 1,568 | 0.181 | 0.059 | 0.204 |
| X-Wing | elliptic curve + module lattice | OpenSSL | 1,216 | 1,120 | 0.162 | 0.163 | 0.276 |
| ML-KEM-1024+FrodoKEM-976 | module lattice + unstructured lattice | reference + OpenSSL | 17,200 | 17,360 | 21 | 28 | 53 |
| FrodoKEM-640-SHAKE | unstructured lattice | reference | 9,616 | 9,752 | 9.745 | 12 | 12 |
| FrodoKEM-1344-SHAKE | unstructured lattice | reference | 21,520 | 21,696 | 29 | 43 | 43 |

### Signatures

| Algorithm | Family | Implementation | Public key (B) | Signature (B) | Keygen ms | Sign ms | Verify ms |
|---|---|---|--:|--:|--:|--:|--:|
| Ed25519 | elliptic curve | OpenSSL | 32 | 64 | 0.034 | 0.035 | 0.112 |
| ECDSA P-256 | elliptic curve | OpenSSL | 65 | 72 | 0.016 | 0.028 | 0.083 |
| RSA-3072 (PSS) | factoring | OpenSSL | 384 | 384 | 160 | 0.972 | 0.059 |
| ML-DSA-44 | module lattice | OpenSSL | 1,312 | 2,420 | 0.039 | 0.110 | 0.030 |
| ML-DSA-65 | module lattice | OpenSSL | 1,952 | 3,309 | 0.087 | 0.193 | 0.045 |
| ML-DSA-87 | module lattice | OpenSSL | 2,592 | 4,627 | 0.093 | 0.182 | 0.076 |
| SLH-DSA-SHAKE-128s | hash | reference | 32 | 7,856 | 686 | 3,524 | 2.935 |
| SLH-DSA-SHAKE-128f | hash | reference | 32 | 17,088 | 6.892 | 168 | 8.237 |
| SLH-DSA-SHA2-128f | hash | reference | 32 | 17,088 | 6.522 | 238 | 8.153 |
| SLH-DSA-SHAKE-256f | hash | reference | 64 | 49,856 | 31 | 659 | 22 |

Median of 20 runs (fewer for slow reference rows) on x86_64, Python 3.13.18, OpenSSL 4.1.1 1 Dec 2026.
