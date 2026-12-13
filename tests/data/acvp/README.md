# NIST ACVP known-answer vectors for ML-KEM (FIPS 203)

Copied unchanged in content (JSON minified, then gzipped) from NIST's ACVP server
repository, `gen-val/json-files/<name>/internalProjection.json`:

- Source: https://github.com/usnistgov/ACVP-Server, commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`
- `ML-KEM-keyGen-FIPS203`: 75 key-generation cases (25 per parameter set);
  original file SHA-256 `1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713`
- `ML-KEM-encapDecap-FIPS203`: 75 encapsulation, 30 decapsulation (valid and
  modified ciphertexts, i.e. implicit rejection) and 60 key-check cases;
  original file SHA-256 `42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055`

`tests/test_pqc.py` runs every case against `vfqec.pqc.mlkem`, and the 768/1024
key-generation cases against OpenSSL as well.

## ML-DSA, SLH-DSA and LMS (added for the post-quantum families)

Same source and commit. These files are **subsets**: whole test cases copied unchanged,
fewer of them, with fields the tests never read (secret keys in verification groups)
dropped. `scripts/pqc_vectors.py` rebuilds them byte for byte from a checkout.

| File | Kept | Original `internalProjection.json` SHA-256 |
|---|---|---|
| `ML-DSA-keyGen-FIPS204` | all 75 cases | `d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c` |
| `ML-DSA-sigVer-FIPS204` | 72: three valid and three invalid per group, every interface | `4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a` |
| `SLH-DSA-keyGen-FIPS205` | 66: every case for the fast sets, one per small set | `37e3005b8c9592ea602157e46eb7d9cd17d95455b9c5fc0c1a1a4726609c8592` |
| `SLH-DSA-sigVer-FIPS205` | 60: all 12 parameter sets, pure, pre-hash and internal | `fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0` |
| `SLH-DSA-sigGen-FIPS205` | 8: the 128f sets, deterministic and hedged | `88ebee9d9aa95a38cd4ecf6c0bb63668782c3af9a931acbcd6364f86e6693347` |
| `LMS-keyGen-1.0` | all 9 cases | `41dd7cbb0d300282b57cfc3f3eeb9a4709feb6a17fa60f21713d5609531aefeb` |
| `LMS-sigVer-1.0` | all 8 cases | `298bf08f3dab576483b731dc58a4feab18b93e1e741bc6192133285962cf77dd` |

`tests/test_pqc_families.py` checks ML-DSA key generation and verification against
OpenSSL (pure, pre-hash, internal and external-mu interfaces) and SLH-DSA and LMS
against VFQEC's references.
