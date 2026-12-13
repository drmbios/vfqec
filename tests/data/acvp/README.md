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
