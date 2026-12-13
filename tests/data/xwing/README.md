# X-Wing test vectors

`test-vectors.json.gz` is `spec/test-vectors.json` from
https://github.com/dconnolly/draft-connolly-cfrg-xwing-kem, commit
`984c2f7a93b8f8d8f8073ebb53f9f4ce50b5babd` (SHA-256
`409efe197550b22985b4a0419418a0c5f2c2b193426c55bd998399ec8d3e614d`), minified and
gzipped. All three vectors are kept. The tests check key derivation from the 32-byte
seed, derandomized encapsulation and decapsulation.
