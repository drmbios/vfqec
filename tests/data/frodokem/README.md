# FrodoKEM known-answer tests

From Microsoft's reference implementation, https://github.com/microsoft/PQCrypto-LWEKE,
commit `b5ec41b58b5bb6385fbe98d14f78e896b596f074`, `KAT/`. `kat.json.gz` keeps the first
three cases of each file: the DRBG seed and shared secret unchanged, and the SHA-256 of
the public key, secret key and ciphertext (the full values are 10–43 kB each).

| Variant | File | SHA-256 of the `.rsp` file |
|---|---|---|
| FrodoKEM-640-AES | `PQCkemKAT_19888.rsp` | `ed46a5054b2dca53d60df524ffe3a7f8dfbee58c12ea6465a8ef7d59f8c2fbf4` |
| FrodoKEM-640-SHAKE | `PQCkemKAT_19888_shake.rsp` | `712ed35063d8b8329f610c42d6e3037cd1c24346f85f21651e927d6cb7057b0d` |
| FrodoKEM-976-AES | `PQCkemKAT_31296.rsp` | `d1bc19050269a99bfa84038ad466688428ebc98417ba35b48a06f3c05aefc9bd` |
| FrodoKEM-976-SHAKE | `PQCkemKAT_31296_shake.rsp` | `e29858b32dbd88f926e2a45d3d464812642e1df7cd45fcf9c3db4b4c683f45f0` |
| FrodoKEM-1344-AES | `PQCkemKAT_43088.rsp` | `1c866df7985ef3e3ca1402d046778d49c643ec584b8bf25b30baf7a34bcdde34` |
| FrodoKEM-1344-SHAKE | `PQCkemKAT_43088_shake.rsp` | `05cdb3dad681f448da3b86eaa8404e6555593199b4311b6738fcfabf79f288dd` |

These are the salted FrodoKEM of the ISO proposal (the version that adds `salt` to
encapsulation). The tests drive `vfqec.pqc.frodokem` with NIST's AES-256 CTR_DRBG
(`vfqec.pqc.drbg`, for test vectors only) exactly as the reference `kem.c` does.
