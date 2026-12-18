# Verification Report (`pqblocks-ct-verify`)

## 1. Package Identity

| Field | Value |
|---|---|
| Distribution Name | `pqblocks-ct-verify` |
| Import Package | `pqblocks_ct_verify` |
| Version | `0.1.0` |
| CLI Commands | `verify-sct`, `pqblocks-ct-verify` |
| Cryptographic Backends | `dilithium-py` (ML-DSA-65), `SLH-DSA` (SLH-DSA-SHA2-128s), `cryptography` (ECDSA P-256) |
| Python Requirement | `>=3.10` (verified on Python `3.13.14`) |
| Repository | `https://github.com/PQBlocks/ct-verify` |

## 2. Verification Summary

- **Full Pytest Suite**: `69 passed` in `31.08s` (`0 failed`, `0 skipped`).
- **Project Wycheproof ML-DSA-65 Vectors**: `mldsa_65_verify_test` — `210 / 210` passed (`0` failures), including FIPS 204 Algorithm 21 `HintBitUnpack` enforcement.
- **NIST ACVP FIPS 205 Vectors**: `SLH-DSA-sigVer-FIPS205` (`SLH-DSA-SHA2-128s`, `internal` + `external`/`pure` groups) — `28 / 28` passed (`0` failures).
- **CLI Contract Verification**:
  - `verify-sct --help`, `python3 -m pqblocks_ct_verify --help`, and `bin/verify-sct --help` all exit `0` and display the documented exit-code table (`0` PASS, `1` REJECT, `2` malformed input).
  - Valid `ML-DSA-65`, `SLH-DSA-SHA2-128s`, and `v0x00` ECDSA P-256 SCTs exit `0`; freshness violations, tampered public keys, and missing public keys exit `1`; missing arguments, invalid hex, and malformed SCTs exit `2`.
- **Packaging & Cleanroom Checks**:
  - PEP 561 `py.typed` marker included in wheel and sdist.
  - Zero leak hits from `leak_check.py`.

## 3. Scope Boundaries & Honest Limitations

- **No FIPS 140-3 Certification Claim**: This SDK is not FIPS 140-3 certified. Cryptographic operations delegate to `dilithium-py`, `SLH-DSA`, and `cryptography`.
- **Offline Verification Only**: `verify_sct` performs wire parsing, timestamp freshness comparison against `log_checkpoint`, and signature verification; it does not connect to live CT logs or validate RFC 6962 Merkle inclusion proofs.
- **Supported Profiles**: `v0x02` supports `ML-DSA-65` (`0x0905`) and `SLH-DSA-SHA2-128s` (`0x0911`); `v0x00` supports ECDSA P-256 SHA-256.
