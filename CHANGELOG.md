# Changelog

All notable changes to `pqblocks-ct-verify` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-18

### Added
- `parse_sct` wire-format parser supporting RFC 9162 `v0x00` SCTs and CNSA 2.0 `v0x02` PQC SCTs (`0x0905` ML-DSA-65, `0x0911` SLH-DSA-SHA2-128s) with strict trailing-byte and version validation (`SCTParseError`).
- `verify_ml_dsa_65` (FIPS 204 via `dilithium-py`) with explicit FIPS 204 Algorithm 21 `HintBitUnpack` canonical hint-encoding validation.
- `verify_slh_dsa_sha2_128s` (FIPS 205 via `SLH-DSA` / `slhdsa`) supporting bare/internal (`PublicKey.verify`) and Pure SLH-DSA (`PublicKey.verify_pure` with `ctx`).
- `verify_ecdsa_p256_sha256` (via `cryptography`) for classical `v0x00` SCT verification.
- `verify_sct` end-to-end API combining wire parsing, checkpoint freshness validation, and algorithm dispatch returning structured `VerifyResult`.
- `verify-sct` / `pqblocks-ct-verify` CLI and `bin/verify-sct` shim with deterministic exit codes (`0` PASS, `1` REJECT, `2` malformed input).
- PEP 561 `py.typed` marker and test suite covering Project Wycheproof `mldsa_65_verify_test` and NIST ACVP `SLH-DSA-sigVer-FIPS205` vectors.
