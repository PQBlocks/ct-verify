# AI & Contributor Guidelines (`pqblocks-ct-verify`)

## Architecture & Scope

- **Package**: `pqblocks-ct-verify` (import: `pqblocks_ct_verify`, CLI: `verify-sct` and `pqblocks-ct-verify`).
- **Cryptographic backends**:
  - ML-DSA-65 (FIPS 204): `dilithium-py` (`dilithium_py.ml_dsa.ML_DSA_65`) plus FIPS 204 Algorithm 21 `_hint_bit_unpack`.
  - SLH-DSA-SHA2-128s (FIPS 205): `SLH-DSA` (`slhdsa.PublicKey.from_digest(..., slhdsa.sha2_128s)`).
  - ECDSA P-256 SHA-256 (v0x00 classical regression guard): `cryptography`.
- **Public surface**: Exported via `pqblocks_ct_verify.__init__` (`verify_sct`, `parse_sct`, `verify_ml_dsa_65`, `verify_slh_dsa_sha2_128s`, `verify_ecdsa_p256_sha256`, `VerifyResult`, `ParsedSCT`, `SCTParseError`, `AlgorithmIdentifier`, `ALGORITHM_MAP`, and parameter size constants). Preserve PEP 561 `py.typed` coverage.

## Verification & Testing Standards

1. Run the full test suite before every commit:
   ```bash
   PYTHONPATH=src pytest -v
   ```
2. Official test vectors (Project Wycheproof `mldsa_65_verify_test` and NIST ACVP `SLH-DSA-sigVer-FIPS205`) load from `~/.cache/pqc-vectors/` (or `PQC_VECTORS_DIR`) and skip via `pytest.skip` if external caches are absent.
3. Never claim FIPS 140-3 certification; state clearly that this package is not FIPS 140-3 certified.

## Contact

- Maintainer: Govind Dubey (`@MrGovindDubey`, `govinddubeycse+pqblocks@gmail.com`)
