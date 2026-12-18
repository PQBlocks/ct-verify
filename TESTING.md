# Testing Guide & Inventory (`pqblocks-ct-verify`)

## Prerequisites

- Python `>=3.10` with `dilithium-py>=1.4.0`, `SLH-DSA>=0.2.5`, and `cryptography>=42.0.0`
- Test runner: `pytest>=8.0.0`
- Optional local PQC vector cache at `~/.cache/pqc-vectors/` (override with `PQC_VECTORS_DIR`) containing:
  - `wycheproof/testvectors_v1/mldsa_65_verify_test.json`
  - `ACVP-Server/gen-val/json-files/SLH-DSA-sigVer-FIPS205`

Vector tests skip gracefully via `pytest.skip` if external vector caches are absent (such as on fresh CI runners).

## Running the Test Suite

```bash
PYTHONPATH=src pytest -v
```

Run with coverage:

```bash
PYTHONPATH=src pytest -v --cov=pqblocks_ct_verify --cov-report=term-missing
```

## Test Matrix

| Test File | Scope | Items |
|---|---|---:|
| `tests/test_api_contracts.py` | Public `verify_sct` and `SCTParseError` API surface contracts | 2 |
| `tests/test_core_sct_parser.py` | `v0x02` (`ML-DSA-65`, `SLH-DSA-SHA2-128s`) and `v0x00` parsing, `bytearray`, wrong-type rejection, truncation, trailing bytes, `SCTParseError` codes | 18 |
| `tests/test_coverage_gaps.py` | Truncated extension/signature branches, `_resolve_algorithm_identifier`, `VerifyResult` invariants, `_hint_bit_unpack`, `ImportError` -> `library_unavailable` | 14 |
| `tests/test_ml_dsa_65_verify_wrapper.py` | Real `ML-DSA-65` sign/verify, FIPS 204 sizes, tampered sig, `pk_size_mismatch`, `sig_size_mismatch`, malformed hint rejection, domain context mismatch | 12 |
| `tests/test_official_vectors.py` | Project Wycheproof `mldsa_65_verify_test` (`210` vectors) and NIST ACVP `SLH-DSA-sigVer-FIPS205` (`28` `SLH-DSA-SHA2-128s` internal/pure vectors) | 2 (238 vectors) |
| `tests/test_slh_dsa_and_ecdsa_wrappers.py` | Real `SLH-DSA-SHA2-128s` bare & Pure (`ctx`) sign/verify, tampered key/sig, `ImportError`, `verify_sct` E2E, ECDSA negative paths, empty checkpoint rejection, `python -m` & `bin/verify-sct` CLI paths | 13 |
| `tests/test_wire_level_contract.py` | CLI exit codes (`0`/`1`/`2`), freshness violation, ECDSA `v0x00` regression guard, tampered PK, missing `0x0000` algorithm ID | 8 |
| **Total** | | **69 pytest items** |

## Scope Boundaries

- Tests execute completely offline without network access to live Certificate Transparency log servers.
- Only `SLH-DSA-SHA2-128s` (`0x0911`) and `ML-DSA-65` (`0x0905`) are tested and supported for `v0x02` SCTs; pre-hash SLH-DSA ACVP groups (`preHash=preHash`) and non-`128s` SLH-DSA parameter sets are out of scope.
- Merkle-tree inclusion proofs and X.509 certificate-chain validation are outside the scope of `pqblocks-ct-verify`.
