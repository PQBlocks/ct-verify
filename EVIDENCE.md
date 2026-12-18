# Verification Evidence (`pqblocks-ct-verify`)

All checks below were executed directly against the assembled `pqblocks-ct-verify` repository.

## 1. Full Test Suite (Unit, Wire Contract, CLI, Wycheproof, ACVP)

Command:
```bash
PYTHONPATH=src pytest -v
```

Observed result:
```text
69 passed in 31.08s
```

Covered official vector sets (loaded from `~/.cache/pqc-vectors/`):
- Project Wycheproof `mldsa_65_verify_test`: `210 / 210` cases passed.
- NIST ACVP `SLH-DSA-sigVer-FIPS205` (`SLH-DSA-SHA2-128s`, `internal` + `external`/`pure`): `28 / 28` cases passed.

## 2. Example Scripts

```bash
PYTHONPATH=src python3 examples/verify_sct_mldsa.py
PYTHONPATH=src python3 examples/verify_parse_error.py
```

Both scripts verify real ML-DSA-65 SCT signing/verification, tampered-signature rejection, and typed `SCTParseError` handling, exiting `0` with `OK`.

## 3. CLI Verification & Exit Codes

- `verify-sct --help`, `python3 -m pqblocks_ct_verify --help`, and `bin/verify-sct --help` exit `0`.
- Valid `v0x02` (`ML-DSA-65` and `SLH-DSA-SHA2-128s`) and `v0x00` (`ECDSA P-256`) SCTs return exit code `0` (`PASS`).
- Checkpoint freshness violations, tampered keys, and missing `--public-key` return exit code `1` (`REJECT` with `error_code=...` on stderr).
- Missing arguments, invalid hex, and malformed/truncated SCTs return exit code `2`.

## 4. Packaging & Cleanroom Verification

- `pyproject.toml` trove classifiers validated against `trove-classifiers` (`0` invalid classifiers).
- `uv build` and `uvx twine check --strict` verify clean wheel (`py.typed` included) and sdist metadata.
- `leak_check.py` returns `0` hits (exit `0`).
