# Use Cases (`pqblocks-ct-verify`)

## 1. Post-Quantum SCT Verification in CT Log Clients

Verify `v0x02` Signed Certificate Timestamps signed with FIPS 204 `ML-DSA-65` (codepoint `0x0905`, 1952-byte public key, 3309-byte signature) or FIPS 205 `SLH-DSA-SHA2-128s` (codepoint `0x0911`, 32-byte public key, 7856-byte signature) via `verify_sct(sct_data, public_key, log_checkpoint)`.

## 2. Classical v0x00 ECDSA P-256 Regression Guard

Verify legacy RFC 9162 `v0x00` ECDSA P-256 SHA-256 SCTs alongside post-quantum `v0x02` SCTs through the same `verify_sct` entry point without maintaining separate verification pipelines.

## 3. Log Checkpoint Freshness Enforcement

Reject stale or future-dated SCTs (`timestamp > int.from_bytes(log_checkpoint, "big")`) with `VerifyResult(status="REJECT", error_code="freshness_violation", ...)` before relying on signature checks.

## 4. Shell & CI Pipeline Verification (`verify-sct`)

Validate binary or hex-encoded SCT files and public keys in shell scripts and CI jobs using `verify-sct --sct-file ... --checkpoint ... --public-key ...`, branching cleanly on exit code `0` (`PASS`), `1` (`REJECT`), or `2` (malformed input).

## 5. Offline PQC Vector Conformance Testing

Verify `ML-DSA-65` and `SLH-DSA-SHA2-128s` signature wrappers directly against Project Wycheproof (`mldsa_65_verify_test`) and NIST ACVP (`SLH-DSA-sigVer-FIPS205`) test vectors via `verify_ml_dsa_65` and `verify_slh_dsa_sha2_128s`.
