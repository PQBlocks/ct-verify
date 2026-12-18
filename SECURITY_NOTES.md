# Security Notes & Threat Model (`pqblocks-ct-verify`)

## 1. Cryptographic Delegation & Validation Status

- **ML-DSA-65 (FIPS 204)**: Delegates signature verification to `dilithium_py.ml_dsa.ML_DSA_65`, augmented with explicit FIPS 204 Algorithm 21 (`HintBitUnpack`) canonical hint-encoding validation in `pqblocks_ct_verify.verifier._hint_bit_unpack` (required by FIPS 204 Algorithm 8 step 3).
- **SLH-DSA-SHA2-128s (FIPS 205)**: Delegates signature verification to `slhdsa.PublicKey.from_digest(..., slhdsa.sha2_128s)` (`PublicKey.verify` for bare/internal signatures or `PublicKey.verify_pure` when `ctx` is provided).
- **ECDSA P-256 SHA-256 (v0x00)**: Delegates signature verification to `cryptography.hazmat.primitives.asymmetric.ec` (`SECP256R1` + `SHA256`).
- **FIPS Posture**: This SDK is **not FIPS 140-3 certified** and does not claim CMVP validation. It is conformance-verified against Project Wycheproof (`mldsa_65_verify_test`) and NIST ACVP (`SLH-DSA-sigVer-FIPS205`) test vectors.

## 2. Scope & Non-Goals

- `pqblocks-ct-verify` is an offline SCT parser and signature/freshness verifier. It does **not** perform network I/O, fetch CT log consistency proofs, verify RFC 6962 Merkle tree inclusion proofs, or validate X.509 certificate chains.
- `verify_sct` compares `parsed_sct["timestamp"]` against `int.from_bytes(log_checkpoint, "big")`. Callers are responsible for authenticating the `log_checkpoint` and log `public_key` against a trusted CT log policy before invoking `verify_sct`.
- Key generation and signing are out of scope for this package.

## 3. Side-Channel & Memory Handling Notes

- `parse_sct` and `verify_sct` handle public inputs (SCT wire structures, public keys, signatures, and integer checkpoint timestamps) rather than private signing keys.
- No secret-key zeroization or constant-time guarantee is provided or measured at the Python layer; timing and side-channel behavior depend on `dilithium-py`, `SLH-DSA`, `cryptography`, and CPython.
- `parse_sct` uses strict length bounds and rejects trailing bytes after the signature vector (`SCTParseError(..., "unparseable_sct")`) to prevent wire-format trailing-byte malleability.

## 4. Fail-Closed Rejection Behavior

Every verification path returns a structured `VerifyResult(status, error_code, detail)` rather than a bare `bool`, and never treats missing dependencies or malformed inputs as `PASS`:

| Condition | Result | `error_code` |
|---|---|---|
| Non-bytes, empty, truncated, or trailing-byte SCT | `REJECT` | `unparseable_sct` |
| Unsupported SCT version (`!= 0x00, 0x02`) | `REJECT` | `bad_sct_version` |
| `v0x02` SCT with unknown or `0x0000` algorithm ID | `REJECT` | `missing_algorithm_identifier` |
| Empty or non-bytes `log_checkpoint` | `REJECT` | `checkpoint_malformed` |
| `sct.timestamp > checkpoint_timestamp` | `REJECT` | `freshness_violation` |
| Public key size mismatch (or bad SEC1 `0x04` prefix for ECDSA) | `REJECT` | `pk_size_mismatch` |
| Signature size mismatch | `REJECT` | `sig_size_mismatch` |
| Required backend package missing (`ImportError`) | `REJECT` | `library_unavailable` |
| Malformed ML-DSA-65 hint encoding or cryptographic verification failure | `REJECT` | `invalid_signature` |
