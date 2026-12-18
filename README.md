# pqblocks-ct-verify

[![Status: Stable](https://img.shields.io/badge/status-Stable-059669.svg)](https://pqblocks.github.io)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python: >=3.10](https://img.shields.io/badge/python-%3E%3D3.10-3776ab.svg)](pyproject.toml)
[![CI](https://github.com/PQBlocks/ct-verify/actions/workflows/ci.yml/badge.svg)](https://github.com/PQBlocks/ct-verify/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/pqblocks-ct-verify.svg)](https://pypi.org/project/pqblocks-ct-verify/)
[![Docs](https://img.shields.io/badge/docs-pqblocks.github.io-0f172a.svg)](https://pqblocks.github.io/packages/ct-verify/)

Post-quantum Certificate Transparency (CT) Signed Certificate Timestamp (SCT) verification SDK supporting FIPS 204 `ML-DSA-65`, FIPS 205 `SLH-DSA-SHA2-128s`, and classical `v0x00` ECDSA P-256 SHA-256 regression checks.

> [!NOTE]
> `pqblocks-ct-verify` delegates cryptographic verification to `dilithium-py` (ML-DSA-65 with FIPS 204 Algorithm 21 hint-encoding validation), `SLH-DSA` (SLH-DSA-SHA2-128s), and `cryptography` (ECDSA P-256). It is conformance-verified against Project Wycheproof and NIST ACVP test vectors; it is not FIPS 140-3 certified.

## Installation

**PyPI:** [https://pypi.org/project/pqblocks-ct-verify/](https://pypi.org/project/pqblocks-ct-verify/) · **Docs:** [https://pqblocks.github.io/packages/ct-verify/](https://pqblocks.github.io/packages/ct-verify/)

```bash
pip install pqblocks-ct-verify
```

Requires Python `>=3.10` and installs `dilithium-py>=1.4.0`, `SLH-DSA>=0.2.5`, and `cryptography>=42.0.0`.

## Quickstart

```python
from dilithium_py.ml_dsa import ML_DSA_65
from pqblocks_ct_verify import AlgorithmIdentifier, parse_sct, verify_sct

# Generate an ML-DSA-65 CT log keypair and sign a v0x02 SCT
pk, sk = ML_DSA_65.keygen()
timestamp = 1734500000
tbs = (
    b"\x02"
    + int(AlgorithmIdentifier.ML_DSA_65).to_bytes(2, "big")
    + b"\x00" * 32
    + timestamp.to_bytes(8, "big")
    + b"\x00\x00"
)
sig = ML_DSA_65.sign(sk, tbs)
sct_bytes = tbs + len(sig).to_bytes(2, "big") + sig

parsed = parse_sct(sct_bytes)
assert parsed["algorithm_identifier"] == "ML-DSA-65"

checkpoint = (timestamp + 60).to_bytes(8, "big")
ok = verify_sct(sct_bytes, pk, checkpoint)
assert ok.status == "PASS" and ok.error_code is None

tampered = sct_bytes[:-1] + bytes([sct_bytes[-1] ^ 0x01])
bad = verify_sct(tampered, pk, checkpoint)
assert bad.status == "REJECT" and bad.error_code == "invalid_signature"

print(f"ML-DSA-65 SCT verified: status={ok.status}, tampered={bad.error_code}")
```

## Architecture

### Component & Verification Dispatch

```mermaid
flowchart TD
    A["Raw SCT Wire Bytes (v0x00 or v0x02)"] --> B["parse_sct (RFC 9162 + PQC Codepoints)"]
    B --> C["Checkpoint Freshness Check (timestamp <= log_checkpoint)"]
    C --> D{"Algorithm Dispatch"}
    D -->|"0x0905 ML-DSA-65"| E["verify_ml_dsa_65 (dilithium-py + HintBitUnpack)"]
    D -->|"0x0911 SLH-DSA-SHA2-128s"| F["verify_slh_dsa_sha2_128s (slhdsa)"]
    D -->|"v0x00 Classical"| G["verify_ecdsa_p256_sha256 (cryptography)"]
    D -->|"0x0000 / Unknown"| H["REJECT (missing_algorithm_identifier)"]
    E --> I["VerifyResult (PASS or REJECT + error_code)"]
    F --> I
    G --> I
    H --> I
```

### SCT Verification Sequence

```mermaid
sequenceDiagram
    participant Caller as "Client or CLI (verify-sct)"
    participant SDK as "verify_sct Dispatcher"
    participant Parser as "parse_sct Wire Parser"
    participant Backend as "PQC / ECDSA Backend"

    Caller->>SDK: "verify_sct(sct_data, public_key, log_checkpoint)"
    SDK->>Parser: "parse_sct(sct_data)"
    alt "Malformed wire bytes or bad version"
        Parser-->>SDK: "raises SCTParseError(code)"
        SDK-->>Caller: "VerifyResult(REJECT, code)"
    else "Valid wire structure"
        Parser-->>SDK: "Parsed SCT fields + signed_payload"
        SDK->>SDK: "Compare sct.timestamp <= int(log_checkpoint)"
        alt "Freshness violation or malformed checkpoint"
            SDK-->>Caller: "VerifyResult(REJECT, freshness_violation / checkpoint_malformed)"
        else "Checkpoint fresh"
            SDK->>Backend: "verify_ml_dsa_65 / verify_slh_dsa_sha2_128s / verify_ecdsa_p256_sha256"
            Backend-->>SDK: "VerifyResult(PASS or REJECT)"
            SDK-->>Caller: "VerifyResult"
        end
    end
```

## CLI Usage (`verify-sct`)

Both `verify-sct` and `pqblocks-ct-verify` invoke the CLI entry point (`python3 -m pqblocks_ct_verify` and `bin/verify-sct` are also supported). `--sct-file` and `--public-key` auto-detect file paths vs. hex strings:

```bash
verify-sct \
  --sct-file sct.bin \
  --checkpoint 000000006762683c \
  --public-key log_pk.bin
```

Positional alias for `--sct-file`:

```bash
verify-sct sct.bin --checkpoint 000000006762683c --public-key log_pk.bin
```

Exit codes:
- `0` — `PASS` (`VerifyResult.status == "PASS"`).
- `1` — `REJECT` (`VerifyResult.status == "REJECT"`; `error_code` and `detail` printed to stderr).
- `2` — Malformed input (unparseable SCT, missing arguments, file not found, or invalid hex).

## Public API Summary

| Symbol | Role |
|---|---|
| `verify_sct(sct_data, public_key, log_checkpoint)` | Parse SCT, validate checkpoint freshness, dispatch to algorithm verifier, and return `VerifyResult`. |
| `parse_sct(data)` | Parse `v0x00` or `v0x02` SCT wire bytes into a dictionary; raises `SCTParseError` on malformed inputs or trailing bytes. |
| `verify_ml_dsa_65(message, signature, public_key, ctx=b"")` | Verify raw FIPS 204 ML-DSA-65 signature (`pk=1952`, `sig=3309`) with Algorithm 21 hint validation. |
| `verify_slh_dsa_sha2_128s(message, signature, public_key, ctx=None)` | Verify raw FIPS 205 SLH-DSA-SHA2-128s signature (`pk=32`, `sig=7856`) in bare or Pure (`ctx`) mode. |
| `verify_ecdsa_p256_sha256(message, signature, public_key)` | Verify classical ECDSA P-256 SHA-256 signature (`pk=65` SEC1 uncompressed, `sig<=72` DER). |
| `VerifyResult` | Frozen dataclass (`status`, `error_code`, `detail`, `.to_dict()`). |
| `ParsedSCT`, `SCTParseError` | Typed SCT container and parse exception carrying `.code`. |
| `AlgorithmIdentifier`, `ALGORITHM_MAP` | Codepoint enum and map (`0x0905` -> `ML-DSA-65`, `0x0911` -> `SLH-DSA-SHA2-128s`). |

## Verification & Benchmarks

- **Test suite**: `69 passed` (`0 failed`, `0 skipped`), including `210 / 210` Project Wycheproof `mldsa_65_verify_test` vectors and `28 / 28` NIST ACVP `SLH-DSA-sigVer-FIPS205` (`SLH-DSA-SHA2-128s` internal + pure) vectors. See [TESTING.md](TESTING.md) and [VERIFICATION_REPORT.md](VERIFICATION_REPORT.md).
- **Latency**: `parse_sct` median `0.0014 ms`–`0.0032 ms`; `verify_sct` median `9.79 ms` (ML-DSA-65), `2.69 ms` (SLH-DSA-SHA2-128s), and `0.080 ms` (ECDSA P-256). See [BENCHMARKS.md](BENCHMARKS.md) and [EVIDENCE.md](EVIDENCE.md).

## Maintainer & License

- **Author / Maintainer**: Govind Dubey (`@MrGovindDubey`, `govinddubeycse+pqblocks@gmail.com`)
- **Organization**: [PQBlocks](https://pqblocks.github.io)
- **License**: [Apache-2.0](LICENSE) (see [NOTICE](NOTICE))
