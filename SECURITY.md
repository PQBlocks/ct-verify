# Security Policy (`pqblocks-ct-verify`)

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please report security vulnerabilities responsibly via private email rather than opening a public GitHub issue:

- **Security Contact**: Govind Dubey (`govinddubeycse+pqblocks@gmail.com`)
- **GitHub**: `@MrGovindDubey` (`https://github.com/PQBlocks/ct-verify`)

Include:
1. Package version (`pqblocks-ct-verify`) and versions of `dilithium-py`, `SLH-DSA`, and `cryptography`.
2. Minimal reproduction script or malformed input vector.
3. Observed vs. expected behavior.

We acknowledge vulnerability reports within 48 hours and coordinate remediation and disclosure before publishing advisories.

## Scope

This package parses RFC 9162 / v0x02 Signed Certificate Timestamps and delegates cryptographic signature verification to `dilithium-py` (ML-DSA-65, FIPS 204), `SLH-DSA` (SLH-DSA-SHA2-128s, FIPS 205), and `cryptography` (ECDSA P-256 SHA-256). It is conformance-verified against Project Wycheproof and NIST ACVP test vectors; it is not FIPS 140-3 certified.
