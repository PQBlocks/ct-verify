# Benchmarks (`pqblocks-ct-verify`)

## Methodology

Measurements below were recorded on the target codebase (`pqblocks-ct-verify==0.1.0`) in an isolated environment using `time.perf_counter_ns()` after 10 warm-up iterations per scenario:

- **Host Hardware**: `Intel(R) Core(TM) i5-10300H CPU @ 2.50GHz` (`8` logical CPUs, `Linux 7.3.7-2-cachyos`, `x86_64`)
- **Runtime**: CPython `3.13` with `dilithium-py`, `SLH-DSA`, and `cryptography`

## Parser Latency (`parse_sct`)

| Payload Profile | Total Wire Size | Warm-up / Timed Reps | Median (ms) | p99 (ms) |
|---|---:|---:|---:|---:|
| `0B_ext` | 111 B | 10 / 500 | 0.0014 | 0.0023 |
| `1952B_ext` | 2,063 B | 10 / 500 | 0.0017 | 0.0030 |
| `7856B_ext` | 7,967 B | 10 / 500 | 0.0018 | 0.0021 |
| `65535B_ext` | 65,646 B | 10 / 500 | 0.0032 | 0.0035 |

## End-to-End Verification Latency (`verify_sct`)

| Algorithm Profile | Warm-up / Timed Reps | Median (ms) | p99 (ms) |
|---|---:|---:|---:|
| `ML-DSA-65` (`v0x02`, `dilithium-py`) | 10 / 100 | 9.7918 | 14.5162 |
| `SLH-DSA-SHA2-128s` (`v0x02`, `SLH-DSA`) | 10 / 30 | 2.6888 | 3.3281 |
| `ECDSA P-256 SHA-256` (`v0x00`, `cryptography`) | 10 / 200 | 0.0796 | 0.0931 |

## Caveats

- `dilithium-py` is a pure-Python ML-DSA implementation; verification latency (`~9.8 ms` median) reflects pure-Python lattice arithmetic rather than a C/Rust native extension.
- `verify_sct` evaluates a single SCT per call; batch signature verification APIs are not implemented.
- CPU frequency scaling was not pinned during measurement.
