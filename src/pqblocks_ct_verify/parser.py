"""SCT (Signed Certificate Timestamp) parser for pqblocks-ct-verify.

Parses RFC 9162 §10.1.2 SCT structures extended with an explicit v0x02 profile
carrying a 2-byte post-quantum algorithm identifier codepoint for CNSA 2.0
deployments (ML-DSA-65 and SLH-DSA-SHA2-128s).

Wire format:
  v0x02: version(1) || algo_id(2 BE) || log_id(32) || timestamp(8 BE)
         || extensions_len(2 BE) || extensions || sig_len(2 BE) || signature
  v0x00: version(1) || log_id(32) || timestamp(8 BE) || extensions_len(2 BE)
         || extensions || sig_len(2 BE) || signature
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import IntEnum
from typing import Optional


class AlgorithmIdentifier(IntEnum):
    """Supported post-quantum SCT algorithm codepoints."""

    ML_DSA_65 = 0x0905
    SLH_DSA_SHA2_128S = 0x0911


ALGORITHM_MAP: dict[int, Optional[str]] = {
    0x0905: "ML-DSA-65",
    0x0911: "SLH-DSA-SHA2-128s",
    0x0000: None,
}


class SCTParseError(Exception):
    """Error raised when SCT wire parsing fails.

    Error codes:
      - bad_sct_version: version byte not 0x00 or 0x02
      - unparseable_sct: SCT bytes malformed, truncated, wrong type, or trailing bytes
    """

    def __init__(self, message: str, code: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass
class ParsedSCT:
    """Parsed SCT structure."""

    version: int
    algorithm_identifier: Optional[str]
    log_id: bytes
    timestamp: int
    sct_extensions: bytes
    signature: bytes
    pk: Optional[bytes] = None


def parse_sct(data: bytes | bytearray) -> dict:
    """Parse an SCT from wire-format bytes.

    Args:
        data: Raw SCT bytes (v0x00 RFC 9162 or v0x02 PQC-extended profile).

    Returns:
        Dictionary with keys: version, algorithm_identifier, log_id,
        timestamp, sct_extensions, signature, pk.

    Raises:
        SCTParseError: If input is non-bytes, empty, truncated, has trailing
            bytes after the signature, or uses an unsupported version byte.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise SCTParseError(
            f"Input must be bytes or bytearray, got {type(data).__name__}",
            "unparseable_sct",
        )
    if not data:
        raise SCTParseError("Empty SCT data", "unparseable_sct")

    version = data[0]
    if version not in (0x00, 0x02):
        raise SCTParseError(f"Bad SCT version: 0x{version:02x}", "bad_sct_version")

    pos = 1

    if version == 0x02:
        if len(data) < pos + 2 + 32 + 8:
            raise SCTParseError("SCT too short for v0x02 header", "unparseable_sct")

        algo_id_codepoint = struct.unpack("!H", data[pos : pos + 2])[0]
        pos += 2
        algorithm_identifier = _resolve_algorithm_identifier(algo_id_codepoint)
    else:
        if len(data) < pos + 32 + 8:
            raise SCTParseError("SCT too short for v0x00 header", "unparseable_sct")
        algorithm_identifier = None

    log_id = bytes(data[pos : pos + 32])
    pos += 32

    timestamp = struct.unpack("!Q", data[pos : pos + 8])[0]
    pos += 8

    # extensions_len(2 BE) || extensions
    if len(data) < pos + 2:
        raise SCTParseError("SCT too short for extensions length", "unparseable_sct")

    ext_len = struct.unpack("!H", data[pos : pos + 2])[0]
    pos += 2

    if len(data) < pos + ext_len:
        raise SCTParseError("SCT too short for extensions data", "unparseable_sct")

    sct_extensions = bytes(data[pos : pos + ext_len])
    pos += ext_len

    # sig_len(2 BE) || signature
    if len(data) < pos + 2:
        raise SCTParseError("SCT too short for signature length", "unparseable_sct")

    sig_len = struct.unpack("!H", data[pos : pos + 2])[0]
    pos += 2

    if len(data) < pos + sig_len:
        raise SCTParseError("SCT too short for signature data", "unparseable_sct")

    if pos + sig_len != len(data):
        raise SCTParseError(
            f"Trailing bytes after SCT signature: expected {pos + sig_len} bytes, got {len(data)}",
            "unparseable_sct",
        )

    signature = bytes(data[pos : pos + sig_len])

    return {
        "version": version,
        "algorithm_identifier": algorithm_identifier,
        "log_id": log_id,
        "timestamp": timestamp,
        "sct_extensions": sct_extensions,
        "signature": signature,
        "pk": None,
    }


def _resolve_algorithm_identifier(codepoint: int) -> Optional[str]:
    """Resolve an algorithm codepoint to its canonical identifier string."""
    if codepoint == 0x0000:
        return None
    return ALGORITHM_MAP.get(codepoint)
