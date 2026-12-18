"""CLI entry point for pqblocks-ct-verify (`verify-sct`).

Usage:
  verify-sct --sct-file <path-or-hex> --checkpoint <hex> [--public-key <path-or-hex>]
  verify-sct <sct-file> --checkpoint <hex> [--public-key <path-or-hex>]

Exit codes:
  0 = PASS (VerifyResult.status == "PASS")
  1 = REJECT (VerifyResult.status == "REJECT"; error_code/detail on stderr)
  2 = malformed input (unparseable SCT, wrong argument count, file not found,
      invalid hex)
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional

from . import verify_sct
from .parser import SCTParseError, parse_sct

EXIT_PASS = 0
EXIT_REJECT = 1
EXIT_MALFORMED = 2

EXIT_CODE_TABLE = """Exit codes:
  0 = PASS (VerifyResult.status == "PASS")
  1 = REJECT (VerifyResult.status == "REJECT"; error_code/detail on stderr)
  2 = malformed input (unparseable SCT, wrong argument count, file not found, invalid hex)"""


def _read_path_or_hex(value: str, what: str) -> bytes:
    """Auto-detect an existing file path or hex-encoded byte string."""
    if os.path.isfile(value):
        with open(value, "rb") as fh:
            return fh.read()
    try:
        return bytes.fromhex(value)
    except ValueError:
        raise ValueError(f"--{what}: not an existing file and not valid hex: {value!r}")


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser with exit-code documentation."""
    parser = argparse.ArgumentParser(
        prog="verify-sct",
        description="Verify a CT Signed Certificate Timestamp (SCT).",
        epilog=EXIT_CODE_TABLE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--sct-file",
        dest="sct_file",
        default=None,
        help="raw SCT bytes as a file path OR hex string (auto-detected)",
    )
    parser.add_argument(
        "--checkpoint",
        dest="checkpoint",
        required=True,
        help="log checkpoint bytes, hex string",
    )
    parser.add_argument(
        "--public-key",
        dest="public_key",
        default=None,
        help="log public key bytes as a file path OR hex string (auto-detected)",
    )
    parser.add_argument(
        "sct_positional",
        nargs="?",
        default=None,
        metavar="SCT-FILE",
        help="positional alias for --sct-file",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Console-script entry point returning an explicit exit code."""
    if argv is None:
        argv = sys.argv[1:]
    argv = list(argv)
    if argv and argv[0] == "verify-sct":
        argv = argv[1:]

    parser = build_parser()
    args = parser.parse_args(argv)

    sct_arg = args.sct_file if args.sct_file is not None else args.sct_positional
    if sct_arg is None:
        print("error: missing --sct-file (or positional <sct-file>)", file=sys.stderr)
        parser.print_help(sys.stderr)
        return EXIT_MALFORMED

    try:
        sct_data = _read_path_or_hex(sct_arg, "sct-file")
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_MALFORMED

    try:
        checkpoint = bytes.fromhex(args.checkpoint)
    except ValueError:
        print(f"error: --checkpoint is not valid hex: {args.checkpoint!r}", file=sys.stderr)
        return EXIT_MALFORMED

    if args.public_key is not None:
        try:
            public_key = _read_path_or_hex(args.public_key, "public-key")
        except (ValueError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_MALFORMED
    else:
        public_key = b""

    try:
        parse_sct(sct_data)
    except SCTParseError as exc:
        print(f"error: malformed SCT ({exc.code}): {exc}", file=sys.stderr)
        return EXIT_MALFORMED

    result = verify_sct(sct_data, public_key, checkpoint)
    if result.status == "PASS":
        print("PASS")
        return EXIT_PASS
    print(
        f"REJECT error_code={result.error_code} detail={result.detail}",
        file=sys.stderr,
    )
    return EXIT_REJECT


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
