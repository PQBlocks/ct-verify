"""Example: parse_sct raises a typed error on malformed input."""

from pqblocks_ct_verify import SCTParseError, parse_sct


def main() -> None:
    for malformed, expected_code in (
        (b"", "unparseable_sct"),
        (b"\x99" + b"\x00" * 44, "bad_sct_version"),
    ):
        try:
            parse_sct(malformed)
            raise AssertionError("expected SCTParseError")
        except SCTParseError as exc:
            assert exc.code == expected_code, exc
    print("OK")


if __name__ == "__main__":
    main()
