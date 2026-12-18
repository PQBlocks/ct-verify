"""Tests for the core SCT parser."""

import pytest

from pqblocks_ct_verify.parser import SCTParseError, parse_sct


class TestCoreSCTParser:
    """Core SCT parser wire-format and error-handling tests."""

    def test_version_0x02_parsing(self):
        """Parse a version 0x02 SCT with ML-DSA-65 algorithm identifier."""
        log_id = b"\x00" * 32
        timestamp = (1234567890).to_bytes(8, "big")
        sct_extensions = b"\x00\x00"
        signature = b"\x01" * 3309
        algo_id = (0x0905).to_bytes(2, "big")

        ext_len = len(sct_extensions).to_bytes(2, "big")
        sig_len = len(signature).to_bytes(2, "big")

        sct_bytes = (
            b"\x02" + algo_id + log_id + timestamp + ext_len + sct_extensions + sig_len + signature
        )

        result = parse_sct(sct_bytes)

        assert result["version"] == 0x02
        assert result["algorithm_identifier"] == "ML-DSA-65"
        assert result["log_id"] == log_id
        assert result["timestamp"] == 1234567890
        assert result["sct_extensions"] == sct_extensions
        assert result["signature"] == signature
        assert len(result["signature"]) == 3309

    def test_version_0x00_parsing_ecdsa_regression(self):
        """Parse a classical version 0x00 SCT (no algorithm identifier)."""
        log_id = b"\x00" * 32
        timestamp = (1234567890).to_bytes(8, "big")
        sct_extensions = b"\x00\x00"
        signature = b"\x02" * 70

        ext_len = len(sct_extensions).to_bytes(2, "big")
        sig_len = len(signature).to_bytes(2, "big")

        sct_bytes = b"\x00" + log_id + timestamp + ext_len + sct_extensions + sig_len + signature

        result = parse_sct(sct_bytes)

        assert result["version"] == 0x00
        assert result["algorithm_identifier"] is None
        assert result["log_id"] == log_id
        assert result["timestamp"] == 1234567890
        assert result["sct_extensions"] == sct_extensions
        assert result["signature"] == signature

    def test_version_0x02_slhdsa_parsing(self):
        """Parse a version 0x02 SCT with SLH-DSA-SHA2-128s signature (7856 bytes)."""
        log_id = b"\x00" * 32
        timestamp = (1234567890).to_bytes(8, "big")
        sct_extensions = b"\x00\x00"
        signature = b"\x03" * 7856
        algo_id = (0x0911).to_bytes(2, "big")

        ext_len = len(sct_extensions).to_bytes(2, "big")
        sig_len = len(signature).to_bytes(2, "big")

        sct_bytes = (
            b"\x02" + algo_id + log_id + timestamp + ext_len + sct_extensions + sig_len + signature
        )

        result = parse_sct(sct_bytes)

        assert result["version"] == 0x02
        assert result["algorithm_identifier"] == "SLH-DSA-SHA2-128s"
        assert len(result["signature"]) == 7856

    def test_empty_sct_raises_error(self):
        """Empty SCT (0 bytes) raises SCTParseError."""
        with pytest.raises(SCTParseError) as exc:
            parse_sct(b"")
        assert exc.value.code in ("bad_sct_version", "unparseable_sct")

    def test_str_input_raises_typed_parse_error(self):
        """Wrong-type input (str) raises typed SCTParseError."""
        with pytest.raises(SCTParseError) as exc:
            parse_sct("not_bytes")
        assert exc.value.code == "unparseable_sct"

    def test_int_input_raises_typed_parse_error(self):
        """Wrong-type input (int) raises typed SCTParseError."""
        with pytest.raises(SCTParseError) as exc:
            parse_sct(1234)
        assert exc.value.code == "unparseable_sct"

    def test_float_input_raises_typed_parse_error(self):
        """Wrong-type input (float) raises typed SCTParseError."""
        with pytest.raises(SCTParseError) as exc:
            parse_sct(1.5)
        assert exc.value.code == "unparseable_sct"

    def test_dict_input_raises_typed_parse_error(self):
        """Wrong-type input (dict) raises typed SCTParseError."""
        with pytest.raises(SCTParseError) as exc:
            parse_sct({"version": 2})
        assert exc.value.code == "unparseable_sct"

    def test_none_input_raises_typed_parse_error(self):
        """Wrong-type input (None) raises typed SCTParseError."""
        with pytest.raises(SCTParseError) as exc:
            parse_sct(None)
        assert exc.value.code == "unparseable_sct"

    def test_bytearray_input_is_accepted(self):
        """bytearray is accepted as valid bytes-like input."""
        log_id = b"\x00" * 32
        timestamp = (1234567890).to_bytes(8, "big")
        signature = b"\x01" * 3309
        algo_id = (0x0905).to_bytes(2, "big")
        sct_bytes = bytearray(
            b"\x02"
            + algo_id
            + log_id
            + timestamp
            + b"\x00\x00"
            + len(signature).to_bytes(2, "big")
            + signature
        )
        result = parse_sct(sct_bytes)
        assert result["version"] == 0x02
        assert result["algorithm_identifier"] == "ML-DSA-65"
        assert isinstance(result["log_id"], bytes)
        assert isinstance(result["signature"], bytes)

    def test_unknown_version_raises_error(self):
        """Unrecognised SCT version byte raises SCTParseError(bad_sct_version)."""
        sct_bytes = b"\xff" + b"\x00" * 40
        with pytest.raises(SCTParseError) as exc:
            parse_sct(sct_bytes)
        assert exc.value.code == "bad_sct_version"

    def test_version_0x02_missing_algorithm_identifier(self):
        """v0x02 SCT with 0x0000 codepoint parses with algorithm_identifier=None."""
        log_id = b"\x00" * 32
        timestamp = (1234567890).to_bytes(8, "big")
        sct_extensions = b"\x00\x00"
        signature = b"\x01" * 100
        algo_id = (0x0000).to_bytes(2, "big")

        ext_len = len(sct_extensions).to_bytes(2, "big")
        sig_len = len(signature).to_bytes(2, "big")

        sct_bytes = (
            b"\x02" + algo_id + log_id + timestamp + ext_len + sct_extensions + sig_len + signature
        )

        result = parse_sct(sct_bytes)

        assert result["version"] == 0x02
        assert result["algorithm_identifier"] is None

    def test_malformed_sct_too_short(self):
        """Truncated SCT wire bytes raise SCTParseError(unparseable_sct)."""
        sct_bytes = b"\x02\x00\x00"
        with pytest.raises(SCTParseError) as exc:
            parse_sct(sct_bytes)
        assert exc.value.code == "unparseable_sct"

    def test_trailing_bytes_rejected(self):
        """Trailing bytes after the signature vector raise SCTParseError(unparseable_sct)."""
        log_id = b"\x00" * 32
        timestamp = (1234567890).to_bytes(8, "big")
        algo_id = (0x0905).to_bytes(2, "big")
        signature = b"\x01" * 3309
        sct_bytes = (
            b"\x02"
            + algo_id
            + log_id
            + timestamp
            + b"\x00\x00"
            + len(signature).to_bytes(2, "big")
            + signature
            + b"\xde\xad\xbe\xef"
        )
        with pytest.raises(SCTParseError) as exc:
            parse_sct(sct_bytes)
        assert exc.value.code == "unparseable_sct"

    def test_returns_parsed_dict_structure(self):
        """Parsed output dictionary includes all expected fields."""
        log_id = b"\xaa" * 32
        timestamp = (1234567890).to_bytes(8, "big")
        sct_extensions = b"\x00\x00"
        signature = b"\x01" * 3309
        algo_id = (0x0905).to_bytes(2, "big")

        ext_len = len(sct_extensions).to_bytes(2, "big")
        sig_len = len(signature).to_bytes(2, "big")

        sct_bytes = (
            b"\x02" + algo_id + log_id + timestamp + ext_len + sct_extensions + sig_len + signature
        )

        result = parse_sct(sct_bytes)

        for key in (
            "version",
            "algorithm_identifier",
            "log_id",
            "timestamp",
            "sct_extensions",
            "signature",
            "pk",
        ):
            assert key in result

    def test_sct_extensions_parsing(self):
        """Parse non-empty sct_extensions vector."""
        log_id = b"\x00" * 32
        timestamp = (1234567890).to_bytes(8, "big")
        ext_data = b"\x00\x01\x00\x02\x00\x00"
        signature = b"\x01" * 3309
        algo_id = (0x0905).to_bytes(2, "big")

        ext_len = len(ext_data).to_bytes(2, "big")
        sig_len = len(signature).to_bytes(2, "big")

        sct_bytes = (
            b"\x02" + algo_id + log_id + timestamp + ext_len + ext_data + sig_len + signature
        )

        result = parse_sct(sct_bytes)
        assert result["sct_extensions"] == ext_data


class TestSCTParseError:
    """Tests for the SCTParseError exception class."""

    def test_error_has_code_and_message(self):
        err = SCTParseError("test message", "bad_sct_version")
        assert err.code == "bad_sct_version"
        assert str(err) == "test message"

    def test_error_codes_supported(self):
        valid_codes = {
            "bad_sct_version",
            "missing_algorithm_identifier",
            "tampered_public_key",
            "tampered_signature",
            "sig_size_mismatch",
            "pk_size_mismatch",
            "library_unavailable",
            "invalid_signature",
            "unparseable_sct",
        }
        for code in valid_codes:
            err = SCTParseError("test", code)
            assert err.code == code
