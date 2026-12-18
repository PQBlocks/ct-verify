"""Targeted branch-coverage tests for parser.py and verifier.py."""

import sys

import pytest

from pqblocks_ct_verify.parser import (
    SCTParseError,
    _resolve_algorithm_identifier,
    parse_sct,
)
from pqblocks_ct_verify.verifier import (
    VerifyResult,
    _hint_bit_unpack,
    _load_ml_dsa_65,
    verify_ml_dsa_65,
)


class TestParserBranchCoverage:
    """Cover edge and truncation branches in parser.py."""

    def test_v0x00_too_short_for_log_id_timestamp(self):
        sct_bytes = b"\x00" + b"\x00" * 4
        with pytest.raises(SCTParseError) as exc:
            parse_sct(sct_bytes)
        assert exc.value.code == "unparseable_sct"

    def test_v0x02_extensions_length_truncated(self):
        log_id = b"\x00" * 32
        timestamp = (1234567890).to_bytes(8, "big")
        algo_id = (0x0905).to_bytes(2, "big")
        ext_len = (10).to_bytes(2, "big")
        sct_bytes = b"\x02" + algo_id + log_id + timestamp + ext_len
        with pytest.raises(SCTParseError) as exc:
            parse_sct(sct_bytes)
        assert exc.value.code == "unparseable_sct"

    def test_v0x02_extensions_data_truncated(self):
        log_id = b"\x00" * 32
        timestamp = (1234567890).to_bytes(8, "big")
        algo_id = (0x0905).to_bytes(2, "big")
        ext_len = (10).to_bytes(2, "big")
        ext_data = b"\x00" * 5
        sct_bytes = b"\x02" + algo_id + log_id + timestamp + ext_len + ext_data
        with pytest.raises(SCTParseError) as exc:
            parse_sct(sct_bytes)
        assert exc.value.code == "unparseable_sct"

    def test_v0x02_signature_length_truncated(self):
        log_id = b"\x00" * 32
        timestamp = (1234567890).to_bytes(8, "big")
        algo_id = (0x0905).to_bytes(2, "big")
        ext_len = (0).to_bytes(2, "big")
        sig_len = (100).to_bytes(2, "big")
        sct_bytes = b"\x02" + algo_id + log_id + timestamp + ext_len + sig_len
        with pytest.raises(SCTParseError) as exc:
            parse_sct(sct_bytes)
        assert exc.value.code == "unparseable_sct"

    def test_v0x02_signature_data_truncated(self):
        log_id = b"\x00" * 32
        timestamp = (1234567890).to_bytes(8, "big")
        algo_id = (0x0905).to_bytes(2, "big")
        ext_len = (0).to_bytes(2, "big")
        sig_len = (100).to_bytes(2, "big")
        sig_data = b"\x01" * 50
        sct_bytes = b"\x02" + algo_id + log_id + timestamp + ext_len + sig_len + sig_data
        with pytest.raises(SCTParseError) as exc:
            parse_sct(sct_bytes)
        assert exc.value.code == "unparseable_sct"

    def test_resolve_algorithm_identifier_known_mldsa(self):
        assert _resolve_algorithm_identifier(0x0905) == "ML-DSA-65"

    def test_resolve_algorithm_identifier_known_slhdsa(self):
        assert _resolve_algorithm_identifier(0x0911) == "SLH-DSA-SHA2-128s"

    def test_resolve_algorithm_identifier_unknown_returns_none(self):
        assert _resolve_algorithm_identifier(0xFFFF) is None


class TestVerifierBranchCoverage:
    """Cover VerifyResult validation and ImportError fallback branches."""

    def test_verify_result_invalid_status_raises(self):
        with pytest.raises(ValueError) as exc:
            VerifyResult(status="INVALID", error_code=None, detail="test")
        assert "Invalid status" in str(exc.value)

    def test_verify_result_pass_requires_none_error_code(self):
        with pytest.raises(ValueError) as exc:
            VerifyResult(status="PASS", error_code="tampered_signature", detail="test")
        assert "PASS result must have error_code=None" in str(exc.value)

    def test_verify_result_to_dict(self):
        r = VerifyResult(status="PASS", error_code=None, detail="")
        assert r.to_dict() == {"status": "PASS", "error_code": None, "detail": ""}

        r2 = VerifyResult(status="REJECT", error_code="invalid_signature", detail="bad sig")
        assert r2.to_dict() == {
            "status": "REJECT",
            "error_code": "invalid_signature",
            "detail": "bad sig",
        }

    def test_hint_bit_unpack_rejects_bad_length(self):
        assert _hint_bit_unpack(b"\x00" * 100) is False

    def test_load_ml_dsa_65_import_error(self, monkeypatch):
        saved = {k: v for k, v in sys.modules.items() if k.startswith("dilithium_py")}
        for k in saved:
            del sys.modules[k]

        class BlockedImporter:
            def find_spec(self, name, path, target=None):
                if name == "dilithium_py" or name.startswith("dilithium_py."):
                    raise ImportError("blocked for test")
                return None

        monkeypatch.setattr(sys, "meta_path", [BlockedImporter()] + list(sys.meta_path))

        try:
            with pytest.raises(ImportError):
                _load_ml_dsa_65()
        finally:
            sys.modules.update(saved)

    def test_verify_ml_dsa_65_library_unavailable(self, monkeypatch):
        saved = {k: v for k, v in sys.modules.items() if k.startswith("dilithium_py")}
        for k in saved:
            del sys.modules[k]

        class BlockedImporter:
            def find_spec(self, name, path, target=None):
                if name == "dilithium_py" or name.startswith("dilithium_py."):
                    raise ImportError("blocked for test")
                return None

        monkeypatch.setattr(sys, "meta_path", [BlockedImporter()] + list(sys.meta_path))

        try:
            result = verify_ml_dsa_65(b"m", b"\x00" * 3309, b"\x00" * 1952)
            assert result.status == "REJECT"
            assert result.error_code == "library_unavailable"
        finally:
            sys.modules.update(saved)
