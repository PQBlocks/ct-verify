"""Public API contract tests for pqblocks_ct_verify."""

from pqblocks_ct_verify import SCTParseError, VerifyResult, parse_sct, verify_sct


def test_verify_sct_api_returns_structured_result():
    """Verify the top-level verify_sct API exists and returns a VerifyResult."""
    sig = b"\x01" * 3309
    sct_bytes = (
        b"\x02"
        + (0x0905).to_bytes(2, "big")
        + b"\x00" * 32
        + (1234567890).to_bytes(8, "big")
        + b"\x00\x00"
        + len(sig).to_bytes(2, "big")
        + sig
    )
    pk = b"\x01" * 1952
    checkpoint = (1234567900).to_bytes(8, "big")

    parsed = parse_sct(sct_bytes)
    assert parsed["algorithm_identifier"] == "ML-DSA-65"

    result = verify_sct(sct_bytes, pk, checkpoint)
    assert isinstance(result, VerifyResult)
    assert result.status == "REJECT"
    assert result.error_code == "invalid_signature"


def test_sct_parse_error_exported():
    assert issubclass(SCTParseError, Exception)
