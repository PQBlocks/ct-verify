"""pqblocks_ct_verify - Post-quantum CT SCT verification SDK."""

from .parser import (
    ALGORITHM_MAP,
    AlgorithmIdentifier,
    ParsedSCT,
    SCTParseError,
    parse_sct,
)
from .verifier import (
    PK_SIZE_ECDSA_P256,
    PK_SIZE_MLDSA_65,
    PK_SIZE_SLH_DSA_128S,
    SIG_SIZE_ECDSA_P256_MAX,
    SIG_SIZE_MLDSA_65,
    SIG_SIZE_SLH_DSA_128S,
    VerifyResult,
    verify_ecdsa_p256_sha256,
    verify_ml_dsa_65,
    verify_slh_dsa_sha2_128s,
)

__all__ = [
    "parse_sct",
    "SCTParseError",
    "AlgorithmIdentifier",
    "ALGORITHM_MAP",
    "ParsedSCT",
    "verify_ml_dsa_65",
    "verify_slh_dsa_sha2_128s",
    "verify_ecdsa_p256_sha256",
    "verify_sct",
    "VerifyResult",
    "PK_SIZE_MLDSA_65",
    "SIG_SIZE_MLDSA_65",
    "PK_SIZE_SLH_DSA_128S",
    "SIG_SIZE_SLH_DSA_128S",
    "PK_SIZE_ECDSA_P256",
    "SIG_SIZE_ECDSA_P256_MAX",
]

__version__ = "0.1.0"


def verify_sct(sct_data: bytes, public_key: bytes, log_checkpoint: bytes) -> VerifyResult:
    """Verify a Certificate Transparency SCT and check checkpoint freshness.

    Args:
        sct_data: Raw SCT wire bytes (v0x00 ECDSA or v0x02 ML-DSA-65 / SLH-DSA-SHA2-128s).
        public_key: Raw log public key bytes matching the SCT algorithm.
        log_checkpoint: Big-endian unsigned integer timestamp bytes representing
            the current log checkpoint.

    Returns:
        VerifyResult with ``status == "PASS"`` on success or ``status == "REJECT"``
        with a non-null ``error_code`` on any parsing, freshness, or signature error.
    """
    try:
        parsed_sct = parse_sct(sct_data)

        if not isinstance(log_checkpoint, (bytes, bytearray)) or len(log_checkpoint) == 0:
            return VerifyResult(
                status="REJECT",
                error_code="checkpoint_malformed",
                detail="Log checkpoint bytes must be a non-empty big-endian integer timestamp.",
            )

        sct_timestamp = parsed_sct["timestamp"]
        checkpoint_timestamp = int.from_bytes(log_checkpoint, "big")

        if sct_timestamp > checkpoint_timestamp:
            return VerifyResult(
                status="REJECT",
                error_code="freshness_violation",
                detail="SCT timestamp is later than provided log checkpoint.",
            )

        tbs_len = (
            1
            + (2 if parsed_sct["version"] == 0x02 else 0)
            + 32
            + 8
            + 2
            + len(parsed_sct["sct_extensions"])
        )
        signed_payload = bytes(sct_data[:tbs_len])
        signature = bytes(parsed_sct["signature"])

        algo_id = parsed_sct.get("algorithm_identifier")

        if parsed_sct["version"] == 0x00 and algo_id is None:
            return verify_ecdsa_p256_sha256(signed_payload, signature, public_key)
        if algo_id == "ML-DSA-65":
            return verify_ml_dsa_65(signed_payload, signature, public_key)
        if algo_id == "SLH-DSA-SHA2-128s":
            return verify_slh_dsa_sha2_128s(signed_payload, signature, public_key)
        return VerifyResult(
            status="REJECT",
            error_code="missing_algorithm_identifier",
            detail="SCT contains an unknown or missing algorithm identifier.",
        )

    except SCTParseError as exc:
        return VerifyResult(status="REJECT", error_code=exc.code, detail=str(exc))
    except Exception as exc:
        return VerifyResult(
            status="REJECT",
            error_code="internal_error",
            detail=f"Unexpected internal error during verification: {type(exc).__name__}: {exc}",
        )
