"""ML-DSA-65 (FIPS 204), SLH-DSA-SHA2-128s (FIPS 205), and ECDSA P-256 verification wrappers.

All verification functions return a structured ``VerifyResult`` dataclass rather
than a bare boolean so callers can inspect deterministic rejection codes:
  - ``pk_size_mismatch``
  - ``sig_size_mismatch``
  - ``library_unavailable``
  - ``invalid_signature``

Parameter sizes:
  - ML-DSA-65 (FIPS 204 Table 2): pk = 1952 bytes, sig = 3309 bytes
  - SLH-DSA-SHA2-128s (FIPS 205 Table 2): pk = 32 bytes, sig = 7856 bytes
  - ECDSA P-256 / SHA-256: pk = 65 bytes (uncompressed SEC1 0x04 || X || Y), sig <= 72 bytes (DER)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

# FIPS 204 Table 2 parameter sizes for ML-DSA-65
PK_SIZE_MLDSA_65 = 1952
SIG_SIZE_MLDSA_65 = 3309

# FIPS 204 Table 1 hint parameters for ML-DSA-65
MLDSA_65_K = 6
MLDSA_65_L = 5
MLDSA_65_OMEGA = 55
MLDSA_65_HINT_SIZE = MLDSA_65_OMEGA + MLDSA_65_K  # 61 bytes

# FIPS 205 Table 2 parameter sizes for SLH-DSA-SHA2-128s
PK_SIZE_SLH_DSA_128S = 32
SIG_SIZE_SLH_DSA_128S = 7856

# ECDSA P-256 / SHA-256 sizes
PK_SIZE_ECDSA_P256 = 65
SIG_SIZE_ECDSA_P256_MAX = 72


@dataclass(frozen=True)
class VerifyResult:
    """Structured signature or SCT verification result.

    Attributes:
        status: ``"PASS"`` if verification succeeded; ``"REJECT"`` otherwise.
        error_code: Machine-readable rejection code, or ``None`` for ``PASS``.
        detail: Human-readable explanation (empty string for ``PASS``).
    """

    status: str
    error_code: Optional[str]
    detail: str

    def __post_init__(self) -> None:
        if self.status not in ("PASS", "REJECT"):
            raise ValueError(f"Invalid status: {self.status!r}")
        if self.status == "PASS" and self.error_code is not None:
            raise ValueError("PASS result must have error_code=None")

    def to_dict(self) -> dict:
        """Serialize the result to a JSON-compatible dictionary."""
        return {
            "status": self.status,
            "error_code": self.error_code,
            "detail": self.detail,
        }


def _load_ml_dsa_65():
    """Import the ML-DSA-65 backend from ``dilithium_py``."""
    try:
        import dilithium_py.ml_dsa as mldsa

        return mldsa.ML_DSA_65
    except ImportError as exc:
        raise ImportError(
            "dilithium_py not available; ML-DSA-65 verification requires the "
            "dilithium-py package."
        ) from exc


def _load_slh_dsa_128s():
    """Import the SLH-DSA-SHA2-128s parameter object from ``slhdsa``."""
    try:
        import slhdsa

        return slhdsa.sha2_128s
    except ImportError as exc:
        raise ImportError(
            "slhdsa not available; SLH-DSA-SHA2-128s verification requires the "
            "SLH-DSA package."
        ) from exc


def _hint_bit_unpack(
    y: bytes, k: int = MLDSA_65_K, omega: int = MLDSA_65_OMEGA
) -> bool:
    """FIPS 204 Algorithm 21 HintBitUnpack validation for ML-DSA-65.

    Enforces canonical hint encoding per FIPS 204 Algorithm 8 step 3 so malformed
    hint regions are rejected even if the underlying library omits this check.
    """
    if len(y) != omega + k:
        return False
    index = 0
    for i in range(k):
        if y[omega + i] < index or y[omega + i] > omega:
            return False
        first = index
        while index < y[omega + i]:
            if index > first and y[index - 1] >= y[index]:
                return False
            index += 1
    for i in range(index, omega):
        if y[i] != 0:
            return False
    return True


def verify_ml_dsa_65(
    message: bytes,
    signature: bytes,
    public_key: bytes,
    ctx: bytes = b"",
) -> VerifyResult:
    """Verify an ML-DSA-65 (FIPS 204) signature.

    Args:
        message: Signed message bytes.
        signature: Raw ML-DSA-65 signature bytes (3309 bytes).
        public_key: Raw ML-DSA-65 public key bytes (1952 bytes).
        ctx: Optional FIPS 204 domain-separation context string (default empty).

    Returns:
        VerifyResult with status ``PASS`` or ``REJECT``.
    """
    if public_key is None or len(public_key) != PK_SIZE_MLDSA_65:
        return VerifyResult(
            status="REJECT",
            error_code="pk_size_mismatch",
            detail=(
                f"ML-DSA-65 public key must be {PK_SIZE_MLDSA_65} bytes, got "
                f"{0 if public_key is None else len(public_key)}"
            ),
        )

    if signature is None or len(signature) != SIG_SIZE_MLDSA_65:
        return VerifyResult(
            status="REJECT",
            error_code="sig_size_mismatch",
            detail=(
                f"ML-DSA-65 signature must be {SIG_SIZE_MLDSA_65} bytes, got "
                f"{0 if signature is None else len(signature)}"
            ),
        )

    try:
        mldsa_65 = _load_ml_dsa_65()
    except ImportError as exc:
        return VerifyResult(
            status="REJECT",
            error_code="library_unavailable",
            detail=str(exc),
        )

    hint_bytes = signature[-MLDSA_65_HINT_SIZE:]
    if not _hint_bit_unpack(hint_bytes):
        return VerifyResult(
            status="REJECT",
            error_code="invalid_signature",
            detail="ML-DSA-65 signature hint encoding is malformed (FIPS 204 Alg. 8 step 3)",
        )

    try:
        ok = bool(mldsa_65.verify(public_key, message, signature, ctx=ctx))
    except Exception as exc:
        return VerifyResult(
            status="REJECT",
            error_code="invalid_signature",
            detail=f"ML-DSA-65 verify raised: {exc}",
        )

    if ok:
        return VerifyResult(status="PASS", error_code=None, detail="")
    return VerifyResult(
        status="REJECT",
        error_code="invalid_signature",
        detail="ML-DSA-65 signature verification returned False",
    )


def verify_slh_dsa_sha2_128s(
    message: bytes,
    signature: bytes,
    public_key: bytes,
    ctx: Optional[bytes] = None,
) -> VerifyResult:
    """Verify an SLH-DSA-SHA2-128s (FIPS 205) signature.

    Args:
        message: Signed message bytes.
        signature: Raw SLH-DSA-SHA2-128s signature bytes (7856 bytes).
        public_key: Raw SLH-DSA-SHA2-128s public key bytes (32 bytes).
        ctx: Optional FIPS 205 Pure SLH-DSA context string. When ``None`` (the
            default), verifies a bare/internal SLH-DSA signature (``PublicKey.verify``);
            when provided as ``bytes``, verifies using Pure SLH-DSA (``PublicKey.verify_pure``).

    Returns:
        VerifyResult with status ``PASS`` or ``REJECT``.
    """
    if public_key is None or len(public_key) != PK_SIZE_SLH_DSA_128S:
        return VerifyResult(
            status="REJECT",
            error_code="pk_size_mismatch",
            detail=(
                f"SLH-DSA-SHA2-128s public key must be {PK_SIZE_SLH_DSA_128S} bytes, got "
                f"{0 if public_key is None else len(public_key)}"
            ),
        )

    if signature is None or len(signature) != SIG_SIZE_SLH_DSA_128S:
        return VerifyResult(
            status="REJECT",
            error_code="sig_size_mismatch",
            detail=(
                f"SLH-DSA-SHA2-128s signature must be {SIG_SIZE_SLH_DSA_128S} bytes, got "
                f"{0 if signature is None else len(signature)}"
            ),
        )

    try:
        par = _load_slh_dsa_128s()
    except ImportError as exc:
        return VerifyResult(
            status="REJECT",
            error_code="library_unavailable",
            detail=str(exc),
        )

    try:
        import slhdsa

        pk_obj = slhdsa.PublicKey.from_digest(public_key, par)
        if ctx is None:
            ok = bool(pk_obj.verify(message, signature))
        else:
            ok = bool(pk_obj.verify_pure(message, signature, ctx=ctx))
    except Exception as exc:
        return VerifyResult(
            status="REJECT",
            error_code="invalid_signature",
            detail=f"SLH-DSA-SHA2-128s verify raised: {exc}",
        )

    if ok:
        return VerifyResult(status="PASS", error_code=None, detail="")
    return VerifyResult(
        status="REJECT",
        error_code="invalid_signature",
        detail="SLH-DSA-SHA2-128s signature verification returned False",
    )


def verify_ecdsa_p256_sha256(
    message: bytes,
    signature: bytes,
    public_key: bytes,
) -> VerifyResult:
    """Verify an ECDSA P-256 SHA-256 signature for classical v0x00 SCTs.

    Args:
        message: Signed message bytes.
        signature: DER-encoded ECDSA signature bytes (1..72 bytes).
        public_key: Uncompressed P-256 public key bytes (65 bytes, ``0x04 || X || Y``).

    Returns:
        VerifyResult with status ``PASS`` or ``REJECT``.
    """
    if public_key is None or len(public_key) != PK_SIZE_ECDSA_P256:
        return VerifyResult(
            status="REJECT",
            error_code="pk_size_mismatch",
            detail=(
                f"ECDSA P-256 public key must be {PK_SIZE_ECDSA_P256} bytes (uncompressed), got "
                f"{0 if public_key is None else len(public_key)}"
            ),
        )

    if signature is None or len(signature) == 0 or len(signature) > SIG_SIZE_ECDSA_P256_MAX:
        return VerifyResult(
            status="REJECT",
            error_code="sig_size_mismatch",
            detail=(
                f"ECDSA P-256 signature must be 1..{SIG_SIZE_ECDSA_P256_MAX} bytes (DER), got "
                f"{0 if signature is None else len(signature)}"
            ),
        )

    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
    except ImportError as exc:
        return VerifyResult(
            status="REJECT",
            error_code="library_unavailable",
            detail=f"cryptography not available: {exc}",
        )

    try:
        if public_key[0] != 0x04:
            return VerifyResult(
                status="REJECT",
                error_code="pk_size_mismatch",
                detail=(
                    "ECDSA P-256 public key must start with 0x04 (uncompressed), "
                    f"got 0x{public_key[0]:02x}"
                ),
            )
        pk_obj = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public_key)
    except Exception as exc:
        return VerifyResult(
            status="REJECT",
            error_code="invalid_signature",
            detail=f"ECDSA P-256 public key reconstruction failed: {exc}",
        )

    try:
        pk_obj.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        return VerifyResult(status="PASS", error_code=None, detail="")
    except InvalidSignature:
        return VerifyResult(
            status="REJECT",
            error_code="invalid_signature",
            detail="ECDSA P-256 SHA-256 signature verification returned False",
        )
    except Exception as exc:
        return VerifyResult(
            status="REJECT",
            error_code="invalid_signature",
            detail=f"ECDSA P-256 verify raised: {exc}",
        )
