"""Tests for the ML-DSA-65 (FIPS 204) verification wrapper."""

from pqblocks_ct_verify import VerifyResult, verify_ml_dsa_65
from pqblocks_ct_verify.verifier import MLDSA_65_HINT_SIZE, _hint_bit_unpack


class TestMLDSA65VerifyWrapper:
    """Contract and negative-case tests for verify_ml_dsa_65."""

    def _ml_dsa_65_keypair(self):
        """Generate a real ML-DSA-65 keypair using dilithium_py."""
        import dilithium_py.ml_dsa as mldsa

        m_cls = mldsa.ML_DSA_65
        pk, sk = m_cls.keygen()
        return pk, sk, m_cls

    def test_valid_signature_returns_pass(self):
        pk, sk, m_cls = self._ml_dsa_65_keypair()
        msg = b"CT SCT verification test vector"
        sig = m_cls.sign(sk, msg)
        result = verify_ml_dsa_65(msg, sig, pk)
        assert isinstance(result, VerifyResult)
        assert result.status == "PASS"
        assert result.error_code is None
        assert result.detail == ""

    def test_valid_signature_size_and_key_size(self):
        pk, sk, m_cls = self._ml_dsa_65_keypair()
        msg = b"size check"
        sig = m_cls.sign(sk, msg)
        assert len(pk) == 1952
        assert len(sig) == 3309
        result = verify_ml_dsa_65(msg, sig, pk)
        assert result.status == "PASS"

    def test_pk_size_mismatch_returns_error(self):
        pk, sk, m_cls = self._ml_dsa_65_keypair()
        msg = b"size check"
        sig = m_cls.sign(sk, msg)
        result = verify_ml_dsa_65(msg, sig, pk + b"\x00")
        assert result.status == "REJECT"
        assert result.error_code == "pk_size_mismatch"

    def test_sig_size_mismatch_returns_error(self):
        pk, sk, m_cls = self._ml_dsa_65_keypair()
        msg = b"size check"
        sig = m_cls.sign(sk, msg)
        result = verify_ml_dsa_65(msg, sig + b"\x00", pk)
        assert result.status == "REJECT"
        assert result.error_code == "sig_size_mismatch"

    def test_tampered_signature_returns_error(self):
        pk, sk, m_cls = self._ml_dsa_65_keypair()
        msg = b"tamper test"
        sig = m_cls.sign(sk, msg)
        bad = bytearray(sig)
        bad[0] ^= 0x01
        result = verify_ml_dsa_65(msg, bytes(bad), pk)
        assert result.status == "REJECT"
        assert result.error_code in ("tampered_signature", "invalid_signature")

    def test_known_bad_signature_returns_error(self):
        pk, _, _ = self._ml_dsa_65_keypair()
        result = verify_ml_dsa_65(b"known bad", b"\x00" * 3309, pk)
        assert result.status == "REJECT"
        assert result.error_code == "invalid_signature"

    def test_all_zero_key_and_sig_returns_reject(self):
        result = verify_ml_dsa_65(b"m", b"\x00" * 3309, b"\x00" * 1952)
        assert result.status == "REJECT"
        assert result.error_code in (
            "library_unavailable",
            "invalid_signature",
            "pk_size_mismatch",
            "sig_size_mismatch",
        )

    def test_return_is_verify_result_not_bool(self):
        pk, sk, m_cls = self._ml_dsa_65_keypair()
        sig = m_cls.sign(sk, b"type check")
        result = verify_ml_dsa_65(b"type check", sig, pk)
        assert not isinstance(result, bool)
        assert result.status == "PASS"

    def test_error_code_taxonomy_subset(self):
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
            None,
        }
        pk, sk, m_cls = self._ml_dsa_65_keypair()
        msg = b"taxonomy check"
        sig = m_cls.sign(sk, msg)
        for bad_sig in (b"\x00" * 3309, sig + b"\x00"):
            result = verify_ml_dsa_65(msg, bad_sig, pk)
            assert result.error_code in valid_codes

    def test_invalid_hint_encoding_returns_reject(self):
        """FIPS 204 Algorithm 8 step 3: malformed hint encoding must be rejected."""
        pk, sk, m_cls = self._ml_dsa_65_keypair()
        msg = b"hint encoding validation"
        sig = bytearray(m_cls.sign(sk, msg))
        sig[len(sig) - MLDSA_65_HINT_SIZE] = 0x01
        result = verify_ml_dsa_65(msg, bytes(sig), pk)
        assert result.status == "REJECT"
        assert result.error_code == "invalid_signature"

    def test_valid_signature_hint_encoding_is_well_formed(self):
        _, sk, m_cls = self._ml_dsa_65_keypair()
        sig = m_cls.sign(sk, b"hint well-formed")
        assert _hint_bit_unpack(sig[-MLDSA_65_HINT_SIZE:]) is True

    def test_context_mismatch_returns_reject(self):
        """FIPS 204 domain-separation context mismatch must be rejected."""
        pk, sk, m_cls = self._ml_dsa_65_keypair()
        msg = b"context check"
        sig = m_cls.sign(sk, msg, ctx=b"ct-log-v2")
        assert verify_ml_dsa_65(msg, sig, pk, ctx=b"ct-log-v2").status == "PASS"
        bad = verify_ml_dsa_65(msg, sig, pk, ctx=b"wrong-context")
        assert bad.status == "REJECT"
        assert bad.error_code == "invalid_signature"
