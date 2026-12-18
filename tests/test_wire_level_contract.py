"""Wire-level contract tests for verify_sct and the verify-sct CLI."""

import os
import subprocess
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from dilithium_py.ml_dsa import ML_DSA_65

from pqblocks_ct_verify import VerifyResult, verify_sct
from pqblocks_ct_verify.parser import AlgorithmIdentifier

_SRC_DIR = str(Path(__file__).resolve().parent.parent / "src")


def _cli_env() -> dict[str, str]:
    env = dict(os.environ)
    prev = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = _SRC_DIR if not prev else f"{_SRC_DIR}{os.pathsep}{prev}"
    return env


def build_v0x02_sct(
    algo_id_codepoint=AlgorithmIdentifier.ML_DSA_65,
    signature=b"\x01" * 3309,
    log_id=b"\x00" * 32,
    timestamp=1234567890,
    sct_extensions=b"",
):
    """Build a valid v0x02 SCT wire-format byte string."""
    algo_bytes = int(algo_id_codepoint).to_bytes(2, "big")
    ext_len = len(sct_extensions).to_bytes(2, "big")
    sig_len = len(signature).to_bytes(2, "big")

    return (
        b"\x02"
        + algo_bytes
        + log_id
        + timestamp.to_bytes(8, "big")
        + ext_len
        + sct_extensions
        + sig_len
        + signature
    )


def _signed_v0x02_mldsa_sct(log_id=b"\x00" * 32, timestamp=1234567890, sct_extensions=b""):
    """Build a cryptographically signed v0x02 ML-DSA-65 SCT and 1952-byte public key."""
    pk, sk = ML_DSA_65.keygen()
    tbs = (
        b"\x02"
        + int(AlgorithmIdentifier.ML_DSA_65).to_bytes(2, "big")
        + log_id
        + timestamp.to_bytes(8, "big")
        + len(sct_extensions).to_bytes(2, "big")
        + sct_extensions
    )
    sig = ML_DSA_65.sign(sk, tbs)
    return tbs + len(sig).to_bytes(2, "big") + sig, pk


def _signed_v0x00_ecdsa_sct(log_id=b"\x00" * 32, timestamp=1234567890, sct_extensions=b""):
    """Build a cryptographically signed v0x00 ECDSA P-256 SCT and 65-byte uncompressed public key."""
    sk = ec.generate_private_key(ec.SECP256R1())
    pk = sk.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    tbs = (
        b"\x00"
        + log_id
        + timestamp.to_bytes(8, "big")
        + len(sct_extensions).to_bytes(2, "big")
        + sct_extensions
    )
    sig = sk.sign(tbs, ec.ECDSA(hashes.SHA256()))
    return tbs + len(sig).to_bytes(2, "big") + sig, pk


class TestWireLevelContract:
    """Wire-level contract tests for verify_sct and verify-sct CLI."""

    def test_cli_valid_sct_returns_exit_0(self):
        sct_bytes, pk = _signed_v0x02_mldsa_sct()
        checkpoint = b"\x01" * 32

        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "pqblocks_ct_verify.cli",
                "--sct-file",
                sct_bytes.hex(),
                "--checkpoint",
                checkpoint.hex(),
                "--public-key",
                pk.hex(),
            ],
            env=_cli_env(),
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, f"Expected exit 0, got {result.returncode}: {result.stderr}"
        assert "PASS" in result.stdout

    def test_cli_freshness_violation_returns_exit_1(self):
        sct_bytes, pk = _signed_v0x02_mldsa_sct(timestamp=9999999999)
        checkpoint = (1234567890).to_bytes(8, "big")

        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "pqblocks_ct_verify.cli",
                "--sct-file",
                sct_bytes.hex(),
                "--checkpoint",
                checkpoint.hex(),
                "--public-key",
                pk.hex(),
            ],
            env=_cli_env(),
            capture_output=True,
            text=True,
        )
        assert result.returncode == 1, f"Expected exit 1, got {result.returncode}: {result.stderr}"
        assert "freshness_violation" in result.stderr

    def test_cli_malformed_sct_returns_exit_2(self):
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "pqblocks_ct_verify.cli",
                "--sct-file",
                "not-hex-!!!",
                "--checkpoint",
                "01" * 32,
            ],
            env=_cli_env(),
            capture_output=True,
            text=True,
        )
        assert result.returncode == 2, f"Expected exit 2, got {result.returncode}: {result.stderr}"

    def test_cli_missing_checkpoint_returns_exit_2(self):
        sct_bytes = build_v0x02_sct()
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "pqblocks_ct_verify.cli",
                "--sct-file",
                sct_bytes.hex(),
            ],
            env=_cli_env(),
            capture_output=True,
            text=True,
        )
        assert result.returncode == 2, f"Expected exit 2, got {result.returncode}: {result.stderr}"

    def test_wire_contract_via_public_api(self):
        sct_bytes, pk = _signed_v0x02_mldsa_sct()
        checkpoint = b"\x01" * 32

        result = verify_sct(sct_bytes, pk, checkpoint)
        assert isinstance(result, VerifyResult)
        assert result.status == "PASS", result

    def test_ecdsa_v0x00_regression_guard_passes(self):
        sct_bytes, pk = _signed_v0x00_ecdsa_sct()
        checkpoint = b"\x01" * 32

        res = verify_sct(sct_bytes, pk, checkpoint)
        assert res.status == "PASS", res

        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "pqblocks_ct_verify.cli",
                "--sct-file",
                sct_bytes.hex(),
                "--checkpoint",
                checkpoint.hex(),
                "--public-key",
                pk.hex(),
            ],
            env=_cli_env(),
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 0, f"Expected exit 0 for v0x00 ECDSA: {proc.stderr}"

    def test_tampered_pk_rejects(self):
        sct_bytes, pk = _signed_v0x02_mldsa_sct()
        tampered_pk = bytes([pk[0] ^ 0x01]) + pk[1:]
        checkpoint = b"\x01" * 32

        res = verify_sct(sct_bytes, tampered_pk, checkpoint)
        assert res.status == "REJECT"
        assert res.error_code == "invalid_signature"

        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "pqblocks_ct_verify.cli",
                "--sct-file",
                sct_bytes.hex(),
                "--checkpoint",
                checkpoint.hex(),
                "--public-key",
                tampered_pk.hex(),
            ],
            env=_cli_env(),
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 1

    def test_missing_algo_id_v0x02_rejects(self):
        sct_bytes, pk = _signed_v0x02_mldsa_sct()
        bad_sct = b"\x02\x00\x00" + sct_bytes[3:]
        checkpoint = b"\x01" * 32

        res = verify_sct(bad_sct, pk, checkpoint)
        assert res.status == "REJECT"
        assert res.error_code == "missing_algorithm_identifier"
