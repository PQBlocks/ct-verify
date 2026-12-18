"""Tests for SLH-DSA-SHA2-128s, ECDSA P-256, checkpoint validation, and CLI paths."""

import os
import subprocess
import sys
from pathlib import Path

import slhdsa
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from pqblocks_ct_verify import (
    VerifyResult,
    verify_ecdsa_p256_sha256,
    verify_sct,
    verify_slh_dsa_sha2_128s,
)
from pqblocks_ct_verify.cli import main as cli_main
from pqblocks_ct_verify.parser import AlgorithmIdentifier

_ROOT = Path(__file__).resolve().parent.parent
_SRC = _ROOT / "src"


def _cli_env() -> dict[str, str]:
    env = dict(os.environ)
    prev = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(_SRC) if not prev else f"{_SRC}{os.pathsep}{prev}"
    return env


def _signed_v0x02_slhdsa_sct(log_id=b"\x00" * 32, timestamp=1234567890, sct_extensions=b""):
    kp = slhdsa.KeyPair.gen(slhdsa.sha2_128s)
    pk = kp.pub.digest()
    tbs = (
        b"\x02"
        + int(AlgorithmIdentifier.SLH_DSA_SHA2_128S).to_bytes(2, "big")
        + log_id
        + timestamp.to_bytes(8, "big")
        + len(sct_extensions).to_bytes(2, "big")
        + sct_extensions
    )
    sig = kp.sign(tbs)
    return tbs + len(sig).to_bytes(2, "big") + sig, pk


class TestSLHDSAWrapper:
    """Real keygen/sign/verify and negative tests for SLH-DSA-SHA2-128s."""

    def test_valid_bare_signature_passes(self):
        kp = slhdsa.KeyPair.gen(slhdsa.sha2_128s)
        msg = b"slh-dsa ct sct test"
        sig = kp.sign(msg)
        pk = kp.pub.digest()
        assert len(pk) == 32
        assert len(sig) == 7856
        res = verify_slh_dsa_sha2_128s(msg, sig, pk)
        assert isinstance(res, VerifyResult)
        assert res.status == "PASS"
        assert res.error_code is None

    def test_valid_pure_signature_with_context_passes_and_wrong_ctx_rejects(self):
        kp = slhdsa.KeyPair.gen(slhdsa.sha2_128s)
        msg = b"slh-dsa pure ctx test"
        sig = kp.sign_pure(msg, ctx=b"ct-v2")
        pk = kp.pub.digest()

        ok = verify_slh_dsa_sha2_128s(msg, sig, pk, ctx=b"ct-v2")
        assert ok.status == "PASS"

        bad = verify_slh_dsa_sha2_128s(msg, sig, pk, ctx=b"other")
        assert bad.status == "REJECT"
        assert bad.error_code == "invalid_signature"

    def test_tampered_signature_rejects(self):
        kp = slhdsa.KeyPair.gen(slhdsa.sha2_128s)
        msg = b"tampered slh-dsa"
        sig = bytearray(kp.sign(msg))
        sig[10] ^= 0xFF
        res = verify_slh_dsa_sha2_128s(msg, bytes(sig), kp.pub.digest())
        assert res.status == "REJECT"
        assert res.error_code == "invalid_signature"

    def test_tampered_public_key_rejects(self):
        kp = slhdsa.KeyPair.gen(slhdsa.sha2_128s)
        msg = b"wrong pk slh-dsa"
        sig = kp.sign(msg)
        pk = bytearray(kp.pub.digest())
        pk[0] ^= 0x01
        res = verify_slh_dsa_sha2_128s(msg, sig, bytes(pk))
        assert res.status == "REJECT"
        assert res.error_code == "invalid_signature"

    def test_size_mismatches_reject(self):
        res_pk = verify_slh_dsa_sha2_128s(b"m", b"\x00" * 7856, b"\x00" * 31)
        assert res_pk.status == "REJECT"
        assert res_pk.error_code == "pk_size_mismatch"

        res_sig = verify_slh_dsa_sha2_128s(b"m", b"\x00" * 100, b"\x00" * 32)
        assert res_sig.status == "REJECT"
        assert res_sig.error_code == "sig_size_mismatch"

    def test_slhdsa_library_unavailable(self, monkeypatch):
        saved = {k: v for k, v in sys.modules.items() if k.startswith("slhdsa")}
        for k in saved:
            del sys.modules[k]

        class BlockedImporter:
            def find_spec(self, name, path, target=None):
                if name == "slhdsa" or name.startswith("slhdsa."):
                    raise ImportError("blocked for test")
                return None

        monkeypatch.setattr(sys, "meta_path", [BlockedImporter()] + list(sys.meta_path))
        try:
            res = verify_slh_dsa_sha2_128s(b"m", b"\x00" * 7856, b"\x00" * 32)
            assert res.status == "REJECT"
            assert res.error_code == "library_unavailable"
        finally:
            sys.modules.update(saved)

    def test_verify_sct_v0x02_slhdsa_end_to_end(self):
        sct_bytes, pk = _signed_v0x02_slhdsa_sct()
        checkpoint = (1234567899).to_bytes(8, "big")
        res = verify_sct(sct_bytes, pk, checkpoint)
        assert res.status == "PASS", res


class TestECDSAAndCheckpointGuards:
    """Tests for ECDSA P-256 negative paths and checkpoint validation."""

    def test_ecdsa_tampered_signature_rejects(self):
        sk = ec.generate_private_key(ec.SECP256R1())
        pk = sk.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
        msg = b"ecdsa test"
        sig = bytearray(sk.sign(msg, ec.ECDSA(hashes.SHA256())))
        sig[-1] ^= 0x01
        res = verify_ecdsa_p256_sha256(msg, bytes(sig), pk)
        assert res.status == "REJECT"
        assert res.error_code == "invalid_signature"

    def test_ecdsa_invalid_prefix_and_size_checks(self):
        bad_prefix_pk = b"\x02" + b"\x00" * 64
        res_prefix = verify_ecdsa_p256_sha256(b"m", b"\x30\x06\x02\x01\x01\x02\x01\x01", bad_prefix_pk)
        assert res_prefix.status == "REJECT"
        assert res_prefix.error_code == "pk_size_mismatch"

        res_pk_len = verify_ecdsa_p256_sha256(b"m", b"\x01" * 70, b"\x04" * 32)
        assert res_pk_len.error_code == "pk_size_mismatch"

        res_sig_empty = verify_ecdsa_p256_sha256(b"m", b"", b"\x04" + b"\x00" * 64)
        assert res_sig_empty.error_code == "sig_size_mismatch"

        res_sig_long = verify_ecdsa_p256_sha256(b"m", b"\x01" * 73, b"\x04" + b"\x00" * 64)
        assert res_sig_long.error_code == "sig_size_mismatch"

    def test_empty_checkpoint_rejects_with_checkpoint_malformed(self):
        sct_bytes, pk = _signed_v0x02_slhdsa_sct(timestamp=0)
        res = verify_sct(sct_bytes, pk, b"")
        assert res.status == "REJECT"
        assert res.error_code == "checkpoint_malformed"


class TestCLIAdditionalPaths:
    """Tests for module invocation, bin shim, file inputs, and positional alias."""

    def test_module_and_bin_shim_help(self):
        mod_proc = subprocess.run(
            [sys.executable, "-m", "pqblocks_ct_verify", "--help"],
            env=_cli_env(),
            capture_output=True,
            text=True,
        )
        assert mod_proc.returncode == 0
        assert "Exit codes:" in mod_proc.stdout

        bin_proc = subprocess.run(
            [str(_ROOT / "bin" / "verify-sct"), "--help"],
            capture_output=True,
            text=True,
        )
        assert bin_proc.returncode == 0
        assert "verify-sct" in bin_proc.stdout

    def test_cli_file_inputs_positional_and_subcommand_alias(self, tmp_path):
        sct_bytes, pk = _signed_v0x02_slhdsa_sct()
        sct_path = tmp_path / "sct.bin"
        pk_path = tmp_path / "pk.bin"
        sct_path.write_bytes(sct_bytes)
        pk_path.write_bytes(pk)
        cp_hex = (1234567900).to_bytes(8, "big").hex()

        rc = cli_main(
            ["verify-sct", str(sct_path), "--checkpoint", cp_hex, "--public-key", str(pk_path)]
        )
        assert rc == 0

    def test_cli_missing_sct_and_bad_checkpoint_hex(self):
        assert cli_main(["--checkpoint", "0001"]) == 2
        assert cli_main(["--sct-file", "0200", "--checkpoint", "zzzz"]) == 2
        assert cli_main(["--sct-file", "0200", "--checkpoint", "0001", "--public-key", "zzzz"]) == 2
        # Valid hex SCT that is malformed wire bytes -> exit 2
        assert cli_main(["--sct-file", "0200", "--checkpoint", "0001"]) == 2
        # Valid wire SCT without public key -> REJECT (exit 1)
        sct_bytes, _ = _signed_v0x02_slhdsa_sct()
        assert cli_main(["--sct-file", sct_bytes.hex(), "--checkpoint", "ffffffffffffffff"]) == 1
