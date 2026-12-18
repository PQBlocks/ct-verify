"""Official Project Wycheproof and NIST ACVP verification test harness.

Loads external vector sets from ``~/.cache/pqc-vectors/`` (or ``PQC_VECTORS_DIR``)
and skips gracefully when the local vector cache is not present (e.g. fresh CI runners).
"""

from __future__ import annotations

import sys
from binascii import unhexlify
from pathlib import Path

import pytest

from pqblocks_ct_verify import verify_ml_dsa_65, verify_slh_dsa_sha2_128s

_TESTS_DIR = str(Path(__file__).resolve().parent)
if _TESTS_DIR not in sys.path:
    sys.path.insert(0, _TESTS_DIR)

from vector_fixtures import load_acvp_groups, load_wycheproof_groups

VALID_ERROR_CODES = {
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


def test_official_vectors_wycheproof_mldsa_65_verify():
    """Verify all Project Wycheproof mldsa_65_verify_test vectors (210 cases)."""
    try:
        groups = load_wycheproof_groups("mldsa_65_verify_test")
    except FileNotFoundError as exc:
        pytest.skip(f"External Wycheproof vectors unavailable: {exc}")

    assert groups, "No groups loaded from Wycheproof mldsa_65_verify_test"

    total = 0
    passed = 0
    for g_idx, group in enumerate(groups):
        pk = group.get("publicKey")
        pk_bytes = unhexlify(pk) if isinstance(pk, str) else pk
        for test in group.get("tests", []):
            total += 1
            msg = bytes.fromhex(test["msg"])
            sig = bytes.fromhex(test["sig"])
            ctx_hex = test.get("ctx")
            ctx = bytes.fromhex(ctx_hex) if isinstance(ctx_hex, str) else b""
            expected_result = test.get("result")
            result = verify_ml_dsa_65(msg, sig, pk_bytes, ctx=ctx)

            if expected_result == "valid":
                assert result.status == "PASS", (
                    f"Group {g_idx} tcId {test['tcId']}: expected PASS, "
                    f"got {result.status} ({result.error_code})"
                )
                assert result.error_code is None
            else:
                assert result.status == "REJECT", (
                    f"Group {g_idx} tcId {test['tcId']}: expected REJECT, got {result.status}"
                )
                assert result.error_code in VALID_ERROR_CODES
            passed += 1

    assert total == passed and total > 0


def test_official_vectors_acvp_slhdsa_sha2_128s_sigver():
    """Verify NIST ACVP SLH-DSA-sigVer-FIPS205 (SLH-DSA-SHA2-128s internal & pure groups)."""
    try:
        groups = load_acvp_groups("SLH-DSA-sigVer-FIPS205")
    except FileNotFoundError as exc:
        pytest.skip(f"External ACVP vectors unavailable: {exc}")

    total = 0
    passed = 0
    for group in groups:
        if group.get("parameterSet") != "SLH-DSA-SHA2-128s":
            continue
        iface = group.get("signatureInterface")
        prehash = group.get("preHash")
        if iface == "external" and prehash == "preHash":
            continue

        for test in group.get("tests", []):
            total += 1
            pk = bytes.fromhex(test["pk"])
            msg = bytes.fromhex(test["message"])
            sig = bytes.fromhex(test["signature"])
            if iface == "internal":
                result = verify_slh_dsa_sha2_128s(msg, sig, pk)
            else:
                ctx = bytes.fromhex(test["context"]) if test.get("context") else b""
                result = verify_slh_dsa_sha2_128s(msg, sig, pk, ctx=ctx)

            if test["testPassed"]:
                assert result.status == "PASS", (
                    f"tgId {group.get('tgId')} tcId {test['tcId']}: expected PASS, "
                    f"got {result.status} ({result.error_code}: {result.detail})"
                )
                assert result.error_code is None
            else:
                assert result.status == "REJECT", (
                    f"tgId {group.get('tgId')} tcId {test['tcId']}: expected REJECT, got {result.status}"
                )
                assert result.error_code in VALID_ERROR_CODES
            passed += 1

    assert total == passed and total > 0
