"""Example: verify a signed ML-DSA-65 SCT and reject a tampered signature."""

from dilithium_py.ml_dsa import ML_DSA_65

from pqblocks_ct_verify import AlgorithmIdentifier, parse_sct, verify_sct


def main() -> None:
    pk, sk = ML_DSA_65.keygen()
    timestamp = 1734500000
    tbs = (
        b"\x02"
        + int(AlgorithmIdentifier.ML_DSA_65).to_bytes(2, "big")
        + b"\x00" * 32
        + timestamp.to_bytes(8, "big")
        + b"\x00\x00"
    )
    sig = ML_DSA_65.sign(sk, tbs)
    sct_bytes = tbs + len(sig).to_bytes(2, "big") + sig

    parsed = parse_sct(sct_bytes)
    assert parsed["version"] == 2
    assert parsed["algorithm_identifier"] == "ML-DSA-65"

    checkpoint = (timestamp + 60).to_bytes(8, "big")
    ok = verify_sct(sct_bytes, pk, checkpoint)
    assert ok.status == "PASS", ok

    tampered = sct_bytes[:-1] + bytes([sct_bytes[-1] ^ 0x01])
    bad = verify_sct(tampered, pk, checkpoint)
    assert bad.status == "REJECT" and bad.error_code == "invalid_signature", bad
    print("OK")


if __name__ == "__main__":
    main()
