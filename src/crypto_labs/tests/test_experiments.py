"""
Tests for security experiments module.

Tests verify that:
- IND-CPA experiments correctly identify secure and insecure schemes
- Perfect secrecy tests pass for OTP and fail for deterministic schemes
- Semantic security analysis works correctly
"""

import secrets

import pytest

from crypto_labs.experiments import (
    ChallengerBit,
    DeterministicExploitAdversary,
    INDCPAChallenger,
    RandomGuessingAdversary,
    analyze_scheme,
    check_perfect_secrecy,
    check_semantic_security,
    run_ind_cpa_experiment,
)
from crypto_labs.symmetric import CTRMode, otp_encrypt
from crypto_labs.symmetric.aes import AESCipher
from crypto_labs.utils import generate_nonce


class TestINDCPAChallenger:
    """Tests for IND-CPA challenger."""

    def test_challenger_initialization(self) -> None:
        """Challenger initializes with correct state."""

        def encrypt(pt: bytes, key: bytes) -> bytes:
            return bytes(a ^ b for a, b in zip(pt, key))

        def key_gen() -> bytes:
            return secrets.token_bytes(16)

        challenger = INDCPAChallenger(encrypt, key_gen)
        assert challenger.query_count == 0

    def test_encrypt_increments_query_count(self) -> None:
        """Encryption queries are counted."""

        def encrypt(pt: bytes, key: bytes) -> bytes:
            return bytes(a ^ b for a, b in zip(pt, key))

        def key_gen() -> bytes:
            return secrets.token_bytes(16)

        challenger = INDCPAChallenger(encrypt, key_gen)
        challenger.encrypt(b"test message!!!")
        challenger.encrypt(b"another message")

        assert challenger.query_count == 2

    def test_challenge_requires_equal_length_messages(self) -> None:
        """Challenge rejects messages of different lengths."""

        def encrypt(pt: bytes, key: bytes) -> bytes:
            return pt

        def key_gen() -> bytes:
            return b"key"

        challenger = INDCPAChallenger(encrypt, key_gen)

        with pytest.raises(ValueError, match="equal length"):
            challenger.challenge(b"short", b"much longer message")

    def test_challenge_can_only_be_issued_once(self) -> None:
        """Challenge cannot be issued twice."""

        def encrypt(pt: bytes, key: bytes) -> bytes:
            return pt

        def key_gen() -> bytes:
            return b"key"

        challenger = INDCPAChallenger(encrypt, key_gen)
        challenger.challenge(b"msg0", b"msg1")

        with pytest.raises(ValueError, match="only be issued once"):
            challenger.challenge(b"msg0", b"msg1")

    def test_verify_requires_challenge(self) -> None:
        """Verify fails if challenge not issued."""

        def encrypt(pt: bytes, key: bytes) -> bytes:
            return pt

        def key_gen() -> bytes:
            return b"key"

        challenger = INDCPAChallenger(encrypt, key_gen)

        with pytest.raises(ValueError, match="Must issue challenge"):
            challenger.verify(ChallengerBit.ZERO)


class TestAdversaries:
    """Tests for adversary implementations."""

    def test_random_guessing_adversary(self) -> None:
        """Random guessing achieves ~50% success."""

        def encrypt(pt: bytes, key: bytes) -> bytes:
            return bytes(a ^ b for a, b in zip(pt, key[: len(pt)]))

        def key_gen() -> bytes:
            return secrets.token_bytes(16)

        adversary = RandomGuessingAdversary()
        advantage = run_ind_cpa_experiment(adversary, encrypt, key_gen, trials=100)

        # Random guessing should have negligible advantage
        assert advantage < 0.2  # Allow some variance

    def test_deterministic_exploit_succeeds_on_ecb(self) -> None:
        """Deterministic exploit wins against ECB mode."""

        def ecb_encrypt(pt: bytes, key: bytes) -> bytes:
            cipher = AESCipher(key)
            # Pad to 16 bytes if needed
            if len(pt) < 16:
                pt = pt + b"\x00" * (16 - len(pt))
            return cipher.encrypt_block(pt[:16])

        def key_gen() -> bytes:
            return secrets.token_bytes(16)

        adversary = DeterministicExploitAdversary()
        advantage = run_ind_cpa_experiment(adversary, ecb_encrypt, key_gen, trials=50)

        # ECB is deterministic, so adversary should win with advantage ~0.5
        assert advantage > 0.4


class TestPerfectSecrecy:
    """Tests for perfect secrecy experiments."""

    def test_otp_achieves_perfect_secrecy(self) -> None:
        """OTP encryption achieves perfect secrecy."""

        def otp_wrapper(pt: bytes, key: bytes) -> bytes:
            return otp_encrypt(pt, key)

        def key_gen() -> bytes:
            return secrets.token_bytes(16)

        result = check_perfect_secrecy(
            scheme_name="OTP",
            encrypt_fn=otp_wrapper,
            key_generator=key_gen,
            samples=500,
        )

        assert result.achieves_perfect_secrecy

    def test_deterministic_encryption_fails_perfect_secrecy(self) -> None:
        """Deterministic encryption does not achieve perfect secrecy."""

        # Use a fixed "key" that doesn't change distribution
        def bad_encrypt(pt: bytes, key: bytes) -> bytes:
            # This is just XOR with a fixed value, not random
            return bytes(p ^ 0x42 for p in pt)

        def key_gen() -> bytes:
            return secrets.token_bytes(16)

        result = check_perfect_secrecy(
            scheme_name="Bad Encryption",
            encrypt_fn=bad_encrypt,
            key_generator=key_gen,
            samples=100,
        )

        # This won't achieve perfect secrecy because ciphertext
        # distribution depends on plaintext
        assert not result.achieves_perfect_secrecy


class TestSemanticSecurity:
    """Tests for semantic security experiments."""

    def test_ecb_fails_semantic_security(self) -> None:
        """ECB mode fails semantic security test."""

        def ecb_encrypt(pt: bytes, key: bytes) -> bytes:
            cipher = AESCipher(key)
            if len(pt) < 16:
                pt = pt + b"\x00" * (16 - len(pt))
            return cipher.encrypt_block(pt[:16])

        def key_gen() -> bytes:
            return secrets.token_bytes(16)

        result = check_semantic_security(
            scheme_name="AES-ECB",
            encrypt_fn=ecb_encrypt,
            key_generator=key_gen,
            trials=50,
        )

        # ECB is deterministic, so it fails semantic security
        assert not result.is_semantically_secure
        assert result.advantage > 0.4

    def test_ctr_passes_semantic_security(self) -> None:
        """CTR mode (with random nonce) passes semantic security."""

        def ctr_encrypt(pt: bytes, key: bytes) -> bytes:
            ctr = CTRMode.from_key(key)
            nonce = generate_nonce()  # Random nonce each time
            return nonce + ctr.encrypt(pt, nonce)

        def key_gen() -> bytes:
            return secrets.token_bytes(16)

        result = check_semantic_security(
            scheme_name="AES-CTR",
            encrypt_fn=ctr_encrypt,
            key_generator=key_gen,
            trials=50,
        )

        # CTR with random nonce should be semantically secure
        # (adversary can't distinguish without knowing nonce)
        assert result.is_semantically_secure


class TestSecurityAnalysis:
    """Tests for the analyze_scheme utility."""

    def test_analyze_identifies_insecure_scheme(self) -> None:
        """analyze_scheme correctly identifies insecure ECB."""

        def ecb_encrypt(pt: bytes, key: bytes) -> bytes:
            cipher = AESCipher(key)
            if len(pt) < 16:
                pt = pt + b"\x00" * (16 - len(pt))
            return cipher.encrypt_block(pt[:16])

        def key_gen() -> bytes:
            return secrets.token_bytes(16)

        result = analyze_scheme(
            scheme_name="AES-ECB",
            encrypt_fn=ecb_encrypt,
            key_generator=key_gen,
            trials=30,
        )

        assert not result.is_secure
        assert "DeterministicExploitAdversary" in result.adversary_name

    def test_analysis_string_representation(self) -> None:
        """SecurityAnalysis has readable string representation."""

        def encrypt(pt: bytes, key: bytes) -> bytes:
            return pt

        def key_gen() -> bytes:
            return b"k" * 16

        result = analyze_scheme("Test", encrypt, key_gen, trials=10)

        str_result = str(result)
        assert "Security Analysis" in str_result
        assert "Test" in str_result
