"""
Indistinguishability and perfect secrecy experiments.

This module implements experiments for testing:
- Perfect secrecy (OTP achieves this)
- Semantic security (computational indistinguishability)
- Distinguisher-based security analysis

These experiments directly reflect formal definitions from Cryptography I.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class DistributionSample:
    """A sample from an encryption distribution.

    Attributes:
        ciphertext: The encrypted message.
        plaintext_index: Which message was encrypted (0 or 1).
    """

    ciphertext: bytes
    plaintext_index: int


@dataclass
class PerfectSecrecyResult:
    """Result of perfect secrecy test.

    Attributes:
        scheme_name: Name of the encryption scheme.
        message_pairs_tested: Number of message pairs tested.
        distributions_match: Whether ciphertext distributions are indistinguishable.
        max_frequency_difference: Maximum difference in ciphertext frequencies.
        achieves_perfect_secrecy: Final verdict.
    """

    scheme_name: str
    message_pairs_tested: int
    distributions_match: bool
    max_frequency_difference: float
    achieves_perfect_secrecy: bool

    def __str__(self) -> str:
        status = (
            "✓ PERFECT SECRECY"
            if self.achieves_perfect_secrecy
            else "✗ NOT PERFECTLY SECRET"
        )
        return (
            f"Perfect Secrecy Analysis: {self.scheme_name}\n"
            f"  Message pairs tested: {self.message_pairs_tested}\n"
            f"  Max frequency difference: {self.max_frequency_difference:.4f}\n"
            f"  Status: {status}"
        )


def check_perfect_secrecy(
    scheme_name: str,
    encrypt_fn: Callable[[bytes, bytes], bytes],
    key_generator: Callable[[], bytes],
    message_length: int = 16,
    samples: int = 1000,
    threshold: float = 0.1,
) -> PerfectSecrecyResult:
    """
    Test if an encryption scheme achieves perfect secrecy.

    Perfect secrecy means:
        For all m0, m1: Pr[E(k, m0) = c] = Pr[E(k, m1) = c]

    In other words, the ciphertext distribution is independent of the message.

    This test generates many ciphertexts for two different messages and
    checks if the distributions are statistically similar.

    Args:
        scheme_name: Name for reporting.
        encrypt_fn: Encryption function (plaintext, key) -> ciphertext.
        key_generator: Function to generate random keys.
        message_length: Length of test messages.
        samples: Number of samples per message.
        threshold: Maximum allowed frequency difference.

    Returns:
        PerfectSecrecyResult with analysis.
    """
    # Generate two distinct messages
    m0 = bytes([0] * message_length)
    m1 = bytes([1] * message_length)

    # Collect ciphertext samples for each message
    ciphertexts_m0: dict[bytes, int] = {}
    ciphertexts_m1: dict[bytes, int] = {}

    for _ in range(samples):
        key = key_generator()
        c0 = encrypt_fn(m0, key)
        c1 = encrypt_fn(m1, key)

        ciphertexts_m0[c0] = ciphertexts_m0.get(c0, 0) + 1
        ciphertexts_m1[c1] = ciphertexts_m1.get(c1, 0) + 1

    # For perfect secrecy, both distributions should be uniform
    # and have the same support
    all_ciphertexts = set(ciphertexts_m0.keys()) | set(ciphertexts_m1.keys())

    max_diff = 0.0
    for ct in all_ciphertexts:
        freq_m0 = ciphertexts_m0.get(ct, 0) / samples
        freq_m1 = ciphertexts_m1.get(ct, 0) / samples
        diff = abs(freq_m0 - freq_m1)
        max_diff = max(max_diff, diff)

    distributions_match = max_diff < threshold
    achieves_perfect_secrecy = distributions_match

    return PerfectSecrecyResult(
        scheme_name=scheme_name,
        message_pairs_tested=1,
        distributions_match=distributions_match,
        max_frequency_difference=max_diff,
        achieves_perfect_secrecy=achieves_perfect_secrecy,
    )


class Distinguisher:
    """
    A distinguisher for computational indistinguishability experiments.

    The distinguisher tries to determine which of two distributions
    a given sample came from.
    """

    def __init__(
        self,
        distribution_0: Callable[[], bytes],
        distribution_1: Callable[[], bytes],
    ) -> None:
        """
        Initialize the distinguisher.

        Args:
            distribution_0: Function sampling from distribution D0.
            distribution_1: Function sampling from distribution D1.
        """
        self._dist_0 = distribution_0
        self._dist_1 = distribution_1

    def get_challenge(self) -> tuple[bytes, int]:
        """
        Get a challenge sample from a random distribution.

        Returns:
            Tuple of (sample, which_distribution).
        """
        b = secrets.randbelow(2)
        if b == 0:
            return self._dist_0(), 0
        else:
            return self._dist_1(), 1


@dataclass
class SemanticSecurityResult:
    """Result of semantic security experiment.

    Attributes:
        scheme_name: Name of the encryption scheme.
        trials: Number of trials run.
        adversary_wins: Number of correct guesses.
        win_rate: Proportion of correct guesses.
        advantage: |win_rate - 0.5|
        is_semantically_secure: Whether advantage is negligible.
    """

    scheme_name: str
    trials: int
    adversary_wins: int
    win_rate: float
    advantage: float
    is_semantically_secure: bool

    def __str__(self) -> str:
        status = (
            "✓ SEMANTICALLY SECURE"
            if self.is_semantically_secure
            else "✗ NOT SEMANTICALLY SECURE"
        )
        return (
            f"Semantic Security Analysis: {self.scheme_name}\n"
            f"  Trials: {self.trials}\n"
            f"  Adversary win rate: {self.win_rate:.2%}\n"
            f"  Advantage: {self.advantage:.4f}\n"
            f"  Status: {status}"
        )


def check_semantic_security(
    scheme_name: str,
    encrypt_fn: Callable[[bytes, bytes], bytes],
    key_generator: Callable[[], bytes],
    trials: int = 100,
    advantage_threshold: float = 0.1,
) -> SemanticSecurityResult:
    """
    Test semantic security via a distinguishing experiment.

    An encryption scheme is semantically secure if no efficient
    adversary can distinguish encryptions of different messages.

    This test encrypts two fixed messages and checks if an
    adversary can determine which was encrypted.

    Args:
        scheme_name: Name for reporting.
        encrypt_fn: Encryption function.
        key_generator: Key generation function.
        trials: Number of trials.
        advantage_threshold: Maximum allowed advantage for "secure".

    Returns:
        SemanticSecurityResult with analysis.
    """
    m0 = b"A" * 16
    m1 = b"B" * 16

    correct_guesses = 0

    for _ in range(trials):
        key = key_generator()
        b = secrets.randbelow(2)

        if b == 0:
            ct = encrypt_fn(m0, key)
        else:
            ct = encrypt_fn(m1, key)

        # Simple distinguisher: encrypt m0 with same key and compare
        # This only works for deterministic schemes
        ct0 = encrypt_fn(m0, key)

        guess = 0 if ct == ct0 else 1

        if guess == b:
            correct_guesses += 1

    win_rate = correct_guesses / trials
    advantage = abs(win_rate - 0.5)

    return SemanticSecurityResult(
        scheme_name=scheme_name,
        trials=trials,
        adversary_wins=correct_guesses,
        win_rate=win_rate,
        advantage=advantage,
        is_semantically_secure=(advantage < advantage_threshold),
    )


def demonstrate_otp_perfect_secrecy() -> PerfectSecrecyResult:
    """
    Demonstrate that One-Time Pad achieves perfect secrecy.

    Returns:
        PerfectSecrecyResult showing OTP is perfectly secret.
    """
    from crypto_labs.symmetric import otp_encrypt

    def otp_encrypt_wrapper(plaintext: bytes, key: bytes) -> bytes:
        return otp_encrypt(plaintext, key)

    def otp_key_generator() -> bytes:
        return secrets.token_bytes(16)

    return check_perfect_secrecy(
        scheme_name="One-Time Pad",
        encrypt_fn=otp_encrypt_wrapper,
        key_generator=otp_key_generator,
        message_length=16,
        samples=1000,
    )


def demonstrate_ecb_insecurity() -> SemanticSecurityResult:
    """
    Demonstrate that ECB mode is NOT semantically secure.

    ECB encrypts identical blocks to identical ciphertexts,
    making it trivially distinguishable.

    Returns:
        SemanticSecurityResult showing ECB fails semantic security.
    """
    from crypto_labs.symmetric.aes import AESCipher

    def ecb_encrypt(plaintext: bytes, key: bytes) -> bytes:
        cipher = AESCipher(key)
        return cipher.encrypt_block(plaintext)

    def key_generator() -> bytes:
        return secrets.token_bytes(16)

    return check_semantic_security(
        scheme_name="AES-ECB (single block)",
        encrypt_fn=ecb_encrypt,
        key_generator=key_generator,
        trials=100,
    )
