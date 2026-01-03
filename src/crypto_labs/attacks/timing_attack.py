"""
Timing side-channel attack demonstration.

This module demonstrates how timing differences in cryptographic
operations can leak secret information. The classic example is
non-constant-time string comparison for MAC verification.

Key lesson: Cryptographic comparisons must be constant-time!
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Final

from crypto_labs.hash import hmac_sha256

TIMING_SAMPLES: Final[int] = 10  # Samples per guess for averaging


@dataclass
class TimingResult:
    """Result of a timing attack."""

    target_mac: bytes
    recovered_prefix: bytes
    bytes_recovered: int
    total_measurements: int


def vulnerable_compare(a: bytes, b: bytes) -> bool:
    """
    VULNERABLE string comparison — DO NOT USE IN PRODUCTION!

    This function compares bytes sequentially and returns immediately
    on the first difference. This creates a timing side-channel.

    The time to return depends on how many bytes match, leaking
    information about the secret.

    Args:
        a: First byte sequence.
        b: Second byte sequence.

    Returns:
        True if equal, False otherwise.
    """
    if len(a) != len(b):
        return False

    for x, y in zip(a, b, strict=False):
        if x != y:
            return False  # Early exit leaks timing info!

    return True


def secure_compare(a: bytes, b: bytes) -> bool:
    """
    Constant-time string comparison — SAFE for cryptographic use.

    Uses XOR and accumulator to ensure timing is independent of
    where the first difference occurs.

    Args:
        a: First byte sequence.
        b: Second byte sequence.

    Returns:
        True if equal, False otherwise.
    """
    if len(a) != len(b):
        # Length difference still leaks, but unavoidable
        return False

    result = 0
    for x, y in zip(a, b, strict=False):
        result |= x ^ y  # Accumulate differences

    return result == 0


class VulnerableMACVerifier:
    """
    Vulnerable MAC verifier using non-constant-time comparison.

    This simulates a server that:
    1. Computes HMAC of the message
    2. Compares with provided MAC using vulnerable comparison
    3. Returns True/False

    An attacker can measure response time to recover the MAC byte-by-byte.
    """

    def __init__(self, key: bytes) -> None:
        """
        Initialize with secret key.

        Args:
            key: HMAC key.
        """
        self._key = key

    def verify(self, message: bytes, mac: bytes) -> bool:
        """
        Verify MAC using VULNERABLE comparison.

        Args:
            message: Message to verify.
            mac: Claimed MAC.

        Returns:
            True if MAC is valid.
        """
        expected = hmac_sha256(self._key, message)
        return vulnerable_compare(mac, expected)

    def get_expected_mac(self, message: bytes) -> bytes:
        """Get expected MAC (for testing only)."""
        return hmac_sha256(self._key, message)


class SecureMACVerifier:
    """
    Secure MAC verifier using constant-time comparison.

    This is how MAC verification should be implemented.
    """

    def __init__(self, key: bytes) -> None:
        """Initialize with secret key."""
        self._key = key

    def verify(self, message: bytes, mac: bytes) -> bool:
        """
        Verify MAC using constant-time comparison.

        Args:
            message: Message to verify.
            mac: Claimed MAC.

        Returns:
            True if MAC is valid.
        """
        expected = hmac_sha256(self._key, message)
        return secure_compare(mac, expected)


class TimingAttack:
    """
    Timing attack on MAC verification.

    Exploits timing differences in non-constant-time comparison
    to recover a valid MAC byte-by-byte.

    Attack principle:
    1. Start with all-zero MAC guess
    2. For each byte position, try all 256 values
    3. The correct value takes slightly longer (more bytes match)
    4. Select the value with longest average time
    5. Move to next byte position
    """

    def __init__(
        self,
        verify_func: callable,
        mac_length: int = 32,
        samples: int = TIMING_SAMPLES,
    ) -> None:
        """
        Initialize timing attack.

        Args:
            verify_func: Function taking (message, mac) returning bool.
            mac_length: Expected MAC length.
            samples: Timing samples per guess.
        """
        self._verify = verify_func
        self._mac_length = mac_length
        self._samples = samples
        self._measurements = 0

    def attack(
        self,
        message: bytes,
        max_bytes: int | None = None,
    ) -> TimingResult:
        """
        Attempt to recover MAC using timing analysis.

        Args:
            message: Message to find MAC for.
            max_bytes: Maximum bytes to recover (for demo purposes).

        Returns:
            TimingResult with recovered prefix.
        """
        if max_bytes is None:
            max_bytes = self._mac_length

        recovered = bytearray(self._mac_length)
        self._measurements = 0

        for byte_pos in range(min(max_bytes, self._mac_length)):
            best_time = 0.0
            best_guess = 0

            for guess in range(256):
                recovered[byte_pos] = guess

                # Measure timing multiple times and average
                total_time = 0.0
                for _ in range(self._samples):
                    start = time.perf_counter_ns()
                    self._verify(message, bytes(recovered))
                    elapsed = time.perf_counter_ns() - start
                    total_time += elapsed
                    self._measurements += 1

                avg_time = total_time / self._samples

                if avg_time > best_time:
                    best_time = avg_time
                    best_guess = guess

            recovered[byte_pos] = best_guess

        return TimingResult(
            target_mac=bytes(recovered),
            recovered_prefix=bytes(recovered[:max_bytes]),
            bytes_recovered=max_bytes,
            total_measurements=self._measurements,
        )


def measure_timing_difference() -> None:
    """
    Measure and display timing difference between matching and non-matching.

    Demonstrates why the vulnerable comparison is exploitable.
    """
    import hmac as hmac_lib

    key = b"secret_key"
    message = b"test message"
    correct_mac = hmac_sha256(key, message)

    # Test with varying prefix lengths
    print("Timing analysis (nanoseconds):")
    print("-" * 40)

    for matching_bytes in range(0, 17, 4):
        # Create MAC with 'matching_bytes' correct prefix
        test_mac = bytearray(32)
        test_mac[:matching_bytes] = correct_mac[:matching_bytes]

        times = []
        for _ in range(1000):
            start = time.perf_counter_ns()
            vulnerable_compare(bytes(test_mac), correct_mac)
            elapsed = time.perf_counter_ns() - start
            times.append(elapsed)

        avg_time = sum(times) / len(times)
        print(f"{matching_bytes:2d} matching bytes: {avg_time:8.1f} ns")


def demonstrate_attack() -> None:
    """
    Demonstrate timing attack on vulnerable MAC verification.

    Note: This demo may not show clear timing differences on all systems
    due to CPU caching, scheduling, and optimization. Real attacks
    require thousands of samples and statistical analysis.
    """
    print("=" * 60)
    print("Timing Attack Demonstration")
    print("=" * 60)

    key = b"super_secret_key"
    message = b"Important message to authenticate"

    vulnerable = VulnerableMACVerifier(key)
    correct_mac = vulnerable.get_expected_mac(message)

    print(f"\n📝 Message: {message.decode()}")
    print(f"🔑 Correct MAC: {correct_mac.hex()[:32]}...")

    # Show timing differences
    print("\n📊 Timing analysis:")
    measure_timing_difference()

    # Attempt attack on first few bytes
    print("\n⚔️ Attempting timing attack (first 4 bytes)...")
    attack = TimingAttack(
        verify_func=lambda m, mac: vulnerable.verify(m, mac),
        samples=50,  # More samples for better accuracy
    )

    result = attack.attack(message, max_bytes=4)

    print(f"\n📊 Measurements taken: {result.total_measurements}")
    print(f"📊 Recovered prefix: {result.recovered_prefix.hex()}")
    print(f"📊 Correct prefix:   {correct_mac[:4].hex()}")

    matches = sum(a == b for a, b in zip(result.recovered_prefix, correct_mac))
    print(f"\n{'✅' if matches >= 2 else '⚠️'} Matched {matches}/4 bytes")

    print("\n📌 Key takeaway:")
    print("   Always use constant-time comparison for cryptographic values!")
    print("   Python: hmac.compare_digest() or secrets.compare_digest()")
    print("=" * 60)
