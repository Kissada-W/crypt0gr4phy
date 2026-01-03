"""
Tests for cryptographic attacks.

Tests verify that attacks succeed under expected conditions,
demonstrating the vulnerabilities they exploit.
"""

import pytest

from crypto_labs.attacks import (
    CribResult,
    LengthExtensionAttack,
    TwoTimePadAttack,
    crib_drag,
    recover_keystream_bytes,
    xor_ciphertexts,
)
from crypto_labs.hash.mac import MACOracle
from crypto_labs.utils import generate_key, xor_bytes


class TestTwoTimePadAttack:
    """Tests for OTP key reuse attack."""

    def test_xor_ciphertexts_cancels_key(self) -> None:
        """XORing two ciphertexts with same key gives XOR of plaintexts."""
        key = generate_key(32)
        p1 = b"Hello, World!123"
        p2 = b"Goodbye, World!!"

        c1 = xor_bytes(p1, key)
        c2 = xor_bytes(p2, key)

        # XOR ciphertexts should give P1 XOR P2
        xored = xor_ciphertexts(c1, c2)
        expected = xor_bytes(p1, p2)

        assert xored == expected

    def test_crib_drag_finds_spaces(self) -> None:
        """Crib dragging can detect spaces in text."""
        p1 = b"Hello World"
        p2 = b"Goodbye All"
        xored = xor_bytes(p1, p2)

        # When one message has space and other has letter,
        # XOR gives case-flipped letter
        results = crib_drag(xored, " ")

        # Should find some positions
        assert len(results) > 0
        assert all(isinstance(r, CribResult) for r in results)

    def test_recover_keystream_from_known_plaintext(self) -> None:
        """Can recover keystream bytes from known plaintext."""
        key = b"secret_key_here!"
        plaintext = b"Known plaintext!"
        ciphertext = xor_bytes(plaintext, key)

        # Recover keystream
        recovered = recover_keystream_bytes(ciphertext, plaintext, 0)

        # Should match actual key
        assert recovered == key

    def test_two_time_pad_attack_class(self) -> None:
        """TwoTimePadAttack class can be initialized and used."""
        key = generate_key(32)
        messages = [b"Message one here", b"Message two here"]
        ciphertexts = [xor_bytes(m, key) for m in messages]

        attack = TwoTimePadAttack(ciphertexts)

        assert attack.n == 2
        # XOR pair should give message XOR
        xored = attack.xor_pair(0, 1)
        assert xored == xor_bytes(messages[0], messages[1])


class TestLengthExtensionAttack:
    """Tests for length extension attack on Hash(key || message)."""

    def test_attack_succeeds_on_insecure_mac(self) -> None:
        """Length extension attack works on Hash(key || message)."""
        # Setup with known key length
        key = b"sixteen_byte_key"
        oracle = MACOracle(key, use_secure=False)

        original_msg = b"user=guest"
        original_mac = oracle.generate(original_msg)
        extension = b"&admin=true"

        # Perform attack
        attack = LengthExtensionAttack(original_msg, original_mac, extension)
        forged = attack.forge(key_length=16)

        # Verify attack succeeded
        assert oracle.verify(forged.forged_message, forged.forged_mac)
        assert extension in forged.forged_message

    def test_attack_fails_on_hmac(self) -> None:
        """Length extension attack does NOT work on HMAC."""
        key = b"sixteen_byte_key"
        oracle = MACOracle(key, use_secure=True)

        original_msg = b"user=guest"
        original_mac = oracle.generate(original_msg)
        extension = b"&admin=true"

        # Attempt attack
        attack = LengthExtensionAttack(original_msg, original_mac, extension)

        # Try various key lengths - none should work
        forged = attack.forge_with_oracle(
            oracle.verify, min_key_length=1, max_key_length=32
        )

        # Attack should fail on HMAC
        assert forged is None

    def test_attack_can_guess_key_length(self) -> None:
        """Attack can find correct key length by trying multiple values."""
        key = b"twelve_bytes"  # 12 bytes
        oracle = MACOracle(key, use_secure=False)

        original_msg = b"data=value"
        original_mac = oracle.generate(original_msg)
        extension = b"&extra=added"

        attack = LengthExtensionAttack(original_msg, original_mac, extension)

        # Find correct key length
        forged = attack.forge_with_oracle(
            oracle.verify, min_key_length=1, max_key_length=20
        )

        assert forged is not None
        assert forged.key_length == 12


class TestAttackEducationalValue:
    """Tests demonstrating educational points about attacks."""

    def test_key_reuse_is_catastrophic(self) -> None:
        """Demonstrate that OTP key reuse reveals plaintext relationships."""
        key = b"this_is_secret_k"

        # Two messages encrypted with same key
        m1 = b"Attack at dawn!!"
        m2 = b"Retreat at noon!"

        c1 = xor_bytes(m1, key)
        c2 = xor_bytes(m2, key)

        # Attacker can compute m1 XOR m2 without knowing key
        leaked = xor_ciphertexts(c1, c2)
        expected = xor_bytes(m1, m2)

        assert leaked == expected
        # This leaks information about both messages!

    def test_hash_is_not_mac(self) -> None:
        """Hash functions alone don't provide authentication."""
        from crypto_labs.hash import sha256_hash

        key = b"secret"
        message = b"important data"

        # This is NOT a secure MAC!
        bad_mac = sha256_hash(key + message)

        # An attacker can extend this without knowing key
        # (demonstrated in length extension tests)
        assert len(bad_mac) == 32  # SHA-256 output
