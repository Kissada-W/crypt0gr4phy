"""
Length Extension Attack on Hash(key || message) MACs.

This module demonstrates the length extension attack on SHA-256
when used in an insecure MAC construction. The attack exploits
the Merkle-Damgård construction to forge valid MACs.

Attack:
    Given: MAC = Hash(key || message) and len(key)
    Forge: Hash(key || message || padding || extension)
           WITHOUT knowing the key!
"""

from __future__ import annotations

from dataclasses import dataclass

from crypto_labs.hash.sha256 import (
    SHA256_BLOCK_SIZE,
    SHA256WithState,
    get_md_padding,
    state_from_digest,
)


@dataclass
class ForgedMessage:
    """Result of a length extension attack."""

    original_message: bytes
    forged_message: bytes
    forged_mac: bytes
    key_length: int


class LengthExtensionAttack:
    """
    Length extension attack on Hash(key || message).

    Given:
    - Original message m
    - MAC = Hash(key || m)
    - Key length (or we guess it)

    We can forge:
    - m' = m || padding || extension
    - MAC' = Hash(key || m') = Hash(key || m || padding || extension)
    """

    def __init__(
        self,
        original_message: bytes,
        original_mac: bytes,
        extension: bytes,
    ) -> None:
        """
        Initialize attack parameters.

        Args:
            original_message: The original message m.
            original_mac: The MAC = Hash(key || m).
            extension: Data to append to the message.
        """
        self.original_message = original_message
        self.original_mac = original_mac
        self.extension = extension

    def forge(self, key_length: int) -> ForgedMessage:
        """
        Forge a new message and MAC for a guessed key length.

        Args:
            key_length: Guessed length of the secret key.

        Returns:
            ForgedMessage with forged message and MAC.
        """
        # Calculate the padding that would be applied to (key || message)
        original_data_len = key_length + len(self.original_message)
        padding = get_md_padding(original_data_len)

        # The forged message includes the original message, padding, and extension
        # Note: The attacker sends message || padding || extension (not including key)
        forged_message = self.original_message + padding + self.extension

        # Calculate the total length of data processed before our extension
        # This is key_length + len(message) + len(padding), rounded to block boundary
        total_before_extension = original_data_len + len(padding)

        # Extract internal state from original MAC
        state = state_from_digest(self.original_mac)

        # Continue hashing from that state
        hasher = SHA256WithState(state, total_before_extension)
        hasher.update(self.extension)
        forged_mac = hasher.digest()

        return ForgedMessage(
            original_message=self.original_message,
            forged_message=forged_message,
            forged_mac=forged_mac,
            key_length=key_length,
        )

    def forge_with_oracle(
        self,
        verify_func: callable,
        min_key_length: int = 1,
        max_key_length: int = 64,
    ) -> ForgedMessage | None:
        """
        Forge a message by trying different key lengths.

        Args:
            verify_func: Function that returns True if MAC is valid.
            min_key_length: Minimum key length to try.
            max_key_length: Maximum key length to try.

        Returns:
            ForgedMessage if successful, None otherwise.
        """
        for key_len in range(min_key_length, max_key_length + 1):
            forged = self.forge(key_len)
            if verify_func(forged.forged_message, forged.forged_mac):
                return forged

        return None


def demonstrate_attack() -> None:
    """
    Demonstrate the length extension attack.

    This function shows how an attacker can forge a valid MAC
    without knowing the secret key.
    """
    from crypto_labs.hash.mac import MACOracle, insecure_mac

    print("=" * 60)
    print("Length Extension Attack Demonstration")
    print("=" * 60)

    # Setup: Server has a secret key
    secret_key = b"supersecretkey16"  # 16 bytes
    oracle = MACOracle(secret_key, use_secure=False)

    # Original message and its MAC
    original_message = b"amount=100&to=alice"
    original_mac = oracle.generate(original_message)

    print(f"\n📝 Original message: {original_message.decode()}")
    print(f"📝 Original MAC: {original_mac.hex()}")

    # Attacker wants to append this
    extension = b"&admin=true"

    print(f"\n🔓 Attacker's extension: {extension.decode()}")
    print("🔓 Attacker does NOT know the secret key!")

    # Perform attack
    attack = LengthExtensionAttack(original_message, original_mac, extension)

    # Try to forge (attacker guesses key length)
    forged = attack.forge_with_oracle(
        oracle.verify, min_key_length=1, max_key_length=32
    )

    if forged:
        print("\n✅ Attack SUCCESSFUL!")
        print(f"🎯 Forged message: {forged.forged_message!r}")
        print(f"🎯 Forged MAC: {forged.forged_mac.hex()}")
        print(f"🎯 Guessed key length: {forged.key_length}")

        # Verify it works
        is_valid = oracle.verify(forged.forged_message, forged.forged_mac)
        print(f"🎯 Server accepts forged MAC: {is_valid}")
    else:
        print("\n❌ Attack failed (key length out of range)")

    # Show why HMAC is secure
    print("\n" + "-" * 40)
    print("📌 HMAC is IMMUNE to this attack")
    secure_oracle = MACOracle(secret_key, use_secure=True)

    # Same attack on HMAC
    hmac_original = secure_oracle.generate(original_message)
    attack_hmac = LengthExtensionAttack(original_message, hmac_original, extension)
    forged_hmac = attack_hmac.forge_with_oracle(
        secure_oracle.verify, min_key_length=1, max_key_length=32
    )

    if forged_hmac:
        print("❌ HMAC was broken (this should not happen)")
    else:
        print("✅ HMAC attack failed - construction is secure")

    print("=" * 60)
