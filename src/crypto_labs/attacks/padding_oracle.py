"""
CBC Padding Oracle Attack implementation.

This module demonstrates the padding oracle attack on CBC mode encryption.
The attack exploits systems that reveal whether decrypted data has valid
PKCS#7 padding, allowing full plaintext recovery without the key.

Real-world examples: POODLE attack (SSL 3.0), Lucky Thirteen (TLS).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Final

from crypto_labs.symmetric.modes import CBCMode
from crypto_labs.utils.bytes_utils import split_blocks, xor_bytes
from crypto_labs.utils.padding import PaddingError, pkcs7_unpad
from crypto_labs.utils.random import generate_iv, generate_key

BLOCK_SIZE: Final[int] = 16


@dataclass
class PaddingOracleResult:
    """Result of padding oracle attack."""

    ciphertext: bytes
    recovered_plaintext: bytes
    blocks_decrypted: int
    oracle_queries: int


class PaddingOracle:
    """
    Simulated padding oracle (vulnerable server).

    This class simulates a server that:
    1. Decrypts ciphertext with a secret key
    2. Checks padding validity
    3. Returns True (valid) or False (invalid padding)

    In real attacks, this oracle might be:
    - Distinct error messages
    - Different response times
    - Different HTTP status codes
    """

    def __init__(self, key: bytes | None = None) -> None:
        """
        Initialize with secret key.

        Args:
            key: AES key (default: randomly generated).
        """
        self._key = key or generate_key(16)
        self._cbc = CBCMode.from_key(self._key)
        self._query_count = 0

    def encrypt(self, plaintext: bytes) -> tuple[bytes, bytes]:
        """
        Encrypt plaintext (for setting up attack scenarios).

        Args:
            plaintext: Data to encrypt.

        Returns:
            Tuple of (IV, ciphertext).
        """
        iv = generate_iv()
        ciphertext = self._cbc.encrypt(plaintext, iv)
        return iv, ciphertext

    def check_padding(self, iv: bytes, ciphertext: bytes) -> bool:
        """
        Check if decrypted data has valid padding.

        This is the oracle that the attacker exploits.

        Args:
            iv: Initialization vector.
            ciphertext: Ciphertext to decrypt.

        Returns:
            True if padding is valid, False otherwise.
        """
        self._query_count += 1

        try:
            # Try to decrypt and unpad
            blocks = split_blocks(ciphertext, BLOCK_SIZE)
            plaintext_blocks: list[bytes] = []
            prev_block = iv

            for block in blocks:
                decrypted = self._cbc._cipher.decrypt_block(block)
                plaintext_block = xor_bytes(decrypted, prev_block)
                plaintext_blocks.append(plaintext_block)
                prev_block = block

            padded = b"".join(plaintext_blocks)
            pkcs7_unpad(padded)
            return True

        except (PaddingError, ValueError):
            return False

    @property
    def query_count(self) -> int:
        """Return number of oracle queries made."""
        return self._query_count

    def reset_count(self) -> None:
        """Reset query counter."""
        self._query_count = 0


class PaddingOracleAttack:
    """
    Padding oracle attack on CBC mode.

    Attack principle:
    - For each ciphertext block Ci, we modify the previous block Ci-1
    - When decryption produces valid padding, we can deduce plaintext bytes
    - Work right-to-left, recovering one byte at a time

    The math:
    - Pi = D(Ci) XOR Ci-1
    - If we modify Ci-1[j] to produce valid padding, we learn D(Ci)[j]
    """

    def __init__(
        self,
        oracle: Callable[[bytes, bytes], bool],
        block_size: int = BLOCK_SIZE,
    ) -> None:
        """
        Initialize attack with a padding oracle.

        Args:
            oracle: Function taking (iv, ciphertext) returning bool.
            block_size: Cipher block size (default: 16).
        """
        self._oracle = oracle
        self._block_size = block_size
        self._query_count = 0

    def attack(self, iv: bytes, ciphertext: bytes) -> PaddingOracleResult:
        """
        Recover plaintext using padding oracle attack.

        Args:
            iv: Initialization vector.
            ciphertext: Ciphertext to decrypt.

        Returns:
            PaddingOracleResult with recovered plaintext.
        """
        blocks = split_blocks(ciphertext, self._block_size)
        all_blocks = [iv] + blocks

        recovered_blocks: list[bytes] = []
        self._query_count = 0

        # Decrypt each block (skip IV at index 0)
        for block_idx in range(1, len(all_blocks)):
            plaintext_block = self._attack_block(
                prev_block=all_blocks[block_idx - 1],
                target_block=all_blocks[block_idx],
            )
            recovered_blocks.append(plaintext_block)

        recovered = b"".join(recovered_blocks)

        # Remove padding from result
        try:
            recovered = pkcs7_unpad(recovered)
        except PaddingError:
            pass  # Return with padding if unpad fails

        return PaddingOracleResult(
            ciphertext=ciphertext,
            recovered_plaintext=recovered,
            blocks_decrypted=len(recovered_blocks),
            oracle_queries=self._query_count,
        )

    def _attack_block(self, prev_block: bytes, target_block: bytes) -> bytes:
        """
        Recover one plaintext block.

        Args:
            prev_block: Previous ciphertext block (or IV).
            target_block: Block to decrypt.

        Returns:
            Recovered plaintext block.
        """
        # Intermediate state: I = D(target_block)
        intermediate = bytearray(self._block_size)
        plaintext = bytearray(self._block_size)

        # Work from last byte to first
        for byte_pos in range(self._block_size - 1, -1, -1):
            padding_value = self._block_size - byte_pos

            # Construct attack block with known suffix
            attack = bytearray(prev_block)

            # Set known bytes to produce desired padding
            for k in range(byte_pos + 1, self._block_size):
                attack[k] = intermediate[k] ^ padding_value

            # Try all 256 values for the target byte
            for guess in range(256):
                attack[byte_pos] = guess
                self._query_count += 1

                if self._oracle(bytes(attack), target_block):
                    # Handle false positive for last byte
                    if byte_pos == self._block_size - 1:
                        # Verify by modifying another byte
                        verify_attack = bytearray(attack)
                        verify_attack[byte_pos - 1] ^= 1
                        if not self._oracle(bytes(verify_attack), target_block):
                            continue

                    # Found correct value
                    intermediate[byte_pos] = guess ^ padding_value
                    plaintext[byte_pos] = intermediate[byte_pos] ^ prev_block[byte_pos]
                    break

        return bytes(plaintext)


def demonstrate_attack() -> None:
    """
    Demonstrate the padding oracle attack.

    Shows step-by-step recovery of plaintext from ciphertext.
    """
    print("=" * 60)
    print("Padding Oracle Attack Demonstration")
    print("=" * 60)

    # Setup
    oracle = PaddingOracle()
    secret_message = b"Attack at dawn! This is a secret message."

    print(f"\n📝 Original message: {secret_message.decode()}")
    print(f"📝 Message length: {len(secret_message)} bytes")

    # Encrypt
    iv, ciphertext = oracle.encrypt(secret_message)
    print(f"\n🔒 Ciphertext: {ciphertext.hex()[:64]}...")
    print(f"🔒 IV: {iv.hex()}")

    # Attack
    print("\n⚔️ Starting padding oracle attack...")
    attack = PaddingOracleAttack(oracle.check_padding)
    result = attack.attack(iv, ciphertext)

    print(f"\n✅ Recovered: {result.recovered_plaintext.decode()}")
    print(f"📊 Blocks decrypted: {result.blocks_decrypted}")
    print(f"📊 Oracle queries: {result.oracle_queries}")
    print(f"📊 Avg queries/byte: {result.oracle_queries / len(secret_message):.1f}")

    # Verify
    success = result.recovered_plaintext == secret_message
    print(f"\n{'✅ Attack successful!' if success else '❌ Attack failed'}")
    print("=" * 60)
