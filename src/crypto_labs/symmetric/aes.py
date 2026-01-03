"""
AES block cipher wrapper.

This module provides a clean interface to AES encryption/decryption
treating AES as a Pseudorandom Permutation (PRP) as emphasized in
Cryptography I lectures.

The cryptography library is used as the underlying implementation.
"""

from __future__ import annotations

from typing import Final

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

AES_BLOCK_SIZE: Final[int] = 16


class AESCipher:
    """
    AES block cipher wrapper treating AES as a PRP.

    This class provides raw block encryption/decryption without
    any mode of operation. Modes (CBC, CTR, etc.) should be
    implemented separately as constructions over this primitive.

    Attributes:
        key: The AES key (16, 24, or 32 bytes).
        block_size: Block size in bytes (always 16 for AES).
    """

    def __init__(self, key: bytes) -> None:
        """
        Initialize an AES cipher with the given key.

        Args:
            key: AES key (16 bytes for AES-128, 24 for AES-192,
                 or 32 for AES-256).

        Raises:
            ValueError: If key length is not 16, 24, or 32 bytes.
        """
        if len(key) not in (16, 24, 32):
            raise ValueError(f"AES key must be 16, 24, or 32 bytes, got {len(key)}")
        self._key = key
        self._algorithm = algorithms.AES(key)

    @property
    def key(self) -> bytes:
        """Return the encryption key."""
        return self._key

    @property
    def block_size(self) -> int:
        """Return the block size in bytes (always 16 for AES)."""
        return AES_BLOCK_SIZE

    def encrypt_block(self, block: bytes) -> bytes:
        """
        Encrypt a single block using AES.

        This is raw AES encryption (ECB for a single block).
        Do not use this directly for multi-block encryption.

        Args:
            block: Exactly 16 bytes of plaintext.

        Returns:
            16-byte ciphertext block.

        Raises:
            ValueError: If block is not exactly 16 bytes.
        """
        if len(block) != AES_BLOCK_SIZE:
            raise ValueError(
                f"Block must be exactly {AES_BLOCK_SIZE} bytes, got {len(block)}"
            )

        # ECB mode with a single block is equivalent to raw AES
        cipher = Cipher(self._algorithm, modes.ECB())
        encryptor = cipher.encryptor()
        return encryptor.update(block) + encryptor.finalize()

    def decrypt_block(self, block: bytes) -> bytes:
        """
        Decrypt a single block using AES.

        This is raw AES decryption (ECB for a single block).
        Do not use this directly for multi-block decryption.

        Args:
            block: Exactly 16 bytes of ciphertext.

        Returns:
            16-byte plaintext block.

        Raises:
            ValueError: If block is not exactly 16 bytes.
        """
        if len(block) != AES_BLOCK_SIZE:
            raise ValueError(
                f"Block must be exactly {AES_BLOCK_SIZE} bytes, got {len(block)}"
            )

        cipher = Cipher(self._algorithm, modes.ECB())
        decryptor = cipher.decryptor()
        return decryptor.update(block) + decryptor.finalize()

    def __repr__(self) -> str:
        """Return string representation."""
        key_len = len(self._key) * 8
        return f"AESCipher(AES-{key_len})"
