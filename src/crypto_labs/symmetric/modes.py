"""
Block cipher modes of operation.

This module implements CBC and CTR modes as constructions over the
AES block cipher. The separation between aes.py (primitive) and
modes.py (construction) reflects the course's emphasis on
distinguishing primitives from constructions.

Security notes:
- CBC requires random, unpredictable IV for CPA security
- CTR requires unique nonce per encryption (never reuse!)
- Both modes require proper key management
"""

from __future__ import annotations

from typing import Final

from crypto_labs.symmetric.aes import AES_BLOCK_SIZE, AESCipher
from crypto_labs.utils.bytes_utils import split_blocks, xor_bytes
from crypto_labs.utils.padding import pkcs7_pad, pkcs7_unpad

BLOCK_SIZE: Final[int] = AES_BLOCK_SIZE


class CBCMode:
    """
    CBC (Cipher Block Chaining) mode of operation.

    CBC chains blocks together by XORing each plaintext block
    with the previous ciphertext block before encryption.

    Encryption: Ci = E(Pi XOR Ci-1), where C0 = IV
    Decryption: Pi = D(Ci) XOR Ci-1

    Security properties:
    - IND-CPA secure with random IV
    - Vulnerable to padding oracle attacks (see attacks/)
    - Not parallelizable for encryption
    """

    def __init__(self, cipher: AESCipher) -> None:
        """
        Initialize CBC mode with a block cipher.

        Args:
            cipher: An AES cipher instance.
        """
        self._cipher = cipher

    @classmethod
    def from_key(cls, key: bytes) -> "CBCMode":
        """
        Create CBC mode from a raw key.

        Args:
            key: AES key bytes.

        Returns:
            CBCMode instance.
        """
        return cls(AESCipher(key))

    def encrypt(self, plaintext: bytes, iv: bytes) -> bytes:
        """
        Encrypt plaintext using CBC mode.

        PKCS#7 padding is automatically applied.

        Args:
            plaintext: Data to encrypt.
            iv: Initialization vector (must be 16 bytes, random).

        Returns:
            Ciphertext (not including IV).

        Raises:
            ValueError: If IV is not 16 bytes.
        """
        if len(iv) != BLOCK_SIZE:
            raise ValueError(f"IV must be {BLOCK_SIZE} bytes")

        # Apply PKCS#7 padding
        padded = pkcs7_pad(plaintext, BLOCK_SIZE)
        blocks = split_blocks(padded, BLOCK_SIZE)

        ciphertext_blocks: list[bytes] = []
        prev_block = iv

        for block in blocks:
            # XOR with previous ciphertext (or IV for first block)
            xored = xor_bytes(block, prev_block)
            # Encrypt the XORed block
            encrypted = self._cipher.encrypt_block(xored)
            ciphertext_blocks.append(encrypted)
            prev_block = encrypted

        return b"".join(ciphertext_blocks)

    def decrypt(self, ciphertext: bytes, iv: bytes) -> bytes:
        """
        Decrypt ciphertext using CBC mode.

        PKCS#7 padding is automatically verified and removed.

        Args:
            ciphertext: Data to decrypt (must be multiple of 16 bytes).
            iv: Initialization vector used during encryption.

        Returns:
            Decrypted plaintext.

        Raises:
            ValueError: If IV is wrong size or ciphertext length invalid.
            PaddingError: If padding is invalid (from pkcs7_unpad).
        """
        if len(iv) != BLOCK_SIZE:
            raise ValueError(f"IV must be {BLOCK_SIZE} bytes")
        if len(ciphertext) == 0 or len(ciphertext) % BLOCK_SIZE != 0:
            raise ValueError("Ciphertext must be non-empty multiple of block size")

        blocks = split_blocks(ciphertext, BLOCK_SIZE)
        plaintext_blocks: list[bytes] = []
        prev_block = iv

        for block in blocks:
            # Decrypt the block
            decrypted = self._cipher.decrypt_block(block)
            # XOR with previous ciphertext (or IV for first block)
            plaintext_block = xor_bytes(decrypted, prev_block)
            plaintext_blocks.append(plaintext_block)
            prev_block = block

        # Remove PKCS#7 padding
        padded_plaintext = b"".join(plaintext_blocks)
        return pkcs7_unpad(padded_plaintext)


class CTRMode:
    """
    CTR (Counter) mode of operation.

    CTR turns a block cipher into a stream cipher by encrypting
    successive counter values and XORing with plaintext.

    Encryption: Ci = Pi XOR E(nonce || counter_i)
    Decryption: Pi = Ci XOR E(nonce || counter_i)

    Security properties:
    - IND-CPA secure with unique nonce
    - Fully parallelizable (encryption and decryption)
    - No padding required
    - Nonce reuse completely breaks security!
    """

    def __init__(self, cipher: AESCipher) -> None:
        """
        Initialize CTR mode with a block cipher.

        Args:
            cipher: An AES cipher instance.
        """
        self._cipher = cipher

    @classmethod
    def from_key(cls, key: bytes) -> "CTRMode":
        """
        Create CTR mode from a raw key.

        Args:
            key: AES key bytes.

        Returns:
            CTRMode instance.
        """
        return cls(AESCipher(key))

    def _generate_keystream_block(self, nonce: bytes, counter: int) -> bytes:
        """
        Generate one block of keystream.

        For 16-byte nonce: treat entire block as counter, add counter value
        For 8-byte nonce: nonce || counter (big-endian)

        Args:
            nonce: 8-byte or 16-byte nonce/initial counter.
            counter: Block counter increment.

        Returns:
            16-byte keystream block.
        """
        if len(nonce) == BLOCK_SIZE:
            # 16-byte nonce: treat as initial counter value, add counter
            # Convert nonce to integer, add counter, convert back
            nonce_int = int.from_bytes(nonce, byteorder="big")
            counter_block = (nonce_int + counter).to_bytes(BLOCK_SIZE, byteorder="big")
            return self._cipher.encrypt_block(counter_block)
        elif len(nonce) == 8:
            # 8-byte nonce + 8-byte counter
            counter_bytes = counter.to_bytes(8, byteorder="big")
            counter_block = nonce + counter_bytes
            return self._cipher.encrypt_block(counter_block)
        else:
            raise ValueError(f"Nonce must be 8 or 16 bytes, got {len(nonce)}")

    def encrypt(self, plaintext: bytes, nonce: bytes) -> bytes:
        """
        Encrypt plaintext using CTR mode.

        No padding is applied - output length equals input length.

        Args:
            plaintext: Data to encrypt.
            nonce: Nonce (8 or 16 bytes). MUST be unique per key!

        Returns:
            Ciphertext (same length as plaintext).
        """
        return self._crypt(plaintext, nonce)

    def decrypt(self, ciphertext: bytes, nonce: bytes) -> bytes:
        """
        Decrypt ciphertext using CTR mode.

        CTR decryption is identical to encryption.

        Args:
            ciphertext: Data to decrypt.
            nonce: Nonce used during encryption.

        Returns:
            Decrypted plaintext.
        """
        return self._crypt(ciphertext, nonce)

    def _crypt(self, data: bytes, nonce: bytes) -> bytes:
        """
        Common encrypt/decrypt operation for CTR mode.

        Args:
            data: Input data.
            nonce: CTR nonce.

        Returns:
            XORed output.
        """
        if not data:
            return b""

        result = bytearray()
        blocks = split_blocks(data, BLOCK_SIZE)

        for i, block in enumerate(blocks):
            keystream = self._generate_keystream_block(nonce, i)
            # XOR only as many bytes as in the block (handles partial last block)
            xored = xor_bytes(block, keystream[: len(block)])
            result.extend(xored)

        return bytes(result)


def cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    """
    Convenience function for CBC decryption.

    Args:
        ciphertext: Data to decrypt.
        key: AES key.
        iv: Initialization vector.

    Returns:
        Decrypted plaintext.
    """
    return CBCMode.from_key(key).decrypt(ciphertext, iv)


def cbc_encrypt(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    """
    Convenience function for CBC encryption.

    Args:
        plaintext: Data to encrypt.
        key: AES key.
        iv: Initialization vector.

    Returns:
        Encrypted ciphertext.
    """
    return CBCMode.from_key(key).encrypt(plaintext, iv)


def ctr_decrypt(ciphertext: bytes, key: bytes, nonce: bytes) -> bytes:
    """
    Convenience function for CTR decryption.

    Args:
        ciphertext: Data to decrypt.
        key: AES key.
        nonce: CTR nonce.

    Returns:
        Decrypted plaintext.
    """
    return CTRMode.from_key(key).decrypt(ciphertext, nonce)


def ctr_encrypt(plaintext: bytes, key: bytes, nonce: bytes) -> bytes:
    """
    Convenience function for CTR encryption.

    Args:
        plaintext: Data to encrypt.
        key: AES key.
        nonce: CTR nonce.

    Returns:
        Encrypted ciphertext.
    """
    return CTRMode.from_key(key).encrypt(plaintext, nonce)
