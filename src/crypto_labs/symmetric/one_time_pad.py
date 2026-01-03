"""
One-Time Pad implementation.

This module implements the One-Time Pad (OTP) cipher, which provides
perfect secrecy when used correctly:
- Key must be truly random
- Key must be at least as long as the message
- Key must never be reused

The two-time pad attack (see attacks/otp_reuse.py) demonstrates
why key reuse destroys all security.
"""

from __future__ import annotations

from crypto_labs.utils.bytes_utils import xor_bytes


def encrypt(plaintext: bytes, key: bytes) -> bytes:
    """
    Encrypt using One-Time Pad.

    OTP encryption is simply XOR of plaintext with key.

    Args:
        plaintext: Message to encrypt.
        key: Key bytes (must be at least len(plaintext) bytes).

    Returns:
        Ciphertext bytes.

    Raises:
        ValueError: If key is shorter than plaintext.

    Security note:
        Never reuse the key! Key reuse completely breaks OTP security.
    """
    if len(key) < len(plaintext):
        raise ValueError(
            f"Key must be at least as long as plaintext "
            f"(key: {len(key)}, plaintext: {len(plaintext)})"
        )
    return xor_bytes(plaintext, key[: len(plaintext)])


def decrypt(ciphertext: bytes, key: bytes) -> bytes:
    """
    Decrypt using One-Time Pad.

    OTP decryption is identical to encryption: XOR ciphertext with key.

    Args:
        ciphertext: Encrypted message.
        key: Key bytes (must be at least len(ciphertext) bytes).

    Returns:
        Plaintext bytes.

    Raises:
        ValueError: If key is shorter than ciphertext.
    """
    if len(key) < len(ciphertext):
        raise ValueError(
            f"Key must be at least as long as ciphertext "
            f"(key: {len(key)}, ciphertext: {len(ciphertext)})"
        )
    return xor_bytes(ciphertext, key[: len(ciphertext)])
