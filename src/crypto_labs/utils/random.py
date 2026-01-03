"""
Cryptographic random number generation utilities.

This module provides secure random number generation for
cryptographic keys, IVs, and nonces using the system's
cryptographically secure random number generator.
"""

from __future__ import annotations

import secrets

AES_BLOCK_SIZE = 16
AES_KEY_SIZE_128 = 16
AES_KEY_SIZE_256 = 32


def generate_key(length: int = AES_KEY_SIZE_128) -> bytes:
    """
    Generate a cryptographically secure random key.

    Args:
        length: Key length in bytes (default: 16 for AES-128).

    Returns:
        Random bytes suitable for use as a symmetric key.

    Raises:
        ValueError: If length is not positive.

    Examples:
        >>> key = generate_key(16)
        >>> len(key)
        16
    """
    if length <= 0:
        raise ValueError("Key length must be positive")
    return secrets.token_bytes(length)


def generate_iv(block_size: int = AES_BLOCK_SIZE) -> bytes:
    """
    Generate a random initialization vector (IV) for CBC mode.

    The IV must be unpredictable and unique for each encryption
    operation to maintain CPA security.

    Args:
        block_size: IV size in bytes (default: 16 for AES).

    Returns:
        Random IV bytes.

    Examples:
        >>> iv = generate_iv()
        >>> len(iv)
        16
    """
    return secrets.token_bytes(block_size)


def generate_nonce(length: int = AES_BLOCK_SIZE) -> bytes:
    """
    Generate a random nonce for CTR mode.

    In CTR mode, the nonce must never repeat with the same key.
    This function generates a random nonce, but counter-based
    nonces are also acceptable if uniqueness can be guaranteed.

    Args:
        length: Nonce size in bytes (default: 16).

    Returns:
        Random nonce bytes.

    Examples:
        >>> nonce = generate_nonce()
        >>> len(nonce)
        16
    """
    return secrets.token_bytes(length)


def generate_random_bytes(length: int) -> bytes:
    """
    Generate random bytes for general cryptographic use.

    Args:
        length: Number of bytes to generate.

    Returns:
        Random bytes.

    Raises:
        ValueError: If length is negative.
    """
    if length < 0:
        raise ValueError("Length cannot be negative")
    return secrets.token_bytes(length)
