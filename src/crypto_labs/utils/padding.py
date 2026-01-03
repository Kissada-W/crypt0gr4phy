"""
PKCS#7 padding implementation.

This module provides standard PKCS#7 padding operations used
for block cipher modes like CBC that require input to be a
multiple of the block size.
"""

from __future__ import annotations


class PaddingError(ValueError):
    """Raised when padding is invalid or cannot be removed."""

    pass


def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    """
    Apply PKCS#7 padding to data.

    Padding bytes are added such that the total length is a
    multiple of block_size. Each padding byte has the value
    equal to the number of padding bytes added.

    Args:
        data: Data to pad.
        block_size: Block size in bytes (1-255, default: 16).

    Returns:
        Padded data with length as multiple of block_size.

    Raises:
        ValueError: If block_size is not in range 1-255.

    Examples:
        >>> pkcs7_pad(b'hello', 8)
        b'hello\\x03\\x03\\x03'
        >>> pkcs7_pad(b'12345678', 8)  # Full block of padding
        b'12345678\\x08\\x08\\x08\\x08\\x08\\x08\\x08\\x08'
    """
    if not (1 <= block_size <= 255):
        raise ValueError("Block size must be between 1 and 255")

    padding_len = block_size - (len(data) % block_size)
    padding = bytes([padding_len] * padding_len)
    return data + padding


def pkcs7_unpad(data: bytes) -> bytes:
    """
    Remove and validate PKCS#7 padding.

    Verifies that padding is valid before removal. Invalid
    padding raises PaddingError - this is intentionally
    distinguishable for educational purposes (padding oracle).

    Args:
        data: Padded data.

    Returns:
        Data with padding removed.

    Raises:
        PaddingError: If padding is invalid or data is empty.

    Examples:
        >>> pkcs7_unpad(b'hello\\x03\\x03\\x03')
        b'hello'
        >>> pkcs7_unpad(b'\\x01')
        b''
    """
    if not data:
        raise PaddingError("Cannot unpad empty data")

    padding_len = data[-1]

    # Validate padding length
    if padding_len == 0 or padding_len > len(data):
        raise PaddingError(f"Invalid padding length: {padding_len}")

    # Validate all padding bytes have correct value
    expected_padding = bytes([padding_len] * padding_len)
    actual_padding = data[-padding_len:]

    if actual_padding != expected_padding:
        raise PaddingError("Invalid padding bytes")

    return data[:-padding_len]


def is_valid_padding(data: bytes) -> bool:
    """
    Check if data has valid PKCS#7 padding.

    This is a boolean wrapper around pkcs7_unpad for convenience.
    Note: In real systems, timing differences between valid and
    invalid responses can leak information (padding oracle attack).

    Args:
        data: Data to check.

    Returns:
        True if padding is valid, False otherwise.
    """
    try:
        pkcs7_unpad(data)
        return True
    except PaddingError:
        return False
