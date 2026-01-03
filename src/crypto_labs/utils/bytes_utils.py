"""
Byte manipulation utilities for cryptographic operations.

This module provides fundamental byte-level operations used throughout
the cryptography toolkit, including XOR, hex conversion, and block splitting.
"""

from __future__ import annotations

from typing import Iterator


def hex_to_bytes(hex_string: str) -> bytes:
    """
    Convert a hexadecimal string to bytes.

    Args:
        hex_string: Hexadecimal string (with or without '0x' prefix).

    Returns:
        The corresponding byte sequence.

    Raises:
        ValueError: If the string is not valid hexadecimal.

    Examples:
        >>> hex_to_bytes("48656c6c6f")
        b'Hello'
        >>> hex_to_bytes("0x48656c6c6f")
        b'Hello'
    """
    # Remove common hex prefixes
    cleaned = hex_string.strip()
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]

    return bytes.fromhex(cleaned)


def bytes_to_hex(data: bytes) -> str:
    """
    Convert bytes to a hexadecimal string.

    Args:
        data: Byte sequence to convert.

    Returns:
        Lowercase hexadecimal string representation.

    Examples:
        >>> bytes_to_hex(b'Hello')
        '48656c6c6f'
    """
    return data.hex()


def xor_bytes(a: bytes, b: bytes) -> bytes:
    """
    XOR two byte sequences together.

    The result length equals the shorter of the two inputs.
    This is intentional for cryptographic operations where
    partial XOR is common (e.g., crib dragging).

    Args:
        a: First byte sequence.
        b: Second byte sequence.

    Returns:
        XOR result with length min(len(a), len(b)).

    Examples:
        >>> xor_bytes(b'\\x00\\xff', b'\\xff\\x00')
        b'\\xff\\xff'
        >>> xor_bytes(b'hello', b'world')
        b'\\x1f\\n\\x1e\\x00\\x0b'
    """
    return bytes(x ^ y for x, y in zip(a, b, strict=False))


def split_blocks(data: bytes, block_size: int = 16) -> list[bytes]:
    """
    Split data into fixed-size blocks.

    The last block may be smaller than block_size if data length
    is not evenly divisible.

    Args:
        data: Byte sequence to split.
        block_size: Size of each block in bytes (default: 16 for AES).

    Returns:
        List of byte blocks.

    Raises:
        ValueError: If block_size is not positive.

    Examples:
        >>> split_blocks(b'0123456789abcdef0123', 16)
        [b'0123456789abcdef', b'0123']
    """
    if block_size <= 0:
        raise ValueError("Block size must be positive")

    return [data[i : i + block_size] for i in range(0, len(data), block_size)]


def iter_blocks(data: bytes, block_size: int = 16) -> Iterator[bytes]:
    """
    Iterate over data in fixed-size blocks.

    Memory-efficient alternative to split_blocks for large data.

    Args:
        data: Byte sequence to iterate.
        block_size: Size of each block in bytes (default: 16).

    Yields:
        Byte blocks of the specified size.

    Raises:
        ValueError: If block_size is not positive.
    """
    if block_size <= 0:
        raise ValueError("Block size must be positive")

    for i in range(0, len(data), block_size):
        yield data[i : i + block_size]


def is_printable_ascii(byte_val: int) -> bool:
    """
    Check if a byte value corresponds to printable ASCII.

    Printable ASCII includes characters 0x20 (space) through 0x7E (~),
    plus common whitespace (newline, tab, carriage return).

    Args:
        byte_val: Integer byte value (0-255).

    Returns:
        True if the byte is printable ASCII.

    Examples:
        >>> is_printable_ascii(ord('A'))
        True
        >>> is_printable_ascii(0x00)
        False
    """
    # Printable range: space (0x20) to tilde (0x7e)
    # Plus common whitespace
    return (0x20 <= byte_val <= 0x7E) or byte_val in (0x09, 0x0A, 0x0D)


def is_printable_string(data: bytes) -> bool:
    """
    Check if all bytes in data are printable ASCII.

    Args:
        data: Byte sequence to check.

    Returns:
        True if all bytes are printable ASCII.
    """
    return all(is_printable_ascii(b) for b in data)


def score_english_text(data: bytes) -> float:
    """
    Score how likely a byte sequence is to be English text.

    Uses character frequency analysis. Higher scores indicate
    more likely English text. Useful for crib dragging attacks.

    Args:
        data: Byte sequence to analyze.

    Returns:
        Score from 0.0 to 1.0 (higher = more likely English).
    """
    if not data:
        return 0.0

    # English letter frequency (approximate)
    # Space is the most common character in English text
    english_freq = {
        ord(" "): 0.18,
        ord("e"): 0.12,
        ord("t"): 0.09,
        ord("a"): 0.08,
        ord("o"): 0.07,
        ord("i"): 0.07,
        ord("n"): 0.07,
        ord("s"): 0.06,
        ord("h"): 0.06,
        ord("r"): 0.06,
    }

    score = 0.0
    valid_chars = 0

    for byte_val in data:
        if is_printable_ascii(byte_val):
            valid_chars += 1
            # Case-insensitive frequency lookup
            lower_byte = byte_val | 0x20 if 0x41 <= byte_val <= 0x5A else byte_val
            score += english_freq.get(lower_byte, 0.01)
        else:
            # Penalize non-printable characters heavily
            score -= 0.5

    # Normalize by length and printable ratio
    printable_ratio = valid_chars / len(data) if data else 0
    return max(0.0, min(1.0, (score / len(data)) * printable_ratio))
