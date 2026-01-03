"""
SHA-256 hash function wrapper.

This module provides a SHA-256 interface with access to internal
state for length extension attack demonstrations. The actual
cryptographic implementation uses the hashlib library.

Security note:
    SHA-256 is a secure hash function, but Hash(key || message)
    is NOT a secure MAC construction due to length extension attacks.
"""

from __future__ import annotations

import hashlib
import struct
from typing import Final

SHA256_BLOCK_SIZE: Final[int] = 64
SHA256_DIGEST_SIZE: Final[int] = 32


def sha256_hash(data: bytes) -> bytes:
    """
    Compute SHA-256 hash of data.

    Args:
        data: Input bytes to hash.

    Returns:
        32-byte digest.
    """
    return hashlib.sha256(data).digest()


def sha256_hexdigest(data: bytes) -> str:
    """
    Compute SHA-256 hash and return as hex string.

    Args:
        data: Input bytes to hash.

    Returns:
        64-character hex digest.
    """
    return hashlib.sha256(data).hexdigest()


def get_md_padding(message_length: int) -> bytes:
    """
    Compute Merkle-Damgård padding for a given message length.

    SHA-256 padding format:
    1. Append 0x80 (single 1 bit followed by zeros)
    2. Append zero bytes until length ≡ 56 (mod 64)
    3. Append 8-byte big-endian bit count

    Args:
        message_length: Length of the message in bytes.

    Returns:
        Padding bytes to append after the message.
    """
    bit_length = message_length * 8

    # Calculate padding to make (message + padding) ≡ 0 (mod 64)
    # We need: len + 1 + zero_bytes + 8 ≡ 0 (mod 64)
    # So: zero_bytes ≡ 55 - len (mod 64)
    padding_len = (55 - message_length) % 64

    padding = b"\x80"  # Start with 0x80
    padding += b"\x00" * padding_len  # Zero bytes
    padding += struct.pack(">Q", bit_length)  # 8-byte big-endian bit count

    return padding


def state_from_digest(digest: bytes) -> tuple[int, ...]:
    """
    Extract SHA-256 internal state from a digest.

    The digest is the concatenation of 8 32-bit state words.

    Args:
        digest: 32-byte SHA-256 digest.

    Returns:
        Tuple of 8 32-bit integers representing internal state.
    """
    if len(digest) != 32:
        raise ValueError("Digest must be 32 bytes")

    return struct.unpack(">8I", digest)


def create_sha256_with_state(
    state: tuple[int, ...], processed_length: int
) -> "SHA256WithState":
    """
    Create a SHA-256 hasher with injected state.

    This is used for length extension attacks.

    Args:
        state: 8 32-bit integers of internal state.
        processed_length: Number of bytes already processed.

    Returns:
        SHA256WithState instance.
    """
    return SHA256WithState(state, processed_length)


class SHA256WithState:
    """
    SHA-256 with injectable internal state.

    This class allows continuing a hash computation from an
    arbitrary internal state, enabling length extension attacks.

    Note: This reimplements parts of SHA-256 for educational purposes.
    In production, use hashlib or cryptography library.
    """

    # SHA-256 constants (first 32 bits of cube roots of first 64 primes)
    K = (
        0x428A2F98,
        0x71374491,
        0xB5C0FBCF,
        0xE9B5DBA5,
        0x3956C25B,
        0x59F111F1,
        0x923F82A4,
        0xAB1C5ED5,
        0xD807AA98,
        0x12835B01,
        0x243185BE,
        0x550C7DC3,
        0x72BE5D74,
        0x80DEB1FE,
        0x9BDC06A7,
        0xC19BF174,
        0xE49B69C1,
        0xEFBE4786,
        0x0FC19DC6,
        0x240CA1CC,
        0x2DE92C6F,
        0x4A7484AA,
        0x5CB0A9DC,
        0x76F988DA,
        0x983E5152,
        0xA831C66D,
        0xB00327C8,
        0xBF597FC7,
        0xC6E00BF3,
        0xD5A79147,
        0x06CA6351,
        0x14292967,
        0x27B70A85,
        0x2E1B2138,
        0x4D2C6DFC,
        0x53380D13,
        0x650A7354,
        0x766A0ABB,
        0x81C2C92E,
        0x92722C85,
        0xA2BFE8A1,
        0xA81A664B,
        0xC24B8B70,
        0xC76C51A3,
        0xD192E819,
        0xD6990624,
        0xF40E3585,
        0x106AA070,
        0x19A4C116,
        0x1E376C08,
        0x2748774C,
        0x34B0BCB5,
        0x391C0CB3,
        0x4ED8AA4A,
        0x5B9CCA4F,
        0x682E6FF3,
        0x748F82EE,
        0x78A5636F,
        0x84C87814,
        0x8CC70208,
        0x90BEFFFA,
        0xA4506CEB,
        0xBEF9A3F7,
        0xC67178F2,
    )

    def __init__(self, state: tuple[int, ...], processed_length: int) -> None:
        """
        Initialize with given state.

        Args:
            state: 8 32-bit integers of internal state.
            processed_length: Bytes already processed (must be multiple of 64).
        """
        if len(state) != 8:
            raise ValueError("State must have 8 values")

        self._h = list(state)
        self._message_length = processed_length
        self._buffer = b""

    @staticmethod
    def _rotr(x: int, n: int) -> int:
        """Right rotate 32-bit integer."""
        return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF

    @staticmethod
    def _ch(x: int, y: int, z: int) -> int:
        """Choice function."""
        return (x & y) ^ (~x & z)

    @staticmethod
    def _maj(x: int, y: int, z: int) -> int:
        """Majority function."""
        return (x & y) ^ (x & z) ^ (y & z)

    def _sigma0(self, x: int) -> int:
        """Σ0 function."""
        return self._rotr(x, 2) ^ self._rotr(x, 13) ^ self._rotr(x, 22)

    def _sigma1(self, x: int) -> int:
        """Σ1 function."""
        return self._rotr(x, 6) ^ self._rotr(x, 11) ^ self._rotr(x, 25)

    def _gamma0(self, x: int) -> int:
        """γ0 function."""
        return self._rotr(x, 7) ^ self._rotr(x, 18) ^ (x >> 3)

    def _gamma1(self, x: int) -> int:
        """γ1 function."""
        return self._rotr(x, 17) ^ self._rotr(x, 19) ^ (x >> 10)

    def _process_block(self, block: bytes) -> None:
        """Process a single 64-byte block."""
        assert len(block) == 64

        # Parse block into 16 32-bit big-endian words
        w = list(struct.unpack(">16I", block))

        # Extend to 64 words
        for i in range(16, 64):
            w.append(
                (
                    self._gamma1(w[i - 2])
                    + w[i - 7]
                    + self._gamma0(w[i - 15])
                    + w[i - 16]
                )
                & 0xFFFFFFFF
            )

        # Initialize working variables
        a, b, c, d, e, f, g, h = self._h

        # Main loop
        for i in range(64):
            t1 = (
                h + self._sigma1(e) + self._ch(e, f, g) + self.K[i] + w[i]
            ) & 0xFFFFFFFF
            t2 = (self._sigma0(a) + self._maj(a, b, c)) & 0xFFFFFFFF
            h = g
            g = f
            f = e
            e = (d + t1) & 0xFFFFFFFF
            d = c
            c = b
            b = a
            a = (t1 + t2) & 0xFFFFFFFF

        # Update state
        self._h[0] = (self._h[0] + a) & 0xFFFFFFFF
        self._h[1] = (self._h[1] + b) & 0xFFFFFFFF
        self._h[2] = (self._h[2] + c) & 0xFFFFFFFF
        self._h[3] = (self._h[3] + d) & 0xFFFFFFFF
        self._h[4] = (self._h[4] + e) & 0xFFFFFFFF
        self._h[5] = (self._h[5] + f) & 0xFFFFFFFF
        self._h[6] = (self._h[6] + g) & 0xFFFFFFFF
        self._h[7] = (self._h[7] + h) & 0xFFFFFFFF

    def update(self, data: bytes) -> "SHA256WithState":
        """
        Update hash with additional data.

        Args:
            data: Additional bytes to hash.

        Returns:
            Self for chaining.
        """
        self._buffer += data
        self._message_length += len(data)

        # Process complete blocks
        while len(self._buffer) >= 64:
            self._process_block(self._buffer[:64])
            self._buffer = self._buffer[64:]

        return self

    def digest(self) -> bytes:
        """
        Compute final digest.

        Returns:
            32-byte digest.
        """
        # Create padded message (don't modify internal state)
        h_copy = self._h.copy()
        buffer_copy = self._buffer

        # Add padding
        padding = get_md_padding(self._message_length)
        padded = buffer_copy + padding

        # Process remaining blocks
        for i in range(0, len(padded), 64):
            block = padded[i : i + 64]
            if len(block) == 64:
                self._process_block(block)

        result = struct.pack(">8I", *self._h)

        # Restore state
        self._h = h_copy

        return result

    def hexdigest(self) -> str:
        """Return digest as hex string."""
        return self.digest().hex()
