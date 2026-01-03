"""
Tests for utility functions.

Tests cover:
- Byte manipulation (XOR, hex conversion)
- PKCS#7 padding
- Random generation
"""

import pytest

from crypto_labs.utils import (
    PaddingError,
    bytes_to_hex,
    generate_iv,
    generate_key,
    generate_nonce,
    hex_to_bytes,
    is_printable_ascii,
    is_valid_padding,
    pkcs7_pad,
    pkcs7_unpad,
    score_english_text,
    split_blocks,
    xor_bytes,
)


class TestBytesUtils:
    """Tests for byte manipulation utilities."""

    def test_hex_to_bytes(self) -> None:
        """Convert hex string to bytes."""
        assert hex_to_bytes("48656c6c6f") == b"Hello"
        assert hex_to_bytes("0x48656c6c6f") == b"Hello"

    def test_bytes_to_hex(self) -> None:
        """Convert bytes to hex string."""
        assert bytes_to_hex(b"Hello") == "48656c6c6f"

    def test_hex_roundtrip(self) -> None:
        """Hex conversion is reversible."""
        original = b"\x00\xff\xaa\x55"
        assert hex_to_bytes(bytes_to_hex(original)) == original

    def test_xor_bytes(self) -> None:
        """XOR two byte sequences."""
        a = b"\x00\xff\xaa"
        b_bytes = b"\xff\x00\x55"
        assert xor_bytes(a, b_bytes) == b"\xff\xff\xff"

    def test_xor_bytes_different_lengths(self) -> None:
        """XOR truncates to shorter length."""
        a = b"\xff\xff\xff\xff"
        b_bytes = b"\x00\x00"
        result = xor_bytes(a, b_bytes)
        assert len(result) == 2
        assert result == b"\xff\xff"

    def test_split_blocks(self) -> None:
        """Split data into fixed-size blocks."""
        data = b"0123456789abcdef0123"
        blocks = split_blocks(data, 16)
        assert len(blocks) == 2
        assert blocks[0] == b"0123456789abcdef"
        assert blocks[1] == b"0123"

    def test_split_blocks_exact(self) -> None:
        """Split data that's exactly block-aligned."""
        data = b"0123456789abcdef"
        blocks = split_blocks(data, 16)
        assert len(blocks) == 1
        assert blocks[0] == data

    def test_is_printable_ascii(self) -> None:
        """Check printable ASCII detection."""
        assert is_printable_ascii(ord("A"))
        assert is_printable_ascii(ord(" "))
        assert is_printable_ascii(ord("~"))
        assert not is_printable_ascii(0x00)
        assert not is_printable_ascii(0x7F)

    def test_score_english_text(self) -> None:
        """English text scores higher than random."""
        english = b"The quick brown fox"
        random_bytes = b"\x01\x02\x03\x04\x05"

        english_score = score_english_text(english)
        random_score = score_english_text(random_bytes)

        assert english_score > random_score


class TestPadding:
    """Tests for PKCS#7 padding."""

    def test_pkcs7_pad(self) -> None:
        """Apply PKCS#7 padding."""
        assert pkcs7_pad(b"hello", 8) == b"hello\x03\x03\x03"

    def test_pkcs7_pad_full_block(self) -> None:
        """Full block of padding when aligned."""
        assert pkcs7_pad(b"12345678", 8) == b"12345678\x08\x08\x08\x08\x08\x08\x08\x08"

    def test_pkcs7_unpad(self) -> None:
        """Remove PKCS#7 padding."""
        assert pkcs7_unpad(b"hello\x03\x03\x03") == b"hello"

    def test_pkcs7_roundtrip(self) -> None:
        """Padding then unpadding returns original."""
        original = b"test message"
        padded = pkcs7_pad(original, 16)
        unpadded = pkcs7_unpad(padded)
        assert unpadded == original

    def test_invalid_padding_zero(self) -> None:
        """Zero padding length is invalid."""
        with pytest.raises(PaddingError):
            pkcs7_unpad(b"data\x00")

    def test_invalid_padding_too_large(self) -> None:
        """Padding larger than data is invalid."""
        with pytest.raises(PaddingError):
            pkcs7_unpad(b"\x05\x05")

    def test_invalid_padding_wrong_bytes(self) -> None:
        """Wrong padding bytes are invalid."""
        with pytest.raises(PaddingError):
            pkcs7_unpad(b"data\x03\x03\x02")

    def test_is_valid_padding(self) -> None:
        """Boolean padding validation."""
        assert is_valid_padding(b"hello\x03\x03\x03")
        assert not is_valid_padding(b"hello\x00")


class TestRandomGeneration:
    """Tests for cryptographic random generation."""

    def test_generate_key_length(self) -> None:
        """Generated key has correct length."""
        assert len(generate_key(16)) == 16
        assert len(generate_key(32)) == 32

    def test_generate_key_unique(self) -> None:
        """Generated keys are unique."""
        k1 = generate_key(16)
        k2 = generate_key(16)
        assert k1 != k2

    def test_generate_iv(self) -> None:
        """Generate 16-byte IV."""
        iv = generate_iv()
        assert len(iv) == 16

    def test_generate_nonce(self) -> None:
        """Generate 16-byte nonce."""
        nonce = generate_nonce()
        assert len(nonce) == 16

    def test_invalid_key_length(self) -> None:
        """Negative or zero key length raises error."""
        with pytest.raises(ValueError):
            generate_key(0)
        with pytest.raises(ValueError):
            generate_key(-1)
