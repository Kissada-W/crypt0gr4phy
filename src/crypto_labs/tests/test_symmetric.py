"""
Tests for symmetric cryptography implementations.

Tests cover:
- One-Time Pad encryption/decryption
- AES block cipher operations
- CBC and CTR modes of operation
"""

import pytest

from crypto_labs.symmetric import (
    AESCipher,
    CBCMode,
    CTRMode,
    cbc_decrypt,
    cbc_encrypt,
    ctr_decrypt,
    ctr_encrypt,
    otp_decrypt,
    otp_encrypt,
)
from crypto_labs.utils import (
    generate_iv,
    generate_key,
    generate_nonce,
    hex_to_bytes,
)


class TestOneTimePad:
    """Tests for One-Time Pad implementation."""

    def test_encrypt_decrypt_roundtrip(self) -> None:
        """Encryption followed by decryption returns original message."""
        plaintext = b"Hello, World!"
        key = generate_key(len(plaintext))

        ciphertext = otp_encrypt(plaintext, key)
        decrypted = otp_decrypt(ciphertext, key)

        assert decrypted == plaintext

    def test_key_must_be_long_enough(self) -> None:
        """Key shorter than plaintext raises ValueError."""
        plaintext = b"Long message here"
        key = b"short"

        with pytest.raises(ValueError, match="at least as long"):
            otp_encrypt(plaintext, key)

    def test_different_keys_produce_different_ciphertexts(self) -> None:
        """Same plaintext with different keys produces different ciphertexts."""
        plaintext = b"Test message"
        key1 = generate_key(len(plaintext))
        key2 = generate_key(len(plaintext))

        c1 = otp_encrypt(plaintext, key1)
        c2 = otp_encrypt(plaintext, key2)

        assert c1 != c2

    def test_encryption_is_xor(self) -> None:
        """Verify OTP is XOR operation."""
        plaintext = b"\x00\xff\xaa"
        key = b"\xff\x00\x55"
        expected = b"\xff\xff\xff"

        ciphertext = otp_encrypt(plaintext, key)
        assert ciphertext == expected


class TestAESCipher:
    """Tests for AES block cipher wrapper."""

    def test_encrypt_decrypt_block_roundtrip(self) -> None:
        """Encrypting then decrypting returns original block."""
        key = generate_key(16)
        cipher = AESCipher(key)
        block = b"0123456789abcdef"

        encrypted = cipher.encrypt_block(block)
        decrypted = cipher.decrypt_block(encrypted)

        assert decrypted == block

    def test_block_must_be_16_bytes(self) -> None:
        """Block operations require exactly 16 bytes."""
        key = generate_key(16)
        cipher = AESCipher(key)

        with pytest.raises(ValueError, match="exactly 16 bytes"):
            cipher.encrypt_block(b"short")

    def test_invalid_key_length(self) -> None:
        """Key must be 16, 24, or 32 bytes."""
        with pytest.raises(ValueError, match="16, 24, or 32"):
            AESCipher(b"invalid")

    def test_aes_128_key(self) -> None:
        """AES-128 with 16-byte key works."""
        cipher = AESCipher(generate_key(16))
        assert cipher.block_size == 16

    def test_aes_256_key(self) -> None:
        """AES-256 with 32-byte key works."""
        cipher = AESCipher(generate_key(32))
        assert cipher.block_size == 16


class TestCBCMode:
    """Tests for CBC mode of operation."""

    def test_encrypt_decrypt_roundtrip(self) -> None:
        """CBC encryption followed by decryption returns original."""
        key = generate_key(16)
        iv = generate_iv()
        plaintext = b"This is a test message for CBC mode!"

        ciphertext = cbc_encrypt(plaintext, key, iv)
        decrypted = cbc_decrypt(ciphertext, key, iv)

        assert decrypted == plaintext

    def test_ciphertext_is_padded_length(self) -> None:
        """Ciphertext length is multiple of block size."""
        key = generate_key(16)
        iv = generate_iv()
        plaintext = b"Not aligned"

        ciphertext = cbc_encrypt(plaintext, key, iv)
        assert len(ciphertext) % 16 == 0

    def test_different_iv_different_ciphertext(self) -> None:
        """Different IVs produce different ciphertexts."""
        key = generate_key(16)
        plaintext = b"Same message"

        c1 = cbc_encrypt(plaintext, key, generate_iv())
        c2 = cbc_encrypt(plaintext, key, generate_iv())

        assert c1 != c2

    def test_iv_must_be_16_bytes(self) -> None:
        """IV must be exactly 16 bytes."""
        cbc = CBCMode.from_key(generate_key(16))

        with pytest.raises(ValueError, match="16 bytes"):
            cbc.encrypt(b"test", b"short")

    def test_week2_cbc_ciphertext1(self) -> None:
        """Verify Week 2 CBC ciphertext 1 decryption."""
        key = hex_to_bytes("140b41b22a29beb4061bda66b6747e14")
        data = hex_to_bytes(
            "4ca00ff4c898d61e1edbf1800618fb28"
            "28a226d160dad07883d04e008a7897ee"
            "2e4b7465d5290d0c0e6c6822236e1daa"
            "fb94ffe0c5da05d9476be028ad7c1d81"
        )
        iv = data[:16]
        ciphertext = data[16:]

        plaintext = cbc_decrypt(ciphertext, key, iv)
        assert plaintext == b"Basic CBC mode encryption needs padding."


class TestCTRMode:
    """Tests for CTR mode of operation."""

    def test_encrypt_decrypt_roundtrip(self) -> None:
        """CTR encryption followed by decryption returns original."""
        key = generate_key(16)
        nonce = generate_nonce()
        plaintext = b"This is a test message for CTR mode!"

        ciphertext = ctr_encrypt(plaintext, key, nonce)
        decrypted = ctr_decrypt(ciphertext, key, nonce)

        assert decrypted == plaintext

    def test_no_padding_needed(self) -> None:
        """CTR ciphertext has same length as plaintext."""
        key = generate_key(16)
        nonce = generate_nonce()
        plaintext = b"Unaligned message"

        ciphertext = ctr_encrypt(plaintext, key, nonce)
        assert len(ciphertext) == len(plaintext)

    def test_stream_cipher_property(self) -> None:
        """CTR encryption and decryption are identical operations."""
        key = generate_key(16)
        nonce = generate_nonce()
        data = b"Test data"

        # CTR encryption is symmetric
        ctr = CTRMode.from_key(key)
        encrypted = ctr.encrypt(data, nonce)
        decrypted = ctr.decrypt(encrypted, nonce)

        assert decrypted == data

    def test_week2_ctr_ciphertext1(self) -> None:
        """Verify Week 2 CTR ciphertext 1 decryption."""
        key = hex_to_bytes("36f18357be4dbd77f050515c73fcf9f2")
        data = hex_to_bytes(
            "69dda8455c7dd4254bf353b773304eec"
            "0ec7702330098ce7f7520d1cbbb20fc3"
            "88d1b0adb5054dbd7370849dbf0b88d3"
            "93f252e764f1f5f7ad97ef79d59ce29f"
            "5f51eeca32eabedd9afa9329"
        )
        nonce = data[:16]
        ciphertext = data[16:]

        plaintext = ctr_decrypt(ciphertext, key, nonce)
        expected = b"CTR mode lets you build a stream cipher from a block cipher."
        assert plaintext == expected
