"""
Tests for asymmetric cryptography implementations.

Tests cover:
- Modular arithmetic utilities
- RSA key generation and encryption/decryption
- Diffie-Hellman key exchange
"""

import pytest

from crypto_labs.asymmetric import (
    DHKeyPair,
    DHParameters,
    RSAKeyPair,
    derive_shared_secret,
    rsa_decrypt,
    rsa_decrypt_bytes,
    rsa_encrypt,
    rsa_encrypt_bytes,
)
from crypto_labs.utils.math_utils import (
    extended_gcd,
    gcd,
    is_probably_prime,
    mod_exp,
    mod_inverse,
)


class TestModularArithmetic:
    """Tests for modular arithmetic utilities."""

    def test_mod_exp(self) -> None:
        """Test modular exponentiation."""
        assert mod_exp(2, 10, 1000) == 24
        assert mod_exp(3, 644, 645) == 36
        assert mod_exp(5, 0, 13) == 1  # x^0 = 1

    def test_extended_gcd(self) -> None:
        """Test extended Euclidean algorithm."""
        g, x, y = extended_gcd(35, 15)
        assert g == 5
        assert 35 * x + 15 * y == g

    def test_mod_inverse(self) -> None:
        """Test modular multiplicative inverse."""
        inv = mod_inverse(3, 11)
        assert (3 * inv) % 11 == 1

    def test_mod_inverse_not_exists(self) -> None:
        """Test that inverse fails when gcd != 1."""
        with pytest.raises(ValueError, match="doesn't exist"):
            mod_inverse(6, 9)  # gcd(6, 9) = 3

    def test_is_probably_prime(self) -> None:
        """Test primality testing."""
        assert is_probably_prime(2)
        assert is_probably_prime(3)
        assert is_probably_prime(17)
        assert is_probably_prime(104729)  # 10000th prime
        assert not is_probably_prime(1)
        assert not is_probably_prime(4)
        assert not is_probably_prime(100)

    def test_gcd(self) -> None:
        """Test GCD computation."""
        assert gcd(48, 18) == 6
        assert gcd(17, 13) == 1  # Coprime


class TestRSA:
    """Tests for RSA implementation."""

    def test_key_generation(self) -> None:
        """Test RSA key generation."""
        keypair = RSAKeyPair.generate(bits=512)  # Small for speed

        assert keypair.public.bit_size == 512
        assert keypair.public.e == 65537
        assert keypair.private.n == keypair.public.n

    def test_encrypt_decrypt_roundtrip_int(self) -> None:
        """Test RSA encryption/decryption with integers."""
        keypair = RSAKeyPair.generate(bits=512)

        plaintext = 12345678
        ciphertext = rsa_encrypt(plaintext, keypair.public)
        decrypted = rsa_decrypt(ciphertext, keypair.private)

        assert decrypted == plaintext

    def test_encrypt_decrypt_roundtrip_bytes(self) -> None:
        """Test RSA encryption/decryption with bytes."""
        keypair = RSAKeyPair.generate(bits=1024)

        plaintext = b"Hello, RSA!"
        ciphertext = rsa_encrypt_bytes(plaintext, keypair.public)
        decrypted = rsa_decrypt_bytes(ciphertext, keypair.private)

        assert decrypted == plaintext

    def test_plaintext_too_large(self) -> None:
        """Test that oversized plaintext raises error."""
        keypair = RSAKeyPair.generate(bits=512)

        # Create plaintext larger than key size
        large_plaintext = b"x" * 100

        with pytest.raises(ValueError, match="too long"):
            rsa_encrypt_bytes(large_plaintext, keypair.public)

    def test_deterministic_encryption(self) -> None:
        """Demonstrate that textbook RSA is deterministic (insecure!)."""
        keypair = RSAKeyPair.generate(bits=512)
        plaintext = 42

        c1 = rsa_encrypt(plaintext, keypair.public)
        c2 = rsa_encrypt(plaintext, keypair.public)

        # Same plaintext → same ciphertext (NOT IND-CPA secure!)
        assert c1 == c2


class TestDiffieHellman:
    """Tests for Diffie-Hellman key exchange."""

    def test_key_generation(self) -> None:
        """Test DH key pair generation."""
        params = DHParameters.modp_2048()
        keypair = DHKeyPair.generate(params)

        assert keypair.private.params == params
        assert keypair.public.params == params
        assert 2 <= keypair.public.y <= params.p - 2

    def test_shared_secret_agreement(self) -> None:
        """Test that both parties derive the same shared secret."""
        params = DHParameters.modp_2048()

        alice = DHKeyPair.generate(params)
        bob = DHKeyPair.generate(params)

        # Alice computes shared secret using Bob's public key
        secret_alice = alice.derive_shared_secret(bob.public)

        # Bob computes shared secret using Alice's public key
        secret_bob = bob.derive_shared_secret(alice.public)

        # Both should have the same secret
        assert secret_alice == secret_bob

    def test_derive_shared_secret_function(self) -> None:
        """Test standalone derive function."""
        params = DHParameters.modp_2048()

        alice = DHKeyPair.generate(params)
        bob = DHKeyPair.generate(params)

        secret1 = derive_shared_secret(alice.private, bob.public)
        secret2 = derive_shared_secret(bob.private, alice.public)

        assert secret1 == secret2

    def test_different_params_rejected(self) -> None:
        """Test that mismatched parameters are rejected."""
        # Create two different parameter sets
        params1 = DHParameters(p=23, g=5)
        params2 = DHParameters(p=47, g=5)

        alice = DHKeyPair.generate(params1)
        bob = DHKeyPair.generate(params2)

        with pytest.raises(ValueError, match="must match"):
            alice.derive_shared_secret(bob.public)
