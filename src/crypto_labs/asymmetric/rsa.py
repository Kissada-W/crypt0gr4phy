"""
RSA public-key cryptosystem implementation.

This module implements the RSA cryptosystem as taught in Cryptography I,
emphasizing security considerations and the distinction between
textbook RSA (insecure) and proper usage.

Security warnings:
- Textbook RSA is NOT IND-CPA secure (deterministic encryption)
- Real systems use OAEP padding or similar schemes
- This implementation is educational, not production-ready
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from crypto_labs.utils.math_utils import (
    gcd,
    generate_prime,
    lcm,
    mod_exp,
    mod_inverse,
)

# Common public exponents
DEFAULT_PUBLIC_EXPONENT: Final[int] = 65537  # 2^16 + 1, Fermat prime


@dataclass(frozen=True)
class RSAPublicKey:
    """
    RSA public key (n, e).

    Attributes:
        n: Modulus (product of two primes).
        e: Public exponent.
    """

    n: int
    e: int

    @property
    def bit_size(self) -> int:
        """Return the bit size of the modulus."""
        return self.n.bit_length()

    def __repr__(self) -> str:
        return f"RSAPublicKey(n=<{self.bit_size}-bit>, e={self.e})"


@dataclass(frozen=True)
class RSAPrivateKey:
    """
    RSA private key (n, d, with optional CRT components).

    Attributes:
        n: Modulus.
        d: Private exponent.
        p: First prime factor (optional, for CRT optimization).
        q: Second prime factor (optional).
    """

    n: int
    d: int
    p: int | None = None
    q: int | None = None

    @property
    def bit_size(self) -> int:
        """Return the bit size of the modulus."""
        return self.n.bit_length()

    def __repr__(self) -> str:
        return f"RSAPrivateKey(n=<{self.bit_size}-bit>, d=<hidden>)"


@dataclass
class RSAKeyPair:
    """
    RSA key pair containing both public and private keys.

    Attributes:
        public: Public key (n, e).
        private: Private key (n, d).
    """

    public: RSAPublicKey
    private: RSAPrivateKey

    @classmethod
    def generate(
        cls, bits: int = 2048, e: int = DEFAULT_PUBLIC_EXPONENT
    ) -> "RSAKeyPair":
        """
        Generate a new RSA key pair.

        Args:
            bits: Bit size of the modulus (default: 2048).
            e: Public exponent (default: 65537).

        Returns:
            RSAKeyPair with generated keys.

        Raises:
            ValueError: If bits < 512 or e is invalid.

        Security note:
            2048 bits is the minimum recommended for security.
            4096 bits provides a larger margin.
        """
        if bits < 512:
            raise ValueError("Key size must be at least 512 bits (2048+ recommended)")

        prime_bits = bits // 2

        # Generate two distinct primes of appropriate size
        while True:
            p = generate_prime(prime_bits)
            q = generate_prime(prime_bits)

            # Ensure p != q and n has correct bit length
            if p != q:
                n = p * q
                if n.bit_length() == bits:
                    break

        # Compute Carmichael's totient (more correct than Euler's)
        # λ(n) = lcm(p-1, q-1)
        lambda_n = lcm(p - 1, q - 1)

        # Verify e is valid
        if gcd(e, lambda_n) != 1:
            raise ValueError(f"e={e} is not coprime with λ(n)")

        # Compute private exponent
        d = mod_inverse(e, lambda_n)

        public = RSAPublicKey(n=n, e=e)
        private = RSAPrivateKey(n=n, d=d, p=p, q=q)

        return cls(public=public, private=private)

    def __repr__(self) -> str:
        return f"RSAKeyPair({self.public.bit_size}-bit)"


def rsa_encrypt(plaintext: int, public_key: RSAPublicKey) -> int:
    """
    Textbook RSA encryption.

    Computes c = m^e mod n.

    WARNING: Textbook RSA is deterministic and NOT IND-CPA secure!
    Real systems use randomized padding (OAEP).

    Args:
        plaintext: Integer message (0 <= m < n).
        public_key: RSA public key.

    Returns:
        Ciphertext integer.

    Raises:
        ValueError: If plaintext is out of range.
    """
    if not (0 <= plaintext < public_key.n):
        raise ValueError(f"Plaintext must be in range [0, {public_key.n})")

    return mod_exp(plaintext, public_key.e, public_key.n)


def rsa_decrypt(ciphertext: int, private_key: RSAPrivateKey) -> int:
    """
    RSA decryption.

    Computes m = c^d mod n.

    If CRT components are available, uses Chinese Remainder Theorem
    for faster computation.

    Args:
        ciphertext: Ciphertext integer.
        private_key: RSA private key.

    Returns:
        Decrypted plaintext integer.

    Raises:
        ValueError: If ciphertext is out of range.
    """
    if not (0 <= ciphertext < private_key.n):
        raise ValueError(f"Ciphertext must be in range [0, {private_key.n})")

    # Use CRT if factors are available (4x faster)
    if private_key.p is not None and private_key.q is not None:
        return _rsa_decrypt_crt(ciphertext, private_key)

    return mod_exp(ciphertext, private_key.d, private_key.n)


def _rsa_decrypt_crt(ciphertext: int, private_key: RSAPrivateKey) -> int:
    """
    RSA decryption using Chinese Remainder Theorem.

    Faster than standard decryption when prime factors are known.

    Args:
        ciphertext: Ciphertext integer.
        private_key: Private key with p and q.

    Returns:
        Decrypted plaintext.
    """
    assert private_key.p is not None and private_key.q is not None

    p, q, d = private_key.p, private_key.q, private_key.d

    # Compute d mod (p-1) and d mod (q-1)
    dp = d % (p - 1)
    dq = d % (q - 1)

    # Compute q^(-1) mod p
    q_inv = mod_inverse(q, p)

    # CRT computation
    m1 = mod_exp(ciphertext, dp, p)
    m2 = mod_exp(ciphertext, dq, q)

    h = (q_inv * (m1 - m2)) % p
    m = m2 + h * q

    return m


def bytes_to_int(data: bytes) -> int:
    """Convert bytes to integer (big-endian)."""
    return int.from_bytes(data, byteorder="big")


def int_to_bytes(n: int, length: int | None = None) -> bytes:
    """
    Convert integer to bytes (big-endian).

    Args:
        n: Integer to convert.
        length: Optional fixed output length.

    Returns:
        Byte representation.
    """
    if length is None:
        length = (n.bit_length() + 7) // 8
    return n.to_bytes(length, byteorder="big")


def rsa_encrypt_bytes(plaintext: bytes, public_key: RSAPublicKey) -> bytes:
    """
    Encrypt bytes using textbook RSA.

    WARNING: This is for educational purposes only.
    Real RSA implementations use OAEP padding.

    Args:
        plaintext: Byte message (must be shorter than key size).
        public_key: RSA public key.

    Returns:
        Ciphertext bytes.

    Raises:
        ValueError: If plaintext is too long.
    """
    key_bytes = (public_key.bit_size + 7) // 8

    if len(plaintext) >= key_bytes:
        raise ValueError(
            f"Plaintext too long ({len(plaintext)} bytes) for "
            f"{public_key.bit_size}-bit key ({key_bytes} byte limit)"
        )

    m = bytes_to_int(plaintext)
    c = rsa_encrypt(m, public_key)
    return int_to_bytes(c, key_bytes)


def rsa_decrypt_bytes(ciphertext: bytes, private_key: RSAPrivateKey) -> bytes:
    """
    Decrypt bytes using RSA.

    Args:
        ciphertext: Ciphertext bytes.
        private_key: RSA private key.

    Returns:
        Decrypted plaintext bytes.
    """
    c = bytes_to_int(ciphertext)
    m = rsa_decrypt(c, private_key)
    return int_to_bytes(m)
