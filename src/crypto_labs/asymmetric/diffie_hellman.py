"""
Diffie-Hellman key exchange implementation.

This module implements the Diffie-Hellman key exchange protocol,
allowing two parties to establish a shared secret over an insecure
channel without prior key agreement.

Security relies on the Computational Diffie-Hellman (CDH) assumption:
given g, g^a, g^b, it is hard to compute g^(ab).
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Final

from crypto_labs.utils.math_utils import is_probably_prime, mod_exp

# RFC 3526 MODP Group 14 (2048-bit)
# A well-known safe prime for DH
MODP_2048_PRIME: Final[int] = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
MODP_2048_GENERATOR: Final[int] = 2


@dataclass(frozen=True)
class DHParameters:
    """
    Diffie-Hellman group parameters.

    Attributes:
        p: Safe prime modulus.
        g: Generator of the group.
    """

    p: int
    g: int

    @classmethod
    def modp_2048(cls) -> "DHParameters":
        """
        Return RFC 3526 MODP Group 14 (2048-bit).

        This is a well-vetted, widely-used DH group.
        """
        return cls(p=MODP_2048_PRIME, g=MODP_2048_GENERATOR)

    @classmethod
    def generate(cls, bits: int = 2048) -> "DHParameters":
        """
        Generate new DH parameters with a safe prime.

        NOTE: Generating safe primes is very slow for large bit sizes.
        For practical use, use pre-defined groups like modp_2048().

        Args:
            bits: Bit size of the prime.

        Returns:
            DHParameters with generated safe prime.
        """
        # Generate a safe prime p = 2q + 1 where q is also prime
        # This is deliberately slow - use predefined groups in practice
        while True:
            # Generate Sophie Germain prime q
            q = _generate_probable_prime(bits - 1)
            p = 2 * q + 1

            if is_probably_prime(p):
                break

        # Use 2 as generator (works for safe primes)
        return cls(p=p, g=2)

    @property
    def bit_size(self) -> int:
        """Return bit size of the prime."""
        return self.p.bit_length()


def _generate_probable_prime(bits: int) -> int:
    """Generate a probable prime of given bit size."""
    while True:
        candidate = secrets.randbits(bits)
        candidate |= (1 << (bits - 1)) | 1  # Ensure correct size and odd
        if is_probably_prime(candidate):
            return candidate


@dataclass
class DHPrivateKey:
    """
    Diffie-Hellman private key.

    Attributes:
        x: Private exponent.
        params: DH group parameters.
    """

    x: int
    params: DHParameters

    def __repr__(self) -> str:
        return f"DHPrivateKey(<hidden>, {self.params.bit_size}-bit group)"


@dataclass(frozen=True)
class DHPublicKey:
    """
    Diffie-Hellman public key (g^x mod p).

    Attributes:
        y: Public value g^x mod p.
        params: DH group parameters.
    """

    y: int
    params: DHParameters

    def __repr__(self) -> str:
        return f"DHPublicKey(y=<{self.y.bit_length()}-bit>, {self.params.bit_size}-bit group)"


@dataclass
class DHKeyPair:
    """
    Diffie-Hellman key pair.

    Attributes:
        private: Private key (x).
        public: Public key (g^x).
    """

    private: DHPrivateKey
    public: DHPublicKey

    @classmethod
    def generate(cls, params: DHParameters | None = None) -> "DHKeyPair":
        """
        Generate a new DH key pair.

        Args:
            params: DH group parameters (default: MODP 2048-bit).

        Returns:
            DHKeyPair with random private key.
        """
        if params is None:
            params = DHParameters.modp_2048()

        # Private key: random integer in [2, p-2]
        x = secrets.randbelow(params.p - 3) + 2

        # Public key: g^x mod p
        y = mod_exp(params.g, x, params.p)

        private = DHPrivateKey(x=x, params=params)
        public = DHPublicKey(y=y, params=params)

        return cls(private=private, public=public)

    def derive_shared_secret(self, their_public: DHPublicKey) -> int:
        """
        Derive the shared secret from another party's public key.

        Computes: (g^y)^x = g^(xy) mod p

        Args:
            their_public: The other party's public key.

        Returns:
            Shared secret as integer.

        Raises:
            ValueError: If parameters don't match.
        """
        if their_public.params.p != self.private.params.p:
            raise ValueError("DH parameters must match between parties")

        # Validate their public key (prevent small subgroup attacks)
        if not (2 <= their_public.y <= self.private.params.p - 2):
            raise ValueError("Invalid public key value")

        return mod_exp(
            their_public.y,
            self.private.x,
            self.private.params.p,
        )


def derive_shared_secret(
    my_private: DHPrivateKey,
    their_public: DHPublicKey,
) -> int:
    """
    Derive shared secret from private key and other party's public key.

    This is the core DH computation: shared = (g^y)^x = g^(xy) mod p

    Args:
        my_private: Our private key.
        their_public: Their public key.

    Returns:
        Shared secret integer.
    """
    if their_public.params.p != my_private.params.p:
        raise ValueError("DH parameters must match")

    return mod_exp(their_public.y, my_private.x, my_private.params.p)


def shared_secret_to_bytes(secret: int, length: int = 32) -> bytes:
    """
    Convert shared secret integer to bytes for use as key material.

    In practice, you should use a proper KDF (like HKDF) on this output.

    Args:
        secret: Shared secret integer.
        length: Desired output length.

    Returns:
        Byte representation of the secret.
    """
    # Simple truncation - real systems use HKDF
    from crypto_labs.hash import sha256_hash

    secret_bytes = secret.to_bytes((secret.bit_length() + 7) // 8, byteorder="big")

    # Hash for uniform distribution
    hashed = sha256_hash(secret_bytes)

    if length <= 32:
        return hashed[:length]

    # For longer keys, use HMAC-based expansion (simplified)
    result = hashed
    while len(result) < length:
        result += sha256_hash(result + secret_bytes)

    return result[:length]
