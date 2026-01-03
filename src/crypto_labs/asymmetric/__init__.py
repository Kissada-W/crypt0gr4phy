"""
Asymmetric (public-key) cryptography module.

Implements public-key primitives:
- RSA encryption/decryption
- Diffie-Hellman key exchange
"""

from crypto_labs.asymmetric.diffie_hellman import (
    DHKeyPair,
    DHParameters,
    DHPrivateKey,
    DHPublicKey,
    derive_shared_secret,
    shared_secret_to_bytes,
)
from crypto_labs.asymmetric.rsa import (
    DEFAULT_PUBLIC_EXPONENT,
    RSAKeyPair,
    RSAPrivateKey,
    RSAPublicKey,
    bytes_to_int,
    int_to_bytes,
    rsa_decrypt,
    rsa_decrypt_bytes,
    rsa_encrypt,
    rsa_encrypt_bytes,
)

__all__ = [
    # RSA
    "DEFAULT_PUBLIC_EXPONENT",
    "RSAKeyPair",
    "RSAPublicKey",
    "RSAPrivateKey",
    "rsa_encrypt",
    "rsa_decrypt",
    "rsa_encrypt_bytes",
    "rsa_decrypt_bytes",
    "bytes_to_int",
    "int_to_bytes",
    # Diffie-Hellman
    "DHParameters",
    "DHKeyPair",
    "DHPublicKey",
    "DHPrivateKey",
    "derive_shared_secret",
    "shared_secret_to_bytes",
]
