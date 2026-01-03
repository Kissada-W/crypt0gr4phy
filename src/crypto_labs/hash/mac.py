"""
Message Authentication Code (MAC) implementations.

This module implements both secure and insecure MAC constructions
to demonstrate why Hash(key || message) is vulnerable.

Constructions:
- insecure_mac: Hash(key || message) - VULNERABLE to length extension
- hmac_sha256: HMAC-SHA256 - Secure MAC construction
"""

from __future__ import annotations

import hashlib
import hmac as hmac_lib

from crypto_labs.hash.sha256 import sha256_hash


def insecure_mac(key: bytes, message: bytes) -> bytes:
    """
    INSECURE MAC: Hash(key || message).

    DO NOT USE IN PRODUCTION!

    This construction is vulnerable to length extension attacks.
    An attacker who knows Hash(key || message) can compute
    Hash(key || message || padding || extension) without knowing key.

    Args:
        key: Secret key.
        message: Message to authenticate.

    Returns:
        32-byte MAC.
    """
    return sha256_hash(key + message)


def insecure_mac_verify(key: bytes, message: bytes, mac: bytes) -> bool:
    """
    Verify an insecure MAC.

    Args:
        key: Secret key.
        message: Message that was authenticated.
        mac: MAC to verify.

    Returns:
        True if MAC is valid.
    """
    expected = insecure_mac(key, message)
    return hmac_lib.compare_digest(expected, mac)


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    """
    HMAC-SHA256: Secure MAC construction.

    HMAC uses:
        HMAC(K, m) = Hash((K XOR opad) || Hash((K XOR ipad) || m))

    This construction is immune to length extension attacks.

    Args:
        key: Secret key.
        message: Message to authenticate.

    Returns:
        32-byte HMAC.
    """
    return hmac_lib.new(key, message, hashlib.sha256).digest()


def hmac_sha256_verify(key: bytes, message: bytes, mac: bytes) -> bool:
    """
    Verify an HMAC-SHA256.

    Uses constant-time comparison to prevent timing attacks.

    Args:
        key: Secret key.
        message: Message that was authenticated.
        mac: MAC to verify.

    Returns:
        True if MAC is valid.
    """
    expected = hmac_sha256(key, message)
    return hmac_lib.compare_digest(expected, mac)


class MACOracle:
    """
    MAC verification oracle for attack demonstrations.

    Simulates a server that verifies MACs and reveals
    whether they are valid or invalid.
    """

    def __init__(self, key: bytes, use_secure: bool = False) -> None:
        """
        Initialize oracle with secret key.

        Args:
            key: Secret key (hidden from attacker).
            use_secure: If True, use HMAC. If False, use insecure MAC.
        """
        self._key = key
        self._use_secure = use_secure

    def verify(self, message: bytes, mac: bytes) -> bool:
        """
        Verify a MAC.

        Args:
            message: Message to verify.
            mac: Claimed MAC.

        Returns:
            True if MAC is valid.
        """
        if self._use_secure:
            return hmac_sha256_verify(self._key, message, mac)
        return insecure_mac_verify(self._key, message, mac)

    def generate(self, message: bytes) -> bytes:
        """
        Generate a valid MAC (for testing only).

        Args:
            message: Message to authenticate.

        Returns:
            Valid MAC.
        """
        if self._use_secure:
            return hmac_sha256(self._key, message)
        return insecure_mac(self._key, message)
