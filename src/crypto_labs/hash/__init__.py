"""
Hash functions and MAC module.

Implements cryptographic hash functions and message authentication codes:
- SHA-256 with internal state access
- HMAC-SHA256 (secure)
- Hash(key||message) (insecure, for attack demo)
"""

from crypto_labs.hash.mac import (
    MACOracle,
    hmac_sha256,
    hmac_sha256_verify,
    insecure_mac,
    insecure_mac_verify,
)
from crypto_labs.hash.sha256 import (
    SHA256_BLOCK_SIZE,
    SHA256_DIGEST_SIZE,
    SHA256WithState,
    create_sha256_with_state,
    get_md_padding,
    sha256_hash,
    sha256_hexdigest,
    state_from_digest,
)

__all__ = [
    # SHA-256
    "SHA256_BLOCK_SIZE",
    "SHA256_DIGEST_SIZE",
    "sha256_hash",
    "sha256_hexdigest",
    "get_md_padding",
    "state_from_digest",
    "create_sha256_with_state",
    "SHA256WithState",
    # MAC
    "insecure_mac",
    "insecure_mac_verify",
    "hmac_sha256",
    "hmac_sha256_verify",
    "MACOracle",
]
