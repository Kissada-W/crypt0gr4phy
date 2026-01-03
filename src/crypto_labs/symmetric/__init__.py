"""
Symmetric cryptography module.

Implements symmetric encryption primitives and constructions:
- One-Time Pad (perfect secrecy demo)
- AES block cipher (as PRP)
- CBC and CTR modes of operation
"""

from crypto_labs.symmetric.aes import AES_BLOCK_SIZE, AESCipher
from crypto_labs.symmetric.modes import (
    BLOCK_SIZE,
    CBCMode,
    CTRMode,
    cbc_decrypt,
    cbc_encrypt,
    ctr_decrypt,
    ctr_encrypt,
)
from crypto_labs.symmetric.one_time_pad import (
    decrypt as otp_decrypt,
)
from crypto_labs.symmetric.one_time_pad import (
    encrypt as otp_encrypt,
)

__all__ = [
    # AES primitive
    "AES_BLOCK_SIZE",
    "AESCipher",
    # Modes
    "BLOCK_SIZE",
    "CBCMode",
    "CTRMode",
    "cbc_encrypt",
    "cbc_decrypt",
    "ctr_encrypt",
    "ctr_decrypt",
    # OTP
    "otp_encrypt",
    "otp_decrypt",
]
