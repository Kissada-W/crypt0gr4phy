"""
Cryptographic utilities module.

Provides fundamental operations for byte manipulation, padding,
and secure random number generation used throughout the toolkit.
"""

from crypto_labs.utils.bytes_utils import (
    bytes_to_hex,
    hex_to_bytes,
    is_printable_ascii,
    is_printable_string,
    iter_blocks,
    score_english_text,
    split_blocks,
    xor_bytes,
)
from crypto_labs.utils.padding import (
    PaddingError,
    is_valid_padding,
    pkcs7_pad,
    pkcs7_unpad,
)
from crypto_labs.utils.random import (
    AES_BLOCK_SIZE,
    AES_KEY_SIZE_128,
    AES_KEY_SIZE_256,
    generate_iv,
    generate_key,
    generate_nonce,
    generate_random_bytes,
)

__all__ = [
    # bytes_utils
    "hex_to_bytes",
    "bytes_to_hex",
    "xor_bytes",
    "split_blocks",
    "iter_blocks",
    "is_printable_ascii",
    "is_printable_string",
    "score_english_text",
    # padding
    "PaddingError",
    "pkcs7_pad",
    "pkcs7_unpad",
    "is_valid_padding",
    # random
    "AES_BLOCK_SIZE",
    "AES_KEY_SIZE_128",
    "AES_KEY_SIZE_256",
    "generate_key",
    "generate_iv",
    "generate_nonce",
    "generate_random_bytes",
]
