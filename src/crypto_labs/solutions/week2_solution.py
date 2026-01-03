"""
Week 2 Solution — CBC and CTR Mode Decryption.

This script solves the Week 2 programming assignment by decrypting
the given ciphertexts using CBC and CTR modes with the provided keys.

Assignment data:
- CBC key: 140b41b22a29beb4061bda66b6747e14
- CTR key: 36f18357be4dbd77f050515c73fcf9f2
"""

from __future__ import annotations

from crypto_labs.symmetric.modes import CBCMode, CTRMode
from crypto_labs.utils.bytes_utils import hex_to_bytes

# Week 2 Assignment Data
CBC_KEY = "140b41b22a29beb4061bda66b6747e14"

CBC_CIPHERTEXTS = [
    # Question 1: IV prepended to ciphertext
    "4ca00ff4c898d61e1edbf1800618fb2828a226d160dad07883d04e008a7897ee"
    "2e4b7465d5290d0c0e6c6822236e1daafb94ffe0c5da05d9476be028ad7c1d81",
    # Question 2: IV prepended to ciphertext
    "5b68629feb8606f9a6667670b75b38a5b4832d0f26e1ab7da33249de7d4afc48"
    "e713ac646ace36e872ad5fb8a512428a6e21364b0c374df45503473c5242a253",
]

CTR_KEY = "36f18357be4dbd77f050515c73fcf9f2"

CTR_CIPHERTEXTS = [
    # Question 3: Nonce prepended to ciphertext
    "69dda8455c7dd4254bf353b773304eec0ec7702330098ce7f7520d1cbbb20fc3"
    "88d1b0adb5054dbd7370849dbf0b88d393f252e764f1f5f7ad97ef79d59ce29f5f51eeca32eabedd9afa9329",
    # Question 4: Nonce prepended to ciphertext
    "770b80259ec33beb2561358a9f2dc617e46218c0a53cbeca695ae45faa8952aa"
    "0e311bde9d4e01726d3184c34451",
]


def decrypt_cbc_ciphertext(ciphertext_hex: str, key_hex: str) -> str:
    """
    Decrypt a CBC ciphertext where IV is prepended.

    The ciphertext format is: IV (16 bytes) || actual ciphertext.

    Args:
        ciphertext_hex: Hex-encoded IV + ciphertext.
        key_hex: Hex-encoded key.

    Returns:
        Decrypted plaintext as string.
    """
    key = hex_to_bytes(key_hex)
    data = hex_to_bytes(ciphertext_hex)

    # First 16 bytes are the IV
    iv = data[:16]
    ciphertext = data[16:]

    cbc = CBCMode.from_key(key)
    plaintext = cbc.decrypt(ciphertext, iv)

    return plaintext.decode("utf-8")


def decrypt_ctr_ciphertext(ciphertext_hex: str, key_hex: str) -> str:
    """
    Decrypt a CTR ciphertext where nonce is prepended.

    The ciphertext format is: Nonce (16 bytes) || actual ciphertext.

    Args:
        ciphertext_hex: Hex-encoded nonce + ciphertext.
        key_hex: Hex-encoded key.

    Returns:
        Decrypted plaintext as string.
    """
    key = hex_to_bytes(key_hex)
    data = hex_to_bytes(ciphertext_hex)

    # First 16 bytes are the nonce/counter block
    nonce = data[:16]
    ciphertext = data[16:]

    ctr = CTRMode.from_key(key)
    plaintext = ctr.decrypt(ciphertext, nonce)

    return plaintext.decode("utf-8")


def solve_week2() -> dict[str, list[str]]:
    """
    Solve all Week 2 assignment questions.

    Returns:
        Dictionary with 'cbc' and 'ctr' keys containing lists of decrypted plaintexts.
    """
    results: dict[str, list[str]] = {"cbc": [], "ctr": []}

    print("=" * 60)
    print("Week 2 Solution — CBC and CTR Decryption")
    print("=" * 60)

    # Decrypt CBC ciphertexts
    print("\n📦 CBC Mode Decryption")
    print("-" * 40)
    for i, ct in enumerate(CBC_CIPHERTEXTS, 1):
        plaintext = decrypt_cbc_ciphertext(ct, CBC_KEY)
        results["cbc"].append(plaintext)
        print(f"Question {i}: {plaintext}")

    # Decrypt CTR ciphertexts
    print("\n🔢 CTR Mode Decryption")
    print("-" * 40)
    for i, ct in enumerate(CTR_CIPHERTEXTS, 1):
        plaintext = decrypt_ctr_ciphertext(ct, CTR_KEY)
        results["ctr"].append(plaintext)
        print(f"Question {i + 2}: {plaintext}")

    print("\n" + "=" * 60)
    return results


def main() -> None:
    """Main entry point."""
    solve_week2()


if __name__ == "__main__":
    main()
