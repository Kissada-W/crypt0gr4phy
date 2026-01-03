"""
Two-Time Pad (OTP Key Reuse) Attack.

This module implements tools for attacking stream ciphers when the
same keystream is reused to encrypt multiple messages. This completely
breaks the perfect secrecy of the One-Time Pad.

Attack principle:
    C1 = P1 XOR K
    C2 = P2 XOR K
    C1 XOR C2 = P1 XOR P2  (keystream cancels!)

With P1 XOR P2, we can use crib dragging and frequency analysis
to recover the plaintexts.
"""

from __future__ import annotations

from dataclasses import dataclass

from crypto_labs.utils.bytes_utils import (
    hex_to_bytes,
    is_printable_ascii,
    score_english_text,
    xor_bytes,
)


@dataclass
class CribResult:
    """Result of a crib dragging attempt."""

    position: int
    crib: str
    revealed: bytes
    score: float
    is_printable: bool


def xor_ciphertexts(c1: bytes, c2: bytes) -> bytes:
    """
    XOR two ciphertexts encrypted with the same key.

    The result is P1 XOR P2 (plaintexts XORed together).

    Args:
        c1: First ciphertext.
        c2: Second ciphertext.

    Returns:
        XOR of the two ciphertexts (length = min of both).
    """
    return xor_bytes(c1, c2)


def crib_drag(xored_plaintext: bytes, crib: str) -> list[CribResult]:
    """
    Perform crib dragging on XORed plaintext.

    Drags a known word (crib) across P1 XOR P2 to find positions
    where the result looks like readable text.

    Args:
        xored_plaintext: P1 XOR P2 (from XORing two ciphertexts).
        crib: Known word to search for (e.g., " the ", " and ").

    Returns:
        List of CribResult objects for positions where result is printable.
    """
    crib_bytes = crib.encode("ascii")
    results: list[CribResult] = []

    # Drag crib across all positions
    for pos in range(len(xored_plaintext) - len(crib_bytes) + 1):
        # XOR crib with XORed plaintext at this position
        segment = xored_plaintext[pos : pos + len(crib_bytes)]
        revealed = xor_bytes(segment, crib_bytes)

        # Check if result is printable
        is_printable = all(is_printable_ascii(b) for b in revealed)
        score = score_english_text(revealed)

        if is_printable:
            results.append(
                CribResult(
                    position=pos,
                    crib=crib,
                    revealed=revealed,
                    score=score,
                    is_printable=True,
                )
            )

    # Sort by score (best matches first)
    results.sort(key=lambda r: r.score, reverse=True)
    return results


def recover_keystream_bytes(
    ciphertext: bytes, known_plaintext: bytes, position: int = 0
) -> bytes:
    """
    Recover keystream bytes from known plaintext.

    If we know part of the plaintext, we can recover the
    corresponding keystream bytes: K = C XOR P

    Args:
        ciphertext: The ciphertext.
        known_plaintext: Known plaintext bytes.
        position: Starting position in ciphertext.

    Returns:
        Recovered keystream bytes.
    """
    ct_segment = ciphertext[position : position + len(known_plaintext)]
    return xor_bytes(ct_segment, known_plaintext)


def apply_keystream(ciphertext: bytes, keystream: bytes, position: int = 0) -> bytes:
    """
    Apply recovered keystream to decrypt part of a ciphertext.

    Args:
        ciphertext: The ciphertext to decrypt.
        keystream: Known keystream bytes.
        position: Starting position in ciphertext.

    Returns:
        Decrypted bytes at the specified position.
    """
    ct_segment = ciphertext[position : position + len(keystream)]
    return xor_bytes(ct_segment, keystream)


class TwoTimePadAttack:
    """
    Interactive two-time pad attack framework.

    This class provides tools for systematically attacking
    multiple ciphertexts encrypted with the same keystream.
    """

    def __init__(self, ciphertexts: list[bytes]) -> None:
        """
        Initialize attack with list of ciphertexts.

        Args:
            ciphertexts: List of ciphertexts sharing the same keystream.
        """
        self.ciphertexts = ciphertexts
        self.n = len(ciphertexts)
        # Track recovered keystream bytes
        self._keystream: bytearray = bytearray()
        # Track recovered plaintext bytes for each ciphertext
        self._plaintexts: list[bytearray] = [bytearray() for _ in range(self.n)]

    @classmethod
    def from_hex(cls, hex_strings: list[str]) -> "TwoTimePadAttack":
        """
        Create attack from hex-encoded ciphertexts.

        Args:
            hex_strings: List of hex-encoded ciphertext strings.

        Returns:
            TwoTimePadAttack instance.
        """
        return cls([hex_to_bytes(h) for h in hex_strings])

    def xor_pair(self, i: int, j: int) -> bytes:
        """
        XOR two ciphertexts by index.

        Args:
            i: First ciphertext index.
            j: Second ciphertext index.

        Returns:
            P[i] XOR P[j] (XOR of corresponding plaintexts).
        """
        return xor_ciphertexts(self.ciphertexts[i], self.ciphertexts[j])

    def drag_crib_on_pair(
        self, i: int, j: int, crib: str, min_score: float = 0.0
    ) -> list[tuple[int, CribResult]]:
        """
        Drag a crib across XORed ciphertexts.

        Args:
            i: First ciphertext index.
            j: Second ciphertext index.
            crib: Word to search for.
            min_score: Minimum score threshold.

        Returns:
            List of (position, CribResult) tuples.
        """
        xored = self.xor_pair(i, j)
        results = crib_drag(xored, crib)
        return [(r.position, r) for r in results if r.score >= min_score]

    def set_known_plaintext(
        self, ct_index: int, position: int, plaintext: bytes
    ) -> bytes:
        """
        Record known plaintext and compute keystream.

        When you've confirmed part of a plaintext, this method
        records it and computes the corresponding keystream bytes.

        Args:
            ct_index: Which ciphertext the plaintext belongs to.
            position: Position in the ciphertext.
            plaintext: Known plaintext bytes.

        Returns:
            Recovered keystream bytes.
        """
        ct = self.ciphertexts[ct_index]
        keystream = recover_keystream_bytes(ct, plaintext, position)

        # Extend keystream if needed
        needed_len = position + len(keystream)
        if len(self._keystream) < needed_len:
            self._keystream.extend(b"\x00" * (needed_len - len(self._keystream)))

        # Store keystream bytes
        for k, byte in enumerate(keystream):
            self._keystream[position + k] = byte

        return keystream

    def decrypt_with_keystream(self, ct_index: int) -> bytes:
        """
        Decrypt a ciphertext using recovered keystream.

        Args:
            ct_index: Ciphertext index to decrypt.

        Returns:
            Partially decrypted plaintext (unknown bytes as null).
        """
        ct = self.ciphertexts[ct_index]
        result = bytearray(len(ct))

        for i in range(min(len(ct), len(self._keystream))):
            result[i] = ct[i] ^ self._keystream[i]

        return bytes(result)

    def get_keystream(self) -> bytes:
        """Return currently recovered keystream bytes."""
        return bytes(self._keystream)

    def print_status(self) -> None:
        """Print current attack status."""
        print(f"Ciphertexts: {self.n}")
        print(f"Keystream bytes recovered: {len(self._keystream)}")
        print("\nCurrent decryptions:")
        for i in range(self.n):
            decrypted = self.decrypt_with_keystream(i)
            # Show printable chars, ? for unknown
            display = "".join(
                chr(b) if is_printable_ascii(b) else "?" for b in decrypted
            )
            print(f"  [{i}]: {display}")


# Common English cribs for crib dragging
COMMON_CRIBS = [
    " the ",
    " and ",
    " to ",
    " of ",
    " a ",
    " in ",
    " is ",
    " that ",
    " for ",
    " it ",
    " with ",
    " was ",
    " on ",
    " are ",
    " be ",
    " have ",
    " this ",
    "The ",
    " secret",
    " message",
]
