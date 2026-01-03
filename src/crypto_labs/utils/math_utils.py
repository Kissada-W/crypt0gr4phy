"""
Modular arithmetic utilities for public-key cryptography.

This module provides number-theoretic functions needed for RSA
and Diffie-Hellman implementations, including modular exponentiation,
modular inverse, and primality testing.
"""

from __future__ import annotations

import secrets
from typing import Final

# Small primes for initial sieve
SMALL_PRIMES: Final[list[int]] = [
    2,
    3,
    5,
    7,
    11,
    13,
    17,
    19,
    23,
    29,
    31,
    37,
    41,
    43,
    47,
]


def mod_exp(base: int, exp: int, mod: int) -> int:
    """
    Compute modular exponentiation: base^exp mod mod.

    Uses square-and-multiply algorithm for efficiency.
    Time complexity: O(log exp) multiplications.

    Args:
        base: Base value.
        exp: Exponent (non-negative).
        mod: Modulus (positive).

    Returns:
        base^exp mod mod.

    Raises:
        ValueError: If exp is negative or mod is not positive.

    Examples:
        >>> mod_exp(2, 10, 1000)
        24
        >>> mod_exp(3, 644, 645)
        36
    """
    if exp < 0:
        raise ValueError("Exponent must be non-negative")
    if mod <= 0:
        raise ValueError("Modulus must be positive")

    # Python's built-in pow() is efficient for this
    return pow(base, exp, mod)


def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """
    Extended Euclidean Algorithm.

    Computes gcd(a, b) and coefficients x, y such that:
        a*x + b*y = gcd(a, b)

    Args:
        a: First integer.
        b: Second integer.

    Returns:
        Tuple (gcd, x, y).

    Examples:
        >>> extended_gcd(35, 15)
        (5, 1, -2)
    """
    if b == 0:
        return a, 1, 0

    gcd, x1, y1 = extended_gcd(b, a % b)
    x = y1
    y = x1 - (a // b) * y1

    return gcd, x, y


def mod_inverse(a: int, n: int) -> int:
    """
    Compute modular multiplicative inverse: a^(-1) mod n.

    Finds x such that (a * x) mod n = 1.

    Args:
        a: Value to invert.
        n: Modulus.

    Returns:
        a^(-1) mod n.

    Raises:
        ValueError: If inverse doesn't exist (gcd(a, n) != 1).

    Examples:
        >>> mod_inverse(3, 11)
        4
        >>> (3 * 4) % 11
        1
    """
    gcd, x, _ = extended_gcd(a % n, n)

    if gcd != 1:
        raise ValueError(f"Modular inverse doesn't exist: gcd({a}, {n}) = {gcd}")

    return x % n


def is_probably_prime(n: int, rounds: int = 40) -> bool:
    """
    Miller-Rabin primality test.

    Probabilistic test with false positive rate of at most 4^(-rounds).
    40 rounds gives false positive probability < 2^(-80).

    Args:
        n: Number to test.
        rounds: Number of test rounds (default: 40).

    Returns:
        True if n is probably prime, False if definitely composite.

    Examples:
        >>> is_probably_prime(17)
        True
        >>> is_probably_prime(15)
        False
    """
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False

    # Check small primes first
    for p in SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False

    # Write n-1 as 2^r * d
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    # Miller-Rabin rounds
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2  # Random in [2, n-2]
        x = pow(a, d, n)

        if x == 1 or x == n - 1:
            continue

        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False

    return True


def generate_prime(bits: int) -> int:
    """
    Generate a random prime number of specified bit length.

    Uses rejection sampling with Miller-Rabin primality test.

    Args:
        bits: Bit length of the prime (minimum 8).

    Returns:
        A random prime number.

    Raises:
        ValueError: If bits < 8.

    Examples:
        >>> p = generate_prime(256)
        >>> is_probably_prime(p)
        True
        >>> p.bit_length() == 256
        True
    """
    if bits < 8:
        raise ValueError("Bit length must be at least 8")

    while True:
        # Generate random odd number of correct bit length
        candidate = secrets.randbits(bits)
        # Ensure correct bit length and odd
        candidate |= (1 << (bits - 1)) | 1

        if is_probably_prime(candidate):
            return candidate


def gcd(a: int, b: int) -> int:
    """
    Compute greatest common divisor using Euclidean algorithm.

    Args:
        a: First integer.
        b: Second integer.

    Returns:
        gcd(a, b).
    """
    while b:
        a, b = b, a % b
    return abs(a)


def lcm(a: int, b: int) -> int:
    """
    Compute least common multiple.

    Args:
        a: First integer.
        b: Second integer.

    Returns:
        lcm(a, b).
    """
    if a == 0 or b == 0:
        return 0
    return abs(a * b) // gcd(a, b)
