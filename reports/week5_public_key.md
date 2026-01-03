# Week 5 — Public-Key Cryptography and Key Exchange

## Course & Assignment Alignment

- **Course:** Cryptography I (Stanford, Dan Boneh)
- **Lectures:** Week 5, Lectures 13–16 (Public-Key Encryption, Key Exchange)
- **Programming Assignment:** RSA and Diffie–Hellman

This report studies public-key cryptography, focusing on its security assumptions,
practical limitations, and its role in modern hybrid encryption systems.

---

## Threat Model & Security Goal

The adversary is **computationally bounded (PPT)** and may:
- Observe all public parameters
- Intercept ciphertexts
- Attempt to break encryption without access to secret keys

The security goal is **semantic security (IND-CPA)** for public-key encryption
and secure key establishment over public channels.

---

## Motivation for Public-Key Cryptography

Symmetric cryptography assumes a pre-shared secret key.
Public-key cryptography removes this assumption by allowing:

- Public distribution of encryption keys
- Secure communication between previously unconnected parties

This directly addresses the **key distribution problem**.

---

## RSA Encryption

RSA is defined over a modulus:

$$
N = p \cdot q
$$

where $p$ and $q$ are large primes.

Encryption:
$$
c = m^e \bmod N
$$

Decryption:
$$
m = c^d \bmod N
$$

Security relies on the hardness of **integer factorization**.

---

## Insecurity of Textbook RSA

Textbook RSA is deterministic:
- Identical messages encrypt to identical ciphertexts
- Vulnerable to dictionary and replay attacks

As a result, textbook RSA is **not IND-CPA secure** and must never be used directly.

---

## Randomized Encryption and Padding

To achieve semantic security, RSA must be combined with randomized padding
schemes such as **OAEP**.

Randomness ensures:
- Different ciphertexts for the same plaintext
- Resistance to chosen-plaintext attacks

This aligns public-key encryption with the IND-CPA framework introduced in Week 3.

---

## Diffie–Hellman Key Exchange

Diffie–Hellman enables two parties to establish a shared secret over a public channel.

Given a cyclic group $G$ with generator $g$:
- Alice sends $g^a$
- Bob sends $g^b$
- Shared key: $g^{ab}$

Security relies on the **Computational Diffie–Hellman (CDH)** assumption.

---

## Public-Key Cryptography in Practice: Hybrid Encryption

Public-key cryptography is computationally expensive and unsuitable for bulk data.

Real-world systems use **hybrid encryption**:
1. Public-key cryptography establishes a shared symmetric key
2. Symmetric encryption (e.g., AES) protects data

This design is used in protocols such as **TLS**.

---

## Implementation Mapping

The following components correspond to Week 5 concepts:

- `asymmetric/rsa.py` — RSA encryption and decryption
- `asymmetric/diffie_hellman.py` — Key exchange protocol
- `utils/math.py` — Modular arithmetic primitives

These implementations illustrate how public-key primitives are used as
building blocks rather than standalone encryption solutions.

---

## Key Takeaways

- Public-key cryptography solves the key distribution problem
- Security depends on well-defined hardness assumptions
- Deterministic public-key encryption is insecure
- Hybrid encryption is essential for practical, scalable systems

Week 5 demonstrates that **asymmetry enables secure communication**, but only
when combined carefully with symmetric cryptography.
