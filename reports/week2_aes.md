# Week 2 — Block Ciphers and AES

## Course & Assignment Alignment

- **Course:** Cryptography I (Stanford, Dan Boneh)
- **Lectures:** Week 2, Lectures 4–6 (PRGs, PRFs, Block Ciphers)
- **Programming Assignment:** Assignment 2 — *Block Cipher Modes*

This report analyzes block ciphers through the lens of pseudorandomness and
demonstrates why AES must be used with a secure mode of operation.

---

## Threat Model & Security Goal

The adversary is **computationally bounded (PPT)** and aims to distinguish
the encryption scheme from an ideal random object.

The security goal is to construct encryption schemes that achieve
**computational indistinguishability**, formalized via PRP/PRF security.

---

## Block Ciphers as Pseudorandom Permutations (PRPs)

A block cipher is modeled as a keyed permutation:

$$ E_k : \{0,1\}^n \rightarrow \{0,1\}^n $$

Security requirement:
> For a randomly chosen key $k$, the function $E_k$ is computationally
indistinguishable from a truly random permutation over $\{0,1\}^n$.

This abstraction allows block ciphers to serve as building blocks for
higher-level cryptographic constructions.

---

## AES Overview

Advanced Encryption Standard (AES) operates on:
- Block size: 128 bits
- Key sizes: 128, 192, or 256 bits

Internally, AES applies multiple rounds consisting of:
- SubBytes
- ShiftRows
- MixColumns
- AddRoundKey

Within Cryptography I, **AES is assumed to be a secure PRP**, meaning no
efficient adversary can distinguish AES from a random permutation with
non-negligible advantage.

---

## Mode of Operation: Why ECB Fails

### ECB Mode Definition

Electronic Codebook (ECB) mode encrypts blocks independently:

$$ c_i = E_k(m_i) $$

### Security Failure

Because AES is deterministic, ECB leaks equality patterns:

$$ m_i = m_j \Rightarrow c_i = c_j $$

This violates semantic security, as an adversary can learn structural
information about the plaintext without breaking AES itself.

The failure of ECB demonstrates a key principle:
> **A secure primitive does not imply a secure construction.**

---

## Secure Modes: High-Level Intuition

To achieve security, encryption schemes must introduce randomness or
statefulness:

- **CBC Mode:** Uses random IVs to randomize encryption
- **CTR Mode:** Uses a nonce and counter to generate a keystream

Both modes rely on AES only as a PRP, yet achieve stronger security guarantees
through correct composition.

These ideas are explored concretely in **Programming Assignment 2**.

---

## Implementation Mapping

The following components correspond to Week 2 concepts:

- `symmetric/aes.py` — AES block cipher abstraction
- `symmetric/modes.py` — ECB, CBC, and CTR implementations
- `utils/random.py` — Randomness and nonce generation

The code demonstrates that security failures arise from *mode misuse*, not
from weaknesses in AES itself.

---

## Key Takeaways

- Block ciphers are analyzed as **pseudorandom permutations**
- AES is secure under the PRP assumption
- ECB mode fails because it is deterministic
- Security depends critically on **how** cryptographic primitives are composed

Week 2 reinforces a core lesson of modern cryptography:
**correct abstractions enable secure design, while naive composition destroys it.**
