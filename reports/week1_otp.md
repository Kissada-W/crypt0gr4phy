# Week 1 — Stream Ciphers and the One-Time Pad

## Course & Assignment Alignment

- **Course:** Cryptography I (Stanford, Dan Boneh)
- **Lectures:** Week 1, Lectures 1–3 (Introduction & Perfect Secrecy)
- **Assignment:** Assignment 1 — *Breaking the Many-Time Pad*

This report directly addresses the theoretical foundations and attack model used in
Programming Assignment 1, where key reuse violates the assumptions required for
perfect secrecy.

---

## Threat Model & Security Goal

The adversary is **information-theoretic**, meaning:
- The attacker has unlimited computational power
- Security must hold regardless of computational assumptions

The security goal is **perfect secrecy**, defined as:
> The ciphertext reveals no information about the plaintext.

---

## One-Time Pad Construction

The One-Time Pad (OTP) is a symmetric encryption scheme defined as follows:

- The key $k$ is chosen uniformly at random
- $|k| = |m|$
- The key is used **exactly once**

Encryption:
$$ c = m \oplus k $$

Decryption:
$$ m = c \oplus k $$

Where $\oplus$ denotes bitwise XOR.

---

## Formal Security Analysis

OTP satisfies **Shannon’s definition of perfect secrecy**:

$$ \Pr[M = m \mid C = c] = \Pr[M = m] $$

for all messages $m$ and ciphertexts $c$.

This holds because for any ciphertext $c$ and message $m$, there exists exactly one
key $k = m \oplus c$ that maps $m$ to $c$, and all keys are equally likely.

Importantly, this security guarantee:
- Does **not** rely on computational hardness
- Holds against any adversary, regardless of resources

---

## Failure Case: Key Reuse (Many-Time Pad)

If the same key $k$ is reused for two messages:

$$ c_1 = m_1 \oplus k,\quad c_2 = m_2 \oplus k $$

then:

$$ c_1 \oplus c_2 = m_1 \oplus m_2 $$

This completely removes the key from the equation and leaks structural information
about both plaintexts.

In the context of **Programming Assignment 1**, this leakage enables:
- Statistical analysis of natural language
- Crib-dragging attacks
- Progressive recovery of both plaintexts

This attack directly violates the **independence assumption** required by Shannon's
perfect secrecy theorem.

---

## Implementation Mapping

The following components correspond to Week 1 concepts:

- `symmetric/one_time_pad.py` — OTP encryption and decryption
- `attacks/otp_reuse.py` — Exploitation of key reuse
- `experiments/indistinguishability.py` — Empirical intuition for secrecy

These implementations concretely demonstrate how theoretical guarantees collapse
under incorrect usage.

---

## Key Takeaways

- The One-Time Pad achieves **perfect secrecy** under strict assumptions
- Reusing a key even once completely destroys security
- Cryptographic security depends as much on **correct usage** as on correct algorithms

Week 1 establishes a central theme of the course:
**violating assumptions, not breaking math, is the most common cause of cryptographic failure.**
