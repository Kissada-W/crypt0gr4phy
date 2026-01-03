# Week 3 — Chosen-Plaintext Attack (CPA) Security

## Course & Assignment Alignment

- **Course:** Cryptography I (Stanford, Dan Boneh)
- **Lectures:** Week 3, Lectures 7–9 (CPA Security, Block Cipher Modes)
- **Programming Assignment:** IND-CPA Security Analysis

This report formalizes the notion of semantic security using the
indistinguishability-based CPA framework and evaluates common block cipher
modes under this model.

---

## Threat Model & Security Goal

The adversary is **probabilistic polynomial-time (PPT)** and is allowed to:
- Adaptively choose plaintexts
- Obtain encryptions of chosen messages

The security goal is **IND-CPA security**, meaning the adversary cannot
distinguish encryptions of chosen messages with non-negligible advantage.

---

## Formal Definition: IND-CPA Security

An encryption scheme is IND-CPA secure if the following game holds:

1. The challenger samples a secret key $k$
2. The adversary submits two equal-length messages $(m_0, m_1)$
3. The challenger chooses a random bit $b \in \{0,1\}$ and returns $Enc_k(m_b)$
4. The adversary outputs a guess $b'$

The scheme is CPA-secure if:

$$
\Pr[b' = b] \le \frac{1}{2} + \text{negl}(n)
$$

This definition formalizes **semantic security** in a rigorous adversarial model.

---

## Necessity of Randomized Encryption

Deterministic encryption schemes are inherently insecure under CPA.

If:
$$
Enc_k(m) = c \quad \text{deterministically}
$$

then an adversary can trivially distinguish encryptions by querying known
plaintexts.

Therefore, **randomness (IVs or nonces)** is a necessary condition for CPA security.

---

## CPA Security of Common Modes

### CBC Mode

CBC encryption is defined as:
$$
c_i = E_k(m_i \oplus c_{i-1})
$$

When used with a **uniformly random IV**, CBC achieves IND-CPA security under
the PRP assumption on the block cipher.

However, this guarantee depends critically on:
- Correct IV generation
- Secure padding
- No leakage via error messages

---

### CTR Mode

CTR mode generates a keystream:
$$
c_i = m_i \oplus E_k(\text{nonce} \parallel i)
$$

CTR is IND-CPA secure provided that:
- The nonce is never reused
- The underlying block cipher is a PRP

Nonce reuse causes keystream reuse, immediately breaking CPA security.

---

## Attack Case Study: Padding Oracle

Although CBC is CPA-secure in theory, implementations often leak information
via padding validation errors.

A **padding oracle attack** allows an adversary to:
- Submit chosen ciphertexts
- Observe padding validity responses
- Recover plaintext bytes iteratively

This attack demonstrates a crucial distinction:
> **Formal CPA security does not imply implementation security.**

---

## Implementation Mapping

The following components correspond to Week 3 concepts:

- `symmetric/modes.py` — CBC and CTR implementations
- `experiments/cpa_security.py` — IND-CPA game simulation
- `attacks/padding_oracle.py` — Practical CBC attack

These components bridge the gap between theoretical guarantees and real-world failures.

---

## Key Takeaways

- CPA security formalizes semantic security using indistinguishability games
- Randomization is essential for secure encryption
- CBC and CTR achieve CPA security under strict assumptions
- Implementation details can completely undermine formal guarantees

Week 3 marks a turning point in the course:
**security is defined not by intuition, but by adversarial games and reductions.**
