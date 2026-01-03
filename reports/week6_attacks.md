# Week 6 — Cryptographic Attacks and Real-World Pitfalls

## Course & Assignment Alignment

- **Course:** Cryptography I (Stanford, Dan Boneh)
- **Lectures:** Week 6, Lectures 17–19 (CCA Security, Side-Channel Attacks)
- **Programming Assignment:** Breaking Secure Implementations

This report synthesizes the entire course by examining how cryptographic systems
fail in practice despite strong theoretical guarantees.

---

## Threat Model & Security Goal

The adversary is **adaptive and realistic**, capable of:
- Observing ciphertexts
- Submitting chosen ciphertexts
- Measuring execution time or error behavior

The security goal extends beyond IND-CPA to:
- **Chosen-Ciphertext Attack (CCA) resistance**
- **Side-channel resilience**
- Robust, failure-safe implementations

---

## Chosen-Ciphertext Attacks (CCA)

Under CCA, the adversary is allowed to:
- Submit arbitrary ciphertexts for decryption
- Observe decryption outputs (or partial behavior)

Many schemes secure under CPA become insecure under CCA.

This motivates stronger notions such as **IND-CCA security**, required for
real-world secure messaging systems.

---

## Padding Oracle Attacks Revisited

CBC mode encryption is IND-CPA secure, yet vulnerable when combined with
padding validation.

A padding oracle attack exploits:
- Distinct error messages
- Observable success/failure behavior

By adaptively modifying ciphertext blocks, the attacker can recover
plaintext bytes one at a time.

This attack illustrates a critical lesson:
> **Security definitions do not model error messages unless explicitly stated.**

---

## Timing Attacks and Side Channels

Side-channel attacks exploit physical or implementation artifacts rather than
mathematical weaknesses.

### Timing Attacks

If cryptographic operations take variable time depending on secret data,
an attacker can infer information by measuring execution duration.

Examples include:
- MAC verification with early termination
- RSA exponentiation with data-dependent branches

---

## Theory vs Implementation Gap

Throughout the course, cryptographic schemes are proven secure under
precise mathematical models.

However, real-world failures often arise from:
- Incorrect error handling
- Non-constant-time implementations
- Reused nonces or randomness
- Misunderstood threat models

These failures do not contradict theory — they violate its assumptions.

---

## Implementation Mapping

The following components correspond to Week 6 concepts:

- `attacks/timing_attack.py` — Timing-based information leakage
- `attacks/padding_oracle.py` — CBC padding oracle exploitation
- `tests/test_attacks.py` — Adversarial testing framework

These implementations demonstrate how attackers exploit systems,
not algorithms.

---

## Course-Level Synthesis

Across all six weeks, the course establishes a unified message:

- Security depends on **formal definitions**
- Proofs rely on **explicit assumptions**
- Violating assumptions breaks guarantees
- Most failures occur **outside the math**

As emphasized in the final lecture:
> *Cryptography is easy to do badly, and very hard to do correctly.*

---

## Key Takeaways

- CPA security is insufficient for real-world systems
- CCA and side-channel resistance are essential
- Secure primitives do not guarantee secure implementations
- Threat modeling is as important as cryptographic design

Week 6 concludes the course with its central thesis:
**cryptography succeeds only when theory, construction, and implementation align.**
