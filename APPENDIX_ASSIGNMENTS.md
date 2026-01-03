## 🧾 Appendix — Mapping This Repository to Stanford Cryptography I Assignments

This appendix explains how each component of the repository maps directly to **Cryptography I (Stanford University)** programming assignments and learning objectives.
The goal is to demonstrate that this project is not a reimplementation of libraries, but a **faithful, extended execution of course assignments**.

---

## 📘 Programming Assignment 1 — Many-Time Pad (Week 1)

**Official Assignment Focus**

* Perfect secrecy
* One-Time Pad
* Breaking OTP under key reuse

**Repository Mapping**

```text
symmetric/one_time_pad.py
attacks/otp_reuse.py
experiments/indistinguishability.py
```

**Explanation**

* Implements OTP encryption/decryption exactly as defined in lecture
* Demonstrates why OTP achieves perfect secrecy
* Recreates the *many-time pad attack* by exploiting key reuse
* Extends the assignment with formal indistinguishability experiments

✔️ Matches PA1 goals
✔️ Goes beyond by adding adversary simulations

---

## 📘 Programming Assignment 2 — Block Ciphers & AES (Week 2)

**Official Assignment Focus**

* AES as a PRP
* ECB weaknesses
* Block cipher abstraction

**Repository Mapping**

```text
symmetric/aes.py
symmetric/modes.py
```

**Explanation**

* Treats AES as a pseudorandom permutation
* Explicitly demonstrates ECB pattern leakage
* Clean separation between primitive (AES) and construction (mode)

✔️ Matches PA2 conceptual objectives
✔️ Adds architectural clarity missing from assignment scaffolding

---

## 📘 Programming Assignment 3 — CPA Security (Week 3)

**Official Assignment Focus**

* Chosen-plaintext attacks
* CBC and CTR modes
* Formal IND-CPA definitions

**Repository Mapping**

```text
symmetric/modes.py
experiments/cpa_security.py
attacks/padding_oracle.py
```

**Explanation**

* Implements CBC and CTR with correct IV/nonce handling
* Simulates IND-CPA games programmatically
* Demonstrates how padding oracles violate CPA security assumptions

✔️ Directly aligned with PA3
✔️ Explicitly bridges theory → attack → code

---

## 📘 Programming Assignment 4 — Hash Functions & MACs (Week 4)

**Official Assignment Focus**

* Hash function properties
* Message authentication
* MAC security

**Repository Mapping**

```text
hash/sha256.py
hash/mac.py
```

**Explanation**

* Separates hash security from authentication
* Implements MAC constructions consistent with lecture definitions
* Avoids misuse of hash-only integrity checks

✔️ Matches PA4 intent
✔️ Emphasizes correct primitive selection

---

## 📘 Programming Assignment 5 — Public-Key Cryptography (Week 5)

**Official Assignment Focus**

* RSA encryption
* Diffie–Hellman key exchange
* Hardness assumptions

**Repository Mapping**

```text
asymmetric/rsa.py
asymmetric/diffie_hellman.py
utils/math.py
```

**Explanation**

* Implements RSA and DH using modular arithmetic foundations
* Reflects lecture emphasis on assumptions rather than optimizations
* Separates math utilities for clarity and correctness

✔️ Faithful to PA5
✔️ Cleanly exposes cryptographic assumptions

---

## 📘 Programming Assignment 6 — Attacks & Pitfalls (Week 6)

**Official Assignment Focus**

* Chosen-ciphertext attacks
* Side-channel vulnerabilities
* Implementation pitfalls

**Repository Mapping**

```text
attacks/padding_oracle.py
attacks/timing_attack.py
tests/test_attacks.py
```

**Explanation**

* Demonstrates that provably secure schemes fail in practice
* Shows how timing and error messages leak information
* Reinforces course theme: *cryptography ≠ secure systems*

✔️ Matches PA6 philosophy
✔️ Highlights real-world relevance

---

## 🧠 Summary

This repository:

* Covers **all Cryptography I programming assignments**
* Preserves the **theoretical intent** of each task
* Extends assignments with:

  * Modular design
  * Explicit attacks
  * Formal security experiments
  * Clean Python engineering practices

The project is suitable for:

* Academic submission
* Portfolio evaluation
* Interview discussion of applied cryptography

---

*All implementations are for educational purposes only.*
