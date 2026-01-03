## Executive Summary

This repository presents a complete set of weekly reports for **Cryptography I (Stanford)**,
taught by Prof. Dan Boneh, written in a **solution-oriented, security-model-driven style**.

Rather than summarizing lecture content, each report formalizes cryptographic concepts
using explicit **threat models, security definitions, and failure cases**, closely aligned
with the course’s programming and theory assignments.

Across six weeks, the reports progress systematically:

* From **information-theoretic security** and the One-Time Pad
* Through **pseudorandomness, block ciphers, and IND-CPA security**
* To **hash functions, message authentication, public-key cryptography**
* And finally to **chosen-ciphertext and side-channel attacks**

Each report emphasizes a central theme of modern cryptography:

> *Security is defined by precise assumptions, and cryptographic systems fail when those assumptions are violated—most often at the level of construction or implementation.*

In addition to formal analysis, the repository maps theoretical concepts directly to
concrete implementations and attacks, demonstrating how provably secure primitives
can fail in real-world settings.

This work is suitable for:

* Academic review and course evaluation
* Interview discussions for security, backend, or protocol roles
* A foundational reference for applied cryptography and secure system design

The repository reflects not only an understanding of cryptographic primitives,
but also the **cryptographic mindset** required to reason about real-world security.


## 🗓 Mapping Project Structure to Cryptography I (Stanford)

This project is organized to mirror the weekly structure and learning objectives of **Cryptography I**.
Each folder corresponds to specific course topics and assignments.

---

## 📘 Week 1 — Introduction & One-Time Pad

**Course Topics**

* Perfect secrecy
* One-Time Pad (OTP)
* Information-theoretic security
* XOR-based encryption

**Project Mapping**

```text
src/crypto_lab/
├── utils/bytes.py
├── symmetric/one_time_pad.py
├── attacks/otp_reuse.py
├── experiments/indistinguishability.py
```

**Key Learning Outcomes**

* Why OTP achieves perfect secrecy
* Why key reuse is catastrophic
* Formal indistinguishability intuition

📄 Report: `reports/week1_otp.md`

---

## 📘 Week 2 — Pseudorandomness & Block Ciphers

**Course Topics**

* Pseudorandom generators (PRG)
* Pseudorandom functions (PRF)
* Block ciphers
* AES fundamentals

**Project Mapping**

```text
src/crypto_lab/
├── symmetric/aes.py
├── symmetric/modes.py
├── utils/random.py
```

**Key Learning Outcomes**

* Block cipher abstraction
* AES as a PRP
* Why ECB fails

📄 Report: `reports/week2_aes.md`

---

## 📘 Week 3 — Block Cipher Modes & CPA Security

**Course Topics**

* CPA security
* CBC mode
* CTR mode
* Nonce and IV requirements

**Project Mapping**

```text
src/crypto_lab/
├── symmetric/modes.py
├── experiments/cpa_security.py
├── attacks/padding_oracle.py
```

**Key Learning Outcomes**

* CPA security definition
* Mode-specific guarantees
* Padding oracle vulnerabilities in CBC

📄 Report: `reports/week3_cpa.md`

---

## 📘 Week 4 — Hash Functions & Message Integrity

**Course Topics**

* Cryptographic hash functions
* Collision resistance
* Message authentication
* MAC constructions

**Project Mapping**

```text
src/crypto_lab/
├── hash/sha256.py
├── hash/mac.py
```

**Key Learning Outcomes**

* Hash properties vs encryption
* MAC vs digital signatures
* Integrity-only security

📄 Report: `reports/week4_hashes.md`

---

## 📘 Week 5 — Public-Key Cryptography

**Course Topics**

* Modular arithmetic
* RSA encryption
* Diffie–Hellman key exchange

**Project Mapping**

```text
src/crypto_lab/
├── asymmetric/rsa.py
├── asymmetric/diffie_hellman.py
├── utils/math.py
```

**Key Learning Outcomes**

* Hardness assumptions
* Key exchange intuition
* Public-key vs symmetric crypto

📄 Report: `reports/week5_public_key.md`

---

## 📘 Week 6 — Attacks, Pitfalls & Real-World Security

**Course Topics**

* Chosen-ciphertext attacks
* Side-channel attacks
* Implementation vulnerabilities

**Project Mapping**

```text
src/crypto_lab/
├── attacks/timing_attack.py
├── attacks/padding_oracle.py
├── tests/test_attacks.py
```

**Key Learning Outcomes**

* Cryptography vs implementation security
* Why “provably secure” can still fail
* Threat modeling mindset

📄 Report: `reports/week6_attacks.md`

---

## 🧠 Summary Table

| Course Week | Topic             | Project Folder                       |
| ----------- | ----------------- | ------------------------------------ |
| Week 1      | Perfect Secrecy   | `symmetric/`, `attacks/otp_reuse.py` |
| Week 2      | Block Ciphers     | `symmetric/aes.py`                   |
| Week 3      | CPA Security      | `modes.py`, `experiments/`           |
| Week 4      | Hash & MAC        | `hash/`                              |
| Week 5      | Public Key Crypto | `asymmetric/`                        |
| Week 6      | Attacks           | `attacks/`                           |

---

This mapping ensures the repository aligns **directly with the Cryptography I syllabus**, making it suitable for:

* Course submission
* GitHub portfolio
* Interview walkthroughs
