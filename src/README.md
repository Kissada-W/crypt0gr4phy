# `src/` — Cryptography I Codebase

This directory contains the **implementation, experiments, and attacks**
corresponding to the written reports for **Cryptography I (Stanford)**.

The codebase is designed to reflect the core philosophy of the course:

> *Cryptography is not about implementing algorithms, but about reasoning under
> precise security models and understanding how systems fail when assumptions
> are violated.*

As such, the project is structured to clearly separate:
- cryptographic **primitives**
- cryptographic **constructions**
- **adversarial attacks**
- and **security experiments**

---

## Design Principles

The structure of `src/` follows four guiding principles:

1. **Primitives ≠ Constructions**
   Low-level cryptographic primitives (e.g., block ciphers, hash functions)
   are separated from higher-level constructions (e.g., modes of operation, MACs).

2. **Attacks Are First-Class**
   Adversarial code is treated as a core component of the project, not an afterthought.

3. **Experiments Are Not Implementations**
   Security games and simulations are isolated from production-style code.

4. **Every Module Maps to a Security Model**
   Each component corresponds directly to a concept discussed in the course lectures
   and weekly reports.

---

## Directory Overview

```text
crypto_lab/
├── utils/          # Shared low-level utilities
├── symmetric/      # Symmetric cryptography (Weeks 1–3)
├── hash/           # Hash functions & MACs (Week 4)
├── asymmetric/     # Public-key cryptography (Week 5)
├── attacks/        # Cryptographic attacks (Weeks 1, 3, 6)
├── experiments/    # Security games & simulations
└── tests/          # Correctness and adversarial tests
```

---

## Module Breakdown

### `utils/` — Cryptographic Utilities

Low-level helpers used across the codebase.

Typical responsibilities:

* Byte and block manipulation (XOR, splitting)
* Secure randomness (keys, nonces, IVs)
* Modular arithmetic
* Padding and padding validation

These utilities support multiple weeks and intentionally contain **no cryptographic logic**.

---

### `symmetric/` — Symmetric Cryptography (Weeks 1–3)

Implements symmetric primitives and constructions.

* `one_time_pad.py`
  One-Time Pad encryption and decryption (Week 1)

* `aes.py`
  AES treated strictly as a **pseudorandom permutation (PRP)** (Week 2)

* `modes.py`
  Block cipher modes (ECB, CBC, CTR), implemented as constructions over AES (Weeks 2–3)

The separation between `aes.py` and `modes.py` reflects the distinction between
**primitives and constructions** emphasized in the course.

---

### `hash/` — Hash Functions & MACs (Week 4)

* `sha256.py`
  Cryptographic hash function (unkeyed primitive)

* `mac.py`
  Message authentication codes, including secure (HMAC) and insecure constructions

This module demonstrates why hash functions alone do not provide authenticity.

---

### `asymmetric/` — Public-Key Cryptography (Week 5)

* `rsa.py`
  RSA key generation and encryption/decryption

* `diffie_hellman.py`
  Diffie–Hellman key exchange

These implementations are used to illustrate:

* hardness assumptions
* the role of randomness
* and why public-key cryptography is typically used only for key establishment

---

### `attacks/` — Cryptographic Attacks (Weeks 1, 3, 6)

Adversarial code demonstrating how secure-looking systems fail.

Examples include:

* OTP key reuse attacks
* CBC padding oracle attacks
* Timing and side-channel attacks

This directory embodies the course’s central lesson:
**most cryptographic failures occur outside the math.**

---

### `experiments/` — Security Games & Simulations

Implements simplified versions of formal security games, such as:

* indistinguishability experiments
* IND-CPA simulations

These files are educational and experimental, not production code.

---

### `tests/` — Testing

Tests are divided to reflect two different goals:

* correctness of implementations
* adversarial behavior and attack success

This distinction reinforces that **correctness does not imply security**.

---

## Relationship to Reports

Each module in `src/` corresponds directly to a weekly report in `reports/`:

* Week 1 → OTP and key reuse attacks
* Week 2 → AES and block cipher modes
* Week 3 → CPA security and padding oracles
* Week 4 → Hash functions and MACs
* Week 5 → Public-key cryptography
* Week 6 → Attacks and implementation pitfalls

The code and reports are intended to be read **together**.

---

## Final Note

This codebase is not intended as a cryptographic library.

Its purpose is to:

* demonstrate cryptographic reasoning
* explore formal security models
* and illustrate how real-world attacks arise from violated assumptions

In this sense, the project reflects the **cryptographic mindset**
emphasized throughout *Cryptography I*.
