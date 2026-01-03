# 🔐 Cryptography I – Python Security Portfolio

A structured, hands-on portfolio implementing and analyzing core cryptographic primitives from the **Cryptography I** course.
This project emphasizes **correctness, security reasoning, and real-world attack scenarios**, not just encryption APIs.

---

## 🎯 Project Objectives

- Implement fundamental cryptographic constructions **from first principles**
- Understand **why** schemes are secure — and **how they fail**
- Demonstrate practical attacks alongside correct implementations
- Translate formal security definitions into executable experiments

This repository is designed as both:

- 📘 an academic companion to _Cryptography I_
- 🧠 a professional security-focused portfolio project

---

## 📚 Topics Covered

### Symmetric Cryptography

- One-Time Pad (OTP)
- AES block cipher
- Block cipher modes (ECB, CBC, CTR)
- IND-CPA security intuition

### Asymmetric Cryptography

- RSA encryption
- Diffie–Hellman key exchange
- Modular arithmetic foundations

### Hashing & Integrity

- Cryptographic hash functions
- Message Authentication Codes (MAC / HMAC)
- Integrity vs confidentiality trade-offs

### Attacks & Vulnerabilities

- OTP key reuse attack
- Padding oracle attack
- Timing side-channel attack

### Security Experiments

- Indistinguishability games
- Chosen-plaintext attack (CPA) simulations
- Adversarial success probability analysis

---

## 🗂 Project Structure

```text
01-cryptography/
├── src/crypto_labs/
│   ├── symmetric/          # Symmetric primitives & constructions
│   │   ├── aes.py          # AES block cipher (PRP wrapper)
│   │   ├── modes.py        # CBC and CTR mode implementations
│   │   └── one_time_pad.py # Perfect secrecy demonstration
│   │
│   ├── asymmetric/         # Public-key cryptography
│   │   ├── rsa.py          # Textbook RSA (educational)
│   │   └── diffie_hellman.py # DH key exchange
│   │
│   ├── hash/               # Hash functions & MACs
│   │   ├── sha256.py       # SHA-256 implementation
│   │   └── mac.py          # MAC/HMAC constructions
│   │
│   ├── attacks/            # Cryptographic attacks
│   │   ├── otp_reuse.py    # Two-time pad attack
│   │   ├── padding_oracle.py # CBC padding oracle
│   │   ├── timing_attack.py  # Side-channel demonstration
│   │   └── length_extension.py # Hash extension attack
│   │
│   ├── experiments/        # Security games & formal tests
│   │   ├── security_games.py # IND-CPA framework
│   │   └── indistinguishability.py # Perfect secrecy tests
│   │
│   ├── utils/              # Shared utilities
│   │   ├── bytes_utils.py  # XOR, hex conversion
│   │   ├── math_utils.py   # Modular arithmetic
│   │   ├── padding.py      # PKCS#7 padding
│   │   └── random.py       # Key/IV generation
│   │
│   ├── solutions/          # Course assignment solutions
│   │   ├── week1_solution.py
│   │   ├── week2_solution.py
│   │   └── week3_solution.py
│   │
│   └── tests/              # Test suite
│       ├── test_symmetric.py
│       ├── test_asymmetric.py
│       ├── test_attacks.py
│       ├── test_experiments.py
│       └── test_utils.py
│
├── assign/                 # Original assignment descriptions
├── reports/                # Weekly learning reports
├── docs/                   # API documentation
├── README.md
├── REFLECTION.md           # Learning reflections
├── APPENDIX_ASSIGNMENTS.md # Course mapping
└── pyproject.toml
```

The project is intentionally modular to reflect **real-world cryptographic libraries** and to keep security boundaries explicit.

---

## 🔎 Visual Diagrams & Security Intuition

This section provides visual intuition for selected cryptographic constructions and attacks implemented in this repository.
All diagrams correspond directly to code inside `src/crypto_lab/`.

---

### 🔐 AES Block Cipher Modes

#### ❌ ECB (Electronic Codebook) — _Insecure_

Identical plaintext blocks encrypt to identical ciphertext blocks.

```mermaid
graph LR
    P1[Plaintext Block 1] --> E1[AES Encrypt]
    P2[Plaintext Block 2] --> E2[AES Encrypt]
    E1 --> C1[Ciphertext Block 1]
    E2 --> C2[Ciphertext Block 2]
```

⚠️ **Problem:** Pattern leakage — structure is visible in ciphertext.

---

#### ✅ CBC (Cipher Block Chaining)

Each block depends on the previous ciphertext block.

```mermaid
graph LR
    IV[IV] --> XOR1[XOR]
    P1[Plaintext 1] --> XOR1
    XOR1 --> E1[AES]
    E1 --> C1[Ciphertext 1]

    C1 --> XOR2[XOR]
    P2[Plaintext 2] --> XOR2
    XOR2 --> E2[AES]
    E2 --> C2[Ciphertext 2]
```

✔️ Hides patterns
❌ Vulnerable to **padding oracle attacks**

---

#### ✅ CTR (Counter Mode)

Turns a block cipher into a stream cipher.

```mermaid
graph LR
    CTR1[Counter 1] --> E1[AES]
    E1 --> KS1[Keystream 1]
    KS1 --> XOR1[XOR]
    P1[Plaintext 1] --> XOR1
    XOR1 --> C1[Ciphertext 1]
```

✔️ No padding
✔️ Parallelizable
⚠️ **Nonce reuse breaks security**

---

## 🧨 Cryptographic Attacks

### 🔁 One-Time Pad Key Reuse Attack

Reusing a key destroys perfect secrecy.

```mermaid
graph LR
    M1[Message 1] --> XOR1[XOR Key]
    M2[Message 2] --> XOR2[XOR Key]
    XOR1 --> C1[Ciphertext 1]
    XOR2 --> C2[Ciphertext 2]

    C1 --> XOR3[XOR]
    C2 --> XOR3
    XOR3 --> LEAK[M1 ⊕ M2]
```

⚠️ Reveals relationships between messages
📂 Implemented in: `attacks/otp_reuse.py`

---

### 🎯 Padding Oracle Attack (CBC)

Attacker exploits padding validation errors.

```mermaid
sequenceDiagram
    Attacker->>Server: Modified Ciphertext
    Server-->>Attacker: Padding Error ❌
    Attacker->>Server: Another Modification
    Server-->>Attacker: Valid Padding ✅
```

✔️ Full plaintext recovery
📂 Implemented in: `attacks/padding_oracle.py`

---

### ⏱ Timing Side-Channel Attack

Information leaks through execution time.

```mermaid
graph LR
    Guess1[Wrong Guess] --> T1[Fast Response]
    Guess2[Closer Guess] --> T2[Slower Response]
    Guess3[Correct Prefix] --> T3[Slowest Response]
```

⚠️ No cryptographic break — **implementation failure**
📂 Implemented in: `attacks/timing_attack.py`

---

## 🧠 Why These Diagrams Matter

These visuals demonstrate:

- How encryption _actually_ works internally
- Why certain constructions are secure
- How small implementation mistakes lead to full breaks

Every diagram corresponds to executable Python code and tests in this repository.

## 🧪 Testing Philosophy

All cryptographic primitives and attacks are validated through unit tests:

- Correctness (encrypt → decrypt)
- Edge cases and misuse
- Attack success conditions

```bash
pytest
```

Tests are treated as **security assertions**, not just functionality checks.

---

## 🛠 Tooling & Environment

- **Language:** Python 3.12+
- **Dependency Manager:** `uv`
- **Testing:** `pytest`

```bash
uv venv
uv add pytest cryptography
```

Minimal dependencies by design — clarity over abstraction.

---

## ⚠️ Security Disclaimer

This project is **educational**.

- ❌ Not production-ready
- ❌ Not hardened against side-channel leaks
- ❌ No constant-time guarantees

The purpose is to **learn, analyze, and break cryptography safely**.

---

## 📖 Course Context

This repository follows the structure and concepts taught in:

> **Cryptography I**
> Stanford University (Dan Boneh)

All implementations are written to reinforce the theory presented in the course.

---

## 🚀 Why This Project Matters

This portfolio demonstrates:

- Deep understanding of cryptographic foundations
- Ability to reason about adversaries and attacks
- Clean Python engineering practices
- Security-first thinking

It is intended for:

- Security-minded software engineers
- Backend / systems developers
- Cryptography and applied security learners

---

## 📌 Future Extensions

- Authenticated encryption (Encrypt-then-MAC)
- Public-key signatures
- Real-world protocol analysis (TLS fragments)
- Performance and side-channel analysis

---

## 📜 License

MIT License
