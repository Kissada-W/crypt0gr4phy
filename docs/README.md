# 📚 Cryptography I Toolkit Documentation

Welcome to the documentation for the Cryptography I Portfolio project. This toolkit implements cryptographic primitives, constructions, and attacks based on Stanford's Cryptography I course.

---

## 📑 Quick Links

| Guide | Description |
|-------|-------------|
| [Quickstart](quickstart.md) | Get up and running in 5 minutes |
| [Security Considerations](security.md) | Threat models and security notes |

---

## 📖 API Reference

| Module | Description |
|--------|-------------|
| [Symmetric Cryptography](api/symmetric.md) | AES, CBC, CTR, One-Time Pad |
| [Asymmetric Cryptography](api/asymmetric.md) | RSA, Diffie-Hellman |
| [Attacks](api/attacks.md) | Padding oracle, timing, OTP reuse |
| [Hash Functions](api/hash.md) | SHA-256, MAC, HMAC |
| [Security Experiments](api/experiments.md) | IND-CPA games, perfect secrecy tests |

---

## 🎯 Project Goals

1. **Implement from first principles** — understand, don't just call APIs
2. **Demonstrate attacks** — show how things break, not just work
3. **Translate theory to code** — formal definitions become executable tests
4. **Build a security portfolio** — demonstrate applied cryptography expertise

---

## ⚠️ Security Disclaimer

> **This code is for educational purposes only.**
>
> - Not hardened against side-channel attacks
> - No constant-time guarantees
> - Textbook RSA is deterministic (not IND-CPA secure)
>
> For production systems, use established libraries like `cryptography` or `libsodium`.

---

## 🧪 Running Tests

```bash
# Install dependencies
uv sync

# Run all tests
uv run pytest

# Run specific module tests
uv run pytest src/crypto_labs/tests/test_symmetric.py
```

---

## 📌 Course Context

This project follows Stanford's **Cryptography I** course by Dan Boneh.

All implementations reinforce theoretical concepts with executable code.
