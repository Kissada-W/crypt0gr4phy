# 🔒 Security Considerations

This document outlines the threat models, security properties, and known limitations of the implementations in this toolkit.

---

## ⚠️ Educational Purpose Only

> **CRITICAL**: This code is for learning, not production use.

The implementations prioritize **clarity and educational value** over production-grade security hardening.

---

## Threat Models

### Symmetric Encryption

| Mode | Security | Threat Model |
|------|----------|--------------|
| OTP | Perfect secrecy | Key must be random, never reused |
| ECB | ❌ Insecure | Leaks plaintext patterns |
| CBC | IND-CPA (with random IV) | Vulnerable to padding oracle |
| CTR | IND-CPA (with unique nonce) | Nonce reuse breaks security |

### Asymmetric Encryption

| Scheme | Security | Notes |
|--------|----------|-------|
| Textbook RSA | ❌ Deterministic | Not IND-CPA secure |
| RSA-OAEP | IND-CCA2 | (Not implemented here) |

---

## Known Vulnerabilities

### 1. Timing Side-Channels

These implementations are **not constant-time**:

- String comparisons may leak length
- Loop iterations may depend on data
- Early-exit conditions exist

**Mitigation**: Use `hmac.compare_digest()` for comparison operations.

### 2. Padding Oracle

The CBC implementation reveals padding validity through exceptions:

```python
# This is vulnerable!
try:
    plaintext = cbc.decrypt(ciphertext, iv)
except PaddingError:
    return "Invalid padding"  # Information leakage!
```

**Mitigation**: Use authenticated encryption (AES-GCM, ChaCha20-Poly1305).

### 3. Nonce/IV Reuse

CTR mode with the same nonce produces identical keystreams:

```
C1 = P1 ⊕ E(K, nonce || 0)
C2 = P2 ⊕ E(K, nonce || 0)  # Same nonce!
C1 ⊕ C2 = P1 ⊕ P2           # Key cancelled out
```

**Mitigation**: Use random nonces or reliable counters.

---

## Attack Demonstrations

| Attack | Module | What It Shows |
|--------|--------|---------------|
| Two-Time Pad | `attacks/otp_reuse.py` | Key reuse allows plaintext recovery |
| Padding Oracle | `attacks/padding_oracle.py` | Error messages leak decryption info |
| Timing Attack | `attacks/timing_attack.py` | Execution time reveals secrets |
| Length Extension | `attacks/length_extension.py` | Hash(key \|\| msg) is not a MAC |

---

## Best Practices for Real Systems

1. **Use authenticated encryption** (AES-GCM, ChaCha20-Poly1305)
2. **Use HMAC for MACs**, not `Hash(key || message)`
3. **Use constant-time operations** for secret comparisons
4. **Use random nonces/IVs** with sufficient entropy
5. **Use established libraries** (`cryptography`, `libsodium`)

---

## Security Experiments

The `experiments/` module provides formal verification:

```python
from crypto_labs.experiments import analyze_scheme

# Automatically detect if a scheme is IND-CPA secure
result = analyze_scheme("My Scheme", encrypt_fn, key_gen)
print(f"Secure: {result.is_secure}, Advantage: {result.advantage}")
```

---

## References

- [Cryptography I (Stanford/Coursera)](https://www.coursera.org/learn/crypto)
- [The cryptography library documentation](https://cryptography.io/)
- [Python constant-time comparison](https://docs.python.org/3/library/hmac.html#hmac.compare_digest)
