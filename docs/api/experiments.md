# 🧪 Security Experiments API

This module provides formal security experiments as taught in Cryptography I.

---

## IND-CPA Security Games

Test if an encryption scheme is secure against Chosen Plaintext Attacks.

### Theory

The IND-CPA game:
1. Challenger generates key K and random bit b
2. Adversary submits two equal-length messages (m0, m1)
3. Challenger returns E(K, mb)
4. Adversary guesses b

**Advantage** = |Pr[adversary wins] - 1/2|

A scheme is IND-CPA secure if advantage is negligible.

### Usage

```python
from crypto_labs.experiments import analyze_scheme
from crypto_labs.symmetric.aes import AESCipher
import secrets

def ecb_encrypt(pt: bytes, key: bytes) -> bytes:
    cipher = AESCipher(key)
    return cipher.encrypt_block(pt.ljust(16, b'\x00')[:16])

result = analyze_scheme(
    scheme_name="AES-ECB",
    encrypt_fn=ecb_encrypt,
    key_generator=lambda: secrets.token_bytes(16),
    trials=100
)

print(result)
# Security Analysis: AES-ECB
#   Adversary: DeterministicExploitAdversary
#   Win rate: 100.00%
#   Advantage: 0.5000
#   Status: ✗ INSECURE
```

### Classes

#### `INDCPAChallenger`

The challenger in the security game.

```python
from crypto_labs.experiments import INDCPAChallenger

challenger = INDCPAChallenger(encrypt_fn, key_generator)
ct = challenger.encrypt(b"query message")  # Encryption oracle
challenge_ct = challenger.challenge(m0, m1)  # Get challenge
result = challenger.verify(guess)  # Check if adversary won
```

#### `INDCPAAdversary`

Base class for adversaries. Subclass to implement attack strategies.

```python
from crypto_labs.experiments import INDCPAAdversary, ChallengerBit

class MyAdversary(INDCPAAdversary):
    def attack(self, challenger: INDCPAChallenger) -> ChallengerBit:
        # Your attack logic here
        challenge_ct = challenger.challenge(b"msg0", b"msg1")
        return ChallengerBit.ZERO
```

### Built-in Adversaries

| Class | Strategy |
|-------|----------|
| `RandomGuessingAdversary` | Guesses randomly (50% baseline) |
| `DeterministicExploitAdversary` | Exploits deterministic encryption |

---

## Perfect Secrecy Tests

Verify if a scheme achieves information-theoretic security.

### Theory

A scheme has perfect secrecy if:
```
Pr[E(K, m0) = c] = Pr[E(K, m1) = c]  for all m0, m1, c
```

The ciphertext distribution is independent of the message.

### Usage

```python
from crypto_labs.experiments import check_perfect_secrecy
from crypto_labs.symmetric import otp_encrypt
import secrets

result = check_perfect_secrecy(
    scheme_name="OTP",
    encrypt_fn=otp_encrypt,
    key_generator=lambda: secrets.token_bytes(16),
    samples=1000
)

print(result)
# Perfect Secrecy Analysis: OTP
#   Max frequency difference: 0.0020
#   Status: ✓ PERFECT SECRECY
```

---

## Semantic Security Tests

Test computational indistinguishability.

### Usage

```python
from crypto_labs.experiments import check_semantic_security

result = check_semantic_security(
    scheme_name="AES-CTR",
    encrypt_fn=ctr_encrypt_with_random_nonce,
    key_generator=key_gen,
    trials=100
)

print(result.is_semantically_secure)  # True
```

---

## Demonstration Functions

Quick demonstrations of security properties:

```python
from crypto_labs.experiments import (
    demonstrate_otp_perfect_secrecy,
    demonstrate_ecb_insecurity,
)

# Show OTP achieves perfect secrecy
otp_result = demonstrate_otp_perfect_secrecy()
print(otp_result)

# Show ECB fails semantic security
ecb_result = demonstrate_ecb_insecurity()
print(ecb_result)
```

---

## Summary

| Experiment | Tests | Secure If |
|------------|-------|-----------|
| IND-CPA | Chosen plaintext attack | Advantage ≈ 0 |
| Perfect Secrecy | Information-theoretic | Distributions identical |
| Semantic Security | Computational | Advantage negligible |
