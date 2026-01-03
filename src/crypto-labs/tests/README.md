# `tests/` — Correctness and Adversarial Testing

This directory contains tests designed to validate both the **correctness**
and the **security-relevant behavior** of the cryptographic implementations
in this project.

In line with the philosophy of *Cryptography I (Stanford)*, these tests make a
clear distinction between:

> **functional correctness** and **cryptographic security**

A system can be correct yet insecure.

---

## Testing Philosophy

The tests in this directory follow three guiding principles:

1. **Correctness Does Not Imply Security**
   Passing functional tests does not guarantee resistance against attacks.

2. **Adversarial Behavior Must Be Tested Explicitly**
   Attacks are tested as first-class behaviors, not edge cases.

3. **Tests Reflect Threat Models**
   Each test corresponds to a specific adversarial capability discussed in the course.

---

## Directory Structure

```text
tests/
├── test_symmetric.py
├── test_asymmetric.py
├── test_attacks.py
```

Each test file targets a distinct class of security guarantees.

---

## Test Modules

### `test_symmetric.py` — Symmetric Cryptography

Tests for:

* One-Time Pad encryption/decryption correctness
* AES block encryption as a permutation
* Correct behavior of ECB, CBC, and CTR modes

Example properties verified:

* `decrypt(encrypt(m)) == m`
* Correct handling of IVs and nonces
* Failure cases under key or nonce reuse

These tests ensure that symmetric constructions behave as specified
*before* any security analysis is applied.

---

### `test_asymmetric.py` — Public-Key Cryptography

Tests for:

* RSA key generation correctness
* Encryption/decryption consistency
* Diffie–Hellman shared secret agreement

Focus is placed on:

* Mathematical correctness
* Proper use of randomness
* Interface behavior under normal conditions

Security proofs are **not** tested here—only correctness assumptions.

---

### `test_attacks.py` — Adversarial Tests

Tests for:

* OTP key reuse attacks
* CBC padding oracle exploitation
* Timing-based information leakage

These tests explicitly verify that:

* Attacks succeed when assumptions are violated
* Implementations leak information under adversarial interaction

This reinforces a central course lesson:

> **An attack succeeding is a test passing, not failing.**

---

## Correctness vs Security

The separation of tests reflects the course’s core distinction:

| Property               | Tested Where                              |
| ---------------------- | ----------------------------------------- |
| Functional correctness | `test_symmetric.py`, `test_asymmetric.py` |
| Attack feasibility     | `test_attacks.py`                         |

A cryptographic scheme is considered *educationally correct* in this project
only when **both** aspects are explicitly demonstrated.

---

## Relationship to Course Content

These tests correspond directly to topics in the weekly reports:

* Week 1 → OTP correctness and key reuse failure
* Week 3 → Padding oracle behavior
* Week 6 → Side-channel and implementation attacks

They are designed to support reasoning about **why** systems fail,
not just **whether** they run.

---

## Final Note

The goal of this test suite is not to certify security.

Instead, it exists to:

* expose violated assumptions
* illustrate attacker capabilities
* and reinforce formal cryptographic reasoning

In cryptography, a test suite that only checks correctness
is fundamentally incomplete.
