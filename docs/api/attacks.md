# 🧨 Attacks API

This module demonstrates cryptographic attacks that exploit implementation flaws.

> **Educational Purpose**: These attacks show why correct usage matters, not just correct algorithms.

---

## Two-Time Pad Attack

Exploits OTP key reuse to recover plaintext relationships.

### Theory

When a key is reused:
```
C1 = P1 ⊕ K
C2 = P2 ⊕ K
C1 ⊕ C2 = P1 ⊕ P2  # Key cancelled!
```

### Usage

```python
from crypto_labs.attacks import TwoTimePadAttack, xor_ciphertexts, crib_drag

# XOR two ciphertexts encrypted with the same key
xored = xor_ciphertexts(ciphertext1, ciphertext2)

# Try common cribs (e.g., spaces in English text)
results = crib_drag(xored, " ")

# Results contain possible plaintext positions
for result in results:
    print(f"Position {result.position}: {result.revealed}")
```

### Key Functions

| Function | Description |
|----------|-------------|
| `xor_ciphertexts(c1, c2)` | Compute C1 ⊕ C2 |
| `crib_drag(xored, crib)` | Find positions where crib may apply |
| `recover_keystream_bytes(ct, pt, pos)` | Recover key bytes from known plaintext |

---

## Padding Oracle Attack

Exploits CBC padding validation errors to decrypt ciphertext.

### Theory

CBC decryption:
```
Pi = D(Ci) ⊕ Ci-1
```

By modifying Ci-1 and observing padding errors, we can determine D(Ci) byte by byte.

### Usage

```python
from crypto_labs.attacks import PaddingOracle, PaddingOracleAttack

# Create a simulated vulnerable server
oracle = PaddingOracle(key)

# Encrypt a message
iv, ciphertext = oracle.encrypt(b"Secret message!")

# Attack to recover plaintext (without knowing the key)
attack = PaddingOracleAttack(oracle.check_padding)
result = attack.attack(iv, ciphertext)

print(result.recovered_plaintext)  # b"Secret message!"
print(f"Queries used: {result.oracle_queries}")
```

### Classes

#### `PaddingOracle`

Simulates a vulnerable server that leaks padding validity.

| Method | Description |
|--------|-------------|
| `encrypt(plaintext)` | Returns (iv, ciphertext) |
| `check_padding(iv, ct)` | Returns True if padding valid |

#### `PaddingOracleAttack`

Executes the attack.

| Method | Description |
|--------|-------------|
| `attack(iv, ciphertext)` | Returns PaddingOracleResult |

---

## Timing Attack

Exploits timing differences in comparison operations.

### Theory

Non-constant-time comparison:
```python
def insecure_compare(a, b):
    for i in range(len(a)):
        if a[i] != b[i]:
            return False  # Early exit leaks position!
    return True
```

### Usage

```python
from crypto_labs.attacks import TimingAttack, VulnerableServer

# Server with insecure MAC verification
server = VulnerableServer(secret_key)

# Attack to recover the correct MAC
attack = TimingAttack(server.verify, mac_length=32)
recovered_mac = attack.attack(message)

# Verify we found the correct MAC
assert server.verify(message, recovered_mac)
```

---

## Length Extension Attack

Exploits Merkle-Damgård hash construction.

### Theory

For `Hash(key || message)`:
```
Hash(key || message || padding || extension)
= MD_continue(Hash(key || message), extension)
```

Attacker can compute valid hashes without knowing the key!

### Usage

```python
from crypto_labs.attacks import LengthExtensionAttack
from crypto_labs.hash.mac import MACOracle

# Insecure MAC: Hash(key || message)
oracle = MACOracle(key, use_secure=False)

original_msg = b"user=guest"
original_mac = oracle.generate(original_msg)

# Attacker extends the message
attack = LengthExtensionAttack(original_msg, original_mac, b"&admin=true")
forged = attack.forge(key_length=16)

# Forged MAC is valid!
assert oracle.verify(forged.forged_message, forged.forged_mac)
```

### Mitigation

Use HMAC instead of `Hash(key || message)`:

```python
oracle = MACOracle(key, use_secure=True)  # Uses HMAC
```

---

## Summary

| Attack | Exploits | Mitigation |
|--------|----------|------------|
| Two-Time Pad | Key reuse in OTP | Never reuse keys |
| Padding Oracle | Padding error messages | Use authenticated encryption |
| Timing | Non-constant-time comparison | Use `hmac.compare_digest` |
| Length Extension | Merkle-Damgård structure | Use HMAC |
