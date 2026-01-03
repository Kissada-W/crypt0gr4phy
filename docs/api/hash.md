# #️⃣ Hash Functions API

This module provides hash function implementations and MAC constructions.

---

## SHA-256

Secure Hash Algorithm with 256-bit output.

### Usage

```python
from crypto_labs.hash import sha256_hash

digest = sha256_hash(b"Hello, World!")
print(digest.hex())  # 32-byte hash as hex
```

### Properties

| Property | Value |
|----------|-------|
| Output size | 256 bits (32 bytes) |
| Block size | 512 bits (64 bytes) |
| Construction | Merkle-Damgård |

**⚠️ Warning**: SHA-256 alone is NOT a MAC. See HMAC below.

---

## Message Authentication Codes (MAC)

Provides both integrity and authenticity.

### Insecure MAC: `Hash(key || message)`

```python
from crypto_labs.hash.mac import MACOracle

# DON'T USE THIS IN PRODUCTION
oracle = MACOracle(key, use_secure=False)
mac = oracle.generate(b"Important data")
```

**Vulnerability**: Susceptible to length extension attacks.

### Secure MAC: HMAC

```python
from crypto_labs.hash.mac import MACOracle

# RECOMMENDED APPROACH
oracle = MACOracle(key, use_secure=True)  # Uses HMAC
mac = oracle.generate(b"Important data")
is_valid = oracle.verify(b"Important data", mac)
```

### HMAC Construction

```
HMAC(K, m) = H((K ⊕ opad) || H((K ⊕ ipad) || m))
```

Where:
- `ipad` = 0x36 repeated
- `opad` = 0x5c repeated

---

## MACOracle Class

### Constructor

```python
MACOracle(key: bytes, use_secure: bool = True)
```

| Parameter | Type | Description |
|-----------|------|-------------|
| `key` | bytes | Secret key for MAC |
| `use_secure` | bool | True for HMAC, False for `Hash(key \|\| msg)` |

### Methods

| Method | Description |
|--------|-------------|
| `generate(message)` | Create MAC for message |
| `verify(message, mac)` | Verify MAC (returns bool) |

---

## Security Comparison

| Construction | Secure | Notes |
|--------------|--------|-------|
| `Hash(message)` | ❌ No | No key, no authentication |
| `Hash(key \|\| message)` | ❌ No | Length extension attack |
| `Hash(message \|\| key)` | ⚠️ Weak | Some vulnerabilities |
| `HMAC(key, message)` | ✅ Yes | Recommended approach |

---

## Best Practices

1. **Always use HMAC** for message authentication
2. **Don't use hash for passwords** (use bcrypt/scrypt/argon2)
3. **Use constant-time comparison** for MAC verification
4. **Key size** should be at least as long as hash output

```python
import hmac

# Safe comparison
def safe_verify(computed_mac, received_mac):
    return hmac.compare_digest(computed_mac, received_mac)
```
