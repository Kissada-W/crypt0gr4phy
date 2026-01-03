# 🔐 Symmetric Cryptography API

This module provides symmetric encryption primitives and constructions.

---

## One-Time Pad

The One-Time Pad provides **perfect secrecy** when used correctly.

### Functions

#### `otp_encrypt(plaintext, key) -> bytes`

Encrypt using XOR with key.

```python
from crypto_labs.symmetric import otp_encrypt, otp_decrypt
from crypto_labs.utils import generate_key

key = generate_key(16)
ciphertext = otp_encrypt(b"Secret message!", key)
plaintext = otp_decrypt(ciphertext, key)
```

**Requirements:**
- Key must be at least as long as plaintext
- Key must be truly random
- **Never reuse the key**

---

## AES Block Cipher

AES treated as a Pseudorandom Permutation (PRP).

### Class: `AESCipher`

```python
from crypto_labs.symmetric import AESCipher

cipher = AESCipher(key)  # 16, 24, or 32 bytes
```

#### Methods

| Method | Description |
|--------|-------------|
| `encrypt_block(block)` | Encrypt single 16-byte block |
| `decrypt_block(block)` | Decrypt single 16-byte block |
| `block_size` | Always 16 (property) |

**⚠️ Warning**: Raw AES is ECB for single blocks. Use CBC or CTR for multi-block encryption.

---

## CBC Mode

Cipher Block Chaining mode with PKCS#7 padding.

### Class: `CBCMode`

```python
from crypto_labs.symmetric import CBCMode
from crypto_labs.utils import generate_key, generate_iv

key = generate_key(16)
iv = generate_iv()

cbc = CBCMode.from_key(key)
ciphertext = cbc.encrypt(b"Hello, CBC mode!", iv)
plaintext = cbc.decrypt(ciphertext, iv)
```

### Convenience Functions

```python
from crypto_labs.symmetric import cbc_encrypt, cbc_decrypt

ciphertext = cbc_encrypt(plaintext, key, iv)
plaintext = cbc_decrypt(ciphertext, key, iv)
```

**Security Notes:**
- IV must be random and unpredictable
- Vulnerable to padding oracle attacks
- Consider authenticated encryption for real systems

---

## CTR Mode

Counter mode turns AES into a stream cipher.

### Class: `CTRMode`

```python
from crypto_labs.symmetric import CTRMode
from crypto_labs.utils import generate_key, generate_nonce

key = generate_key(16)
nonce = generate_nonce()

ctr = CTRMode.from_key(key)
ciphertext = ctr.encrypt(b"Hello, CTR mode!", nonce)
plaintext = ctr.decrypt(ciphertext, nonce)
```

### Convenience Functions

```python
from crypto_labs.symmetric import ctr_encrypt, ctr_decrypt

ciphertext = ctr_encrypt(plaintext, key, nonce)
plaintext = ctr_decrypt(ciphertext, key, nonce)
```

**Advantages:**
- No padding needed (stream cipher)
- Parallelizable encryption/decryption
- Random access to ciphertext blocks

**⚠️ Critical**: Never reuse a nonce with the same key!

---

## Utility Functions

```python
from crypto_labs.utils import generate_key, generate_iv, generate_nonce

key = generate_key(16)    # 16 bytes for AES-128
iv = generate_iv()        # 16 bytes for CBC
nonce = generate_nonce()  # 8 or 16 bytes for CTR
```
