# ⚡ Quickstart Guide

Get started with the Cryptography I Toolkit in under 5 minutes.

---

## Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/01-cryptography.git
cd 01-cryptography

# Install dependencies with uv
uv sync

# Verify installation
uv run pytest -q
```

---

## Basic Usage

### Encrypt with AES-CBC

```python
from crypto_labs.symmetric import cbc_encrypt, cbc_decrypt
from crypto_labs.utils import generate_key, generate_iv

# Generate key and IV
key = generate_key(16)  # AES-128
iv = generate_iv()

# Encrypt
plaintext = b"Hello, Cryptography!"
ciphertext = cbc_encrypt(plaintext, key, iv)

# Decrypt
decrypted = cbc_decrypt(ciphertext, key, iv)
assert decrypted == plaintext
```

### Encrypt with AES-CTR

```python
from crypto_labs.symmetric import ctr_encrypt, ctr_decrypt
from crypto_labs.utils import generate_key, generate_nonce

key = generate_key(16)
nonce = generate_nonce()

plaintext = b"CTR mode is a stream cipher!"
ciphertext = ctr_encrypt(plaintext, key, nonce)

# CTR output length equals input length (no padding)
assert len(ciphertext) == len(plaintext)
```

### RSA Key Generation

```python
from crypto_labs.asymmetric import RSAKeyPair, rsa_encrypt, rsa_decrypt

# Generate 2048-bit RSA key pair
keypair = RSAKeyPair.generate(bits=2048)

# Encrypt (textbook RSA - educational only!)
message = 42
ciphertext = rsa_encrypt(message, keypair.public)
decrypted = rsa_decrypt(ciphertext, keypair.private)

assert decrypted == message
```

---

## Running Security Experiments

```python
from crypto_labs.experiments import analyze_scheme
from crypto_labs.symmetric.aes import AESCipher
import secrets

# Test if ECB mode is IND-CPA secure
def ecb_encrypt(pt: bytes, key: bytes) -> bytes:
    cipher = AESCipher(key)
    return cipher.encrypt_block(pt.ljust(16, b'\x00')[:16])

result = analyze_scheme(
    scheme_name="AES-ECB",
    encrypt_fn=ecb_encrypt,
    key_generator=lambda: secrets.token_bytes(16),
    trials=50
)

print(result)
# Output: AES-ECB is INSECURE (advantage > 0.4)
```

---

## Running Tests

```bash
# Run all tests
uv run pytest

# Run with verbose output
uv run pytest -v

# Run specific test class
uv run pytest src/crypto_labs/tests/test_symmetric.py::TestCBCMode
```

---

## Next Steps

- Read the [API documentation](api/symmetric.md) for detailed function reference
- Explore [attacks](api/attacks.md) to understand cryptographic vulnerabilities
- Review [security considerations](security.md) for threat models
