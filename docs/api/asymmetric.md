# 🔑 Asymmetric Cryptography API

This module provides public-key cryptographic primitives.

---

## RSA

Textbook RSA implementation for educational purposes.

> **⚠️ Security Warning**: Textbook RSA is deterministic and NOT IND-CPA secure. Real systems use OAEP padding.

### Key Generation

```python
from crypto_labs.asymmetric import RSAKeyPair

# Generate 2048-bit key pair (minimum recommended)
keypair = RSAKeyPair.generate(bits=2048)

print(keypair.public)   # RSAPublicKey(n=<2048-bit>, e=65537)
print(keypair.private)  # RSAPrivateKey(n=<2048-bit>, d=<hidden>)
```

### Encryption/Decryption (Integer)

```python
from crypto_labs.asymmetric import rsa_encrypt, rsa_decrypt

message = 12345
ciphertext = rsa_encrypt(message, keypair.public)
decrypted = rsa_decrypt(ciphertext, keypair.private)

assert decrypted == message
```

### Encryption/Decryption (Bytes)

```python
from crypto_labs.asymmetric import rsa_encrypt_bytes, rsa_decrypt_bytes

plaintext = b"Hello, RSA!"
ciphertext = rsa_encrypt_bytes(plaintext, keypair.public)
decrypted = rsa_decrypt_bytes(ciphertext, keypair.private)

assert decrypted == plaintext
```

### Data Classes

#### `RSAPublicKey`

| Attribute | Type | Description |
|-----------|------|-------------|
| `n` | int | Modulus |
| `e` | int | Public exponent |
| `bit_size` | int | Bit length of modulus |

#### `RSAPrivateKey`

| Attribute | Type | Description |
|-----------|------|-------------|
| `n` | int | Modulus |
| `d` | int | Private exponent |
| `p, q` | int | Prime factors (optional, for CRT) |

---

## Diffie-Hellman Key Exchange

Allows two parties to agree on a shared secret over an insecure channel.

### Key Generation

```python
from crypto_labs.asymmetric import DHParameters, DHKeyPair

# Use standard parameters
params = DHParameters.generate()

# Generate key pairs for Alice and Bob
alice = DHKeyPair.generate(params)
bob = DHKeyPair.generate(params)
```

### Key Exchange

```python
from crypto_labs.asymmetric import derive_shared_secret

# Both parties compute the same shared secret
alice_secret = derive_shared_secret(alice.private, bob.public)
bob_secret = derive_shared_secret(bob.private, alice.public)

assert alice_secret == bob_secret
```

### Data Classes

#### `DHParameters`

| Attribute | Type | Description |
|-----------|------|-------------|
| `p` | int | Prime modulus |
| `g` | int | Generator |

#### `DHKeyPair`

| Attribute | Type | Description |
|-----------|------|-------------|
| `params` | DHParameters | DH parameters |
| `private` | int | Private key (secret) |
| `public` | int | Public key (shareable) |

---

## Security Considerations

1. **RSA key size**: Use at least 2048 bits (4096 recommended)
2. **Textbook RSA**: Deterministic encryption leaks information
3. **DH parameters**: Use well-known safe primes
4. **Side channels**: These implementations are not constant-time
