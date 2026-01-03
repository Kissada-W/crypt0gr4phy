## Week 2 Summary: Block Ciphers, CBC Mode & Padding Oracle Attacks

### Goal

The Week 2 assignment teaches how to **decrypt ciphertext encrypted with CBC mode** *without knowing the key*, by exploiting a **padding oracle vulnerability**.

This week shifts from “statistical attacks” (Week 1) to a **protocol-level attack**.

---

### Core Concept

CBC decryption works as:

```
Pi = Decrypt(Ci) XOR Ci-1
```

If a system:

* decrypts data
* checks padding
* and leaks whether padding is valid or invalid

➡️ then it becomes a **padding oracle**

This oracle allows you to recover plaintext **one byte at a time**.

---

### What the Assignment Gives You

* A ciphertext (with IV)
* Access to an oracle function:

  * Returns *valid padding* or *invalid padding*
* No encryption key

Your task:
➡️ **Recover the full plaintext**

---

## The Attack Model (High-Level)

The attack exploits **how PKCS#7 padding is validated**.

Padding rules:

```
01
02 02
03 03 03
...
```

If padding is correct, the oracle says “valid”.
That single bit of information is enough to break CBC.

---

## Padding Oracle Attack Strategy

### Step 1: Work Block by Block (Right to Left)

* Start from the **last block**
* Recover plaintext **from the last byte to the first**

---

### Step 2: Modify the Previous Ciphertext Block

To recover byte `Pi[j]`:

1. Modify byte `Ci-1[j]`
2. Submit modified ciphertext to oracle
3. Observe padding validity

When padding becomes valid:

```
Pi[j] = guess XOR padding_value
```

---

### Step 3: Fix Known Bytes, Move Left

* Once one byte is recovered
* Force padding like `02 02`, then `03 03 03`, etc.
* Repeat until the whole block is decrypted

---

## Code Preparation (Before Writing the Attack)

You should implement utilities for:

* Splitting ciphertext into 16-byte blocks
* Replacing a single byte in a block
* Querying the padding oracle
* Managing mutable byte arrays cleanly

Important:
**The attack logic should not include cryptography libraries**
Only byte manipulation + oracle calls.

---

## Recommended Code Structure

```
week2/
  oracle.py       # provided oracle interface
  utils.py        # block helpers
  attack.py       # padding oracle logic
```

Your attack code should:

* Loop over blocks
* Loop over byte positions (15 → 0)
* Loop over guesses (0–255)
* Stop immediately on valid padding

---

## Common Mistakes to Avoid

❌ Trying to decrypt left-to-right
❌ Forgetting to reapply padding fixes for known bytes
❌ Treating this as a math problem instead of a protocol attack

✅ Think in terms of *“what bytes can I tamper with?”*

---

## Key Insight of Week 2

> **Encryption can be mathematically secure and still be completely broken by bad error handling.**

This is one of the most important real-world lessons in cryptography.

---

## Final Checklist

Before coding, you should clearly understand:

* How CBC decryption combines blocks
* What valid PKCS#7 padding looks like
* Why a yes/no padding response leaks information
* Why decryption happens from the last byte first

If all four are clear → the code becomes mechanical.

---

Question 1
CBC key: 140b41b22a29beb4061bda66b6747e14
CBC Ciphertext 1: 4ca00ff4c898d61e1edbf1800618fb2828a226d160dad07883d04e008a7897ee2e4b7465d5290d0c0e6c6822236e1daafb94ffe0c5da05d9476be028ad7c1d81

Question 2
CBC key: 140b41b22a29beb4061bda66b6747e14
CBC Ciphertext 2: 5b68629feb8606f9a6667670b75b38a5b4832d0f26e1ab7da33249de7d4afc48e713ac646ace36e872ad5fb8a512428a6e21364b0c374df45503473c5242a253

Question 3
CTR key: 36f18357be4dbd77f050515c73fcf9f2
CTR Ciphertext 1: 69dda8455c7dd4254bf353b773304eec0ec7702330098ce7f7520d1cbbb20fc388d1b0adb5054dbd7370849dbf0b88d393f252e764f1f5f7ad97ef79d59ce29f5f51eeca32eabedd9afa9329

Question 4
CTR key: 36f18357be4dbd77f050515c73fcf9f2
CTR Ciphertext 2: 770b80259ec33beb2561358a9f2dc617e46218c0a53cbeca695ae45faa8952aa0e311bde9d4e01726d3184c34451
