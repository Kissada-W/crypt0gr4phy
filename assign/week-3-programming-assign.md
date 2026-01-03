Here’s a **clear, assignment-oriented guide for Week 3** of **Cryptography I (Stanford)**, written to help you prepare your code *before* you start guessing.

---

## Week 3 Summary: Hash Functions, MACs & Length Extension Attacks

### Goal

Week 3 focuses on **breaking a MAC constructed incorrectly using a hash function**, typically:

```
MAC = Hash(secret_key || message)
```

Your objective is to **forge a valid MAC for a modified message without knowing the secret key**.

---

## Core Concept

Many hash functions (SHA-1, SHA-256, MD5) are built using the **Merkle–Damgård construction**.

This structure makes them vulnerable to a **length extension attack**:

> If you know `Hash(key || message)`
> you can compute `Hash(key || message || padding || extra_data)`
> **without knowing `key`**

---

## What the Assignment Gives You

* A message `m`
* A MAC value: `Hash(key || m)`
* The hash function used
* A verification oracle (checks if your forged MAC is valid)

Your task:
➡️ **Append data to the message and produce a valid MAC**

---

## Why This Is a Real Vulnerability

The hash function:

* Outputs an internal state
* Allows hashing to continue from that state
* Does **not** bind the message length securely

So the MAC leaks *enough internal state* to continue hashing.

---

## Length Extension Attack Strategy

### Step 1: Recreate Hash Padding

You must generate padding **exactly** as the hash function would:

* `0x80`
* zero bytes
* message length in bits (big-endian)

⚠️ This padding depends on the **unknown key length**
→ You must **guess key lengths** (usually a small range)

---

### Step 2: Initialize Hash with Known State

* Treat the given MAC as the **internal hash state**
* Set message length = `len(key || m || padding)`

---

### Step 3: Hash Additional Data

* Continue hashing `extra_data`
* Output becomes a **forged MAC**

---

### Step 4: Submit to Oracle

* If MAC is accepted → success 🎯
* If not → try a different key length

---

## Code Preparation (Critical)

Before writing the attack, you should prepare:

* A way to:

  * Manually construct hash padding
  * Control the hash’s internal state
  * Set custom message lengths
* A loop over plausible key lengths
* Clean byte-level message construction

Important:

> **Do NOT reimplement SHA-256**
> You only need to control how it’s *used*

(Most assignments provide a helper or modified hash interface.)

---

## Recommended Code Structure

```
week3/
  padding.py      # hash padding logic
  attack.py       # length extension logic
  oracle.py       # MAC verification
```

Your attack code should:

* Guess key length
* Build forged message
* Compute forged MAC
* Stop on oracle success

---

## Common Mistakes

❌ Forgetting to include padding in the forged message
❌ Incorrect bit-length encoding
❌ Assuming the key length is known
❌ Confusing encryption with authentication

---

## Key Insight of Week 3

> **Hash functions are not MACs.**

Using a hash incorrectly can completely destroy message integrity—even if the hash itself is cryptographically strong.

This is why **HMAC exists**.

---

## Final Checklist

Before coding, make sure you understand:

* How Merkle–Damgård hashes process data
* How padding is computed
* Why `Hash(key || message)` is insecure
* Why guessing key length is feasible

If these are clear, the attack becomes systematic.

---

If you want next, I can:

* Walk through **padding construction byte by byte**
* Show **exact pseudocode for length extension**
* Explain **why HMAC fixes this completely**

What would you like to dive into next?
