# Week 4 — Hash Functions and Message Authentication Codes

## Course & Assignment Alignment

- **Course:** Cryptography I (Stanford, Dan Boneh)
- **Lectures:** Week 4, Lectures 10–12 (Hash Functions, MACs)
- **Programming Assignment:** Hash Functions and Message Authentication

This report analyzes cryptographic hash functions and message authentication
codes (MACs), emphasizing the distinction between data integrity and
confidentiality.

---

## Threat Model & Security Goal

The adversary is **computationally bounded (PPT)** and may:
- Observe transmitted messages
- Modify messages in transit
- Attempt to forge authentication tags

The security goal is **message integrity and authenticity**, ensuring that
unauthorized modifications are detectable.

---

## Cryptographic Hash Functions

A cryptographic hash function:

$$
H : \{0,1\}^* \rightarrow \{0,1\}^n
$$

is required to satisfy the following properties:

- **Preimage Resistance:** Given $y$, it is hard to find $x$ such that $H(x) = y$
- **Second Preimage Resistance:** Given $x$, it is hard to find $x' ≠ x$ such that $H(x) = H(x')$
- **Collision Resistance:** It is hard to find any $(x, x')$ such that $H(x) = H(x')$

Collision resistance is the strongest and most relevant property in practice.

---

## Birthday Bound and Security Implications

Due to the birthday paradox, an $n$-bit hash function admits collisions after
approximately:

$$
2^{n/2}
$$

evaluations.

This explains why:
- SHA-1 (160-bit) is no longer considered secure
- SHA-256 provides a significantly higher security margin

---

## Message Authentication Codes (MACs)

A Message Authentication Code is a keyed function:

$$
\text{Tag} = \text{MAC}_k(m)
$$

MACs provide:
- **Integrity:** Messages cannot be altered undetected
- **Authenticity:** Only holders of the secret key can generate valid tags

Unlike encryption, MACs do **not** provide confidentiality.

---

## Secure and Insecure MAC Constructions

### Insecure Construction: `MAC_k(m) = H(k || m)`

This construction is vulnerable to **length-extension attacks**, allowing an
adversary to compute:

$$
H(k || m || m')
$$

without knowing $k$.

---

### Secure Construction: HMAC

HMAC avoids length extension by hashing the key twice using inner and outer pads:

$$
\text{HMAC}_k(m) = H((k \oplus opad) || H((k \oplus ipad) || m))
$$

HMAC is proven secure assuming the underlying hash function behaves like a
pseudorandom function.

---

## Integrity vs Confidentiality

A key lesson of this week is the separation of cryptographic goals:

- **Encryption:** Provides confidentiality
- **MAC:** Provides integrity and authenticity
- **Hash:** Provides neither on its own

Using a hash function alone does **not** prevent message forgery.

---

## Implementation Mapping

The following components correspond to Week 4 concepts:

- `hash/sha256.py` — Cryptographic hash implementation
- `hash/mac.py` — MAC and HMAC constructions

These implementations demonstrate how correct constructions matter more than
the choice of underlying hash function.

---

## Key Takeaways

- Hash functions and MACs serve fundamentally different purposes
- Collision resistance is central to hash security
- Naive MAC constructions are insecure despite strong hashes
- Proper design (e.g., HMAC) is essential for real-world integrity

Week 4 reinforces a central theme of the course:
**security is achieved through correct constructions, not just strong primitives.**
