# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.1.0] - 2026-01-04

### Added

#### Symmetric Cryptography
- One-Time Pad implementation with perfect secrecy
- AES block cipher wrapper (AES-128, AES-192, AES-256)
- CBC mode with PKCS#7 padding
- CTR mode (stream cipher construction)

#### Asymmetric Cryptography
- RSA key generation, encryption, decryption
- CRT optimization for RSA decryption
- Diffie-Hellman key exchange

#### Hash Functions
- SHA-256 implementation
- MAC constructions (insecure and HMAC)

#### Attacks
- Two-time pad (OTP key reuse) attack
- CBC padding oracle attack
- Timing side-channel attack
- Length extension attack on `Hash(key || msg)`

#### Security Experiments
- IND-CPA security game framework
- Perfect secrecy verification
- Semantic security testing
- Built-in adversaries (random guessing, deterministic exploit)

#### Documentation
- Complete API reference for all modules
- Quickstart guide
- Security considerations document
- Contributing guidelines

#### Testing
- 77 tests covering all modules
- Correctness tests for cryptographic operations
- Attack verification tests

---

## [Unreleased]

### Planned
- Authenticated encryption (AES-GCM)
- Digital signatures (RSA, ECDSA)
- TLS protocol fragment analysis
