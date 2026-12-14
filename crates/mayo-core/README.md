# `mayo-core`: Rust Wrapper for pq-mayo Post-Quantum MAYO-3 Signature Scheme

> **NIST IR 8610 Level 3 Multivariate Polynomial Digital Signatures with Constant-Time Arithmetic & Zeroize Memory Scrubbing**

[![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](LICENSE)
[![NIST](https://img.shields.io/badge/NIST-Category%203%20PQ-purple.svg)]()
[![no_std](https://img.shields.io/badge/no__std-compatible-brightgreen.svg)]()
[![WebAssembly](https://img.shields.io/badge/WASM-verified-cyan.svg)]()

---

## Cryptographic Specification & Parameter Set

`mayo-core` implements the **MAYO-3** parameter set specified in the official NIST IR 8610 Round 3 submission:

* **Scheme Type:** Oil and Vinegar (UOV) with polynomial map whips.
* **Finite Field:** $\mathbb{F}_{16}$ ($q = 16$).
* **NIST Security Level:** Level 3 (equivalent to AES-192 in classical and quantum security).
* **Public Key Size:** 2,986 Bytes.
* **Secret Key / Seed Size:** 32 Bytes (`MAYO3_SECRET_KEY_BYTES`).
* **Signature Size:** 616 Bytes (`MAYO3_SIGNATURE_BYTES`).
* **Address Derivation:** 32-byte BLAKE3 commitment (`ONRS_...`, 69 characters).

---

## Security Guarantees & Side-Channel Hardening

1. **Constant-Time Verification:**
   All polynomial coefficient comparisons and signature verification checks utilize `subtle::ConstantTimeEq` to prevent timing and cache side-channel attacks.
2. **Automatic Secret Zeroization:**
   Secret key structures implement `zeroize::ZeroizeOnDrop` and `zeroize::Zeroize` to ensure all private polynomial seeds and ephemeral matrices are immediately overwritten with zeros upon exiting scope.
3. **Rust Wrapper for pq-mayo / `no_std` Architecture:**
   Compiles with `#![no_std]` and `alloc`, making it directly embeddable in embedded devices, SGX enclaves, and WebAssembly browser engines (`wasm32-unknown-unknown`).
4. **NIST Known Answer Tests (KAT):**
   Full test suites validate deterministically generated signature outputs against official NIST KAT test vectors.

---

## Running Tests & Benchmarks

```bash
cargo test
cargo test --test benchmark -- --nocapture
```

---

## License

Dual-licensed under MIT or Apache-2.0.

