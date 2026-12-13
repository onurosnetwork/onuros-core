# Security Policy

The Onuros Privacy Lab takes the security, cryptographic soundness, and consensus integrity of the Onuros Network with utmost seriousness. We appreciate the responsible disclosure of any vulnerabilities by security researchers, cryptographers, and independent developers.

---

## 1. Supported Versions

We actively maintain and provide security patches for the following versions:

| Version | Status | Security Patches |
| :--- | :---: | :--- |
| **`main` (devnet tip)** | **Supported** | All active security fixes |
| **`v0.1.0-devnet`** | **Supported** | Tagged release candidate updates |
| `< v0.1.0` | End of Life | Not supported |

---

## 2. Reporting a Vulnerability

**Please do NOT report security vulnerabilities through public GitHub issues.**

To report a vulnerability responsibly:
1. Email your findings directly to **`security@onuros.com`**.
2. Include a detailed technical description of the attack vector, reproduction steps, and a proof-of-concept (PoC) script or test case where applicable.
3. If reporting cryptographic timing or side-channel vulnerabilities, please specify your hardware and OS environment.

### Acknowledgement & SLA
* **Initial Response:** Within **24 hours** of submission.
* **Triage & Reproduction:** Within **72 hours**.
* **Remediation Timeline:** Patches are coordinated and deployed within a mutually agreed disclosure window before public release.

---

## 3. Scope of Security Program

We are primarily interested in vulnerabilities impacting the following cryptographic and consensus boundaries:

### In-Scope:
* **Post-Quantum Cryptography:** Exploits in NIST Level 3 MAYO-3 signature verification, polynomial solvers, or side-channel leakage.
* **Zero-Knowledge Soundness:** Proof forgery, AIR constraint under-constrained bugs, or polynomial identity verification bypasses in Plonky3 over the 31-bit KoalaBear field ($p = 2^{31} - 2^{24} + 1$).
* **State & Nullifier Integrity:** Double-spending attacks, nullifier collision vulnerabilities, or Merkle tree manipulation in `onuros-storage`.
* **Consensus & Fork Choice:** 51% reorg depth cap circumvention (`MAX_REORG_DEPTH = 100`), LWMA-60 difficulty adjustment exploits, or Median Time Past (MTP) manipulation.
* **P2P Gossip & Mempool:** Remotely triggerable panic conditions, unbounded memory allocations, or DoS vectors in peer wire message handlers.

### Out-of-Scope:
* Social engineering or phishing targeting Onuros contributors.
* Physical access attacks against node operators.
* Simple volume-based HTTP/RPC flooding without protocol exploit.

---

## 4. Bug Bounty Program

Researchers who discover qualifying vulnerabilities and adhere to responsible disclosure guidelines are eligible for bug bounty recognition and compensation proportional to the severity of the issue (Critical, High, Medium, Low) evaluated under the CVSS v3 framework.

Thank you for helping secure the future of post-quantum financial privacy.