# Onuros Core

> **Status: experimental security-rework branch. Not production-ready. Do not use for real funds or operate as a public consensus node.**

This repository contains protocol, node, storage, daemon, wallet, and proof-system research for Onuros. The current implementation is not a complete production blockchain.

## Verified limitations

- The production block-proof verifier is not implemented. The new consensus boundary fails closed and has no production verifier implementation.
- Raw block persistence is disabled. A test-only storage helper is available only through the explicit `test-utils` feature.
- Normal block assembly, inbound P2P block acceptance, transaction submission, mining submission, and checkpoint verification are disabled or fail closed.
- Recursive checkpoint proof generation and verification are not implemented.
- The current Plonky3 AIRs cover partial balance/range relations. They do not establish complete transaction validity, note membership, ownership authorization, nullifier derivation, output openings, BLAKE3 relations, or state-root transitions.
- The MAYO integration delegates signing and verification to an upstream candidate implementation. MAYO-3 is not a finalized NIST standard; this wrapper and its integration have not received an independent cryptographic audit.
- No production TPS, block cadence, finality, supply, reward, zero-leakage wallet sync, or post-quantum security claim is certified here.

## Repository layout

- `crates/onuros-protocol` — transaction formats, notes, commitments, and Merkle structures.
- `crates/onuros-circuit` — experimental Plonky3 AIR and proof-system components.
- `crates/onuros-node` — block, mempool, consensus boundary, and P2P components.
- `crates/onuros-storage` — persistent block and state storage.
- `crates/onuros-daemon` — RPC and node process.
- `crates/onuros-wallet` — wallet and vault prototypes.

## Security review

The critical-hardening pull request is a draft review branch, not a release:

- [Phase 1 critical hardening](https://github.com/onurosnetwork/onuros-core/pull/1)

CI passing does not establish production readiness, cryptographic soundness, protocol interoperability, or operational safety. The current test workflow primarily runs library/workspace tests and does not replace end-to-end network tests, fuzzing, formal verification, or independent review.

## Safe-use statement

Do not install this branch as a public node, mine for rewards, send funds, or treat explorer output as verified consensus finality. Wait for a complete production verifier and transaction-validity proof system, restored and tested node operation, reproducible CI, independent cryptographic review, adversarial multi-node testing, and signed release artifacts.

## License

Dual-licensed under Apache-2.0 or MIT, at your option.
