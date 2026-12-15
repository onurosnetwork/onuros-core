# Onuros Core

Onuros is an experimental privacy-focused proof-of-work blockchain codebase. This repository contains the Rust workspace for protocol primitives, experimental Plonky3 circuits, node/consensus components, persistent storage, wallet logic, and the daemon.

> **Security status: NOT PRODUCTION READY.**
>
> The current codebase does not contain a complete production transaction-validity proof system or a production block-proof verifier. Block production, inbound block/transaction admission, checkpoint proof verification, and several transaction/wallet RPC endpoints are intentionally disabled or fail closed. Do not use this repository to secure real funds or operate a public mainnet.

## Current implementation status

| Component | Current status |
|---|---|
| Protocol and transaction encoding | Experimental; host-side validation exists, but it is not a complete shielded-transaction proof |
| MAYO signatures | Signature primitives are present; the circuit does not prove complete MAYO verification |
| STARK circuits | Partial balance/range and public-statement-binding AIRs only |
| BLAKE3 in-circuit constraints | Not implemented; host-side schedules and native test vectors are not a proof |
| Merkle membership and ownership | Not proven by the current transaction AIR |
| Recursive proof verification | Not implemented as a sound recursive verifier |
| Consensus block-proof verifier | No production implementation |
| Block production and aggregation | Disabled until genuine aggregate proofs are available |
| Inbound P2P block/transaction admission | Disabled pending complete validation |
| Persistent block writes | Require a ValidatedBlock; no production verifier currently issues one |
| Checkpoint verification | Disabled pending genuine proof verification |
| Wallet and transaction RPC | Some routes are intentionally unregistered pending secure handlers |

Fail-closed behavior is deliberate. Do not remove these guards or replace them with fixed proof buffers, caller-supplied validity flags, host-only checks, or permissive test implementations.

## Workspace layout

- crates/mayo-core — MAYO key and signature primitives.
- crates/onuros-protocol — transaction, note, Merkle, and checkpoint data structures.
- crates/onuros-circuit — experimental Plonky3 AIRs and proof-system research.
- crates/onuros-storage — redb-backed persistence and state-tree storage.
- crates/onuros-node — block structures, consensus validation boundary, mining and networking components.
- crates/onuros-wallet — wallet and transaction construction logic.
- crates/onuros-daemon — node daemon and RPC server.

## Build and test

Install a current stable Rust toolchain, then run:

```bash
cargo fmt --all -- --check
cargo test --workspace --no-fail-fast
cargo clippy --workspace --all-targets -- -D warnings
```

Some integration scenarios remain explicitly ignored because the production proof verifier and operational block pipeline do not yet exist. A passing test suite is not a security audit and does not establish production readiness.

## Security-critical work required before production

1. Specify and implement the complete private transaction relation: note commitment opening, 32-level Merkle membership, owner authorization, nullifier derivation, output commitment opening, timelocks, and state transition.
2. Constrain the protocol's exact BLAKE3 hash semantics in the proof system, including flags, counters, block lengths, padding, chunk composition, and root binding. Do not silently change the protocol hash.
3. Specify bounded integer arithmetic and prove value conservation for all supported input/output counts without field wraparound.
4. Implement and independently validate a production STARK/FRI verifier and bind every proof to the canonical public statement, chain ID, protocol version, and block context.
5. Implement genuine recursive verification before enabling aggregate proof generation.
6. Implement consensus state-transition validation, fork choice, difficulty adjustment, timestamp rules, coinbase/reward rules, nullifier uniqueness, and replay protection against the canonical chain state.
7. Wire validated transactions and blocks through mempool, P2P, block production, storage, reorganization, wallet scanning, and RPC without bypassing validation.
8. Add adversarial/property/fuzz tests, deterministic cross-platform vectors, full integration tests, reproducible builds, and independent cryptographic/security reviews.
9. Complete testnet migration, operational monitoring, key management, incident response, and deployment hardening before any mainnet launch.

## Security reporting

Please report suspected vulnerabilities privately to the maintainers before public disclosure. Never submit real private keys, seed phrases, or wallet recovery material in an issue or pull request.

## License

Dual-licensed under Apache-2.0 or MIT, at your option.
