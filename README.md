# Onuros Core (`onuros-core`)

> **The Post-Quantum Private L1 Blockchain with 5.0s STARK Finality & Sub-Second Compact Filter Sync**

[![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-50%20passing-brightgreen.svg)]()
[![Consensus](https://img.shields.io/badge/consensus-LWMA%20PoW%20(5.0s)-cyan.svg)]()
[![Post--Quantum](https://img.shields.io/badge/quantum--safe-MAYO--3%20Level%203-purple.svg)]()

---

## Official Resources

| Resource | URL | Description |
| :--- | :--- | :--- |
| **Official Website** | [https://onuros.com](https://onuros.com) | Protocol portal, architecture, and network specs |
| **Devnet Block Explorer** | [https://explorer.onuros.com](https://explorer.onuros.com) | Real-time block feed, tip RPC, and WebAssembly wallet |
| **Developer Documentation** | [https://onuros.com/docs/](https://onuros.com/docs/) | Compilation guides, CLI flags, and JSON-RPC API specs |
| **Technical Whitepaper** | [https://onuros.com/whitepaper/](https://onuros.com/whitepaper/) | Cryptographic specifications and privacy coin matrix |
| **GPU Mining Guide** | [https://onuros.com/mining/](https://onuros.com/mining/) | Solo node, Stratum mini-pools, and consumer GPU setups |
| **Engineering Roadmap** | [https://onuros.com/roadmap/](https://onuros.com/roadmap/) | Chronological timeline to Q4 2027 Mainnet Genesis |
| **X / Twitter** | [https://x.com/OnurosNetwrok](https://x.com/OnurosNetwrok) | Official development releases and research updates |

## Overview

**Onuros Core** is the flagship node implementation of the Onuros Network ,  a post-quantum, zero-knowledge layer-1 blockchain built from the ground up in Rust.

### Key Architectural Features
* **Post-Quantum Cryptography:** NIST IR 8610 Level 3 **MAYO-3** multivariate polynomial digital signatures (616-byte signatures).
* **Recursive STARK Engine:** Plonky3 recursive STARK proofs over the **KoalaBear field** ($p = 2^{31} - 2^{24} + 1$).
* **5.0-Second Cadence:** Low-latency block generation via 60-window Linear Weighted Moving Average (LWMA) difficulty adjustment.
* **160-Byte Block Headers:** Canonical v2 headers binding state root, aggregate STARK hash, and miner coinbase commitment.
* **Consensus Finality:** Hard finality depth cap (`MAX_REORG_DEPTH = 100` blocks, ~8.3 minutes), permanently preventing 51% deep history rewrites.
* **OIP-1 Three-Tier Storage Architecture:** Retains full consensus state and 116-byte compact outputs permanently for wallet recovery, bounding annual growth to just ~1.25 GB/year with opt-in witness pruning (`--prune`).
* **BIP 157/158 Compact Block Filters:** 32-byte server-side GCS filters enabling sub-second, zero-query-leakage wallet balance synchronization.
* **Economic Anti-Spam Security:** Mandatory minimum fee of `0.001 ONRS` (100,000 atomic units) with fee distribution to miners.
* **Decentralized Mini-Pools:** Protocol-native share coordinator with PPLNS multi-coinbase distributions.

---

## Workspace Crates

```
onuros-core/
├── crates/mayo-core         # Pure Rust MAYO-3 post-quantum signature engine
├── crates/onuros-protocol   # Note commitments, nullifiers, wire protocol & compact filters
├── crates/onuros-circuit    # Plonky3 AIR constraints & KoalaBear STARK prover
├── crates/onuros-storage    # ACID redb key-value store & stateless pruning engine
├── crates/onuros-node       # Mempool, LWMA DAA, fork-choice, P2P & Mini-Pool
├── crates/onuros-wallet     # Note scanning, encrypted keystore & transfer generator
└── crates/onuros-daemon     # Full consensus node executable with JSON-RPC & WebSocket server
```

---

## Quick Start: Building from Source

### Prerequisites
* **Rust 1.85+** (`rustup default stable`)
* **LLVM / C compiler** (standard build tools)

### Build
```bash
# Clone the repository
git clone https://github.com/onurosnetwork/onuros-core.git
cd onuros-core

# Compile the release daemon
cargo build --release -p onuros-daemon
```

The compiled node binary will be available at `./target/release/onuros-daemon` (or `.exe` on Windows).

---

## Running a Full Node

### Basic Node
```bash
./target/release/onuros-daemon \
  --bind 0.0.0.0 \
  --rpc-port 8545 \
  --p2p-port 9000 \
  --db /var/lib/onuros/node.redb
```

### Mining Node with Opt-In Witness Pruning (OIP-1 Bounded Storage)
```bash
./target/release/onuros-daemon \
  --bind 0.0.0.0 \
  --rpc-port 8545 \
  --p2p-port 9000 \
  --db /var/lib/onuros/node.redb \
  --mine \
  --assemble-interval 5 \
  --prune
```

---

## Running Tests

```bash
cargo test --workspace
```

---

## License

Dual-licensed under either of:
* Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
* MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
