# ONRS Shielded-Transaction STARK Statement — Engineering Specification

**Status:** design baseline; not a production proof specification or security approval.  
**Applies to:** `onuros-protocol::WormholePublicInputs` (current 112-byte V1 wire statement).  
**Implementation status:** canonical field-limb encoding and experimental multi-slot AIR binding of all 222 public limbs are implemented. This is still not a complete transaction AIR or production verifier.

## 1. Security boundary

A valid transaction proof must establish that one state transition is valid without revealing the note owner, note value, spending secret, note blinding, or Merkle path. The verifier receives only the public statement and a proof. The verifier must not trust values supplied by the prover outside the proof statement.

The current `WormholeTransitionAir` proves only a 29-bit range decomposition and a single-input balance equation. The experimental `MultiSlotTransitionAir` additionally range-checks each slot, fee, and cumulative input/output totals; enforces dummy-slot zero values and slot sequencing; checks aggregate conservation; and binds every limb of the canonical 222-element tiered public statement to verifier-supplied public values. Every public limb is range-checked as a u16, and version/domain and the 29-bit fee policy are constrained. To avoid field wraparound, the current implementation conservatively caps each transaction's cumulative input and output totals at `2^29 - 1`. This is not yet the wider integer/carry design required for full protocol value limits. Neither AIR proves Merkle membership, ownership, nullifier derivation, output commitment opening, MAYO authorization, or the state-tree update. Neither may be used as a transaction-validity verifier.

## 2. Current public statement encoding

The existing 112-byte encoding is retained for compatibility:

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 32 | anchor Merkle root |
| 32 | 32 | nullifier |
| 64 | 32 | output note commitment |
| 96 | 8 | fee, unsigned little-endian |
| 104 | 8 | flags, unsigned little-endian |

The circuit ABI encodes these bytes into KoalaBear public values without modular reduction:

1. statement version (one field element, value 1);
2. four fixed domain words encoding `ONRSPROF`;
3. anchor, nullifier, output commitment (16 little-endian u16 limbs each);
4. fee and flags (four little-endian u16 limbs each).

Total: 61 field elements. Every encoded limb is at most 65,535, below the KoalaBear modulus. This is an injective byte-to-limb encoding. The implementation lives in `crates/onuros-circuit/src/statement.rs`. A strict decoder now checks the exact 61-element width, version, domain words, and that every data limb fits in `u16`, then reconstructs the exact 112-byte protocol fields. Round-trip tests include full-width `u64` values; negative tests cover wrong width, version, domain, and oversized limbs.

The legacy 61-limb ABI is retained for the single-input/single-output statement and is not the public-value layout used by the tiered multi-slot AIR. The separate 222-limb tiered ABI described in Section 2A is placed in each active trace row, decomposed into 16 boolean bits per limb, and constrained to the corresponding verifier-supplied public value. The verifier must pass that exact 222-element vector to Plonky3 verification.

## 2A. Fixed-shape tiered transaction ABI

The multi-input/multi-output circuit does not use the legacy 61-element single-nullifier/single-output ABI above. It uses a separate fixed-shape tiered ABI with 222 KoalaBear public values:

1. version (1 limb);
2. four fixed domain words;
3. tier identifier (1 limb);
4. anchor (16 u16 limbs);
5. four nullifier slots (64 u16 limbs);
6. eight output-commitment slots (128 u16 limbs);
7. fee (4 u16 limbs);
8. flags (4 u16 limbs).

For the Standard2x2 tier, the unused two nullifier slots and six output slots are canonically zero-filled. For Batch4x8, all slots are populated. The encoder and strict decoder reject slot counts that do not match the selected tier, malformed widths, invalid version/domain/tier values, non-u16 limbs, and non-zero unused slots. The AIR range-checks every limb to u16, binds all 222 limbs to verifier-supplied public values, constrains the version/domain, accepts only the two defined tier identifiers, enforces zero padding for Standard2x2, and restricts the fee to the experimental 29-bit range. This ABI binds the public data only; it does not yet bind each private note witness to its corresponding public nullifier or commitment.

## 3. Required private witness

For each spend, the witness must contain:

- input note owner / authorization material;
- input note value, blinding, and unlock timestamp;
- 32-level Merkle authentication path and leaf index;
- spending authorization secret or signature witness;
- output note owner, value, blinding, and unlock timestamp;
- any change outputs;
- the exact fee and transaction flags.

Secret material must remain private and be zeroized where practical. No RPC or block DTO may serialize this witness.

## 4. Required constraints

A production transaction AIR must constrain all of the following, not merely check them in host code:

1. **Anchor binding:** the witness Merkle path starts from the private input note commitment and reconstructs the public anchor.
2. **Merkle membership:** all 32 path levels use the protocol's canonical node ordering and domain separation; leaf-index bits are boolean and all 64 index bits are handled without truncation.
3. **Spend authorization:** the private authorization witness is cryptographically tied to the note owner. A free-standing random spending secret is not sufficient unless its derivation is itself tied to the owner.
4. **Nullifier binding:** the circuit derives the nullifier from the authorized note witness and constrains it to the public nullifier.
5. **Output opening:** the circuit derives the output commitment from output owner, value, blinding, and timelock and constrains it to the public output commitment.
6. **Value conservation:** sum(input values) equals sum(output values) plus fee using bounded integer arithmetic with explicit carries; field wraparound is forbidden.
7. **Timelock:** the note's unlock condition is checked against a consensus-supplied, public MTP value.
8. **Fee policy:** minimum/maximum fee and flag semantics are enforced in-circuit or by a separately authenticated consensus rule.
9. **State transition:** the public anchor and all new output commitments are bound to the canonical state-root transition. A single-output statement must not silently stand in for multi-output state insertion.
10. **Network and protocol domain:** the proof is bound to chain ID, protocol version, and statement version so a proof cannot be replayed across networks or incompatible protocol versions.

## 5. Cryptographic design decisions that must be resolved

### Hash functions

Current note commitments, nullifiers, and Merkle nodes use BLAKE3. The current KoalaBear AIR does not implement BLAKE3. A production circuit must either implement and test BLAKE3 constraints (including byte/word decomposition and exact padding) or migrate the protocol to a specified algebraic hash with a versioned commitment/tree migration. Silently substituting a different hash inside the circuit is forbidden.

Plonky3 0.8.0 publishes a `p3-blake3-air` permutation AIR, so the first implementation path should preserve the protocol's BLAKE3 hashes and integrate that AIR. However, its exposed trace generator currently constructs zero-flag permutation rows; it is not a ready-made gadget for the protocol's domain-separated, multi-block BLAKE3 hash. Onuros will need a custom, audited trace builder that handles CHUNK_START, CHUNK_END, ROOT/PARENT flags, counters, block lengths, padding, and the exact BLAKE3 tree shape. The upstream AIR must be pinned to the exact 0.8.0 release and tested against native BLAKE3 test vectors before use.

### Authorization

The current transaction object carries a MAYO signature and a MAYO public key, but the partial `MayoEvaluationAir` only checks selected quadratic-form arithmetic. It is not MAYO verification. The design must choose and prove one complete authorization relation: full MAYO verification in-circuit, or a privacy-preserving spend-key construction with a cryptographic derivation from the note owner. Host-side signature verification alone does not prove shielded ownership to a light client.

### Integer arithmetic

Every note value and fee are currently restricted to 29 bits in the partial AIR. The experimental multi-slot AIR also decomposes cumulative input and output totals into 29-bit values, and the trace generator rejects any transaction whose cumulative input or output exceeds `2^29 - 1`. This conservative cap prevents modular wraparound in this subcircuit, but it is not the final protocol-wide amount design. Supporting larger aggregate values requires explicit carry/range constraints across the full supported slot count. A field accumulator without bounded decomposition is not acceptable. The protocol must specify the maximum number of inputs/outputs and the maximum aggregate value per transaction.

### Recursive aggregation

Recursive aggregation is a separate circuit that must verify the complete child STARK verifier relation, including FRI openings, transcript challenges, Merkle authentication, and child public values. Root-continuity checks and caller-supplied `is_valid` flags do not constitute recursive verification.

## 6. Verifier requirements

The production verifier must:

- accept a canonical, versioned public statement and proof bytes;
- reject malformed encodings, wrong statement lengths, unknown versions, and non-canonical field elements;
- verify the STARK/FRI proof and all public-value bindings;
- bind the proof to chain ID, protocol version, block context, and transaction ordering;
- reject duplicate nullifiers at block level;
- have independent positive and adversarial negative test vectors;
- be deterministic across supported platforms and compiler configurations.

The consensus `BlockProofVerifier` must only be implemented after this verifier is complete and independently tested. Storage commit must remain behind the `ValidatedBlock` boundary until then.

### Tiered host-side preflight hardening

The tiered transaction constructor and `verify_integrity` now use checked aggregation for input and output note values, rejecting u64 overflow rather than relying on release-mode integer behavior. `verify_integrity` also validates the public nullifier and output-commitment vector lengths against the selected tier before indexing them. Regression tests cover input-total overflow, malformed public vector lengths, and overflow during integrity verification. These host-side checks are defense-in-depth only; they do not replace the corresponding in-circuit integer and witness constraints.

### Current partial multi-slot AIR status

The experimental multi-slot trace now carries five independently range-checked 29-bit values per row: input value, output value, fee, cumulative input total, and cumulative output total. The AIR enforces cumulative-total transitions and final conservation with both sides below `2^30`, which is below the KoalaBear modulus. The trace builder rejects aggregate input or output totals above `2^29 - 1`. The AIR declares all 222 public values, binds every active-row statement limb to its verifier-supplied value, range-checks every limb as u16, fixes the version/domain, and constrains the fee ABI to the supported 29-bit range. Adversarial tests cover fee-bit tampering, substitution of version/domain/anchor/nullifier/output commitment/fee/flags, active rows after padding, missing final-slot markers, and individually in-range notes whose aggregate exceeds the cap. This remains a balance/range subcircuit only: it does not yet prove the complete note/authorization relation.

## 7. Implementation sequence

1. **Public statement ABI** — implemented for the legacy 112-byte statement (61 limbs) and the fixed-shape tiered statement (222 limbs), with canonical u16 encoding and tier slot-count/padding tests.
2. **Public-value binding AIR** — experimental implementation complete: all 222 tiered public limbs are exposed to the AIR, range-checked, and bound to trace columns; adversarial substitution tests are added. Independent review and integration into a complete transaction relation remain required.
3. **Single-note relation** — implement and test note commitment, Merkle path, ownership authorization, nullifier, output commitment, and timelock.
4. **Integer-safe balance relation** — explicit carries and aggregate bounds; no field wraparound.
5. **Independent verifier API** — parse and verify proof bytes against the exact public statement.
6. **Adversarial tests and vectors** — tamper every witness component and public limb; malformed-proof and cross-network replay tests.
7. **Multi-output and recursive proofs** — only after the single-note statement is complete.
8. **Consensus activation** — only after review, reproducible CI, fuzzing, independent cryptographic review, and testnet migration planning.

## 8. Non-goals for this baseline

This document does not claim a finished ZK protocol, post-quantum ZK security, recursive proof soundness, production TPS, or production readiness. MAYO's post-quantum signature properties do not automatically make the STARK proof system post-quantum secure; the complete proof stack, hash functions, field, transcript, and FRI parameters require their own analysis.


## BLAKE3 host-side regression baseline

The circuit crate now runs official BLAKE3 reference vectors against its existing native `blake3` dependency. The cases cover empty input, a 64-byte compression-block boundary, the 1024-byte chunk boundary, and multi-chunk tree inputs (1025, 2049, and 4096 bytes). A separate test checks the official keyed-hash and derive-key outputs and confirms that keyed hashing is not interchangeable with unkeyed hashing.

These are host-side primitive regression tests only. They do not demonstrate that BLAKE3 compression, chunk flags, parent nodes, root output, or tree composition are constrained in a Plonky3 proof. The upstream Plonky3 0.8.0 `p3-blake3-air` generator currently fixes compression flags to zero, so it cannot be used as a drop-in complete BLAKE3 hash AIR. A custom flag-aware trace builder and a composition AIR that binds chunk outputs to parent/root outputs remain required.