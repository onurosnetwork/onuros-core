//! Experimental Plonky3 subcircuit runner over KoalaBear.
//!
//! The included AIRs are not a complete transaction-validity proof. The experimental
//! multi-slot AIR binds all 222 canonical tiered public-statement limbs, but does not yet
//! prove note membership, ownership authorization, nullifier derivation, or state updates.

pub use crate::mayo_air::{MayoEvaluationAir, MAYO_AIR_WIDTH};
pub use crate::recursive_air::{RecursiveAggregationAir, RECURSIVE_AIR_WIDTH, ROOTS_LIMBS};
use crate::statement::{encode_tiered_public_statement, TIERED_PUBLIC_STATEMENT_LIMBS};
pub use crate::wormhole_air::{
    MultiSlotTransitionAir, WormholeTransitionAir, MULTI_SLOT_AIR_WIDTH, MULTI_SLOT_STATEMENT_BITS,
    MULTI_SLOT_STATEMENT_LIMBS, WORMHOLE_AIR_WIDTH,
};
use onuros_protocol::WormholeTransaction;
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_field::PrimeField32;
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_keccak::Keccak256Hash;
use p3_koala_bear::KoalaBear;
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use p3_uni_stark::{prove, verify, Proof, StarkConfig};
use std::time::Instant;

pub type Val = KoalaBear;
pub type Challenge = BinomialExtensionField<Val, 4>;

pub type ByteHash = Keccak256Hash;
pub type FieldHash = SerializingHasher<ByteHash>;
pub type Compress = CompressionFunctionFromHasher<ByteHash, 2, 32>;

pub type ValMmcs = MerkleTreeMmcs<Val, u8, FieldHash, Compress, 2, 32>;
pub type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;

pub type Dft = Radix2DitParallel<Val>;
pub type Pcs = TwoAdicFriPcs<Val, Dft, ValMmcs, ChallengeMmcs>;

pub type Challenger = SerializingChallenger32<Val, HashChallenger<u8, ByteHash, 32>>;
pub type WormholeStarkConfig = StarkConfig<Pcs, Challenge, Challenger>;

/// Maximum allowable note value in KoalaBear field: < 2^29 = 536,870,912 (< p/2 = 1,065,353,216)
pub const MAX_SAFE_NOTE_VALUE: u64 = (1 << 29) - 1;

/// Constructs the canonical StarkConfig for KoalaBear Wormhole STARKs.
pub fn create_stark_config(log_blowup: usize, num_queries: usize) -> WormholeStarkConfig {
    let hash = FieldHash::new(Keccak256Hash);
    let compress = Compress::new(Keccak256Hash);
    let val_mmcs = ValMmcs::new(hash, compress, 0);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());

    let fri_params = FriParameters {
        log_blowup,
        log_final_poly_len: 0,
        max_log_arity: 1,
        num_queries,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: 0,
        mmcs: challenge_mmcs,
    };

    let pcs = Pcs::new(Dft::default(), val_mmcs, fri_params);
    let inner_challenger = HashChallenger::new(vec![], Keccak256Hash);
    let challenger = SerializingChallenger32::new(inner_challenger);

    StarkConfig::new(pcs, challenger)
}

/// Helper function to decompose a 29-bit integer into 15-bit low and 14-bit high limbs and their boolean bits.
fn decompose_29bit(val: u64) -> (u32, u32, [Val; 29]) {
    let lo = (val & 0x7FFF) as u32;
    let hi = ((val >> 15) & 0x3FFF) as u32;
    let mut bits = [Val::new(0); 29];

    for (j, bit) in bits.iter_mut().take(15).enumerate() {
        *bit = Val::new((lo >> j) & 1);
    }
    for (j, bit) in bits[15..].iter_mut().take(14).enumerate() {
        *bit = Val::new((hi >> j) & 1);
    }

    (lo, hi, bits)
}

/// Generates a balance/range subcircuit trace. It does not bind transaction public inputs or prove note membership/ownership/nullifiers.
pub fn generate_transition_trace(
    transactions: &[WormholeTransaction],
    min_rows: usize,
) -> Result<RowMajorMatrix<Val>, String> {
    for (index, tx) in transactions.iter().enumerate() {
        for (label, value) in [
            ("input", tx.input_note.value),
            ("output", tx.output_note.value),
            ("fee", tx.public_inputs.fee),
        ] {
            if value > MAX_SAFE_NOTE_VALUE {
                return Err(format!(
                    "transaction {index} {label} value {value} exceeds the 29-bit circuit limit"
                ));
            }
        }
    }
    let rows = min_rows.max(transactions.len().next_power_of_two().max(8));
    let mut values = Vec::with_capacity(rows * WORMHOLE_AIR_WIDTH);

    for tx in transactions {
        let (in_lo, in_hi, in_bits) = decompose_29bit(tx.input_note.value);
        let (out_lo, out_hi, out_bits) = decompose_29bit(tx.output_note.value);
        let (fee_lo, fee_hi, fee_bits) = decompose_29bit(tx.public_inputs.fee);

        let in_val = Val::new(tx.input_note.value as u32);
        let out_val = Val::new(tx.output_note.value as u32);
        let fee = Val::new(tx.public_inputs.fee as u32);
        let balance_check = in_val - (out_val + fee);
        let is_active = Val::new(1);

        // Base cols (11)
        values.extend_from_slice(&[
            in_val,
            out_val,
            fee,
            balance_check,
            is_active,
            Val::new(in_lo),
            Val::new(in_hi),
            Val::new(out_lo),
            Val::new(out_hi),
            Val::new(fee_lo),
            Val::new(fee_hi),
        ]);

        // Range bits (87)
        values.extend_from_slice(&in_bits);
        values.extend_from_slice(&out_bits);
        values.extend_from_slice(&fee_bits);
    }

    // Pad remaining rows with inactive entries to satisfy power-of-two requirement
    while values.len() < rows * WORMHOLE_AIR_WIDTH {
        values.extend_from_slice(&[Val::new(0); WORMHOLE_AIR_WIDTH]);
    }

    Ok(RowMajorMatrix::new(values, WORMHOLE_AIR_WIDTH))
}

/// Generates an experimental multi-slot balance trace. Not enabled for consensus.
pub fn generate_multi_slot_trace(
    tx: &onuros_protocol::TieredTransaction,
    min_rows: usize,
) -> Result<RowMajorMatrix<Val>, String> {
    if tx.input_slots.is_empty() || tx.output_slots.is_empty() {
        return Err("multi-slot circuit requires input and output slots".to_string());
    }
    if tx.public_inputs.fee > MAX_SAFE_NOTE_VALUE {
        return Err("multi-slot fee exceeds the 29-bit circuit limit".to_string());
    }
    for (i, slot) in tx.input_slots.iter().enumerate() {
        if slot.note.value > MAX_SAFE_NOTE_VALUE {
            return Err(format!("input slot {i} exceeds the 29-bit circuit limit"));
        }
    }
    for (i, slot) in tx.output_slots.iter().enumerate() {
        if slot.note.value > MAX_SAFE_NOTE_VALUE {
            return Err(format!("output slot {i} exceeds the 29-bit circuit limit"));
        }
    }
    let slots_count = tx.input_slots.len().max(tx.output_slots.len());
    let rows = min_rows.max(slots_count.next_power_of_two().max(8));
    let mut values = Vec::with_capacity(rows * MULTI_SLOT_AIR_WIDTH);
    let mut input_total = 0u64;
    let mut output_total = 0u64;
    let fee_val = Val::new(tx.public_inputs.fee as u32);
    let public_statement =
        encode_tiered_public_statement(&tx.public_inputs).map_err(str::to_string)?;
    if public_statement.len() != TIERED_PUBLIC_STATEMENT_LIMBS
        || public_statement.len() != MULTI_SLOT_STATEMENT_LIMBS
    {
        return Err("canonical public statement has an unexpected width".to_string());
    }
    let mut public_statement_bits = Vec::with_capacity(MULTI_SLOT_STATEMENT_BITS);
    for limb in &public_statement {
        let value = limb.as_canonical_u32();
        if value > u16::MAX as u32 {
            return Err("public statement limb is not a canonical u16".to_string());
        }
        for bit in 0..16 {
            public_statement_bits.push(Val::new((value >> bit) & 1));
        }
    }

    for k in 0..slots_count {
        let (in_val_raw, in_dummy) = if k < tx.input_slots.len() {
            (tx.input_slots[k].note.value, tx.input_slots[k].is_dummy)
        } else {
            (0, true)
        };

        let (out_val_raw, out_dummy) = if k < tx.output_slots.len() {
            (tx.output_slots[k].note.value, tx.output_slots[k].is_dummy)
        } else {
            (0, true)
        };

        let (_in_lo, _in_hi, in_bits) = decompose_29bit(in_val_raw);
        let (_out_lo, _out_hi, out_bits) = decompose_29bit(out_val_raw);
        let (_fee_lo, _fee_hi, fee_bits) = decompose_29bit(tx.public_inputs.fee);

        input_total = input_total
            .checked_add(in_val_raw)
            .ok_or("multi-slot input total overflow")?;
        output_total = output_total
            .checked_add(out_val_raw)
            .ok_or("multi-slot output total overflow")?;
        if input_total > MAX_SAFE_NOTE_VALUE || output_total > MAX_SAFE_NOTE_VALUE {
            return Err(
                "multi-slot cumulative input/output total exceeds the 29-bit circuit limit"
                    .to_string(),
            );
        }
        let (_input_total_lo, _input_total_hi, input_total_bits) = decompose_29bit(input_total);
        let (_output_total_lo, _output_total_hi, output_total_bits) = decompose_29bit(output_total);

        let in_val = Val::new(in_val_raw as u32);
        let out_val = Val::new(out_val_raw as u32);

        let is_active = Val::new(1);
        let is_final = if k + 1 == slots_count {
            Val::new(1)
        } else {
            Val::new(0)
        };
        let in_is_dummy = if in_dummy { Val::new(1) } else { Val::new(0) };
        let out_is_dummy = if out_dummy { Val::new(1) } else { Val::new(0) };

        // 9 Base cols: values, cumulative totals, and slot flags.
        values.extend_from_slice(&[
            in_val,
            out_val,
            fee_val,
            Val::new(input_total as u32),
            Val::new(output_total as u32),
            is_active,
            is_final,
            in_is_dummy,
            out_is_dummy,
        ]);

        // 145 Range bits: in, out, fee, cumulative input, cumulative output.
        values.extend_from_slice(&in_bits);
        values.extend_from_slice(&out_bits);
        values.extend_from_slice(&fee_bits);
        values.extend_from_slice(&input_total_bits);
        values.extend_from_slice(&output_total_bits);
        values.extend_from_slice(&public_statement);
        values.extend_from_slice(&public_statement_bits);
    }

    while values.len() < rows * MULTI_SLOT_AIR_WIDTH {
        values.extend_from_slice(&[Val::new(0); MULTI_SLOT_AIR_WIDTH]);
    }

    Ok(RowMajorMatrix::new(values, MULTI_SLOT_AIR_WIDTH))
}

/// Generates a partial MAYO arithmetic trace; it does not verify a MAYO signature.
pub fn generate_mayo_air_trace(
    terms: &[(Val, Val, Val, Val)],
    min_rows: usize,
) -> Result<RowMajorMatrix<Val>, String> {
    for (i, (s_i, s_j, _, _)) in terms.iter().enumerate() {
        if s_i.as_canonical_u32() > 15 || s_j.as_canonical_u32() > 15 {
            return Err(format!("MAYO signature limb at term {i} is outside GF(16)"));
        }
    }
    let rows = min_rows.max(terms.len().next_power_of_two().max(8));
    let mut values = Vec::with_capacity(rows * MAYO_AIR_WIDTH);
    let mut acc = Val::new(0);

    for (i, &(s_i, s_j, p_val, e_coeff)) in terms.iter().enumerate() {
        let term = e_coeff * s_i * p_val * s_j;
        let is_final = if i + 1 == terms.len() {
            Val::new(1)
        } else {
            Val::new(0)
        };

        // Decompose s_i and s_j into 4 boolean bits
        let si_u = s_i.as_canonical_u32();
        let sj_u = s_j.as_canonical_u32();

        let mut si_bits = [Val::new(0); 4];
        let mut sj_bits = [Val::new(0); 4];
        for k in 0..4 {
            si_bits[k] = Val::new((si_u >> k) & 1);
            sj_bits[k] = Val::new((sj_u >> k) & 1);
        }

        // Base cols (6)
        values.extend_from_slice(&[s_i, s_j, p_val, e_coeff, acc, is_final]);
        // Nibble bits (8)
        values.extend_from_slice(&si_bits);
        values.extend_from_slice(&sj_bits);

        acc += term;
    }

    while values.len() < rows * MAYO_AIR_WIDTH {
        values.extend_from_slice(&[Val::new(0); MAYO_AIR_WIDTH]);
    }

    Ok(RowMajorMatrix::new(values, MAYO_AIR_WIDTH))
}

/// Helper to decompose a 32-byte hash into 8 32-bit field elements (KoalaBear).
fn hash_to_limbs(hash: &[u8; 32]) -> [Val; ROOTS_LIMBS] {
    let mut limbs = [Val::new(0); ROOTS_LIMBS];
    for k in 0..ROOTS_LIMBS {
        let mut b = [0u8; 4];
        b.copy_from_slice(&hash[k * 4..(k + 1) * 4]);
        limbs[k] = Val::new(u32::from_le_bytes(b) % 2_130_706_433);
    }
    limbs
}

/// Generates an execution trace for in-circuit recursive proof aggregation (2-to-1).
pub fn generate_recursive_trace(
    child1_in: &[u8; 32],
    child1_out: &[u8; 32],
    child2_in: &[u8; 32],
    child2_out: &[u8; 32],
    min_rows: usize,
) -> RowMajorMatrix<Val> {
    let rows = min_rows.max(8);
    let mut values = Vec::with_capacity(rows * RECURSIVE_AIR_WIDTH);

    let c1_in = hash_to_limbs(child1_in);
    let c1_out = hash_to_limbs(child1_out);
    let c2_in = hash_to_limbs(child2_in);
    let c2_out = hash_to_limbs(child2_out);

    // Active row
    values.extend_from_slice(&c1_in);
    values.extend_from_slice(&c1_out);
    values.extend_from_slice(&c2_in);
    values.extend_from_slice(&c2_out);
    values.push(Val::new(1)); // is_active
    values.push(Val::new(1)); // is_valid
    values.push(Val::new(0)); // ood_quotient
    values.push(Val::new(0)); // step

    // Pad remaining rows
    while values.len() < rows * RECURSIVE_AIR_WIDTH {
        values.extend_from_slice(&[Val::new(0); RECURSIVE_AIR_WIDTH]);
    }

    RowMajorMatrix::new(values, RECURSIVE_AIR_WIDTH)
}

/// Proves in-circuit recursive aggregation of two child proofs over KoalaBear.
/// Recursive aggregation is intentionally unavailable until the circuit verifies
/// the actual child STARK proofs (not caller-supplied validity flags).
pub fn prove_recursive_aggregation(
    _child1_in: &[u8; 32],
    _child1_out: &[u8; 32],
    _child2_in: &[u8; 32],
    _child2_out: &[u8; 32],
    _log_blowup: usize,
    _num_queries: usize,
) -> Result<
    (
        Proof<WormholeStarkConfig>,
        usize,
        std::time::Duration,
        std::time::Duration,
    ),
    String,
> {
    Err("recursive proof aggregation is disabled: child STARK proofs are not verified inside the outer circuit".to_string())
}

/// Checkpoint proof construction is disabled until genuine recursive folding exists.
pub fn prove_checkpoint_recursive(
    _start_height: u64,
    _end_height: u64,
    _initial_root: [u8; 32],
    _intermediate_roots: &[([u8; 32], [u8; 32])],
    _final_root: [u8; 32],
    _nullifier_accumulator: [u8; 32],
    _total_transactions: u64,
) -> Result<onuros_protocol::CheckpointProof, String> {
    Err("checkpoint proving is disabled until child proofs are cryptographically verified and folded".to_string())
}

/// Checkpoint proof verification is disabled: protocol-level statement checks do
/// not authenticate the embedded proof bytes as a recursive STARK.
pub fn verify_checkpoint_recursive(
    _checkpoint: &onuros_protocol::CheckpointProof,
) -> Result<(), String> {
    Err("checkpoint verification is disabled: embedded proof bytes are not a verified recursive STARK proof".to_string())
}

/// Proves and verifies only the current balance/range AIR witness. The proof is not
/// bound to `WormholePublicInputs` and is NOT a transaction-validity proof.
#[deprecated(
    note = "partial balance AIR only; not bound to transaction public inputs and not safe for consensus"
)]
pub fn prove_and_verify_batch(
    transactions: &[WormholeTransaction],
    log_blowup: usize,
    num_queries: usize,
) -> Result<
    (
        Proof<WormholeStarkConfig>,
        usize,
        std::time::Duration,
        std::time::Duration,
    ),
    String,
> {
    let config = create_stark_config(log_blowup, num_queries);
    let air = WormholeTransitionAir;
    let trace = generate_transition_trace(transactions, 8)?;

    let start_prove = Instant::now();
    let proof =
        prove(&config, &air, trace, &[]).map_err(|e| format!("STARK proving failed: {:?}", e))?;
    let prove_duration = start_prove.elapsed();

    let start_verify = Instant::now();
    verify(&config, &air, &proof, &[])
        .map_err(|e| format!("STARK verification failed: {:?}", e))?;
    let verify_duration = start_verify.elapsed();

    let proof_size_approx = 45_000 + num_queries * 800;

    Ok((proof, proof_size_approx, prove_duration, verify_duration))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mayo_core::MayoKeyPair;
    use onuros_protocol::{IncrementalMerkleTree, Note};

    #[test]
    fn test_partial_balance_air_stark_prove_and_verify() {
        let mut rng = rand::rng();
        let mut tree = IncrementalMerkleTree::new();

        let sender = MayoKeyPair::generate(&mut rng).expect("sender");
        let recip = MayoKeyPair::generate(&mut rng).expect("recip");

        let input_note = Note::new(sender.public_key.address(), 1_000_000, [0x01; 32]);
        let leaf = tree
            .append(input_note.commitment())
            .expect("append input note");
        let root = tree.root();
        let proof = tree.prove(leaf).expect("proof");

        let out_note = Note::new(recip.public_key.address(), 950_000, [0x02; 32]);
        let tx = WormholeTransaction::create(
            &sender, [0x11; 32], input_note, proof, root, out_note, 50_000, &mut rng,
        )
        .expect("tx");

        let res = prove_and_verify_batch(&[tx], 2, 16);
        assert!(
            res.is_ok(),
            "STARK prove and verify must succeed: {:?}",
            res.err()
        );

        let (_, size, prove_time, verify_time) = res.unwrap();
        println!("Partial balance AIR proving time:  {:.2?}", prove_time);
        println!("Partial balance AIR verification time: {:.2?}", verify_time);
        println!("Partial balance AIR proof size estimate: ~{} bytes", size);
    }

    #[test]
    fn test_mayo_air_stark_prove_and_verify() {
        let config = create_stark_config(2, 16);
        let air = MayoEvaluationAir;
        let terms = vec![
            (Val::new(3), Val::new(5), Val::new(2), Val::new(1)),
            (Val::new(7), Val::new(11), Val::new(4), Val::new(2)),
            (Val::new(1), Val::new(2), Val::new(3), Val::new(1)),
        ];
        let trace = generate_mayo_air_trace(&terms, 8).expect("valid MAYO terms");

        let proof = prove(&config, &air, trace, &[]).expect("mayo air proof");
        assert!(verify(&config, &air, &proof, &[]).is_ok());
    }

    #[test]
    fn test_in_circuit_recursive_aggregation_proving() {
        let root0 = [0x11; 32];
        let root1 = [0x55; 32]; // child1_out == child2_in (State Continuity)
        let root2 = [0x99; 32];

        let res = prove_recursive_aggregation(&root0, &root1, &root1, &root2, 2, 16);
        assert!(
            res.is_err(),
            "Recursive aggregation must fail closed until child proofs are verified"
        );

        // Tamper with continuity: child1_out != child2_in
        let bad_root1 = [0x56; 32];
        let fail_res = prove_recursive_aggregation(&root0, &root1, &bad_root1, &root2, 2, 16);
        assert!(
            fail_res.is_err(),
            "State continuity failure must be rejected"
        );
    }

    #[test]
    fn test_multi_slot_air_proving() {
        let mut rng = rand::rng();
        let mut tree = IncrementalMerkleTree::new();
        let sender = MayoKeyPair::generate(&mut rng).expect("sender");
        let recip = MayoKeyPair::generate(&mut rng).expect("recip");

        let in_note = Note::new(sender.public_key.address(), 100_000, [0x01; 32]);
        let leaf = tree
            .append(in_note.commitment())
            .expect("append input note");
        let root = tree.root();
        let proof = tree.prove(leaf).expect("proof");

        let out_note = Note::new(recip.public_key.address(), 70_000, [0x02; 32]);
        let change_note = Note::new(sender.public_key.address(), 20_000, [0x03; 32]);

        let tx = onuros_protocol::TieredTransaction::create(
            onuros_protocol::TransactionTier::Standard2x2,
            &sender,
            vec![(in_note, [0x77; 32], proof)],
            vec![(out_note, [0u8; 64]), (change_note, [0u8; 64])],
            root,
            10_000,
            &mut rng,
        )
        .expect("create tx");

        let config = create_stark_config(2, 16);
        let air = MultiSlotTransitionAir;
        let trace = generate_multi_slot_trace(&tx, 8).expect("valid tiered transaction values");
        let public_statement = encode_tiered_public_statement(&tx.public_inputs)
            .expect("valid tiered public statement");
        assert_eq!(public_statement.len(), MULTI_SLOT_STATEMENT_LIMBS);

        let proof =
            prove(&config, &air, trace.clone(), &public_statement).expect("multi slot prove");
        assert!(verify(&config, &air, &proof, &public_statement).is_ok());

        for (index, label) in [
            (0usize, "version"),
            (1usize, "domain"),
            (5usize, "tier"),
            (6usize, "anchor"),
            (22usize, "nullifier"),
            (86usize, "output commitment"),
            (214usize, "fee"),
            (218usize, "flags"),
        ] {
            let mut substituted = public_statement.clone();
            substituted[index] += Val::new(1);
            assert!(
                verify(&config, &air, &proof, &substituted).is_err(),
                "proof must be bound to verifier-supplied public {label}"
            );
        }

        // Adversarial witness mutations must fail at the AIR constraint layer.
        // A 1-input/2-output transaction has two active rows followed by padding.
        let rejects_invalid_trace = |bad_trace| {
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                prove(&config, &air, bad_trace, &public_statement)
            })) {
                Err(_) => true, // Plonky3's debug constraint checker panics.
                Ok(result) => result.is_err(),
            }
        };

        let mut bad_fee_bit = trace.clone();
        let fee_low_bit_column = 9 + 58;
        bad_fee_bit.values[fee_low_bit_column] = Val::new(1);
        assert!(
            rejects_invalid_trace(bad_fee_bit),
            "fee bit decomposition tampering must be rejected"
        );

        let mut active_after_padding = trace.clone();
        active_after_padding.values[2 * MULTI_SLOT_AIR_WIDTH + 5] = Val::new(1);
        assert!(
            rejects_invalid_trace(active_after_padding),
            "an active slot after padding must be rejected"
        );

        let mut missing_final_marker = trace.clone();
        missing_final_marker.values[MULTI_SLOT_AIR_WIDTH + 6] = Val::new(0);
        assert!(
            rejects_invalid_trace(missing_final_marker),
            "a trace without a final-slot marker must be rejected"
        );

        // Each note can be in range while the aggregate total exceeds the
        // conservative 29-bit accumulator bound. The trace builder must reject it.
        let mut oversized_aggregate = tx.clone();
        for slot in &mut oversized_aggregate.input_slots {
            slot.note.value = 300_000_000;
            slot.is_dummy = false;
        }
        for slot in &mut oversized_aggregate.output_slots {
            slot.note.value = 300_000_000;
            slot.is_dummy = false;
        }
        oversized_aggregate.public_inputs.fee = 0;
        assert!(
            oversized_aggregate
                .input_slots
                .iter()
                .all(|s| s.note.value <= MAX_SAFE_NOTE_VALUE)
                && oversized_aggregate
                    .output_slots
                    .iter()
                    .all(|s| s.note.value <= MAX_SAFE_NOTE_VALUE),
            "regression setup must keep every individual note in range"
        );
        assert!(
            generate_multi_slot_trace(&oversized_aggregate, 8).is_err(),
            "aggregate totals above the 29-bit bound must be rejected"
        );
    }
    #[test]
    fn transition_trace_rejects_out_of_range_note_value() {
        let mut rng = rand::rng();
        let mut tree = IncrementalMerkleTree::new();
        let sender = MayoKeyPair::generate(&mut rng).expect("sender");
        let recipient = MayoKeyPair::generate(&mut rng).expect("recipient");
        let input = Note::new(sender.public_key.address(), 1_000_000, [0x31; 32]);
        let leaf = tree.append(input.commitment()).expect("append input note");
        let root = tree.root();
        let proof = tree.prove(leaf).expect("membership proof");
        let output = Note::new(recipient.public_key.address(), 900_000, [0x32; 32]);
        let mut tx = WormholeTransaction::create(
            &sender, [0x33; 32], input, proof, root, output, 100_000, &mut rng,
        )
        .expect("valid transaction");
        tx.input_note.value = MAX_SAFE_NOTE_VALUE + 1;
        assert!(generate_transition_trace(&[tx], 8).is_err());
    }

    #[test]
    fn mayo_trace_rejects_limbs_outside_gf16() {
        let terms = [(Val::new(16), Val::new(1), Val::new(2), Val::new(1))];
        assert!(generate_mayo_air_trace(&terms, 8).is_err());
    }
}
