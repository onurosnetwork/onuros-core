//! Structural validation for blocks received from untrusted peers.
//!
//! This checks the header/chain envelope only. It does NOT validate transaction
//! ownership, note membership, value conservation, or a cryptographic STARK proof.
//! Those relations must be verified by a genuine proof verifier before production use.

use std::collections::HashSet;

use onuros_node::{
    calculate_next_target_bits, check_pow, verify_timestamp_guards, Block, DAA_WINDOW,
    MTP_WINDOW, INITIAL_TARGET_BITS,
};
use onuros_storage::WormholeStore;

pub fn validate_block_envelope(
    block: &Block,
    store: &WormholeStore,
    current_time: u64,
) -> Result<(), &'static str> {
    let tip = store
        .get_chain_tip()
        .map_err(|_| "Failed to read local chain tip")?;
    let (expected_height, expected_parent) = match tip {
        Some((height, hash)) => (
            height.checked_add(1).ok_or("Local chain height exhausted")?,
            hash,
        ),
        None => (1, [0; 32]),
    };

    if block.header.height != expected_height {
        return Err("Block height does not extend the local tip by exactly one");
    }
    if block.header.previous_hash != expected_parent {
        return Err("Block previous hash does not match the local tip");
    }

    let expected_state_root = store
        .get_state_root()
        .map_err(|_| "Failed to read current state root")?;
    if block.header.state_root != expected_state_root {
        return Err("Block state anchor does not match the local pre-block state root");
    }

    if block.header.transactions_count as usize != block.public_inputs.len() {
        return Err("Block transaction count does not match its public-input list");
    }

    if *blake3::hash(&block.aggregate_proof).as_bytes() != block.header.aggregate_proof_hash {
        return Err("Aggregate proof payload hash does not match the block header");
    }

    let mut seen_nullifiers = HashSet::with_capacity(block.public_inputs.len());
    for public_input in &block.public_inputs {
        if !seen_nullifiers.insert(public_input.nullifier) {
            return Err("Block contains duplicate nullifiers");
        }
    }

    let recent_headers = store
        .get_recent_headers(DAA_WINDOW.max(MTP_WINDOW) + 1)
        .map_err(|_| "Failed to read recent headers for consensus checks")?;
    let expected_target = calculate_next_target_bits(&recent_headers);
    if block.header.target_bits != expected_target {
        return Err("Block compact target does not match the locally expected DAA target");
    }

    verify_timestamp_guards(&block.header, &recent_headers, current_time)
        .map_err(|_| "Block timestamp violates Median-Time-Past or future-drift rules")?;

    if !check_pow(&block.header) {
        return Err("Block does not satisfy proof-of-work target");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use onuros_node::{BlockHeader, Block, check_pow};
    use onuros_storage::WormholeStore;

    fn valid_candidate(store: &WormholeStore, timestamp: u64) -> Block {
        let (height, previous_hash) = store
            .get_chain_tip()
            .expect("tip read")
            .map(|(height, hash)| (height + 1, hash))
            .unwrap_or((1, [0; 32]));
        let state_root = store.get_state_root().expect("state root");
        let proof = vec![0xAB; 150_000];
        let proof_hash = *blake3::hash(&proof).as_bytes();
        let recent_headers = store
            .get_recent_headers(DAA_WINDOW + 1)
            .expect("recent headers");
        let target_bits = calculate_next_target_bits(&recent_headers);
        let mut header = BlockHeader {
            previous_hash,
            height,
            timestamp,
            state_root,
            transactions_count: 0,
            aggregate_proof_hash: proof_hash,
            coinbase_commitment: [0x11; 32],
            target_bits: if target_bits == 0 { INITIAL_TARGET_BITS } else { target_bits },
            nonce: 0,
        };
        for nonce in 0..100_000 {
            header.nonce = nonce;
            if check_pow(&header) {
                return Block {
                    header,
                    public_inputs: Vec::new(),
                    aggregate_proof: proof,
                };
            }
        }
        panic!("test block nonce search exhausted");
    }

    #[test]
    fn accepts_only_a_sequential_pow_valid_block_envelope() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let block = valid_candidate(&store, 1_700_000_000);
        assert!(validate_block_envelope(&block, &store, 1_700_000_000).is_ok());

        let mut height_jump = block.clone();
        height_jump.header.height += 1;
        assert!(validate_block_envelope(&height_jump, &store, 1_700_000_000).is_err());

        let mut wrong_parent = block.clone();
        wrong_parent.header.previous_hash = [0xFF; 32];
        assert!(validate_block_envelope(&wrong_parent, &store, 1_700_000_000).is_err());

        let mut wrong_state = block.clone();
        wrong_state.header.state_root = [0xFF; 32];
        assert!(validate_block_envelope(&wrong_state, &store, 1_700_000_000).is_err());

        let mut wrong_proof_hash = block.clone();
        wrong_proof_hash.aggregate_proof[0] ^= 1;
        assert!(validate_block_envelope(&wrong_proof_hash, &store, 1_700_000_000).is_err());

        let mut wrong_count = block.clone();
        wrong_count.header.transactions_count = 1;
        assert!(validate_block_envelope(&wrong_count, &store, 1_700_000_000).is_err());

        let mut wrong_target = block;
        wrong_target.header.target_bits = 0x2100FFFF;
        assert!(validate_block_envelope(&wrong_target, &store, 1_700_000_000).is_err());
    }

    #[test]
    fn requires_timestamp_to_advance_past_the_local_median() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let first = valid_candidate(&store, 1_700_000_000);
        assert!(validate_block_envelope(&first, &store, 1_700_000_000).is_ok());
        store.commit_block(&first).expect("commit first test block");

        let second = valid_candidate(&store, 1_700_000_000);
        assert!(validate_block_envelope(&second, &store, 1_700_000_000).is_err());
        let second = valid_candidate(&store, 1_700_000_001);
        assert!(validate_block_envelope(&second, &store, 1_700_000_001).is_ok());
    }
}
