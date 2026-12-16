//! Fail-closed canonical block validation boundary.
//!
//! This module validates the header and public-input envelope. A caller must
//! also supply a real cryptographic proof verifier. The repository's current
//! aggregate-proof implementation is a placeholder and must NOT implement
//! BlockProofVerifier in production.

use crate::block::{Block, BlockHeader};
use crate::daa::{
    calculate_median_time_past, calculate_next_target_bits, DAA_WINDOW, MAX_FUTURE_TIME_DRIFT_SECS,
};
use crate::mining::check_pow;
use onuros_protocol::FLAG_FAUCET_MINT;
use std::collections::HashSet;

mod proof_verifier_sealed {
    pub trait Sealed {}
}

pub trait BlockProofVerifier: proof_verifier_sealed::Sealed {
    fn verify_block_proof(&self, block: &Block) -> Result<(), &'static str>;
}

#[derive(Clone, Debug)]
pub struct ValidatedBlock {
    block: Block,
}

impl ValidatedBlock {
    /// recent_headers must be oldest-to-newest and end with parent.
    pub fn validate<V: BlockProofVerifier>(
        block: Block,
        parent: &BlockHeader,
        recent_headers: &[BlockHeader],
        current_time: u64,
        proof_verifier: &V,
    ) -> Result<Self, &'static str> {
        let h = &block.header;
        let expected_height = parent
            .height
            .checked_add(1)
            .ok_or("Parent height overflow")?;
        if h.height != expected_height {
            return Err("Block height is not the parent's next height");
        }
        if h.previous_hash != parent.hash() {
            return Err("Block previous hash does not match canonical parent");
        }
        if recent_headers.last().map(|x| x.hash()) != Some(parent.hash()) {
            return Err("Recent header context does not end at the supplied parent");
        }
        if recent_headers.len() >= DAA_WINDOW {
            let window = &recent_headers[recent_headers.len() - DAA_WINDOW..];
            if h.target_bits != calculate_next_target_bits(window) {
                return Err("Block target does not match canonical difficulty adjustment");
            }
        } else if h.target_bits != parent.target_bits {
            return Err("Difficulty target changed before the adjustment window was available");
        }

        let mtp = calculate_median_time_past(recent_headers);
        if !recent_headers.is_empty() && h.timestamp <= mtp {
            return Err("Block timestamp must be greater than median-time-past");
        }
        if h.timestamp > current_time.saturating_add(MAX_FUTURE_TIME_DRIFT_SECS) {
            return Err("Block timestamp exceeds maximum future drift");
        }
        if !check_pow(h) {
            return Err("Block proof-of-work does not meet its encoded target");
        }

        let count = u32::try_from(block.public_inputs.len())
            .map_err(|_| "Block has more public inputs than header count can encode")?;
        if h.transactions_count != count {
            return Err("Header transaction count does not match public-input count");
        }
        if h.coinbase_commitment == [0u8; 32] {
            return Err("Non-genesis block is missing its coinbase commitment");
        }

        let mut nullifiers = HashSet::with_capacity(block.public_inputs.len());
        for pi in &block.public_inputs {
            if pi.nullifier == [0u8; 32] || pi.output_commitment == [0u8; 32] {
                return Err("Block contains a zero nullifier or output commitment");
            }
            if (pi.flags & FLAG_FAUCET_MINT) != 0 {
                return Err("Faucet mint inputs are disabled");
            }
            if !nullifiers.insert(pi.nullifier) {
                return Err("Block contains a duplicate nullifier");
            }
        }

        let proof_hash = blake3::hash(&block.aggregate_proof);
        if h.aggregate_proof_hash != *proof_hash.as_bytes() {
            return Err("Aggregate proof bytes do not match header proof hash");
        }

        // No validated value is issued unless a real proof verifier succeeds.
        proof_verifier.verify_block_proof(&block)?;
        Ok(Self { block })
    }

    pub fn block(&self) -> &Block {
        &self.block
    }

    pub fn into_block(self) -> Block {
        self.block
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct RejectAllProofs;
    impl proof_verifier_sealed::Sealed for RejectAllProofs {}
    impl BlockProofVerifier for RejectAllProofs {
        fn verify_block_proof(&self, _block: &Block) -> Result<(), &'static str> {
            Err("No production cryptographic proof verifier is configured")
        }
    }

    #[test]
    fn cannot_create_validated_block_without_successful_proof_verification() {
        let parent = BlockHeader {
            height: 1,
            timestamp: 1_700_000_000,
            target_bits: crate::mining::INITIAL_TARGET_BITS,
            ..Default::default()
        };
        let mut block = Block {
            header: BlockHeader {
                previous_hash: parent.hash(),
                height: 2,
                timestamp: parent.timestamp + 5,
                target_bits: parent.target_bits,
                coinbase_commitment: [7u8; 32],
                ..Default::default()
            },
            public_inputs: Vec::new(),
            aggregate_proof: vec![1, 2, 3],
        };
        block.header.aggregate_proof_hash = *blake3::hash(&block.aggregate_proof).as_bytes();

        let target = crate::mining::bits_to_target(block.header.target_bits);
        let mut found = false;
        for nonce in 0..2_000_000u64 {
            block.header.nonce = nonce;
            if block.header.hash() <= target {
                found = true;
                break;
            }
        }
        assert!(found, "test header should be mineable at devnet target");

        let result = ValidatedBlock::validate(
            block,
            &parent,
            &[parent.clone()],
            parent.timestamp + 5,
            &RejectAllProofs,
        );
        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err(),
            "No production cryptographic proof verifier is configured"
        );
    }
}
