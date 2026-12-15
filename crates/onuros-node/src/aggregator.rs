//! Wormhole Block Aggregation & State Transition Engine

use crate::block::{Block, BlockHeader};
use crate::mempool::Mempool;
use std::collections::HashSet;
use onuros_protocol::{IncrementalMerkleTree, WormholeTransaction};

/// Aggregator responsible for batching Wormhole transactions into canonical blocks.
pub struct BlockAggregator {
    current_height: u64,
    previous_block_hash: [u8; 32],
    state_tree: IncrementalMerkleTree,
    spent_nullifiers: HashSet<[u8; 32]>,
}

impl BlockAggregator {
    pub fn new(initial_tree: IncrementalMerkleTree) -> Self {
        Self {
            current_height: 0,
            previous_block_hash: [0u8; 32],
            state_tree: initial_tree,
            spent_nullifiers: HashSet::new(),
        }
    }

    pub fn state_root(&self) -> [u8; 32] {
        self.state_tree.root()
    }

    pub fn current_height(&self) -> u64 {
        self.current_height
    }

    /// Aggregates a batch of transactions from the mempool into a new block.
    /// Block production remains disabled until a genuine aggregate proof can be generated.
    pub fn aggregate_block(
        &mut self,
        _mempool: &Mempool,
        _max_batch_size: usize,
        _timestamp: u64,
    ) -> Result<Block, &'static str> {
        Err("block production is disabled: no sound aggregate STARK prover is available")
    }

    /// Direct block assembly is disabled; it must not emit placeholder proof bytes.
    pub fn build_block_from_transactions(
        &mut self,
        _transactions: &[WormholeTransaction],
        _timestamp: u64,
    ) -> Result<Block, &'static str> {
        Err("block assembly is disabled: no sound aggregate STARK prover is available")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mayo_core::MayoKeyPair;
    use onuros_protocol::Note;

    #[test]
    fn test_block_aggregation_pipeline() {
        let mut rng = rand::rng();
        let mut tree = IncrementalMerkleTree::new();

        // 1. Setup accounts and initial notes
        let sender = MayoKeyPair::generate(&mut rng).expect("sender");
        let recipient = MayoKeyPair::generate(&mut rng).expect("recipient");

        let initial_note = Note::new(sender.public_key.address(), 500_000, [0x01; 32]);
        let leaf_idx = tree.append(initial_note.commitment());
        let anchor = tree.root();
        let proof = tree.prove(leaf_idx).expect("proof");

        // 2. Build transaction
        let fee = onuros_protocol::MINIMUM_TX_FEE;
        let out_note = Note::new(recipient.public_key.address(), 400_000, [0x02; 32]);
        let tx = WormholeTransaction::create(
            &sender,
            [0x11; 32],
            initial_note,
            proof,
            anchor,
            out_note,
            fee,
            &mut rng,
        )
        .expect("tx");

        // 3. Mempool submission
        let mempool = Mempool::new();
        mempool.submit(tx.clone()).expect("mempool submit");

        // 4. Block aggregation
        let mut aggregator = BlockAggregator::new(tree);
        let block = aggregator.aggregate_block(&mempool, 10, 1700000000).expect("aggregate");

        assert_eq!(block.header.height, 1);
        assert_eq!(block.header.transactions_count, 1);
        assert_eq!(block.public_inputs.len(), 1);

        // Block size should be ~150 KB proof + 112B tx + 116B header
        let size = block.size_bytes();
        assert!(size < 160_000, "Block size should be compact: got {size}");
    }
}

