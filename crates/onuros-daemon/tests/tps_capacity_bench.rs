//! No TPS benchmark is reported until the node can produce and validate
//! real blocks. This regression prevents the old synthetic benchmark from
//! being mistaken for measured network throughput.

use onuros_node::block::{Block, BlockHeader};
use onuros_node::mining::INITIAL_TARGET_BITS;
use onuros_storage::WormholeStore;

#[test]
fn raw_synthetic_block_commit_is_rejected() {
    let store = WormholeStore::open_ephemeral().expect("ephemeral store");
    let block = Block {
        header: BlockHeader {
            previous_hash: [0; 32],
            height: 1,
            timestamp: 1_700_000_000,
            state_root: [0; 32],
            transactions_count: 0,
            aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0; 32],
            target_bits: INITIAL_TARGET_BITS,
            nonce: 0,
        },
        public_inputs: Vec::new(),
        aggregate_proof: vec![0xAB; 150_000],
    };

    assert!(store.commit_block(&block).is_err());
    assert_eq!(store.get_chain_tip().expect("chain tip"), None);
}
