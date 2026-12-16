//! The old synthetic TPS benchmark relied on a disabled placeholder block
//! aggregator and therefore did not measure valid transaction throughput.

use onuros_node::BlockAggregator;
use onuros_protocol::IncrementalMerkleTree;

#[test]
fn block_aggregation_fails_closed_without_a_production_prover() {
    let mut aggregator = BlockAggregator::new(IncrementalMerkleTree::new());
    assert!(
        aggregator
            .build_block_from_transactions(&[], 1_700_000_000)
            .is_err(),
        "block aggregation must remain disabled until a sound aggregate proof pipeline exists"
    );
}
