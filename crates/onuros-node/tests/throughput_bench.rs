//! The former benchmark built synthetic blocks through a placeholder aggregator.
//! It did not measure valid transaction throughput. Keep a regression test that
//! confirms block aggregation remains disabled until a genuine proof pipeline exists.

use mayo_core::MayoKeyPair;
use onuros_node::BlockAggregator;
use onuros_protocol::{IncrementalMerkleTree, Note, WormholeTransaction};

#[test]
fn block_aggregation_fails_closed_without_a_production_prover() {
    let mut rng = rand::rng();
    let sender = MayoKeyPair::generate(&mut rng).expect("sender keygen");
    let recipient = MayoKeyPair::generate(&mut rng).expect("recipient keygen");

    let input_note = Note::new(sender.public_key.address(), 1_000, [0x11; 32]);
    let mut tree = IncrementalMerkleTree::new();
    let leaf = tree.append(input_note.commitment());
    let root = tree.root();
    let membership = tree.prove(leaf).expect("membership proof");
    let output_note = Note::new(recipient.public_key.address(), 900, [0x22; 32]);

    let tx = WormholeTransaction::create(
        &sender,
        [0x33; 32],
        input_note,
        membership,
        root,
        output_note,
        100,
        &mut rng,
    )
    .expect("construct valid host-side transaction");

    let aggregator = BlockAggregator::new(tree);
    assert!(
        aggregator
            .build_block_from_transactions(&[tx], 1_700_000_000)
            .is_err(),
        "block aggregation must remain disabled until a genuine production proof generator exists"
    );
}
