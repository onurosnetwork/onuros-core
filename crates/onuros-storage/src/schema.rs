//! Database Table Definitions and Schema for Wormhole Storage

use redb::TableDefinition;

/// Table storing serialized blocks keyed by height: `u64 -> &[u8]`
pub const BLOCKS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("blocks_by_height");

/// Table indexing block height by block hash: `&[u8; 32] -> u64`
pub const BLOCK_HASH_INDEX: TableDefinition<&[u8; 32], u64> = TableDefinition::new("height_by_hash");

/// Table recording spent nullifiers to prevent double-spending: `&[u8; 32] -> u64` (nullifier -> height)
pub const NULLIFIERS_TABLE: TableDefinition<&[u8; 32], u64> = TableDefinition::new("spent_nullifiers");

/// Table storing note commitments: `u64 -> &[u8; 32]` (leaf_index -> commitment)
pub const NOTE_LEAVES_TABLE: TableDefinition<u64, &[u8; 32]> = TableDefinition::new("note_commitments");

/// Table indexing coinbase commitments to their mined block height: `&[u8; 32] -> u64`
pub const COINBASE_TABLE: TableDefinition<&[u8; 32], u64> = TableDefinition::new("coinbase_commitments");

/// Table storing Merkle tree parent nodes: `u64 -> &[u8; 32]`
/// Key is encoded as: `((level as u64) << 56) | index`
pub const MERKLE_NODES_TABLE: TableDefinition<u64, &[u8; 32]> = TableDefinition::new("merkle_tree_nodes");

/// Table storing per-block atomic rollback undo records: `u64 -> &[u8]` (height -> serialized BlockUndo)
pub const UNDO_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("undo_journal");

/// Table storing 116-byte compact note outputs for permanent Tier 2 wallet recovery:
/// Key: packed u64 `(height << 16) | output_index` -> Value: `&[u8; 116]`
/// Format: 32B Note Commitment + 32B Ephemeral Public Key + 52B Encrypted Ciphertext
pub const COMPACT_OUTPUTS_TABLE: TableDefinition<u64, &[u8; 116]> = TableDefinition::new("compact_note_outputs");

/// Packs block height and output index into a composite 64-bit key for compact outputs.
#[inline(always)]
pub fn encode_compact_output_key(height: u64, index: u16) -> u64 {
    (height << 16) | (index as u64)
}

/// Unpacks block height and output index from a composite 64-bit key.
#[inline(always)]
pub fn decode_compact_output_key(key: u64) -> (u64, u16) {
    let height = key >> 16;
    let index = (key & 0xFFFF) as u16;
    (height, index)
}

/// Table storing 32-byte compact block filters for oblivious Zero-Scan wallet sync: `u64 -> &[u8; 32]`
pub const COMPACT_FILTERS_TABLE: TableDefinition<u64, &[u8; 32]> = TableDefinition::new("compact_block_filters");

/// Table storing chain metadata: `&str -> &[u8]`
pub const METADATA_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("chain_metadata");

/// Metadata key for best block height
pub const META_TIP_HEIGHT: &str = "tip_height";

/// Metadata key for best block hash
pub const META_TIP_HASH: &str = "tip_hash";

/// Metadata key for current state root
pub const META_STATE_ROOT: &str = "state_root";

/// Metadata key for total note count
pub const META_NOTE_COUNT: &str = "note_count";

/// Metadata key for latest pruned block height
pub const META_PRUNED_HEIGHT: &str = "pruned_height";

/// Encodes level and node index into a packed 64-bit key for the Merkle tree table.
#[inline(always)]
pub fn encode_node_key(level: u8, index: u64) -> u64 {
    ((level as u64) << 56) | (index & 0x00FF_FFFF_FFFF_FFFF)
}

/// Decodes level and node index from a packed 64-bit key.
#[inline(always)]
pub fn decode_node_key(key: u64) -> (u8, u64) {
    let level = (key >> 56) as u8;
    let index = key & 0x00FF_FFFF_FFFF_FFFF;
    (level, index)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_node_key_packing() {
        let level = 17u8;
        let index = 123456789u64;

        let packed = encode_node_key(level, index);
        let (unpacked_level, unpacked_index) = decode_node_key(packed);

        assert_eq!(level, unpacked_level);
        assert_eq!(index, unpacked_index);
    }
    #[test]
    fn test_compact_output_key_packing() {
        let height = 55160u64;
        let index = 42u16;

        let packed = encode_compact_output_key(height, index);
        let (unpacked_height, unpacked_index) = decode_compact_output_key(packed);

        assert_eq!(height, unpacked_height);
        assert_eq!(index, unpacked_index);
    }

}
