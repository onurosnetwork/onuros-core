//! 32-Level Merkle Tree for Shielded Note Commitments

pub const MERKLE_DEPTH: usize = 32;
pub const MERKLE_CAPACITY: u64 = 1u64 << MERKLE_DEPTH;

/// A 32-level Merkle membership proof proving a note commitment exists in state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleProof {
    pub leaf_index: u64,
    pub siblings: [[u8; 32]; MERKLE_DEPTH],
}

impl MerkleProof {
    /// Verifies that `leaf` belongs to the tree with the given `expected_root`.
    pub fn verify(&self, leaf: &[u8; 32], expected_root: &[u8; 32]) -> bool {
        if self.leaf_index >= MERKLE_CAPACITY {
            return false;
        }
        let mut current = *leaf;
        for (i, sibling) in self.siblings.iter().enumerate() {
            let is_right = ((self.leaf_index >> i) & 1) == 1;
            current = if is_right {
                hash_nodes(sibling, &current)
            } else {
                hash_nodes(&current, sibling)
            };
        }
        &current == expected_root
    }
}

/// Computes parent hash of two children: BLAKE3("ONRS_MERKLE_NODE_V1" || left || right)
#[inline]
pub fn hash_nodes(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ONRS_MERKLE_NODE_V1");
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

/// An incremental Merkle tree maintaining note commitments.
#[derive(Clone, Debug)]
pub struct IncrementalMerkleTree {
    leaves: Vec<[u8; 32]>,
    zero_hashes: [[u8; 32]; MERKLE_DEPTH + 1],
}

impl Default for IncrementalMerkleTree {
    fn default() -> Self {
        Self::new()
    }
}

impl IncrementalMerkleTree {
    pub fn new() -> Self {
        let mut zero_hashes = [[0u8; 32]; MERKLE_DEPTH + 1];
        let mut current_zero = [0u8; 32];
        zero_hashes[0] = current_zero;
        for i in 0..MERKLE_DEPTH {
            current_zero = hash_nodes(&current_zero, &current_zero);
            zero_hashes[i + 1] = current_zero;
        }

        Self {
            leaves: Vec::new(),
            zero_hashes,
        }
    }

    /// Appends a new note commitment and returns its leaf index.
    pub fn append(&mut self, commitment: [u8; 32]) -> u64 {
        assert!((self.leaves.len() as u64) < MERKLE_CAPACITY, "Merkle tree capacity exceeded");
        let idx = self.leaves.len() as u64;
        self.leaves.push(commitment);
        idx
    }

    /// Computes the current 32-byte Merkle root.
    pub fn root(&self) -> [u8; 32] {
        if self.leaves.is_empty() {
            return self.zero_hashes[MERKLE_DEPTH];
        }

        let mut current_level = self.leaves.clone();
        for level in 0..MERKLE_DEPTH {
            let mut next_level = Vec::with_capacity((current_level.len() + 1) / 2);
            for chunk in current_level.chunks(2) {
                let left = chunk[0];
                let right = if chunk.len() > 1 {
                    chunk[1]
                } else {
                    self.zero_hashes[level]
                };
                next_level.push(hash_nodes(&left, &right));
            }
            current_level = next_level;
        }
        current_level[0]
    }

    /// Generates a membership proof for a given leaf index.
    pub fn prove(&self, index: u64) -> Result<MerkleProof, &'static str> {
        if index >= MERKLE_CAPACITY {
            return Err("Leaf index exceeds Merkle tree capacity");
        }
        let index = usize::try_from(index).map_err(|_| "Leaf index does not fit platform")?;
        if index >= self.leaves.len() {
            return Err("Leaf index out of bounds");
        }

        let mut siblings = [[0u8; 32]; MERKLE_DEPTH];
        let mut current_level = self.leaves.clone();

        for level in 0..MERKLE_DEPTH {
            let sibling_index: usize = (index >> level) ^ 1;
            if sibling_index < current_level.len() {
                siblings[level] = current_level[sibling_index];
            } else {
                siblings[level] = self.zero_hashes[level];
            }

            let mut next_level = Vec::with_capacity((current_level.len() + 1) / 2);
            for chunk in current_level.chunks(2) {
                let left = chunk[0];
                let right = if chunk.len() > 1 {
                    chunk[1]
                } else {
                    self.zero_hashes[level]
                };
                next_level.push(hash_nodes(&left, &right));
            }
            current_level = next_level;
        }

        Ok(MerkleProof {
            leaf_index: u64::try_from(index).expect("index was previously bounded by Merkle capacity"),
            siblings,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_indices_outside_32_level_capacity() {
        let mut tree = IncrementalMerkleTree::new();
        let leaf = [0x42; 32];
        let index = tree.append(leaf);
        let proof = tree.prove(index).unwrap();
        let root = tree.root();
        assert!(proof.verify(&leaf, &root));
        let mut aliased = proof.clone();
        aliased.leaf_index = index + MERKLE_CAPACITY;
        assert!(!aliased.verify(&leaf, &root));
        assert!(tree.prove(MERKLE_CAPACITY).is_err());
        assert!(tree.prove(u64::MAX).is_err());
    }

    #[test]
    fn test_empty_tree_root() {
        let tree = IncrementalMerkleTree::new();
        let root = tree.root();
        assert_ne!(root, [0u8; 32]);
    }

    #[test]
    fn test_tree_append_and_proof_verification() {
        let mut tree = IncrementalMerkleTree::new();

        let leaf0 = [0xAA; 32];
        let leaf1 = [0xBB; 32];
        let leaf2 = [0xCC; 32];

        let idx0 = tree.append(leaf0);
        let idx1 = tree.append(leaf1);
        let idx2 = tree.append(leaf2);

        let root = tree.root();

        let proof0 = tree.prove(idx0).expect("proof 0");
        let proof1 = tree.prove(idx1).expect("proof 1");
        let proof2 = tree.prove(idx2).expect("proof 2");

        assert!(proof0.verify(&leaf0, &root));
        assert!(proof1.verify(&leaf1, &root));
        assert!(proof2.verify(&leaf2, &root));

        // Tampered leaf must fail verification
        let fake_leaf = [0xFF; 32];
        assert!(!proof0.verify(&fake_leaf, &root));
    }
}
