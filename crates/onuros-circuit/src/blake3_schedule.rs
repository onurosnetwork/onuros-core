//! Canonical two-compression BLAKE3 schedules for current ONRS protocol hashes.
//!
//! This module prepares exact BLAKE3 compression inputs. It is NOT an AIR and
//! does not prove that these inputs, intermediate chaining values, or outputs
//! are correct. The purpose is to make the byte layout and BLAKE3 flags
//! explicit before composing the upstream compression AIR.

use onuros_protocol::Note;

pub const BLAKE3_BLOCK_BYTES: usize = 64;
pub const BLAKE3_CHUNK_BYTES: usize = 1024;
pub const BLAKE3_CHUNK_START: u32 = 1;
pub const BLAKE3_CHUNK_END: u32 = 2;
pub const BLAKE3_ROOT: u32 = 8;
pub const BLAKE3_FINAL_ROOT_FLAGS: u32 = BLAKE3_CHUNK_END | BLAKE3_ROOT;

pub const NOTE_COMMITMENT_PREIMAGE_BYTES: usize = 103;
pub const NULLIFIER_PREIMAGE_BYTES: usize = 86;
pub const MERKLE_NODE_PREIMAGE_BYTES: usize = 83;

/// A two-block, single-chunk BLAKE3 message schedule.
///
/// BLAKE3 hashes these current ONRS protocol preimages as one chunk with two
/// compression calls: block 0 produces the chaining value; block 1 produces
/// the root output. Both calls use chunk counter zero. The final block is
/// zero-padded in the message words, while block_len retains its true length.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blake3TwoBlockSchedule {
    pub block_words: [[u32; 16]; 2],
    pub block_len: [u32; 2],
    pub flags: [u32; 2],
    pub chunk_counter: u64,
    pub message_len: u16,
}

impl Blake3TwoBlockSchedule {
    pub fn from_preimage<const N: usize>(preimage: &[u8; N]) -> Result<Self, &'static str> {
        if N <= BLAKE3_BLOCK_BYTES || N > 2 * BLAKE3_BLOCK_BYTES {
            return Err("two-block schedule requires a message of 65..=128 bytes");
        }
        if N > BLAKE3_CHUNK_BYTES {
            return Err("message exceeds one BLAKE3 chunk");
        }

        let mut blocks = [[0u8; BLAKE3_BLOCK_BYTES]; 2];
        blocks[0].copy_from_slice(&preimage[..BLAKE3_BLOCK_BYTES]);
        blocks[1][..N - BLAKE3_BLOCK_BYTES].copy_from_slice(&preimage[BLAKE3_BLOCK_BYTES..]);

        let block_words = core::array::from_fn(|block| {
            core::array::from_fn(|word| {
                let offset = word * 4;
                u32::from_le_bytes([
                    blocks[block][offset],
                    blocks[block][offset + 1],
                    blocks[block][offset + 2],
                    blocks[block][offset + 3],
                ])
            })
        });

        Ok(Self {
            block_words,
            block_len: [BLAKE3_BLOCK_BYTES as u32, (N - BLAKE3_BLOCK_BYTES) as u32],
            flags: [BLAKE3_CHUNK_START, BLAKE3_FINAL_ROOT_FLAGS],
            chunk_counter: 0,
            message_len: N as u16,
        })
    }

    /// Reconstructs the original message bytes from the canonical block words.
    pub fn preimage_bytes(&self) -> Result<[u8; 128], &'static str> {
        if self.message_len as usize <= BLAKE3_BLOCK_BYTES
            || self.message_len as usize > 2 * BLAKE3_BLOCK_BYTES
            || self.block_len
                != [
                    BLAKE3_BLOCK_BYTES as u32,
                    self.message_len as u32 - BLAKE3_BLOCK_BYTES as u32,
                ]
            || self.flags != [BLAKE3_CHUNK_START, BLAKE3_FINAL_ROOT_FLAGS]
            || self.chunk_counter != 0
        {
            return Err("non-canonical two-block BLAKE3 schedule");
        }

        let mut bytes = [0u8; 128];
        for (block, block_words) in self.block_words.iter().enumerate() {
            for (word, block_word) in block_words.iter().enumerate() {
                let offset = block * BLAKE3_BLOCK_BYTES + word * 4;
                bytes[offset..offset + 4].copy_from_slice(&block_word.to_le_bytes());
            }
        }
        let used = self.message_len as usize;
        if bytes[used..].iter().any(|byte| *byte != 0) {
            return Err("non-zero padding in final BLAKE3 block");
        }
        Ok(bytes)
    }
}

/// Exact preimage for BLAKE3("ONRS_NOTE_COMMITMENT_V1" || note fields).
pub fn note_commitment_preimage(note: &Note) -> [u8; NOTE_COMMITMENT_PREIMAGE_BYTES] {
    let mut bytes = [0u8; NOTE_COMMITMENT_PREIMAGE_BYTES];
    let mut offset = 0;
    bytes[offset..offset + 23].copy_from_slice(b"ONRS_NOTE_COMMITMENT_V1");
    offset += 23;
    bytes[offset..offset + 32].copy_from_slice(note.owner.as_bytes());
    offset += 32;
    bytes[offset..offset + 8].copy_from_slice(&note.value.to_le_bytes());
    offset += 8;
    bytes[offset..offset + 32].copy_from_slice(&note.blinding);
    offset += 32;
    bytes[offset..offset + 8].copy_from_slice(&note.unlock_timestamp.to_le_bytes());
    bytes
}

/// Exact preimage for BLAKE3("ONRS_NOTE_NULLIFIER_V1" || secret || commitment).
pub fn nullifier_preimage(
    note: &Note,
    spending_secret: &[u8; 32],
) -> [u8; NULLIFIER_PREIMAGE_BYTES] {
    let mut bytes = [0u8; NULLIFIER_PREIMAGE_BYTES];
    bytes[..22].copy_from_slice(b"ONRS_NOTE_NULLIFIER_V1");
    bytes[22..54].copy_from_slice(spending_secret);
    bytes[54..].copy_from_slice(&note.commitment());
    bytes
}

/// Exact preimage for BLAKE3("ONRS_MERKLE_NODE_V1" || left || right).
pub fn merkle_node_preimage(left: &[u8; 32], right: &[u8; 32]) -> [u8; MERKLE_NODE_PREIMAGE_BYTES] {
    let mut bytes = [0u8; MERKLE_NODE_PREIMAGE_BYTES];
    bytes[..19].copy_from_slice(b"ONRS_MERKLE_NODE_V1");
    bytes[19..51].copy_from_slice(left);
    bytes[51..].copy_from_slice(right);
    bytes
}

pub fn note_commitment_schedule(note: &Note) -> Blake3TwoBlockSchedule {
    Blake3TwoBlockSchedule::from_preimage(&note_commitment_preimage(note))
        .expect("the protocol note preimage is a canonical two-block message")
}

pub fn nullifier_schedule(note: &Note, spending_secret: &[u8; 32]) -> Blake3TwoBlockSchedule {
    Blake3TwoBlockSchedule::from_preimage(&nullifier_preimage(note, spending_secret))
        .expect("the protocol nullifier preimage is a canonical two-block message")
}

pub fn merkle_node_schedule(left: &[u8; 32], right: &[u8; 32]) -> Blake3TwoBlockSchedule {
    Blake3TwoBlockSchedule::from_preimage(&merkle_node_preimage(left, right))
        .expect("the protocol Merkle-node preimage is a canonical two-block message")
}

#[cfg(test)]
mod tests {
    use super::*;
    use mayo_core::MayoAddress;
    use onuros_protocol::hash_nodes;

    fn assert_schedule_matches_native<const N: usize>(
        preimage: &[u8; N],
        schedule: &Blake3TwoBlockSchedule,
    ) {
        let reconstructed = schedule.preimage_bytes().expect("canonical schedule");
        assert_eq!(&reconstructed[..N], preimage);
        assert!(reconstructed[N..].iter().all(|byte| *byte == 0));
        assert_eq!(schedule.message_len as usize, N);
        assert_eq!(schedule.block_len[0], 64);
        assert_eq!(schedule.block_len[1] as usize, N - 64);
        assert_eq!(
            schedule.flags,
            [BLAKE3_CHUNK_START, BLAKE3_FINAL_ROOT_FLAGS]
        );
        assert_eq!(schedule.chunk_counter, 0);
        assert_eq!(
            blake3::hash(preimage).as_bytes(),
            blake3::hash(&reconstructed[..N]).as_bytes()
        );
    }

    #[test]
    fn note_commitment_schedule_matches_protocol_hash() {
        let note = Note::with_timelock(MayoAddress([0x42; 32]), 123_456, [0x19; 32], 987_654);
        let preimage = note_commitment_preimage(&note);
        let schedule = note_commitment_schedule(&note);
        assert_schedule_matches_native(&preimage, &schedule);
        assert_eq!(blake3::hash(&preimage).as_bytes(), &note.commitment());
    }

    #[test]
    fn nullifier_schedule_matches_protocol_hash() {
        let note = Note::new(MayoAddress([0x23; 32]), 77, [0x44; 32]);
        let secret = [0xA7; 32];
        let preimage = nullifier_preimage(&note, &secret);
        let schedule = nullifier_schedule(&note, &secret);
        assert_schedule_matches_native(&preimage, &schedule);
        assert_eq!(
            blake3::hash(&preimage).as_bytes(),
            &note.derive_nullifier(&secret)
        );
    }

    #[test]
    fn merkle_node_schedule_matches_protocol_hash() {
        let left = [0x11; 32];
        let right = [0x22; 32];
        let preimage = merkle_node_preimage(&left, &right);
        let schedule = merkle_node_schedule(&left, &right);
        assert_schedule_matches_native(&preimage, &schedule);
        assert_eq!(
            blake3::hash(&preimage).as_bytes(),
            &hash_nodes(&left, &right)
        );
    }

    #[test]
    fn schedule_rejects_noncanonical_padding_and_flags() {
        let note = Note::default();
        let mut schedule = note_commitment_schedule(&note);
        schedule.flags[1] = BLAKE3_CHUNK_END;
        assert!(schedule.preimage_bytes().is_err());

        let mut schedule = note_commitment_schedule(&note);
        schedule.block_words[1][15] = 1;
        assert!(schedule.preimage_bytes().is_err());
    }

    #[test]
    fn two_block_schedule_rejects_unsupported_lengths() {
        assert!(Blake3TwoBlockSchedule::from_preimage(&[0u8; 64]).is_err());
        assert!(Blake3TwoBlockSchedule::from_preimage(&[0u8; 129]).is_err());
    }
}
