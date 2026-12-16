//! Canonical public-statement encoding for the Wormhole STARK verifier.
//!
//! Each byte string is split into little-endian u16 limbs. Every limb is < 2^16,
//! so the encoding is injective in the KoalaBear field (whose modulus is > 2^31).
//! This module defines the ABI only; it does not itself constrain a witness or
//! make the current partial AIR a complete transaction-validity proof.

use onuros_protocol::WormholePublicInputs;
use p3_field::PrimeField32;
use p3_koala_bear::KoalaBear;

pub const STATEMENT_VERSION: u32 = 1;
pub const STATEMENT_DOMAIN_WORDS: [u16; 4] = [0x4E4F, 0x5352, 0x5250, 0x464F]; // little-endian bytes: "ONRSPROF"
pub const HASH_LIMBS: usize = 16;
pub const U64_LIMBS: usize = 4;
pub const PUBLIC_STATEMENT_LIMBS: usize =
    1 + STATEMENT_DOMAIN_WORDS.len() + 3 * HASH_LIMBS + 2 * U64_LIMBS;

/// Fixed-capacity public ABI for tiered M-in/N-out transactions.
/// Layout: version, four domain words, tier, anchor, 4 nullifiers,
/// 8 output commitments, fee, and flags. Hashes and u64 values use u16 limbs.
pub const TIERED_MAX_INPUTS: usize = 4;
pub const TIERED_MAX_OUTPUTS: usize = 8;
pub const TIERED_PUBLIC_STATEMENT_LIMBS: usize = 1
    + STATEMENT_DOMAIN_WORDS.len()
    + 1
    + HASH_LIMBS * (1 + TIERED_MAX_INPUTS + TIERED_MAX_OUTPUTS)
    + 2 * U64_LIMBS;

/// Encodes the exact fixed-shape tiered statement. Rejects a tier whose
/// nullifier/commitment counts do not match its canonical slot counts.
pub fn encode_tiered_public_statement(
    inputs: &onuros_protocol::TieredPublicInputs,
) -> Result<Vec<KoalaBear>, &'static str> {
    let (expected_inputs, expected_outputs) = match inputs.tier {
        onuros_protocol::TransactionTier::Standard2x2 => (2, 2),
        onuros_protocol::TransactionTier::Batch4x8 => (4, 8),
    };
    if inputs.nullifiers.len() != expected_inputs
        || inputs.output_commitments.len() != expected_outputs
    {
        return Err("tiered public statement slot counts do not match tier");
    }

    let mut out = Vec::with_capacity(TIERED_PUBLIC_STATEMENT_LIMBS);
    out.push(KoalaBear::new(STATEMENT_VERSION));
    out.extend(STATEMENT_DOMAIN_WORDS.map(|word| KoalaBear::new(word as u32)));
    out.push(KoalaBear::new(inputs.tier as u8 as u32));

    let append_hash = |out: &mut Vec<KoalaBear>, bytes: &[u8; 32]| {
        for chunk in bytes.as_chunks::<2>().0 {
            out.push(KoalaBear::new(
                u16::from_le_bytes([chunk[0], chunk[1]]) as u32
            ));
        }
    };
    let zero_hash = [0u8; 32];
    append_hash(&mut out, &inputs.anchor);
    for nullifier in &inputs.nullifiers {
        append_hash(&mut out, nullifier);
    }
    for _ in expected_inputs..TIERED_MAX_INPUTS {
        append_hash(&mut out, &zero_hash);
    }
    for commitment in &inputs.output_commitments {
        append_hash(&mut out, commitment);
    }
    for _ in expected_outputs..TIERED_MAX_OUTPUTS {
        append_hash(&mut out, &zero_hash);
    }
    for word in inputs.fee.to_le_bytes().as_chunks::<2>().0 {
        out.push(KoalaBear::new(u16::from_le_bytes([word[0], word[1]]) as u32));
    }
    for word in inputs.flags.to_le_bytes().as_chunks::<2>().0 {
        out.push(KoalaBear::new(u16::from_le_bytes([word[0], word[1]]) as u32));
    }
    debug_assert_eq!(out.len(), TIERED_PUBLIC_STATEMENT_LIMBS);
    Ok(out)
}

/// Strictly decodes the fixed-shape tiered ABI. Rejects non-canonical limbs,
/// unsupported versions/domains/tiers, and non-zero unused slots in Standard2x2.
pub fn decode_tiered_public_statement(
    values: &[KoalaBear],
) -> Result<onuros_protocol::TieredPublicInputs, &'static str> {
    if values.len() != TIERED_PUBLIC_STATEMENT_LIMBS {
        return Err("invalid tiered public statement width");
    }
    if values[0].as_canonical_u32() != STATEMENT_VERSION {
        return Err("unsupported tiered public statement version");
    }
    for (index, expected) in STATEMENT_DOMAIN_WORDS.iter().enumerate() {
        if values[1 + index].as_canonical_u32() != *expected as u32 {
            return Err("invalid tiered public statement domain");
        }
    }
    let tier = match values[5].as_canonical_u32() {
        1 => onuros_protocol::TransactionTier::Standard2x2,
        2 => onuros_protocol::TransactionTier::Batch4x8,
        _ => return Err("unsupported tiered transaction type"),
    };

    let mut cursor = 6;
    let anchor = read_hash_limbs(values, &mut cursor)?;
    let mut nullifiers = Vec::with_capacity(TIERED_MAX_INPUTS);
    for _ in 0..TIERED_MAX_INPUTS {
        nullifiers.push(read_hash_limbs(values, &mut cursor)?);
    }
    let mut output_commitments = Vec::with_capacity(TIERED_MAX_OUTPUTS);
    for _ in 0..TIERED_MAX_OUTPUTS {
        output_commitments.push(read_hash_limbs(values, &mut cursor)?);
    }
    let fee = read_u64_limbs(values, &mut cursor)?;
    let flags = read_u64_limbs(values, &mut cursor)?;
    if cursor != values.len() {
        return Err("tiered public statement decoder did not consume all limbs");
    }

    let (input_count, output_count) = match tier {
        onuros_protocol::TransactionTier::Standard2x2 => (2, 2),
        onuros_protocol::TransactionTier::Batch4x8 => (4, 8),
    };
    if nullifiers[input_count..]
        .iter()
        .any(|value| *value != [0; 32])
        || output_commitments[output_count..]
            .iter()
            .any(|value| *value != [0; 32])
    {
        return Err("non-zero unused tiered statement slot");
    }
    nullifiers.truncate(input_count);
    output_commitments.truncate(output_count);

    Ok(onuros_protocol::TieredPublicInputs {
        tier,
        anchor,
        nullifiers,
        output_commitments,
        fee,
        flags,
    })
}

/// Encodes the exact 112-byte protocol statement into canonical KoalaBear
/// public values: version, domain tag, anchor, nullifier, output commitment,
/// fee, and flags. No modular reduction or truncation is performed.
pub fn encode_public_statement(inputs: &WormholePublicInputs) -> Vec<KoalaBear> {
    let mut out = Vec::with_capacity(PUBLIC_STATEMENT_LIMBS);
    out.push(KoalaBear::new(STATEMENT_VERSION));
    out.extend(STATEMENT_DOMAIN_WORDS.map(|word| KoalaBear::new(word as u32)));
    for bytes in [&inputs.anchor, &inputs.nullifier, &inputs.output_commitment] {
        for chunk in bytes.as_slice().as_chunks::<2>().0 {
            out.push(KoalaBear::new(
                u16::from_le_bytes([chunk[0], chunk[1]]) as u32
            ));
        }
    }
    for word in inputs.fee.to_le_bytes().as_slice().as_chunks::<2>().0 {
        out.push(KoalaBear::new(u16::from_le_bytes([word[0], word[1]]) as u32));
    }
    for word in inputs.flags.to_le_bytes().as_slice().as_chunks::<2>().0 {
        out.push(KoalaBear::new(u16::from_le_bytes([word[0], word[1]]) as u32));
    }
    debug_assert_eq!(out.len(), PUBLIC_STATEMENT_LIMBS);
    out
}

fn read_u16_limb(values: &[KoalaBear], cursor: &mut usize) -> Result<u16, &'static str> {
    let value = values[*cursor].as_canonical_u32();
    *cursor += 1;
    u16::try_from(value).map_err(|_| "public statement limb exceeds u16")
}

fn read_hash_limbs(values: &[KoalaBear], cursor: &mut usize) -> Result<[u8; 32], &'static str> {
    let mut bytes = [0u8; 32];
    for pair in bytes.as_chunks_mut::<2>().0 {
        pair.copy_from_slice(&read_u16_limb(values, cursor)?.to_le_bytes());
    }
    Ok(bytes)
}

fn read_u64_limbs(values: &[KoalaBear], cursor: &mut usize) -> Result<u64, &'static str> {
    let mut bytes = [0u8; 8];
    for pair in bytes.as_mut_slice().as_chunks_mut::<2>().0 {
        pair.copy_from_slice(&read_u16_limb(values, cursor)?.to_le_bytes());
    }
    Ok(u64::from_le_bytes(bytes))
}

/// Decodes the canonical public-statement ABI and rejects non-canonical limbs,
/// unknown versions, wrong domains, and incorrect widths.
pub fn decode_public_statement(values: &[KoalaBear]) -> Result<WormholePublicInputs, &'static str> {
    if values.len() != PUBLIC_STATEMENT_LIMBS {
        return Err("invalid public statement width");
    }
    if values[0].as_canonical_u32() != STATEMENT_VERSION {
        return Err("unsupported public statement version");
    }
    for (index, expected) in STATEMENT_DOMAIN_WORDS.iter().enumerate() {
        if values[1 + index].as_canonical_u32() != *expected as u32 {
            return Err("invalid public statement domain");
        }
    }

    let mut cursor = 1 + STATEMENT_DOMAIN_WORDS.len();
    let anchor = read_hash_limbs(values, &mut cursor)?;
    let nullifier = read_hash_limbs(values, &mut cursor)?;
    let output_commitment = read_hash_limbs(values, &mut cursor)?;
    let fee = read_u64_limbs(values, &mut cursor)?;
    let flags = read_u64_limbs(values, &mut cursor)?;

    if cursor != values.len() {
        return Err("public statement decoder did not consume all limbs");
    }

    Ok(WormholePublicInputs {
        anchor,
        nullifier,
        output_commitment,
        fee,
        flags,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiered_statement_has_fixed_shape_and_canonical_padding() {
        let standard = onuros_protocol::TieredPublicInputs {
            tier: onuros_protocol::TransactionTier::Standard2x2,
            anchor: [0x11; 32],
            nullifiers: vec![[0x22; 32]; 2],
            output_commitments: vec![[0x33; 32]; 2],
            fee: 100_000,
            flags: 0,
        };
        let encoded = encode_tiered_public_statement(&standard).expect("standard ABI");
        assert_eq!(encoded.len(), TIERED_PUBLIC_STATEMENT_LIMBS);
        assert_eq!(encoded[0], KoalaBear::new(STATEMENT_VERSION));
        assert_eq!(encoded[5], KoalaBear::new(1));
        // Standard2x2's two unused nullifier and six unused commitment slots
        // are explicitly zero-filled, not omitted or left prover-controlled.
        assert!(encoded[54..86].iter().all(|v| *v == KoalaBear::new(0)));
        assert!(encoded[118..214].iter().all(|v| *v == KoalaBear::new(0)));
        assert!(encoded
            .iter()
            .all(|v| v.as_canonical_u32() <= u16::MAX as u32));
    }

    #[test]
    fn tiered_statement_round_trips_and_rejects_nonzero_padding() {
        let standard = onuros_protocol::TieredPublicInputs {
            tier: onuros_protocol::TransactionTier::Standard2x2,
            anchor: [0x41; 32],
            nullifiers: vec![[0x42; 32]; 2],
            output_commitments: vec![[0x43; 32]; 2],
            fee: 100_000,
            flags: 7,
        };
        let encoded = encode_tiered_public_statement(&standard).expect("encode");
        assert_eq!(decode_tiered_public_statement(&encoded), Ok(standard));

        let mut malformed_padding = encoded;
        malformed_padding[54] = KoalaBear::new(1);
        assert!(decode_tiered_public_statement(&malformed_padding).is_err());
    }

    #[test]
    fn tiered_statement_rejects_noncanonical_slot_counts() {
        let malformed = onuros_protocol::TieredPublicInputs {
            tier: onuros_protocol::TransactionTier::Standard2x2,
            anchor: [0; 32],
            nullifiers: vec![[1; 32]],
            output_commitments: vec![[2; 32]; 2],
            fee: 1,
            flags: 0,
        };
        assert!(encode_tiered_public_statement(&malformed).is_err());
    }

    #[test]
    fn public_statement_round_trips_exact_protocol_inputs() {
        let inputs = WormholePublicInputs {
            anchor: core::array::from_fn(|i| (i * 7) as u8),
            nullifier: [0xA5; 32],
            output_commitment: [0x5A; 32],
            fee: u64::MAX - 17,
            flags: 0xFEDC_BA98_7654_3210,
        };
        let encoded = encode_public_statement(&inputs);
        assert_eq!(decode_public_statement(&encoded), Ok(inputs));
    }

    #[test]
    fn decoder_rejects_wrong_width_version_domain_and_non_u16_limbs() {
        let inputs = WormholePublicInputs {
            anchor: [1; 32],
            nullifier: [2; 32],
            output_commitment: [3; 32],
            fee: 4,
            flags: 5,
        };
        let encoded = encode_public_statement(&inputs);

        assert!(decode_public_statement(&encoded[..encoded.len() - 1]).is_err());

        let mut wrong_version = encoded.clone();
        wrong_version[0] = KoalaBear::new(STATEMENT_VERSION + 1);
        assert!(decode_public_statement(&wrong_version).is_err());

        let mut wrong_domain = encoded.clone();
        wrong_domain[1] = KoalaBear::new(0);
        assert!(decode_public_statement(&wrong_domain).is_err());

        let mut oversized_limb = encoded;
        oversized_limb[1 + STATEMENT_DOMAIN_WORDS.len()] = KoalaBear::new(65_536);
        assert!(decode_public_statement(&oversized_limb).is_err());
    }

    #[test]
    fn statement_encoding_is_fixed_width_and_injective_over_bytes() {
        let a = WormholePublicInputs {
            anchor: core::array::from_fn(|i| i as u8),
            nullifier: [0xA5; 32],
            output_commitment: [0x5A; 32],
            fee: 0x0123_4567_89AB_CDEF,
            flags: 0xFEDC_BA98_7654_3210,
        };
        let mut b = a;
        b.anchor[31] ^= 1;

        let encoded_a = encode_public_statement(&a);
        let encoded_b = encode_public_statement(&b);
        assert_eq!(encoded_a.len(), PUBLIC_STATEMENT_LIMBS);
        assert_eq!(encoded_b.len(), PUBLIC_STATEMENT_LIMBS);
        assert_ne!(encoded_a, encoded_b);
        assert_eq!(encoded_a[0], KoalaBear::new(STATEMENT_VERSION));
        for limb in encoded_a {
            assert!(limb.as_canonical_u32() <= u16::MAX as u32);
        }
    }

    #[test]
    fn all_public_input_fields_affect_statement_encoding() {
        let base = WormholePublicInputs {
            anchor: [1; 32],
            nullifier: [2; 32],
            output_commitment: [3; 32],
            fee: 4,
            flags: 5,
        };
        let original = encode_public_statement(&base);
        let mut changed = base;
        changed.fee += 1;
        assert_ne!(original, encode_public_statement(&changed));
        changed = base;
        changed.flags += 1;
        assert_ne!(original, encode_public_statement(&changed));
        changed = base;
        changed.nullifier[0] ^= 1;
        assert_ne!(original, encode_public_statement(&changed));
        changed = base;
        changed.output_commitment[0] ^= 1;
        assert_ne!(original, encode_public_statement(&changed));
    }
}
