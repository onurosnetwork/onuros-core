//! Canonical public-statement encoding for the Wormhole STARK verifier.
//!
//! Each byte string is split into little-endian u16 limbs. Every limb is < 2^16,
//! so the encoding is injective in the KoalaBear field (whose modulus is > 2^31).
//! This module defines the ABI only; it does not itself constrain a witness or
//! make the current partial AIR a complete transaction-validity proof.

use onuros_protocol::WormholePublicInputs;
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::KoalaBear;

pub const STATEMENT_VERSION: u32 = 1;
pub const STATEMENT_DOMAIN_WORDS: [u16; 4] = [0x4E4F, 0x5352, 0x5250, 0x464F]; // little-endian bytes: "ONRSPROF"
pub const HASH_LIMBS: usize = 16;
pub const U64_LIMBS: usize = 4;
pub const PUBLIC_STATEMENT_LIMBS: usize = 1 + STATEMENT_DOMAIN_WORDS.len()
    + 3 * HASH_LIMBS + 2 * U64_LIMBS;

/// Encodes the exact 112-byte protocol statement into canonical KoalaBear
/// public values: version, domain tag, anchor, nullifier, output commitment,
/// fee, and flags. No modular reduction or truncation is performed.
pub fn encode_public_statement(inputs: &WormholePublicInputs) -> Vec<KoalaBear> {
    let mut out = Vec::with_capacity(PUBLIC_STATEMENT_LIMBS);
    out.push(KoalaBear::new(STATEMENT_VERSION));
    out.extend(STATEMENT_DOMAIN_WORDS.map(|word| KoalaBear::new(word as u32)));
    for bytes in [&inputs.anchor, &inputs.nullifier, &inputs.output_commitment] {
        for chunk in bytes.chunks_exact(2) {
            out.push(KoalaBear::new(u16::from_le_bytes([chunk[0], chunk[1]]) as u32));
        }
    }
    for word in inputs.fee.to_le_bytes().chunks_exact(2) {
        out.push(KoalaBear::new(u16::from_le_bytes([word[0], word[1]]) as u32));
    }
    for word in inputs.flags.to_le_bytes().chunks_exact(2) {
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

fn read_hash_limbs(
    values: &[KoalaBear],
    cursor: &mut usize,
) -> Result<[u8; 32], &'static str> {
    let mut bytes = [0u8; 32];
    for pair in bytes.chunks_exact_mut(2) {
        pair.copy_from_slice(&read_u16_limb(values, cursor)?.to_le_bytes());
    }
    Ok(bytes)
}

fn read_u64_limbs(values: &[KoalaBear], cursor: &mut usize) -> Result<u64, &'static str> {
    let mut bytes = [0u8; 8];
    for pair in bytes.chunks_exact_mut(2) {
        pair.copy_from_slice(&read_u16_limb(values, cursor)?.to_le_bytes());
    }
    Ok(u64::from_le_bytes(bytes))
}

/// Decodes the canonical public-statement ABI and rejects non-canonical limbs,
/// unknown versions, wrong domains, and incorrect widths.
pub fn decode_public_statement(
    values: &[KoalaBear],
) -> Result<WormholePublicInputs, &'static str> {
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
    use super::*;\n\n    #[test]\n    fn public_statement_round_trips_exact_protocol_inputs() {\n        let inputs = WormholePublicInputs {\n            anchor: core::array::from_fn(|i| (i * 7) as u8),\n            nullifier: [0xA5; 32],\n            output_commitment: [0x5A; 32],\n            fee: u64::MAX - 17,\n            flags: 0xFEDC_BA98_7654_3210,\n        };\n        let encoded = encode_public_statement(&inputs);\n        assert_eq!(decode_public_statement(&encoded), Ok(inputs));\n    }\n\n    #[test]\n    fn decoder_rejects_wrong_width_version_domain_and_non_u16_limbs() {\n        let inputs = WormholePublicInputs { anchor: [1; 32], nullifier: [2; 32], output_commitment: [3; 32], fee: 4, flags: 5 };\n        let encoded = encode_public_statement(&inputs);\n\n        assert!(decode_public_statement(&encoded[..encoded.len() - 1]).is_err());\n\n        let mut wrong_version = encoded.clone();\n        wrong_version[0] = KoalaBear::new(STATEMENT_VERSION + 1);\n        assert!(decode_public_statement(&wrong_version).is_err());\n\n        let mut wrong_domain = encoded.clone();\n        wrong_domain[1] = KoalaBear::new(0);\n        assert!(decode_public_statement(&wrong_domain).is_err());\n\n        let mut oversized_limb = encoded;\n        oversized_limb[1 + STATEMENT_DOMAIN_WORDS.len()] = KoalaBear::new(65_536);\n        assert!(decode_public_statement(&oversized_limb).is_err());\n    }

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
