//! Plonky3 AIR for Wormhole State Transitions with Strict 29-bit Range Checks
//!
//! Enforces exact balance conservation and proves each value < 2^29 < p/2,
//! preventing finite-field wrap-around inflation attacks modulo KoalaBear prime p.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;

pub const WORMHOLE_AIR_BASE_COLS: usize = 11;
pub const BITS_LO: usize = 15;
pub const BITS_HI: usize = 14;
pub const BITS_PER_VAL: usize = BITS_LO + BITS_HI; // 29 bits total (< 2^29 = 536,870,912 < p/2 = 1,065,353,216)
pub const TOTAL_RANGE_BITS: usize = BITS_PER_VAL * 3; // 29 * 3 = 87 bits
pub const WORMHOLE_AIR_WIDTH: usize = WORMHOLE_AIR_BASE_COLS + TOTAL_RANGE_BITS; // 11 + 87 = 98 columns

pub const MULTI_SLOT_BASE_COLS: usize = 9;
pub const MULTI_SLOT_RANGE_BITS: usize = BITS_PER_VAL * 5; // input, output, fee, cumulative input, cumulative output
pub const MULTI_SLOT_STATEMENT_LIMBS: usize = crate::statement::TIERED_PUBLIC_STATEMENT_LIMBS;
pub const MULTI_SLOT_STATEMENT_BITS: usize = MULTI_SLOT_STATEMENT_LIMBS * 16;
pub const MULTI_SLOT_STATEMENT_START: usize = MULTI_SLOT_BASE_COLS + MULTI_SLOT_RANGE_BITS;
pub const MULTI_SLOT_STATEMENT_BITS_START: usize =
    MULTI_SLOT_STATEMENT_START + MULTI_SLOT_STATEMENT_LIMBS;
pub const MULTI_SLOT_AIR_WIDTH: usize = MULTI_SLOT_STATEMENT_BITS_START + MULTI_SLOT_STATEMENT_BITS; // 3928 columns

/// Reconstructs a field expression from an array of boolean bit variables.
pub fn reconstruct_bits<AB: AirBuilder>(bits: &[AB::Var]) -> AB::Expr {
    bits.iter()
        .enumerate()
        .fold(AB::Expr::ZERO, |sum, (i, &bit)| {
            sum + bit * AB::Expr::from_u32(1 << i)
        })
}

/// Experimental balance/range subcircuit only; it does not prove note membership, ownership, nullifier derivation, or state-root updates. Not a complete transaction-validity proof.
pub struct WormholeTransitionAir;

impl<F> BaseAir<F> for WormholeTransitionAir {
    fn width(&self) -> usize {
        WORMHOLE_AIR_WIDTH
    }
}

impl<AB: AirBuilder> Air<AB> for WormholeTransitionAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();

        let input_value = local[0];
        let output_value = local[1];
        let fee = local[2];
        let is_active = local[4];

        let in_lo = local[5];
        let in_hi = local[6];
        let out_lo = local[7];
        let out_hi = local[8];
        let fee_lo = local[9];
        let fee_hi = local[10];

        // 1. Constrain is_active to be boolean
        builder.assert_bool(is_active);

        // 2. Range decomposition: 87 boolean bits
        let bit_cols = &local[WORMHOLE_AIR_BASE_COLS..WORMHOLE_AIR_WIDTH];
        for &bit in bit_cols {
            builder.assert_bool(bit);
        }

        // 3. Reconstruct input_value from 29 bits (15 bits lo, 14 bits hi)
        let recon_in_lo = reconstruct_bits::<AB>(&bit_cols[0..15]);
        let recon_in_hi = reconstruct_bits::<AB>(&bit_cols[15..29]);
        builder.assert_eq(in_lo, recon_in_lo);
        builder.assert_eq(in_hi, recon_in_hi);
        builder.assert_eq(input_value, in_lo + in_hi * AB::Expr::from_u32(1 << 15));

        // 4. Reconstruct output_value from 29 bits
        let recon_out_lo = reconstruct_bits::<AB>(&bit_cols[29..44]);
        let recon_out_hi = reconstruct_bits::<AB>(&bit_cols[44..58]);
        builder.assert_eq(out_lo, recon_out_lo);
        builder.assert_eq(out_hi, recon_out_hi);
        builder.assert_eq(output_value, out_lo + out_hi * AB::Expr::from_u32(1 << 15));

        // 5. Reconstruct fee from 29 bits
        let recon_fee_lo = reconstruct_bits::<AB>(&bit_cols[58..73]);
        let recon_fee_hi = reconstruct_bits::<AB>(&bit_cols[73..87]);
        builder.assert_eq(fee_lo, recon_fee_lo);
        builder.assert_eq(fee_hi, recon_fee_hi);
        builder.assert_eq(fee, fee_lo + fee_hi * AB::Expr::from_u32(1 << 15));

        // 6. Constrain balance conservation: input_value == output_value + fee when active
        builder
            .when(is_active)
            .assert_eq(input_value, output_value + fee);
    }
}

/// Experimental M-in/N-out balance subcircuit. It is not a complete transaction-validity proof and is not enabled for consensus.
///
/// Features:
/// - Supports 2x2, 4x8, and arbitrary multi-slot transactions via linked row accumulation.
/// - Enforces 29-bit range checks on every input and output note.
/// - Proves dummy slots have zero value.
/// - Proves overall balance conservation: sum(inputs) == sum(outputs) + fee.
pub struct MultiSlotTransitionAir;

impl<F> BaseAir<F> for MultiSlotTransitionAir {
    fn width(&self) -> usize {
        MULTI_SLOT_AIR_WIDTH
    }

    /// Fixed-shape 222-limb tiered statement (version, domain, tier, anchor, slots, fee, flags).
    fn num_public_values(&self) -> usize {
        MULTI_SLOT_STATEMENT_LIMBS
    }
}

impl<AB: AirBuilder> Air<AB> for MultiSlotTransitionAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let next = main.next_slice();

        let in_val = local[0];
        let out_val = local[1];
        let fee = local[2];
        let input_total = local[3];
        let output_total = local[4];
        let is_active = local[5];
        let is_final = local[6];
        let in_is_dummy = local[7];
        let out_is_dummy = local[8];
        let public_values: [AB::PublicVar; MULTI_SLOT_STATEMENT_LIMBS] =
            core::array::from_fn(|i| builder.public_values()[i]);

        // 1. Boolean flags and canonical inactive rows.
        builder.assert_bool(is_active);
        builder.assert_bool(is_final);
        builder.assert_bool(in_is_dummy);
        builder.assert_bool(out_is_dummy);
        // Padding must be the all-zero row. Otherwise an inactive row could
        // carry unconstrained values that later circuits might accidentally use.
        for (column, value) in local.iter().enumerate() {
            if column != 5 {
                builder
                    .when(AB::Expr::ONE - is_active.into())
                    .assert_eq(*value, AB::Expr::ZERO);
            }
        }
        // The first row must start the transaction; inactive padding is a
        // suffix and can never be followed by another active slot.
        builder.when_first_row().assert_eq(is_active, AB::Expr::ONE);
        builder.when_first_row().assert_eq(input_total, in_val);
        builder.when_first_row().assert_eq(output_total, out_val);
        builder.when(is_final).assert_eq(is_active, AB::Expr::ONE);

        // 2. Range decomposition: five 29-bit values (inputs, outputs, fee,
        // cumulative inputs, cumulative outputs). The cumulative totals prevent
        // modular wraparound when many individually-valid notes are combined.
        let bit_cols = &local[MULTI_SLOT_BASE_COLS..MULTI_SLOT_BASE_COLS + MULTI_SLOT_RANGE_BITS];
        for &bit in bit_cols {
            builder.assert_bool(bit);
        }

        let recon_in_lo = reconstruct_bits::<AB>(&bit_cols[0..15]);
        let recon_in_hi = reconstruct_bits::<AB>(&bit_cols[15..29]);
        let recon_in = recon_in_lo + recon_in_hi * AB::Expr::from_u32(1 << 15);
        builder.assert_eq(in_val, recon_in);

        let recon_out_lo = reconstruct_bits::<AB>(&bit_cols[29..44]);
        let recon_out_hi = reconstruct_bits::<AB>(&bit_cols[44..58]);
        let recon_out = recon_out_lo + recon_out_hi * AB::Expr::from_u32(1 << 15);
        builder.assert_eq(out_val, recon_out);

        let recon_fee_lo = reconstruct_bits::<AB>(&bit_cols[58..73]);
        let recon_fee_hi = reconstruct_bits::<AB>(&bit_cols[73..87]);
        let recon_fee = recon_fee_lo + recon_fee_hi * AB::Expr::from_u32(1 << 15);
        builder.assert_eq(fee, recon_fee);

        let recon_input_total_lo = reconstruct_bits::<AB>(&bit_cols[87..102]);
        let recon_input_total_hi = reconstruct_bits::<AB>(&bit_cols[102..116]);
        let recon_input_total =
            recon_input_total_lo + recon_input_total_hi * AB::Expr::from_u32(1 << 15);
        builder.assert_eq(input_total, recon_input_total);

        let recon_output_total_lo = reconstruct_bits::<AB>(&bit_cols[116..131]);
        let recon_output_total_hi = reconstruct_bits::<AB>(&bit_cols[131..145]);
        let recon_output_total =
            recon_output_total_lo + recon_output_total_hi * AB::Expr::from_u32(1 << 15);
        builder.assert_eq(output_total, recon_output_total);

        // 3. Bind every canonical public-statement limb to the verifier's
        // public values and prove each limb is a canonical u16 (16 boolean bits).
        let statement = &local[MULTI_SLOT_STATEMENT_START..MULTI_SLOT_STATEMENT_BITS_START];
        let statement_bits = &local[MULTI_SLOT_STATEMENT_BITS_START..MULTI_SLOT_AIR_WIDTH];
        for (i, (&limb, &public_value)) in statement.iter().zip(public_values.iter()).enumerate() {
            let limb_bits = &statement_bits[i * 16..(i + 1) * 16];
            for &bit in limb_bits {
                builder.assert_bool(bit);
            }
            builder.assert_eq(limb, reconstruct_bits::<AB>(limb_bits));
            builder.when(is_active).assert_eq(limb, public_value);
        }

        // Tiered ABI layout: version [0], domain [1..5], tier [5],
        // anchor [6..22], 4 nullifiers [22..86], 8 commitments [86..214],
        // fee [214..218], flags [218..222]. The circuit fee is 29-bit.
        builder
            .when(is_active)
            .assert_eq(public_values[0], AB::Expr::ONE);
        builder
            .when(is_active)
            .assert_eq(public_values[1], AB::Expr::from_u32(0x4E4F));
        builder
            .when(is_active)
            .assert_eq(public_values[2], AB::Expr::from_u32(0x5352));
        builder
            .when(is_active)
            .assert_eq(public_values[3], AB::Expr::from_u32(0x5250));
        builder
            .when(is_active)
            .assert_eq(public_values[4], AB::Expr::from_u32(0x464F));
        let tier = public_values[5].into();
        builder
            .when(is_active)
            .assert_zero((tier.clone() - AB::Expr::ONE) * (tier.clone() - AB::Expr::from_u32(2)));
        let standard_tier = AB::Expr::from_u32(2) - tier;
        for index in (54..86).chain(118..214) {
            builder
                .when(is_active)
                .when(standard_tier.clone())
                .assert_eq(public_values[index], AB::Expr::ZERO);
        }
        builder
            .when(is_active)
            .assert_eq(public_values[216], AB::Expr::ZERO);
        builder
            .when(is_active)
            .assert_eq(public_values[217], AB::Expr::ZERO);
        for bit in 13..16 {
            builder
                .when(is_active)
                .assert_eq(statement_bits[215 * 16 + bit], AB::Expr::ZERO);
        }
        let public_fee =
            public_values[214].into() + public_values[215].into() * AB::Expr::from_u32(1 << 16);

        // 4. Dummy slot value checks: Dummy slots MUST have 0 value
        builder.when(in_is_dummy).assert_eq(in_val, AB::Expr::ZERO);
        builder
            .when(out_is_dummy)
            .assert_eq(out_val, AB::Expr::ZERO);

        // 4. Accumulator transitions and row sequencing.
        // Every active non-final slot must be followed by another active slot;
        // every final slot must be followed by canonical inactive padding.
        let not_final = AB::Expr::ONE - is_final.into();
        builder
            .when_transition()
            .when(is_active)
            .when(not_final.clone())
            .assert_eq(next[5], AB::Expr::ONE);
        builder
            .when_transition()
            .when(is_active)
            .when(is_final)
            .assert_eq(next[5], AB::Expr::ZERO);
        builder
            .when_transition()
            .when(AB::Expr::ONE - is_active.into())
            .assert_eq(next[5], AB::Expr::ZERO);

        // The final active row must be the last row of the trace.
        builder
            .when_last_row()
            .when(is_active)
            .assert_eq(is_final, AB::Expr::ONE);

        // Fee is bound to the 29-bit fee reconstructed from public ABI limbs.
        builder.when(is_active).assert_eq(fee, public_fee);
        builder
            .when_transition()
            .when(is_active)
            .when(not_final.clone())
            .assert_eq(next[2], fee);

        // Cumulative input/output totals advance independently. Each total is
        // range-checked to 29 bits on every row, so neither sum can wrap modulo
        // the KoalaBear field before the final equality is checked.
        builder
            .when_transition()
            .when(is_active)
            .when(not_final.clone())
            .assert_eq(next[3], input_total + next[0]);
        builder
            .when_transition()
            .when(is_active)
            .when(not_final)
            .assert_eq(next[4], output_total + next[1]);

        // Final cumulative values satisfy exact conservation. Both sides are
        // below 2^30, which is less than the KoalaBear modulus.
        builder
            .when(is_active)
            .when(is_final)
            .assert_eq(input_total, output_total + fee);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_koala_bear::KoalaBear;

    #[test]
    fn test_air_widths() {
        assert_eq!(
            BaseAir::<KoalaBear>::width(&WormholeTransitionAir),
            WORMHOLE_AIR_WIDTH
        );
        assert_eq!(
            BaseAir::<KoalaBear>::width(&MultiSlotTransitionAir),
            MULTI_SLOT_AIR_WIDTH
        );
    }
}
