//! Disabled placeholder for recursive STARK aggregation over KoalaBear.
//!
//! The former AIR trusted caller-supplied validity and quotient flags. It is now
//! intentionally unsatisfiable until child STARK proofs are verified in-circuit.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;

pub const ROOTS_LIMBS: usize = 8; // 256 bits = 8 x 32-bit field elements
pub const RECURSIVE_AIR_WIDTH: usize = 8 * 4 + 4; // child1_in (8), child1_out (8), child2_in (8), child2_out (8), is_active (1), valid (1), ood_quotient (1), step (1) = 36 columns

/// Disabled recursive-proof scaffold. It cannot produce a valid proof.
pub struct RecursiveAggregationAir;

impl<F> BaseAir<F> for RecursiveAggregationAir {
    fn width(&self) -> usize {
        RECURSIVE_AIR_WIDTH
    }
}

impl<AB: AirBuilder> Air<AB> for RecursiveAggregationAir {
    fn eval(&self, builder: &mut AB) {
        // This circuit only checked caller-supplied flags and state-root equality;
        // it never verified child STARK proofs. Keep it unsatisfiable until real
        // child-proof verification is implemented in-circuit.
        builder.assert_eq(AB::Expr::ZERO, AB::Expr::ONE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_koala_bear::KoalaBear;

    #[test]
    fn test_recursive_air_width() {
        let air = RecursiveAggregationAir;
        assert_eq!(BaseAir::<KoalaBear>::width(&air), RECURSIVE_AIR_WIDTH);
    }
}
