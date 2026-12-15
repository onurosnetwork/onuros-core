//! Plonky3 AIR Circuit for Zero-Knowledge Proof of Innocence
//!
//! This module defines the Arithmetic Intermediate Representation (AIR) constraints
//! that mathematically prove a shielded note's funding lineage originates from
//! an approved Association Set, without leaking the actual transaction metadata.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_matrix::dense::RowMajorMatrix;

/// Disabled placeholder for the Privacy Pools Proof of Innocence; intentionally unsatisfiable until full constraints exist.
pub struct InnocenceAir;

impl<F> BaseAir<F> for InnocenceAir {
    fn width(&self) -> usize {
        // Required execution trace width for innocence verification
        // - Note parameters (value, owner, blinding)
        // - Nullifier derivation
        // - Merkle path verification (Chain Anchor)
        // - Merkle path verification (Association Set)
        128
    }
}

impl<AB: AirBuilder> Air<AB> for InnocenceAir {
    fn eval(&self, builder: &mut AB) {
        // This scaffold does not implement Merkle membership, note commitment,
        // nullifier derivation, or association-set membership. Make it
        // unsatisfiable so it cannot be mistaken for a working innocence proof.
        builder.assert_eq(AB::Expr::ZERO, AB::Expr::ONE);
    }
}

/// Helper function to generate the Plonky3 trace matrix for an Innocence Witness
pub fn generate_innocence_trace<F: Field + Send + Sync>(
    _witness: &onuros_protocol::InnocenceWitness,
) -> Result<RowMajorMatrix<F>, &'static str> {
    Err("proof of innocence is unavailable: membership and nullifier constraints are not implemented")
}
