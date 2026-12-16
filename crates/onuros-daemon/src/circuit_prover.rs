//! Circuit Wiring & STARK Proof Verification Interface

use onuros_node::Block;
use onuros_protocol::WormholeTransaction;

pub const AGGREGATE_PROOF_MAGIC: &[u8] = b"ONRS_PLONKY3_KOALABEAR_AGGREGATE_V1";

/// Host-side transaction preflight. This module does not currently implement a sound aggregate STARK prover or verifier.
pub struct CircuitProver;

impl CircuitProver {
    /// Performs host-side semantic preflight only; this is not a zero-knowledge proof.
    pub fn validate_batch_air_constraints(
        transactions: &[WormholeTransaction],
    ) -> Result<(), &'static str> {
        Self::validate_batch_air_constraints_with_mtp(transactions, u64::MAX)
    }

    /// Performs semantic checks and consensus timelock checks; it does not prove them in-circuit.
    pub fn validate_batch_air_constraints_with_mtp(
        transactions: &[WormholeTransaction],
        median_time_past: u64,
    ) -> Result<(), &'static str> {
        for (i, tx) in transactions.iter().enumerate() {
            // 1. Verify semantic and signature rules
            tx.verify_integrity()
                .map_err(|_| "Transaction failed semantic integrity or MAYO-3 signature check")?;

            // 2. Consensus Timelock: Prove note unlock_timestamp <= MTP
            tx.check_timelock(median_time_past).map_err(|_| {
                "Plonky3 AIR constraint violation: Note spent before unlock_timestamp"
            })?;

            // 3. Exact integer balance check. Do not reduce values modulo the
            // KoalaBear field: modular equality can hide an out-of-range value.
            const MAX_CIRCUIT_VALUE: u64 = (1 << 29) - 1;
            if tx.input_note.value > MAX_CIRCUIT_VALUE
                || tx.output_note.value > MAX_CIRCUIT_VALUE
                || tx.public_inputs.fee > MAX_CIRCUIT_VALUE
            {
                return Err("Transaction value exceeds the 29-bit circuit range");
            }
            let required_input = tx
                .output_note
                .value
                .checked_add(tx.public_inputs.fee)
                .ok_or("Transaction balance arithmetic overflow")?;
            if tx.input_note.value != required_input {
                return Err("Transaction integer balance conservation violation");
            }

            // Check intra-batch indexing
            if tx.public_inputs.fee == 0
                && i > 0
                && (tx.public_inputs.flags & onuros_protocol::FLAG_FAUCET_MINT) == 0
            {
                return Err("Zero-fee transactions only allowed for coinbase at index 0");
            }
        }

        Ok(())
    }

    /// Aggregate STARK generation is deliberately disabled: the previous implementation
    /// emitted a fixed 0xAB buffer, not a proof.
    pub fn assemble_aggregate_stark_proof(
        _height: u64,
        _transactions: &[WormholeTransaction],
    ) -> Result<Vec<u8>, &'static str> {
        Err("aggregate STARK proving is unavailable: no sound transaction AIR and recursive verifier are implemented")
    }

    /// Block proof verification is deliberately fail-closed until a real Plonky3
    /// proof parser/verifier is wired to the complete public statement.
    pub fn verify_block_stark_proof(_block: &Block) -> Result<(), &'static str> {
        Err("aggregate STARK verification is unavailable: placeholder proof bytes are not accepted")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregate_proof_generation_fails_closed() {
        let result = CircuitProver::assemble_aggregate_stark_proof(1, &[]);
        assert!(
            result.is_err(),
            "must not emit placeholder bytes as a STARK proof"
        );
    }
}
