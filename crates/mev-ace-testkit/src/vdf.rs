//! Deterministic fake [`DelayFunction`] used by the simulator.
//!
//! **Not a real VDF.** It has no sequential delay guarantee and is
//! trivially parallelisable. Its only purpose is to exercise the
//! MEV-ACE state machine's eval/verify contract against a deterministic
//! output, so that integration tests can round-trip an execution entry
//! through `verify_execution_entry_basic` without depending on any
//! particular VDF construction.

use mev_ace_core::traits::{DelayError, DelayFunction, Hasher};
use mev_ace_core::types::Hash32;

use mev_ace_crypto::Sha256Hasher;

/// A stub VDF that returns `(H(H(input)), H(input))`. Verification
/// hashes twice and checks both halves. Calibrated to difficulty `1`.
#[derive(Copy, Clone, Debug, Default)]
pub struct HashTwiceVdf;

impl DelayFunction for HashTwiceVdf {
    fn eval(&self, input: &[u8]) -> Result<(Hash32, Vec<u8>), DelayError> {
        let h = Sha256Hasher;
        let first = h.hash(input);
        let second = h.hash(&first.0);
        Ok((second, first.0.to_vec()))
    }

    fn verify(&self, input: &[u8], seed: &Hash32, proof: &[u8]) -> bool {
        let h = Sha256Hasher;
        let first = h.hash(input);
        if first.0.as_slice() != proof {
            return false;
        }
        h.hash(&first.0) == *seed
    }

    fn difficulty(&self) -> u64 {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eval_verify_round_trip() {
        let vdf = HashTwiceVdf;
        let (seed, proof) = vdf.eval(b"abc").unwrap();
        assert!(vdf.verify(b"abc", &seed, &proof));
        assert!(!vdf.verify(b"xyz", &seed, &proof));
    }
}
