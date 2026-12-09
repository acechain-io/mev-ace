//! BLAKE3 [`Hasher`](mev_ace_core::traits::Hasher) backend.

use mev_ace_core::traits::Hasher;
use mev_ace_core::types::Hash32;

/// BLAKE3 hasher. An alternative to [`crate::Sha256Hasher`] for chains
/// that prefer BLAKE3; picking it produces a chain variant that is NOT
/// wire-compatible with the reference SHA-256 deployment.
#[derive(Copy, Clone, Debug, Default)]
pub struct Blake3Hasher;

impl Hasher for Blake3Hasher {
    fn hash(&self, input: &[u8]) -> Hash32 {
        let digest = blake3::hash(input);
        Hash32(*digest.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_and_distinct() {
        let h = Blake3Hasher;
        assert_eq!(h.hash(b"hello"), h.hash(b"hello"));
        assert_ne!(h.hash(b"hello"), h.hash(b"world"));
    }
}
