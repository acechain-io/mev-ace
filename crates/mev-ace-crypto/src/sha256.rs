//! SHA-256 [`Hasher`](mev_ace_core::traits::Hasher) backend.

use mev_ace_core::traits::Hasher;
use mev_ace_core::types::Hash32;
use sha2::{Digest, Sha256};

/// SHA-256 hasher. The default MEV-ACE hash per SPEC §3.
#[derive(Copy, Clone, Debug, Default)]
pub struct Sha256Hasher;

impl Hasher for Sha256Hasher {
    fn hash(&self, input: &[u8]) -> Hash32 {
        let mut h = Sha256::new();
        h.update(input);
        let digest = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Hash32(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vector_empty() {
        // SHA-256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
        let h = Sha256Hasher;
        let out = h.hash(b"");
        let expected: [u8; 32] = [
            0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99,
            0x6f, 0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95,
            0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
        ];
        assert_eq!(out.0, expected);
    }

    #[test]
    fn known_vector_abc() {
        // SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
        let h = Sha256Hasher;
        let out = h.hash(b"abc");
        let expected: [u8; 32] = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d,
            0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10,
            0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
        ];
        assert_eq!(out.0, expected);
    }

    #[test]
    fn deterministic() {
        let h = Sha256Hasher;
        assert_eq!(h.hash(b"hello"), h.hash(b"hello"));
        assert_ne!(h.hash(b"hello"), h.hash(b"world"));
    }
}
