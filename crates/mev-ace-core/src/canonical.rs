//! Canonicalization of the admissible commitment set.
//!
//! In the batched pipeline profile the admissible set of a batch is the
//! set of commit certificates executed on chain up to the freeze height
//! (SPEC §7.5). SPEC §6.6 defines its canonical form:
//!
//! 1. Sort `(idcom, c)` pairs lexicographically.
//! 2. Hash each pair under the `mev-ace/cset-leaf` domain tag to obtain
//!    leaves.
//! 3. Build a binary balanced Merkle tree, duplicating the last leaf when
//!    the count is odd, and hash internal nodes under `mev-ace/cset-node`.
//!
//! The root of this tree is the `cset_root` fed to the VDF.

use crate::traits::Hasher;
use crate::types::{merkle_leaf_input, merkle_node_input, tag, Hash32, Idcom};

/// A canonical admissible-set leaf: just the `(idcom, c)` pair.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct CsetLeaf {
    /// User identity commitment.
    pub idcom: Idcom,
    /// Commitment hash.
    pub c: Hash32,
}

/// Compute the Merkle root of a sorted admissible set.
///
/// `leaves` MUST be sorted and duplicate-free; passing an out-of-order or
/// repeated input produces a well-defined but non-canonical root. Callers
/// that obtained `leaves` from [`crate::state::FrozenSet`] are safe by
/// construction (it sorts, and the chain admits each `(idcom, c)` once).
///
/// Empty input returns `H("mev-ace/cset")`, a deterministic constant that
/// serves as the empty-slot marker.
pub fn cset_root(leaves: &[CsetLeaf], hasher: &dyn Hasher) -> Hash32 {
    if leaves.is_empty() {
        return hasher.hash(tag::CSET);
    }

    // Hash every leaf under the cset tag.
    let mut level: Vec<Hash32> = leaves
        .iter()
        .map(|l| hasher.hash(&merkle_leaf_input(&l.idcom, &l.c)))
        .collect();

    while level.len() > 1 {
        if level.len() % 2 == 1 {
            // SPEC §6.6: duplicate the last leaf to balance an odd level.
            let last = *level.last().expect("level is non-empty");
            level.push(last);
        }
        let mut next = Vec::with_capacity(level.len() / 2);
        for chunk in level.chunks(2) {
            next.push(hasher.hash(&merkle_node_input(&chunk[0], &chunk[1])));
        }
        level = next;
    }
    level[0]
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic non-cryptographic test hasher: FNV-1a over the input
    /// to get a 64-bit digest, then xorshift-expand to 32 bytes.
    struct ToyHasher;
    impl Hasher for ToyHasher {
        fn hash(&self, input: &[u8]) -> Hash32 {
            let mut state: u64 = 0xCBF2_9CE4_8422_2325;
            for &b in input {
                state ^= b as u64;
                state = state.wrapping_mul(0x0000_0100_0000_01B3);
            }
            let mut out = [0u8; 32];
            let mut s = state;
            for i in 0..4 {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                out[i * 8..(i + 1) * 8].copy_from_slice(&s.to_be_bytes());
            }
            Hash32(out)
        }
    }

    // Historical alias used inside this test module.
    use ToyHasher as XorHasher;

    fn leaf(a: u8, b: u8) -> CsetLeaf {
        CsetLeaf {
            idcom: Idcom([a; 32]),
            c: Hash32([b; 32]),
        }
    }

    #[test]
    fn empty_set_is_constant() {
        let h = XorHasher;
        let r = cset_root(&[], &h);
        let expected = h.hash(tag::CSET);
        assert_eq!(r, expected);
    }

    #[test]
    fn single_leaf_root_equals_leaf_hash() {
        let h = XorHasher;
        let l = leaf(1, 2);
        let r = cset_root(&[l], &h);
        let expected = h.hash(&merkle_leaf_input(&l.idcom, &l.c));
        assert_eq!(r, expected);
    }

    #[test]
    fn two_leaves_root_is_node_of_leaf_hashes() {
        let h = XorHasher;
        let l0 = leaf(1, 10);
        let l1 = leaf(2, 20);
        let r = cset_root(&[l0, l1], &h);
        let h0 = h.hash(&merkle_leaf_input(&l0.idcom, &l0.c));
        let h1 = h.hash(&merkle_leaf_input(&l1.idcom, &l1.c));
        let expected = h.hash(&merkle_node_input(&h0, &h1));
        assert_eq!(r, expected);
    }

    #[test]
    fn three_leaves_duplicates_last() {
        let h = XorHasher;
        let l0 = leaf(1, 10);
        let l1 = leaf(2, 20);
        let l2 = leaf(3, 30);
        let r = cset_root(&[l0, l1, l2], &h);
        let h0 = h.hash(&merkle_leaf_input(&l0.idcom, &l0.c));
        let h1 = h.hash(&merkle_leaf_input(&l1.idcom, &l1.c));
        let h2 = h.hash(&merkle_leaf_input(&l2.idcom, &l2.c));
        let n01 = h.hash(&merkle_node_input(&h0, &h1));
        let n22 = h.hash(&merkle_node_input(&h2, &h2));
        let expected = h.hash(&merkle_node_input(&n01, &n22));
        assert_eq!(r, expected);
    }

    #[test]
    fn four_leaves_no_duplication() {
        let h = XorHasher;
        let leaves = [leaf(1, 11), leaf(2, 22), leaf(3, 33), leaf(4, 44)];
        let r = cset_root(&leaves, &h);
        let hs: Vec<Hash32> = leaves
            .iter()
            .map(|l| h.hash(&merkle_leaf_input(&l.idcom, &l.c)))
            .collect();
        let n01 = h.hash(&merkle_node_input(&hs[0], &hs[1]));
        let n23 = h.hash(&merkle_node_input(&hs[2], &hs[3]));
        let expected = h.hash(&merkle_node_input(&n01, &n23));
        assert_eq!(r, expected);
    }

    #[test]
    fn five_leaves_odd_levels_both_balanced() {
        let h = XorHasher;
        let leaves: Vec<CsetLeaf> = (1..=5u8).map(|i| leaf(i, i * 10)).collect();
        // Level 0: 5 leaves -> dup last -> 6
        // Level 1: 3 nodes -> dup last -> 4
        // Level 2: 2 nodes
        // Level 3: 1 root
        let r = cset_root(&leaves, &h);
        let hs: Vec<Hash32> = leaves
            .iter()
            .map(|l| h.hash(&merkle_leaf_input(&l.idcom, &l.c)))
            .collect();
        let n01 = h.hash(&merkle_node_input(&hs[0], &hs[1]));
        let n23 = h.hash(&merkle_node_input(&hs[2], &hs[3]));
        let n44 = h.hash(&merkle_node_input(&hs[4], &hs[4]));
        // Level 1: [n01, n23, n44] -> dup last -> [n01, n23, n44, n44]
        let m0 = h.hash(&merkle_node_input(&n01, &n23));
        let m1 = h.hash(&merkle_node_input(&n44, &n44));
        let expected = h.hash(&merkle_node_input(&m0, &m1));
        assert_eq!(r, expected);
    }

    #[test]
    fn sort_order_matters_when_inputs_unordered() {
        let h = XorHasher;
        let l0 = leaf(2, 20);
        let l1 = leaf(1, 10);
        // Passing an unsorted slice directly: root is deterministic but
        // not canonical.
        let root_unsorted = cset_root(&[l0, l1], &h);
        let mut sorted = [l0, l1];
        sorted.sort();
        let root_sorted = cset_root(&sorted, &h);
        assert_ne!(root_unsorted, root_sorted);
    }
}
