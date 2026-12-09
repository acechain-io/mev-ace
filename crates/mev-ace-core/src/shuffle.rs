//! Seeded Fisher–Yates shuffle with rejection sampling.
//!
//! This module implements the permutation-derivation procedure in SPEC §8.
//! Given the 32-byte VDF seed and the size `m` of the admissible set, it
//! produces the canonical execution permutation `σ ∈ S_m`.
//!
//! ## Why rejection sampling?
//!
//! A naive `x % bound` over 64 random bits is slightly biased toward small
//! values when `bound` does not divide `2^64`. Rejection sampling discards
//! the biased tail, producing exact uniform samples at the cost of a small
//! expected number of retries (less than 2 per sample in the worst case).
//!
//! ## Retry cap
//!
//! Under a well-behaved hasher the rejection loop terminates with
//! overwhelming probability in O(1) rounds; the expected retry count is
//! bounded by `2 - 2/bound`. We still cap the loop at
//! [`MAX_REJECTION_ROUNDS`] rounds to guarantee forward progress even if a
//! pathological or adversarial hasher keeps returning biased-tail samples.
//! The cap is chosen so that the per-sample failure probability under a
//! uniform random oracle is at most 2⁻⁶⁴, i.e. overwhelmingly small for
//! any non-degenerate bound.

use crate::traits::Hasher;
use crate::types::{perm_rng_input, Hash32};

/// Maximum number of rejection-sampling rounds allowed per
/// [`uniform_below`] call. With a uniform random oracle the per-round
/// rejection probability is below 1/2, so 128 rounds bound the overall
/// failure at ≈ 2⁻¹²⁸ — far smaller than any cryptographic security
/// margin we care about. If this is ever hit in production it indicates
/// a bug in the `Hasher` implementation, not an exceptional branch.
pub const MAX_REJECTION_ROUNDS: u64 = 128;

/// Produce the canonical execution permutation over `m` elements from a
/// 32-byte VDF seed. SPEC §8.
///
/// The output is a `Vec<u32>` of length `m` where each index in `[0, m)`
/// appears exactly once. For `m == 0` the output is empty; for `m == 1`
/// it is `[0]`.
pub fn fisher_yates(seed: &Hash32, m: u32, hasher: &dyn Hasher) -> Vec<u32> {
    let mut a: Vec<u32> = (0..m).collect();
    if m < 2 {
        return a;
    }
    for i in (1..m).rev() {
        let bound = (i as u64) + 1;
        let j = uniform_below(seed, i, bound, hasher) as usize;
        a.swap(i as usize, j);
    }
    a
}

/// Uniformly sample an integer in `[0, bound)` from `seed` and `position`
/// via rejection sampling over the high-order 64 bits of successive
/// domain-separated hash blocks. SPEC §8.
///
/// Panics if `bound == 0`, or if the rejection loop exceeds
/// [`MAX_REJECTION_ROUNDS`] rounds without finding an accepted sample
/// (indicating a broken `Hasher`).
pub fn uniform_below(
    seed: &Hash32,
    position: u32,
    bound: u64,
    hasher: &dyn Hasher,
) -> u64 {
    assert!(bound > 0, "uniform_below: bound must be positive");

    if bound == 1 {
        return 0;
    }

    // rem = 2^64 mod bound, computed without overflowing u64:
    //   u64::MAX + 1 = 2^64
    //   (u64::MAX % bound + 1) % bound = 2^64 mod bound
    let rem = (u64::MAX % bound).wrapping_add(1) % bound;

    for counter in 0..MAX_REJECTION_ROUNDS {
        let input = perm_rng_input(seed, position, counter);
        let block = hasher.hash(&input);
        // High-order 8 bytes, big-endian.
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&block.0[..8]);
        let x = u64::from_be_bytes(buf);

        // Accept iff x is in the first `floor(2^64 / bound) * bound` values.
        // That region is `[0, 2^64 - rem)`. When rem == 0, bound divides
        // 2^64 and every x is accepted.
        if rem == 0 || x <= u64::MAX - rem {
            return x % bound;
        }
    }
    panic!(
        "uniform_below exceeded {} rejection rounds; the supplied Hasher is \
         either biased or broken",
        MAX_REJECTION_ROUNDS
    );
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic non-cryptographic test hasher: FNV-1a over the input
    /// to get a 64-bit digest, then xorshift-expand to 32 bytes. Not
    /// uniform enough to be a real hash, but mixes well enough that the
    /// shuffle statistical smoke tests pass.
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

    fn seed(byte: u8) -> Hash32 {
        Hash32([byte; 32])
    }

    // === fisher_yates ===

    #[test]
    fn empty_input() {
        let h = ToyHasher;
        assert_eq!(fisher_yates(&seed(0), 0, &h), Vec::<u32>::new());
    }

    #[test]
    fn single_element() {
        let h = ToyHasher;
        assert_eq!(fisher_yates(&seed(0), 1, &h), vec![0]);
    }

    #[test]
    fn output_is_a_permutation() {
        let h = ToyHasher;
        let out = fisher_yates(&seed(0xAB), 10, &h);
        assert_eq!(out.len(), 10);
        let mut sorted = out.clone();
        sorted.sort();
        assert_eq!(sorted, (0..10u32).collect::<Vec<_>>());
    }

    #[test]
    fn deterministic_for_same_seed() {
        let h = ToyHasher;
        let a = fisher_yates(&seed(0x42), 20, &h);
        let b = fisher_yates(&seed(0x42), 20, &h);
        assert_eq!(a, b);
    }

    #[test]
    fn distinct_seeds_give_distinct_permutations() {
        let h = ToyHasher;
        let a = fisher_yates(&seed(0x01), 20, &h);
        let b = fisher_yates(&seed(0x02), 20, &h);
        assert_ne!(a, b);
    }

    #[test]
    fn larger_permutation_is_valid() {
        let h = ToyHasher;
        let out = fisher_yates(&seed(0x99), 100, &h);
        assert_eq!(out.len(), 100);
        let mut seen = [false; 100];
        for v in out {
            assert!(!seen[v as usize], "duplicate {}", v);
            seen[v as usize] = true;
        }
        assert!(seen.iter().all(|s| *s));
    }

    // === uniform_below ===

    #[test]
    fn uniform_below_bound_one_always_zero() {
        let h = ToyHasher;
        for pos in 0..32u32 {
            assert_eq!(uniform_below(&seed(0), pos, 1, &h), 0);
        }
    }

    #[test]
    fn uniform_below_stays_in_range() {
        let h = ToyHasher;
        for pos in 0..32u32 {
            let v = uniform_below(&seed(pos as u8), pos, 7, &h);
            assert!(v < 7, "out of range: {}", v);
        }
    }

    #[test]
    fn uniform_below_distinct_positions_diverge() {
        let h = ToyHasher;
        let s = seed(0xBB);
        let a = uniform_below(&s, 0, 1_000_000, &h);
        let b = uniform_below(&s, 1, 1_000_000, &h);
        // Extremely unlikely to collide for distinct positions with a
        // non-trivial hasher.
        assert_ne!(a, b);
    }

    #[test]
    fn uniform_below_divisor_of_two_pow_64_accepts_all() {
        // When `bound` divides 2^64 (any power of two), the fast path
        // `rem == 0` skips rejection entirely. Smoke-test that the result
        // is in range for a representative sample.
        let h = ToyHasher;
        for pos in 0..16u32 {
            let v = uniform_below(&seed(pos as u8), pos, 256, &h);
            assert!(v < 256);
        }
    }

    // === statistical smoke test ===

    #[test]
    fn fisher_yates_covers_all_positions_across_seeds() {
        // For m = 4 across many seeds, every element should appear at
        // every position at least once. This is not a distribution test,
        // just a liveness check that no position is stuck.
        let h = ToyHasher;
        let m = 4usize;
        let mut seen = vec![[false; 4]; m]; // seen[position][element]
        for s in 0..=255u8 {
            let out = fisher_yates(&seed(s), m as u32, &h);
            for (pos, &elem) in out.iter().enumerate() {
                seen[pos][elem as usize] = true;
            }
        }
        for row in &seen {
            assert!(
                row.iter().all(|b| *b),
                "some element never landed at some position across 256 seeds"
            );
        }
    }
}
