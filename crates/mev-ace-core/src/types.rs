//! Native MEV-ACE types and canonical signing/hashing input constructors.
//!
//! This module is the byte-level enforcement of [SPEC §4](../docs/SPEC.md)
//! (domain separation and message encoding). Higher layers MUST use the
//! constructors here when producing or verifying signatures and hashes;
//! ad-hoc concatenation is a recipe for cross-context confusion attacks.
//!
//! All multi-byte integers are big-endian per SPEC §3.

use core::fmt;

/// Length, in bytes, of a protocol hash digest. SPEC §3.
pub const HASH_LEN: usize = 32;

/// Length, in bytes, of an opening nonce. SPEC §6.4.
pub const NONCE_LEN: usize = 32;

// ---------------------------------------------------------------------------
// Domain separation tags (SPEC §4.2)
// ---------------------------------------------------------------------------

/// Domain separation tags from SPEC §4.2.
///
/// Each tag is a fixed ASCII byte string. Distinct tags coupled with fixed
/// per-context field structure provide domain separation: two distinct
/// `(context, fields)` pairs cannot produce identical byte strings except
/// by a collision in `H`.
pub mod tag {
    /// User commitment authentication and validator commit-receipt input.
    pub const COMMIT: &[u8] = b"mev-ace/commit";
    /// Validator open-receipt input.
    pub const OPEN: &[u8] = b"mev-ace/open";
    /// Admissible-set empty-tree marker (hashed directly to produce the
    /// `cset_root` of an empty admissible set).
    pub const CSET: &[u8] = b"mev-ace/cset";
    /// Admissible-set Merkle leaf input.
    ///
    /// Distinct from [`CSET_NODE`] so that the byte encoding of a leaf
    /// can never equal the byte encoding of an internal node. Without
    /// this separation an attacker could, in principle, exhibit a
    /// second-preimage by reinterpreting a node's `(left, right)` pair
    /// as a leaf's `(idcom, c)` pair.
    pub const CSET_LEAF: &[u8] = b"mev-ace/cset-leaf";
    /// Admissible-set Merkle internal-node input. See [`CSET_LEAF`] for
    /// the rationale behind the split tag.
    pub const CSET_NODE: &[u8] = b"mev-ace/cset-node";
    /// VDF evaluation input for a slot.
    pub const VDF_INPUT: &[u8] = b"mev-ace/vdf-input";
    /// Producer-signed proposal envelope input.
    pub const PROPOSAL: &[u8] = b"mev-ace/proposal";
    /// Commitment-payload hashing input (the input to `c = H(...)`).
    pub const PAYLOAD: &[u8] = b"mev-ace/payload";
    /// Identity-commitment hashing input.
    pub const IDCOM: &[u8] = b"mev-ace/idcom";
    /// Fisher–Yates rejection-sampling rng block input.
    pub const PERM: &[u8] = b"mev-ace/perm";
    /// Producer-omitted-set hashing input (used inside the proposal envelope).
    pub const OMIT: &[u8] = b"mev-ace/omit";
}

// ---------------------------------------------------------------------------
// Newtypes
// ---------------------------------------------------------------------------

/// 32-byte digest produced by the protocol's hash function.
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Hash32(pub [u8; HASH_LEN]);

/// User identity commitment. Always 32 bytes; equal to
/// `H("mev-ace/idcom" || alg || vk_auth)` per SPEC §5.2.
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Idcom(pub [u8; HASH_LEN]);

/// Slot number, encoded on the wire as `u64` big-endian. SPEC §3.
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Slot(pub u64);

/// 32-byte opening nonce sampled freshly per commitment. SPEC §6.4.
#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub struct Nonce(pub [u8; NONCE_LEN]);

/// Authentication signature algorithm identifier. SPEC §5.3.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
#[repr(u16)]
pub enum AuthAlg {
    /// ML-DSA-44 (FIPS 204). The default scheme.
    MlDsa44 = 0x0001,
    /// Ed25519. Test/integration use only; not post-quantum.
    Ed25519 = 0x0002,
}

impl AuthAlg {
    /// Return the wire encoding of the algorithm as a 2-byte big-endian
    /// unsigned integer.
    pub fn as_u16(self) -> u16 {
        self as u16
    }

    /// Decode an algorithm identifier from its 2-byte big-endian wire form.
    pub fn from_u16(v: u16) -> Option<Self> {
        match v {
            0x0001 => Some(Self::MlDsa44),
            0x0002 => Some(Self::Ed25519),
            _ => None,
        }
    }
}

/// Variable-length signature bytes. The exact length depends on the
/// underlying scheme.
#[derive(Clone, Eq, PartialEq, Hash)]
pub struct Signature(pub Vec<u8>);

/// Variable-length verification key bytes. The exact length depends on
/// the underlying scheme.
#[derive(Clone, Eq, PartialEq, Hash)]
pub struct VerificationKey(pub Vec<u8>);

// ---------------------------------------------------------------------------
// Debug impls (compact hex prefixes)
// ---------------------------------------------------------------------------

fn hex_prefix(bytes: &[u8]) -> String {
    let n = bytes.len().min(4);
    let mut s = String::with_capacity(n * 2 + 2);
    for b in &bytes[..n] {
        use core::fmt::Write;
        let _ = write!(&mut s, "{:02x}", b);
    }
    if bytes.len() > n {
        s.push('…');
    }
    s
}

impl fmt::Debug for Hash32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash32({})", hex_prefix(&self.0))
    }
}
impl fmt::Debug for Idcom {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Idcom({})", hex_prefix(&self.0))
    }
}
impl fmt::Debug for Nonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Nonce({})", hex_prefix(&self.0))
    }
}
impl fmt::Debug for Slot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Slot({})", self.0)
    }
}
impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature(len={}, {})", self.0.len(), hex_prefix(&self.0))
    }
}
impl fmt::Debug for VerificationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VerificationKey(len={}, {})", self.0.len(), hex_prefix(&self.0))
    }
}

// ---------------------------------------------------------------------------
// Signing / hashing input constructors (SPEC §4–§8)
// ---------------------------------------------------------------------------

/// Build the canonical signing input for a commit message.
///
/// This input is signed by the user under their authentication key
/// (SPEC §6.1) **and** by every validator that issues a commit receipt
/// (SPEC §6.2). The two signing inputs are byte-identical by design.
///
/// `max_fee` is the user-chosen fee ceiling (16-byte big-endian). The
/// commitment deposit is `max(max_fee, min_commit_deposit)`, so the
/// field is covered by both the user signature and every receipt. A
/// commit certificate carries `sig_user`, and the chain checks it before
/// debiting the deposit.
///
/// `chain_id` (8-byte big-endian) is the host chain's identifier, supplied
/// by the verifier from its own configuration. Because `sig_user`
/// authorises a deposit debit, a commitment signed for one chain (for
/// example a testnet) must not verify on another chain that shares
/// identities and batch numbering. The ACE deployment uses its EVM-style
/// chain id (`122776` mainnet, `122766` testnet, a distinct value for the
/// local devnet): wallets already know it and the runtime carries it in
/// every execution domain, whereas the genesis hash would have to be
/// fetched by every wallet.
pub fn commit_signing_input(
    chain_id: u64,
    idcom: &Idcom,
    c: &Hash32,
    slot: Slot,
    max_fee: u128,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(tag::COMMIT.len() + 8 + HASH_LEN + HASH_LEN + 8 + 16);
    buf.extend_from_slice(tag::COMMIT);
    buf.extend_from_slice(&chain_id.to_be_bytes());
    buf.extend_from_slice(&idcom.0);
    buf.extend_from_slice(&c.0);
    buf.extend_from_slice(&slot.0.to_be_bytes());
    buf.extend_from_slice(&max_fee.to_be_bytes());
    buf
}

/// Build the canonical signing input for a validator open receipt. SPEC §6.5.
pub fn open_signing_input(idcom: &Idcom, c: &Hash32, slot: Slot) -> Vec<u8> {
    let mut buf = Vec::with_capacity(tag::OPEN.len() + HASH_LEN + HASH_LEN + 8);
    buf.extend_from_slice(tag::OPEN);
    buf.extend_from_slice(&idcom.0);
    buf.extend_from_slice(&c.0);
    buf.extend_from_slice(&slot.0.to_be_bytes());
    buf
}

/// Build the input to `H` for computing a commitment hash `c`. SPEC §6.4.
///
/// `tx` is the host-chain transaction payload (variable length); placing
/// the variable-length field early in the input is safe because the
/// receiver always rebuilds the same byte string from the same `(tx, r,
/// idcom, slot)` tuple — the encoding only needs to be deterministic, not
/// parseable.
pub fn payload_hash_input(tx: &[u8], r: &Nonce, idcom: &Idcom, slot: Slot) -> Vec<u8> {
    let mut buf =
        Vec::with_capacity(tag::PAYLOAD.len() + tx.len() + NONCE_LEN + HASH_LEN + 8);
    buf.extend_from_slice(tag::PAYLOAD);
    buf.extend_from_slice(tx);
    buf.extend_from_slice(&r.0);
    buf.extend_from_slice(&idcom.0);
    buf.extend_from_slice(&slot.0.to_be_bytes());
    buf
}

/// Build the input to `H` for computing an `idcom` from an authentication
/// verification key. SPEC §5.2.
pub fn idcom_hash_input(alg: AuthAlg, vk_auth: &VerificationKey) -> Vec<u8> {
    let mut buf = Vec::with_capacity(tag::IDCOM.len() + 2 + vk_auth.0.len());
    buf.extend_from_slice(tag::IDCOM);
    buf.extend_from_slice(&alg.as_u16().to_be_bytes());
    buf.extend_from_slice(&vk_auth.0);
    buf
}

/// Build the preimage that SPEC §6.7 hashes to produce the VDF input.
///
/// The preimage alone is **not** the VDF input — SPEC §6.7 requires
///
/// ```text
/// vdf_input = H("mev-ace/vdf-input" || prev_block_hash || cset_root || slot)
/// ```
///
/// In the batched profile (SPEC §7.5) `prev_block_hash` is the hash of the
/// closing block `F_b − 1` and `slot` is the freeze height `F_b`.
///
/// This function returns the bytes under `H(...)`. Most callers should use
/// [`vdf_input`], which applies the outer hash and returns the 32-byte
/// value that is actually fed to the [`DelayFunction`](crate::traits::DelayFunction).
/// The raw preimage is exposed only so that test helpers and debug
/// tooling can cross-check their hashing.
pub fn vdf_input_preimage(
    prev_block_hash: &Hash32,
    cset_root: &Hash32,
    slot: Slot,
) -> Vec<u8> {
    let mut buf =
        Vec::with_capacity(tag::VDF_INPUT.len() + HASH_LEN + HASH_LEN + 8);
    buf.extend_from_slice(tag::VDF_INPUT);
    buf.extend_from_slice(&prev_block_hash.0);
    buf.extend_from_slice(&cset_root.0);
    buf.extend_from_slice(&slot.0.to_be_bytes());
    buf
}

/// Build the 32-byte VDF input for a slot. SPEC §6.7.
///
/// The concrete input fed to `DelayFunction::eval` / `verify` is the
/// hash of the preimage returned by [`vdf_input_preimage`], **not** the
/// preimage itself. Wrapping it in an outer `H(...)` gives the VDF a
/// fixed-length (32-byte) input regardless of the underlying hash
/// function and matches the wire-level definition in SPEC §6.7.
pub fn vdf_input(
    prev_block_hash: &Hash32,
    cset_root: &Hash32,
    slot: Slot,
    hasher: &dyn crate::traits::Hasher,
) -> Hash32 {
    hasher.hash(&vdf_input_preimage(prev_block_hash, cset_root, slot))
}

/// Build the Merkle leaf input for an admissible commitment. SPEC §6.6.
///
/// Uses [`tag::CSET_LEAF`] as the domain-separation prefix so that leaf
/// inputs can never collide byte-wise with internal-node inputs built
/// by [`merkle_node_input`].
pub fn merkle_leaf_input(idcom: &Idcom, c: &Hash32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(tag::CSET_LEAF.len() + HASH_LEN + HASH_LEN);
    buf.extend_from_slice(tag::CSET_LEAF);
    buf.extend_from_slice(&idcom.0);
    buf.extend_from_slice(&c.0);
    buf
}

/// Build the Merkle internal-node input. SPEC §6.6.
///
/// Uses [`tag::CSET_NODE`] as the domain-separation prefix; see
/// [`merkle_leaf_input`] for the second-preimage argument.
pub fn merkle_node_input(left: &Hash32, right: &Hash32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(tag::CSET_NODE.len() + HASH_LEN + HASH_LEN);
    buf.extend_from_slice(tag::CSET_NODE);
    buf.extend_from_slice(&left.0);
    buf.extend_from_slice(&right.0);
    buf
}

/// Build a single rng block input for the Fisher–Yates rejection-sampling
/// procedure. SPEC §8.
///
/// `position` is the swap target index `i` and `counter` is the
/// rejection-sampling retry counter starting at zero.
pub fn perm_rng_input(seed: &Hash32, position: u32, counter: u64) -> Vec<u8> {
    let mut buf = Vec::with_capacity(tag::PERM.len() + HASH_LEN + 4 + 8);
    buf.extend_from_slice(tag::PERM);
    buf.extend_from_slice(&seed.0);
    buf.extend_from_slice(&position.to_be_bytes());
    buf.extend_from_slice(&counter.to_be_bytes());
    buf
}

/// Build the byte string that SPEC §6.8 hashes as the `sigma` component of
/// a proposal envelope signature.
///
/// `sigma_serialized` is the fixed-width big-endian concatenation of every
/// permutation element. No length prefix is required because the verifier
/// reconstructs the same byte string from the same in-memory vector.
pub fn proposal_sigma_hash_input(sigma: &[u32]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(tag::PERM.len() + sigma.len() * 4);
    buf.extend_from_slice(tag::PERM);
    for entry in sigma {
        buf.extend_from_slice(&entry.to_be_bytes());
    }
    buf
}

/// Build the byte string that SPEC §6.8 hashes as the `omitted` component of
/// a proposal envelope signature.
///
/// `omitted_serialized` is the concatenation of the 32-byte `idcom`s in the
/// order they appear on the wire.
pub fn proposal_omitted_hash_input(omitted: &[Idcom]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(tag::OMIT.len() + omitted.len() * HASH_LEN);
    buf.extend_from_slice(tag::OMIT);
    for idcom in omitted {
        buf.extend_from_slice(&idcom.0);
    }
    buf
}

/// Build the canonical proposal-envelope signing input from SPEC §6.8.
///
/// The producer signs only the envelope fields, not the full admissible or
/// executable sets:
///
/// ```text
/// "mev-ace/proposal" || slot || cset_root || H(vdf_seed) || H(vdf_proof) ||
/// H("mev-ace/perm" || sigma_serialized) || H("mev-ace/omit" || omitted_serialized)
/// ```
pub fn proposal_signing_input(
    slot: Slot,
    cset_root: &Hash32,
    vdf_seed: &Hash32,
    vdf_proof: &[u8],
    sigma: &[u32],
    omitted: &[Idcom],
    hasher: &dyn crate::traits::Hasher,
) -> Vec<u8> {
    let sigma_hash = hasher.hash(&proposal_sigma_hash_input(sigma));
    let omitted_hash = hasher.hash(&proposal_omitted_hash_input(omitted));
    let hashed_seed = hasher.hash(&vdf_seed.0);
    let hashed_proof = hasher.hash(vdf_proof);

    let mut buf = Vec::with_capacity(tag::PROPOSAL.len() + 8 + (HASH_LEN * 5));
    buf.extend_from_slice(tag::PROPOSAL);
    buf.extend_from_slice(&slot.0.to_be_bytes());
    buf.extend_from_slice(&cset_root.0);
    buf.extend_from_slice(&hashed_seed.0);
    buf.extend_from_slice(&hashed_proof.0);
    buf.extend_from_slice(&sigma_hash.0);
    buf.extend_from_slice(&omitted_hash.0);
    buf
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commit_signing_input_layout() {
        let idcom = Idcom([0x11; 32]);
        let c = Hash32([0x22; 32]);
        let slot = Slot(0xDEAD_BEEF_CAFE_F00D);
        let input = commit_signing_input(122_776, &idcom, &c, slot, 0x0102);
        assert_eq!(input.len(), 14 + 8 + 32 + 32 + 8 + 16);
        assert_eq!(&input[..14], b"mev-ace/commit");
        assert_eq!(&input[14..22], &122_776u64.to_be_bytes());
        assert_eq!(&input[22..54], &[0x11; 32]);
        assert_eq!(&input[54..86], &[0x22; 32]);
        assert_eq!(
            &input[86..94],
            &[0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xF0, 0x0D]
        );
        assert_eq!(&input[94..], &0x0102u128.to_be_bytes());
    }

    #[test]
    fn commit_signing_input_covers_max_fee_and_chain_id() {
        let idcom = Idcom([0x11; 32]);
        let c = Hash32([0x22; 32]);
        let base = commit_signing_input(1, &idcom, &c, Slot(1), 10);
        assert_ne!(base, commit_signing_input(1, &idcom, &c, Slot(1), 11));
        assert_ne!(base, commit_signing_input(2, &idcom, &c, Slot(1), 10));
    }

    #[test]
    fn open_signing_input_layout() {
        let idcom = Idcom([0x33; 32]);
        let c = Hash32([0x44; 32]);
        let slot = Slot(1);
        let input = open_signing_input(&idcom, &c, slot);
        assert_eq!(input.len(), 12 + 32 + 32 + 8);
        assert_eq!(&input[..12], b"mev-ace/open");
    }

    #[test]
    fn commit_and_open_inputs_differ() {
        let idcom = Idcom([0x55; 32]);
        let c = Hash32([0x66; 32]);
        let slot = Slot(7);
        let commit = commit_signing_input(1, &idcom, &c, slot, 0);
        let open = open_signing_input(&idcom, &c, slot);
        assert_ne!(commit, open);
    }

    #[test]
    fn payload_hash_input_layout() {
        let tx = b"hello";
        let r = Nonce([0x77; 32]);
        let idcom = Idcom([0x88; 32]);
        let slot = Slot(42);
        let input = payload_hash_input(tx, &r, &idcom, slot);
        assert_eq!(input.len(), 15 + tx.len() + 32 + 32 + 8);
        assert_eq!(&input[..15], b"mev-ace/payload");
        assert_eq!(&input[15..20], tx);
    }

    #[test]
    fn idcom_hash_input_layout() {
        let vk = VerificationKey(vec![0xAB; 1312]); // ML-DSA-44 length
        let input = idcom_hash_input(AuthAlg::MlDsa44, &vk);
        assert_eq!(input.len(), 13 + 2 + 1312);
        assert_eq!(&input[..13], b"mev-ace/idcom");
        assert_eq!(&input[13..15], &[0x00, 0x01]);
    }

    #[test]
    fn vdf_input_preimage_layout() {
        let prev = Hash32([0x10; 32]);
        let root = Hash32([0x20; 32]);
        let slot = Slot(99);
        let preimage = vdf_input_preimage(&prev, &root, slot);
        assert_eq!(preimage.len(), 17 + 32 + 32 + 8);
        assert_eq!(&preimage[..17], b"mev-ace/vdf-input");
    }

    #[test]
    fn vdf_input_is_hash_of_preimage() {
        use crate::traits::Hasher;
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
        let h = ToyHasher;
        let prev = Hash32([0x10; 32]);
        let root = Hash32([0x20; 32]);
        let slot = Slot(99);
        let expected = h.hash(&vdf_input_preimage(&prev, &root, slot));
        assert_eq!(vdf_input(&prev, &root, slot, &h), expected);
    }

    #[test]
    fn merkle_inputs_use_distinct_domain_tags() {
        let leaf = merkle_leaf_input(&Idcom([0x01; 32]), &Hash32([0x02; 32]));
        let node = merkle_node_input(&Hash32([0x03; 32]), &Hash32([0x04; 32]));
        assert_eq!(&leaf[..17], b"mev-ace/cset-leaf");
        assert_eq!(&node[..17], b"mev-ace/cset-node");
        assert_ne!(leaf, node);
        // With distinct ASCII tags it is impossible to construct a leaf
        // byte-sequence that coincides with a node byte-sequence or vice
        // versa — the prefixes differ in bytes [13..17].
        assert_ne!(&leaf[..17], &node[..17]);
    }

    #[test]
    fn merkle_leaf_and_node_cannot_collide_byte_wise() {
        // Even with attacker-controlled 32-byte fields, the first 17
        // bytes force a mismatch.
        let leaf = merkle_leaf_input(&Idcom([0xFF; 32]), &Hash32([0xFF; 32]));
        let node = merkle_node_input(&Hash32([0xFF; 32]), &Hash32([0xFF; 32]));
        assert_ne!(leaf, node);
    }

    #[test]
    fn perm_rng_input_layout() {
        let seed = Hash32([0xCC; 32]);
        let input = perm_rng_input(&seed, 5, 7);
        assert_eq!(input.len(), 12 + 32 + 4 + 8);
        assert_eq!(&input[..12], b"mev-ace/perm");
        assert_eq!(&input[12..44], &[0xCC; 32]);
        assert_eq!(&input[44..48], &[0, 0, 0, 5]);
        assert_eq!(&input[48..], &[0, 0, 0, 0, 0, 0, 0, 7]);
    }

    #[test]
    fn auth_alg_round_trip() {
        for alg in [AuthAlg::MlDsa44, AuthAlg::Ed25519] {
            assert_eq!(AuthAlg::from_u16(alg.as_u16()), Some(alg));
        }
        assert_eq!(AuthAlg::from_u16(0x0000), None);
        assert_eq!(AuthAlg::from_u16(0xFFFF), None);
    }

    #[test]
    fn proposal_signing_input_layout() {
        use crate::traits::Hasher;

        struct ToyHasher;
        impl Hasher for ToyHasher {
            fn hash(&self, input: &[u8]) -> Hash32 {
                let mut out = [0u8; 32];
                for (i, b) in input.iter().enumerate() {
                    out[i % 32] ^= *b;
                }
                Hash32(out)
            }
        }

        let hasher = ToyHasher;
        let slot = Slot(9);
        let cset_root = Hash32([0x11; 32]);
        let vdf_seed = Hash32([0x22; 32]);
        let vdf_proof = vec![0x33; 5];
        let sigma = vec![3, 1, 4];
        let omitted = vec![Idcom([0x44; 32]), Idcom([0x55; 32])];

        let input = proposal_signing_input(
            slot,
            &cset_root,
            &vdf_seed,
            &vdf_proof,
            &sigma,
            &omitted,
            &hasher,
        );

        assert_eq!(input.len(), 16 + 8 + (32 * 5));
        assert_eq!(&input[..16], b"mev-ace/proposal");
        assert_eq!(&input[16..24], &slot.0.to_be_bytes());
        assert_eq!(&input[24..56], &cset_root.0);
        assert_eq!(&input[56..88], &hasher.hash(&vdf_seed.0).0);
        assert_eq!(&input[88..120], &hasher.hash(&vdf_proof).0);
        assert_eq!(
            &input[120..152],
            &hasher.hash(&proposal_sigma_hash_input(&sigma)).0
        );
        assert_eq!(
            &input[152..184],
            &hasher.hash(&proposal_omitted_hash_input(&omitted)).0
        );
    }

    #[test]
    fn distinct_tags_for_distinct_contexts() {
        // Sanity check the tag table.
        let tags = [
            tag::COMMIT,
            tag::OPEN,
            tag::CSET,
            tag::CSET_LEAF,
            tag::CSET_NODE,
            tag::VDF_INPUT,
            tag::PROPOSAL,
            tag::PAYLOAD,
            tag::IDCOM,
            tag::PERM,
            tag::OMIT,
        ];
        for (i, a) in tags.iter().enumerate() {
            for b in &tags[i + 1..] {
                assert_ne!(a, b, "duplicate tag");
            }
        }
    }
}
