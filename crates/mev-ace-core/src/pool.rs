//! Commit and open pools for a single MEV-ACE slot.
//!
//! The pools are the validator's local view of the slot's state. They are
//! append-only within a slot and enforce the rejection rules in SPEC §6.1
//! and §6.4. Receipt aggregation is tracked here so callers can ask "is
//! commitment X certified?" in O(1).
//!
//! Both pools are `Send` but **not** interior-mutable: callers (or the
//! state machine in `state.rs`) must take a mutable reference to insert.
//! This keeps the pool free of lock contention and lets the integrating
//! chain choose its own concurrency model.

use std::collections::HashMap;

use crate::canonical::CsetLeaf;
use crate::messages::{Commitment, CommitReceipt, Opening, OpenReceipt};
use crate::traits::{BondedIdentityStore, SignatureRegistry, ValidatorSet};
use crate::types::{
    commit_signing_input, open_signing_input, Hash32, Idcom, Slot,
};

/// Sum the weights of the (already verified, distinct) receipt signers and
/// apply the quorum rule.
fn has_receipt_quorum<'a>(
    signers: impl Iterator<Item = &'a u32>,
    validators: &dyn ValidatorSet,
) -> bool {
    let weight = signers
        .filter_map(|i| validators.validator_weight(*i))
        .fold(0u64, |acc, w| acc.saturating_add(w));
    validators.has_quorum(weight)
}

// ---------------------------------------------------------------------------
// Commit pool
// ---------------------------------------------------------------------------

/// A single commit-pool entry.
#[derive(Clone, Debug)]
pub struct CommitEntry {
    /// The commitment that was admitted.
    pub commitment: Commitment,
    /// Receipts collected so far, indexed by validator index to prevent
    /// double-counting. The map is small in practice (|validator set|).
    receipts: HashMap<u32, CommitReceipt>,
}

impl CommitEntry {
    /// Number of distinct-validator receipts currently held.
    pub fn receipt_count(&self) -> usize {
        self.receipts.len()
    }

    /// Return an iterator over the held receipts.
    pub fn receipts(&self) -> impl Iterator<Item = &CommitReceipt> {
        self.receipts.values()
    }

    /// Return `true` iff the held receipts' signers form a quorum of
    /// `validators` (more than two thirds of the weight), making the
    /// commitment certified per SPEC §6.3.
    pub fn is_certified(&self, validators: &dyn ValidatorSet) -> bool {
        has_receipt_quorum(self.receipts.keys(), validators)
    }
}

/// Result of inserting a commitment into [`CommitPool`].
#[derive(Debug, Eq, PartialEq)]
pub enum CommitInsertOutcome {
    /// The commitment passed all checks and was added to the pool.
    Admitted,
    /// A byte-identical commitment was already present. The pool is
    /// unchanged and the call is idempotent. SPEC §6.1 rule 5.
    Duplicate,
    /// The commitment was rejected; see the reason.
    Rejected(CommitRejectReason),
}

/// Reasons a commitment can be rejected at pool insertion time.
///
/// These map to the numbered rules in SPEC §6.1.
#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum CommitRejectReason {
    /// Commitment targets a slot other than the pool's slot.
    #[error("wrong slot: expected {expected:?}, got {actual:?}")]
    WrongSlot {
        /// Pool slot.
        expected: Slot,
        /// Commitment slot.
        actual: Slot,
    },
    /// The identity is not registered or not active in this slot.
    #[error("identity inactive")]
    IdentityInactive,
    /// The identity's algorithm does not match the configured signature
    /// scheme.
    #[error("algorithm mismatch")]
    AlgorithmMismatch,
    /// `sig_user` failed verification under the registered `vk_auth`.
    #[error("invalid user signature")]
    InvalidSignature,
    /// The identity has already submitted `quota` commitments this slot.
    #[error("per-identity quota exceeded")]
    QuotaExceeded,
    /// The pool has reached the global `max_size` cap configured via
    /// [`CommitPool::with_max_size`] (SPEC §13
    /// `max_admissible_set_size`). New commitments are dropped until the
    /// next slot.
    #[error("commit pool full")]
    PoolFull,
    /// A different commitment with the same `(idcom, c)` exists. This
    /// should be impossible under honest behavior because `c` is a hash;
    /// it indicates a hash collision or a bug.
    #[error("hash collision on (idcom, c)")]
    HashCollision,
}

/// The commit pool for a single slot.
#[derive(Debug)]
pub struct CommitPool {
    chain_id: u64,
    slot: Slot,
    quota: usize,
    max_size: usize,
    entries: HashMap<(Idcom, Hash32), CommitEntry>,
    per_identity_count: HashMap<Idcom, usize>,
}

impl CommitPool {
    /// Create an empty pool for `slot` on chain `chain_id` (the
    /// `commit_signing_input` chain identifier) with per-identity
    /// `quota` = ℓ and an **unbounded** global size.
    ///
    /// This constructor is retained for tests and legacy callers. New
    /// production code SHOULD use [`CommitPool::with_max_size`] to
    /// enforce the global DoS cap mandated by SPEC §13
    /// (`max_admissible_set_size`).
    pub fn new(chain_id: u64, slot: Slot, quota: usize) -> Self {
        Self::with_max_size(chain_id, slot, quota, usize::MAX)
    }

    /// Create an empty pool for `slot` on chain `chain_id` with
    /// per-identity `quota` = ℓ and a global size cap of `max_size`
    /// entries.
    ///
    /// `max_size` is the SPEC §13 `max_admissible_set_size` parameter:
    /// once the pool holds `max_size` distinct commitments, further
    /// insertions are rejected with
    /// [`CommitRejectReason::PoolFull`] until the slot ends.
    /// Pass `usize::MAX` to disable the cap.
    pub fn with_max_size(chain_id: u64, slot: Slot, quota: usize, max_size: usize) -> Self {
        Self {
            chain_id,
            slot,
            quota,
            max_size,
            entries: HashMap::new(),
            per_identity_count: HashMap::new(),
        }
    }

    /// Pool slot.
    pub fn slot(&self) -> Slot {
        self.slot
    }

    /// Per-identity quota `ℓ`.
    pub fn quota(&self) -> usize {
        self.quota
    }

    /// Global size cap (`SPEC §13 max_admissible_set_size`).
    pub fn max_size(&self) -> usize {
        self.max_size
    }

    /// Number of commitments currently in the pool.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the pool is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Look up a commit entry by `(idcom, c)`.
    pub fn get(&self, idcom: &Idcom, c: &Hash32) -> Option<&CommitEntry> {
        self.entries.get(&(*idcom, *c))
    }

    /// Insert a commitment, running all SPEC §6.1 rejection rules.
    ///
    /// The identity's declared algorithm determines which verifier inside
    /// `signatures` is invoked against `sig_user`. If the registry lacks a
    /// scheme for the identity's algorithm, the commitment is rejected with
    /// [`CommitRejectReason::AlgorithmMismatch`].
    pub fn insert(
        &mut self,
        commitment: Commitment,
        identities: &dyn BondedIdentityStore,
        signatures: &dyn SignatureRegistry,
    ) -> CommitInsertOutcome {
        // Rule 2: slot match.
        if commitment.slot != self.slot {
            return CommitInsertOutcome::Rejected(CommitRejectReason::WrongSlot {
                expected: self.slot,
                actual: commitment.slot,
            });
        }

        let key = (commitment.idcom, commitment.c);

        // Rule 5: idempotent rebroadcast. If byte-equal, silently drop.
        if let Some(existing) = self.entries.get(&key) {
            if existing.commitment == commitment {
                return CommitInsertOutcome::Duplicate;
            } else {
                // Same (idcom, c) but different signature, slot or
                // max_fee bytes. Under collision resistance this is
                // unreachable for honest users; surface it rather than
                // silently accept. Refusing the second version is also
                // what keeps two different `max_fee` values for one
                // `(idcom, c)` from both reaching a quorum: two quorums of
                // more than 2/3 of the weight share an honest signer.
                return CommitInsertOutcome::Rejected(CommitRejectReason::HashCollision);
            }
        }

        // SPEC §13 global DoS cap: reject new commitments once the pool
        // is at capacity. Checked before any signature work so that a
        // flooded pool costs an adversary O(1) per rejected commitment.
        if self.entries.len() >= self.max_size {
            return CommitInsertOutcome::Rejected(CommitRejectReason::PoolFull);
        }

        // Rule 1: identity must be registered and active for this slot.
        let record = match identities.get(&commitment.idcom) {
            Some(r) if r.is_active_at(self.slot) => r,
            _ => {
                return CommitInsertOutcome::Rejected(CommitRejectReason::IdentityInactive);
            }
        };

        // Rule 3a: identity's algorithm must be supported by the registry.
        let scheme = match signatures.scheme_for(record.alg) {
            Some(s) => s,
            None => {
                return CommitInsertOutcome::Rejected(CommitRejectReason::AlgorithmMismatch);
            }
        };

        // Rule 4: quota.
        let count = self.per_identity_count.get(&commitment.idcom).copied().unwrap_or(0);
        if count >= self.quota {
            return CommitInsertOutcome::Rejected(CommitRejectReason::QuotaExceeded);
        }

        // Rule 3b: signature verifies under registered vk_auth.
        let msg = commit_signing_input(
            self.chain_id,
            &commitment.idcom,
            &commitment.c,
            commitment.slot,
            commitment.max_fee,
        );
        if !scheme.verify(&record.vk_auth, &msg, &commitment.sig_user) {
            return CommitInsertOutcome::Rejected(CommitRejectReason::InvalidSignature);
        }

        // All checks passed. Insert.
        self.entries.insert(
            key,
            CommitEntry {
                commitment,
                receipts: HashMap::new(),
            },
        );
        *self.per_identity_count.entry(key.0).or_insert(0) += 1;
        CommitInsertOutcome::Admitted
    }

    /// Attach a commit receipt to an existing pool entry. The receipt is
    /// dispatched to the signature backend matching the *validator's* own
    /// algorithm (via [`ValidatorSet::validator_alg`]), so heterogeneous
    /// validator sets work transparently.
    pub fn add_receipt(
        &mut self,
        idcom: &Idcom,
        c: &Hash32,
        receipt: CommitReceipt,
        validators: &dyn ValidatorSet,
        signatures: &dyn SignatureRegistry,
    ) -> CommitReceiptOutcome {
        let entry = match self.entries.get_mut(&(*idcom, *c)) {
            Some(e) => e,
            None => return CommitReceiptOutcome::NoSuchCommitment,
        };

        if entry.receipts.contains_key(&receipt.validator_idx) {
            return CommitReceiptOutcome::DuplicateValidator;
        }

        let vk = match validators.validator_key(receipt.validator_idx) {
            Some(vk) => vk,
            None => return CommitReceiptOutcome::ValidatorIndexOutOfRange,
        };

        let alg = match validators.validator_alg(receipt.validator_idx) {
            Some(a) => a,
            None => return CommitReceiptOutcome::ValidatorIndexOutOfRange,
        };
        let scheme = match signatures.scheme_for(alg) {
            Some(s) => s,
            None => return CommitReceiptOutcome::AlgorithmMismatch,
        };

        let msg =
            commit_signing_input(self.chain_id, idcom, c, self.slot, entry.commitment.max_fee);
        if !scheme.verify(vk, &msg, &receipt.sig_val) {
            return CommitReceiptOutcome::InvalidSignature;
        }

        entry.receipts.insert(receipt.validator_idx, receipt);
        CommitReceiptOutcome::Aggregated {
            total: entry.receipts.len(),
            threshold_met: entry.is_certified(validators),
        }
    }

    /// Iterate over the certified commitments: those whose receipts form
    /// a quorum of `validators`.
    pub fn certified<'a>(
        &'a self,
        validators: &'a dyn ValidatorSet,
    ) -> impl Iterator<Item = &'a CommitEntry> + 'a {
        self.entries.values().filter(move |e| e.is_certified(validators))
    }
}

/// Outcome of adding a commit receipt to the pool.
#[derive(Debug, Eq, PartialEq)]
pub enum CommitReceiptOutcome {
    /// Receipt was accepted. `total` counts distinct-validator receipts on
    /// this commitment; `threshold_met` is true iff the signers form a
    /// quorum.
    Aggregated {
        /// Number of distinct-validator receipts now held.
        total: usize,
        /// Whether the receipt quorum is met.
        threshold_met: bool,
    },
    /// No commitment with the given `(idcom, c)` exists in the pool.
    NoSuchCommitment,
    /// The same validator already signed a receipt for this commitment.
    DuplicateValidator,
    /// The validator index is out of range.
    ValidatorIndexOutOfRange,
    /// The validator signature failed to verify.
    InvalidSignature,
    /// Validator set algorithm mismatch with the provided signature scheme.
    AlgorithmMismatch,
}

// ---------------------------------------------------------------------------
// Open pool
// ---------------------------------------------------------------------------

/// A single open-pool entry.
#[derive(Clone, Debug)]
pub struct OpenEntry {
    /// The opening that was admitted.
    pub opening: Opening,
    /// Receipts collected so far, indexed by validator index.
    receipts: HashMap<u32, OpenReceipt>,
}

impl OpenEntry {
    /// Number of distinct-validator open receipts held.
    pub fn receipt_count(&self) -> usize {
        self.receipts.len()
    }

    /// Return an iterator over the held receipts.
    pub fn receipts(&self) -> impl Iterator<Item = &OpenReceipt> {
        self.receipts.values()
    }

    /// Whether the held receipts' signers form a quorum of `validators`.
    pub fn is_certified(&self, validators: &dyn ValidatorSet) -> bool {
        has_receipt_quorum(self.receipts.keys(), validators)
    }
}

/// Reasons an opening can be rejected at open-pool insertion time.
#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum OpenRejectReason {
    /// Opening targets a slot other than the pool's slot.
    #[error("wrong slot")]
    WrongSlot,
    /// The corresponding commitment is not in the batch's frozen
    /// admissible set.
    #[error("no matching commitment")]
    NoMatchingCommitment,
    /// `c` does not match `H(payload_hash_input)` for the opening fields.
    #[error("commitment hash mismatch")]
    HashMismatch,
}

/// Outcome of inserting an opening into [`OpenPool`].
#[derive(Debug, Eq, PartialEq)]
pub enum OpenInsertOutcome {
    /// The opening passed all checks and was added.
    Admitted,
    /// An identical opening was already present.
    Duplicate,
    /// The opening was rejected; see the reason.
    Rejected(OpenRejectReason),
}

/// The open pool for a single slot.
#[derive(Debug)]
pub struct OpenPool {
    slot: Slot,
    entries: HashMap<(Idcom, Hash32), OpenEntry>,
}

impl OpenPool {
    /// Create an empty open pool for `slot`.
    pub fn new(slot: Slot) -> Self {
        Self {
            slot,
            entries: HashMap::new(),
        }
    }

    /// Number of openings currently held.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the open pool is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Look up an open entry.
    pub fn get(&self, idcom: &Idcom, c: &Hash32) -> Option<&OpenEntry> {
        self.entries.get(&(*idcom, *c))
    }

    /// Insert an opening. The opening MUST correspond to a leaf of the
    /// batch's frozen admissible set `frozen` (sorted, as produced by the
    /// freeze from the batch's on-chain commit certificates).
    /// Consistency of `c` is verified by recomputing the payload hash
    /// through `hasher`.
    pub fn insert(
        &mut self,
        opening: Opening,
        frozen: &[CsetLeaf],
        hasher: &dyn crate::traits::Hasher,
    ) -> OpenInsertOutcome {
        if opening.slot != self.slot {
            return OpenInsertOutcome::Rejected(OpenRejectReason::WrongSlot);
        }

        let key = (opening.idcom, opening.c);

        if let Some(existing) = self.entries.get(&key) {
            if existing.opening == opening {
                return OpenInsertOutcome::Duplicate;
            }
            // Different bytes with the same (idcom, c) means either a
            // collision (unreachable under CR of H) or a malformed
            // retransmission. Reject.
            return OpenInsertOutcome::Rejected(OpenRejectReason::HashMismatch);
        }

        let target = CsetLeaf {
            idcom: opening.idcom,
            c: opening.c,
        };
        if frozen.binary_search(&target).is_err() {
            return OpenInsertOutcome::Rejected(OpenRejectReason::NoMatchingCommitment);
        }

        let payload_input = crate::types::payload_hash_input(
            &opening.tx,
            &opening.r,
            &opening.idcom,
            opening.slot,
        );
        let recomputed = hasher.hash(&payload_input);
        if recomputed != opening.c {
            return OpenInsertOutcome::Rejected(OpenRejectReason::HashMismatch);
        }

        self.entries.insert(
            key,
            OpenEntry {
                opening,
                receipts: HashMap::new(),
            },
        );
        OpenInsertOutcome::Admitted
    }

    /// Attach an open receipt to an existing entry. Dispatches to the
    /// signature backend matching the validator's per-index algorithm
    /// (see [`ValidatorSet::validator_alg`]).
    pub fn add_receipt(
        &mut self,
        idcom: &Idcom,
        c: &Hash32,
        receipt: OpenReceipt,
        validators: &dyn ValidatorSet,
        signatures: &dyn SignatureRegistry,
    ) -> OpenReceiptOutcome {
        let entry = match self.entries.get_mut(&(*idcom, *c)) {
            Some(e) => e,
            None => return OpenReceiptOutcome::NoSuchOpening,
        };

        if entry.receipts.contains_key(&receipt.validator_idx) {
            return OpenReceiptOutcome::DuplicateValidator;
        }

        let vk = match validators.validator_key(receipt.validator_idx) {
            Some(vk) => vk,
            None => return OpenReceiptOutcome::ValidatorIndexOutOfRange,
        };

        let alg = match validators.validator_alg(receipt.validator_idx) {
            Some(a) => a,
            None => return OpenReceiptOutcome::ValidatorIndexOutOfRange,
        };
        let scheme = match signatures.scheme_for(alg) {
            Some(s) => s,
            None => return OpenReceiptOutcome::AlgorithmMismatch,
        };

        let msg = open_signing_input(idcom, c, self.slot);
        if !scheme.verify(vk, &msg, &receipt.sig_val) {
            return OpenReceiptOutcome::InvalidSignature;
        }

        entry.receipts.insert(receipt.validator_idx, receipt);
        OpenReceiptOutcome::Aggregated {
            total: entry.receipts.len(),
            threshold_met: entry.is_certified(validators),
        }
    }

    /// Iterate over certified openings.
    pub fn certified<'a>(
        &'a self,
        validators: &'a dyn ValidatorSet,
    ) -> impl Iterator<Item = &'a OpenEntry> + 'a {
        self.entries.values().filter(move |e| e.is_certified(validators))
    }
}

/// Outcome of adding an open receipt.
#[derive(Debug, Eq, PartialEq)]
pub enum OpenReceiptOutcome {
    /// Receipt accepted.
    Aggregated {
        /// Number of distinct-validator receipts now held.
        total: usize,
        /// Whether the receipt quorum is met.
        threshold_met: bool,
    },
    /// No opening matches `(idcom, c)`.
    NoSuchOpening,
    /// Duplicate validator.
    DuplicateValidator,
    /// Validator index out of range.
    ValidatorIndexOutOfRange,
    /// Invalid signature.
    InvalidSignature,
    /// Algorithm mismatch between validator set and signature scheme.
    AlgorithmMismatch,
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::{Hasher, IdentityRecord, SignatureScheme};
    use crate::types::{AuthAlg, Nonce, Signature, VerificationKey};

    // === Stub implementations for testing ===

    /// A hasher that XORs bytes into a 32-byte accumulator. Not
    /// cryptographically meaningful; used only to produce deterministic
    /// 32-byte outputs for pool-level unit tests.
    struct XorHasher;
    impl Hasher for XorHasher {
        fn hash(&self, input: &[u8]) -> Hash32 {
            let mut out = [0u8; 32];
            for (i, b) in input.iter().enumerate() {
                out[i % 32] ^= *b;
            }
            Hash32(out)
        }
    }

    /// A signature scheme that accepts any signature whose bytes start
    /// with the first 4 bytes of the message. Used to unit-test the
    /// pool's verification plumbing without pulling in a real primitive.
    struct StubSig;
    impl SignatureScheme for StubSig {
        fn algorithm(&self) -> AuthAlg {
            AuthAlg::Ed25519
        }
        fn verification_key_len(&self) -> Option<usize> {
            None
        }
        fn verify(&self, _vk: &VerificationKey, msg: &[u8], sig: &Signature) -> bool {
            sig.0.len() >= 4 && sig.0[..4] == msg[..4.min(msg.len())]
        }
    }

    fn valid_sig_for(msg: &[u8]) -> Signature {
        Signature(msg[..4.min(msg.len())].to_vec())
    }

    struct StubIdentities {
        records: HashMap<Idcom, IdentityRecord>,
    }
    impl StubIdentities {
        fn new() -> Self {
            Self {
                records: HashMap::new(),
            }
        }
        fn insert(&mut self, idcom: Idcom, alg: AuthAlg) {
            self.records.insert(
                idcom,
                IdentityRecord {
                    idcom,
                    vk_auth: VerificationKey(vec![0u8; 32]),
                    alg,
                    bond: 1,
                    activated_at: Slot(0),
                    revoked_at: None,
                },
            );
        }
    }
    impl BondedIdentityStore for StubIdentities {
        fn get(&self, idcom: &Idcom) -> Option<IdentityRecord> {
            self.records.get(idcom).cloned()
        }
    }

    /// `n` validators of weight 1 each.
    struct StubValidators {
        keys: Vec<VerificationKey>,
    }
    impl StubValidators {
        fn new(n: usize) -> Self {
            Self {
                keys: (0..n)
                    .map(|_| VerificationKey(vec![0u8; 32]))
                    .collect(),
            }
        }
    }
    impl ValidatorSet for StubValidators {
        fn len(&self) -> usize {
            self.keys.len()
        }
        fn validator_weight(&self, index: u32) -> Option<u64> {
            self.keys.get(index as usize).map(|_| 1)
        }
        fn total_weight(&self) -> u64 {
            self.keys.len() as u64
        }
        fn receipt_algorithm(&self) -> AuthAlg {
            AuthAlg::Ed25519
        }
        fn validator_key(&self, index: u32) -> Option<&VerificationKey> {
            self.keys.get(index as usize)
        }
        fn leader_for(&self, _slot: Slot) -> u32 {
            0
        }
    }

    // === Fixtures ===

    const CHAIN: u64 = 122_756;

    fn make_idcom(byte: u8) -> Idcom {
        Idcom([byte; 32])
    }

    fn make_commitment(idcom: Idcom, c_byte: u8, slot: Slot) -> Commitment {
        let c = Hash32([c_byte; 32]);
        let msg = commit_signing_input(CHAIN, &idcom, &c, slot, 0);
        Commitment {
            idcom,
            c,
            slot,
            max_fee: 0,
            sig_user: valid_sig_for(&msg),
        }
    }

    fn make_commit_receipt(idx: u32, idcom: Idcom, c: Hash32, slot: Slot) -> CommitReceipt {
        let msg = commit_signing_input(CHAIN, &idcom, &c, slot, 0);
        CommitReceipt {
            validator_idx: idx,
            sig_val: valid_sig_for(&msg),
        }
    }

    // === Commit pool tests ===

    #[test]
    fn insert_admits_valid_commitment() {
        let mut pool = CommitPool::new(CHAIN, Slot(1), 3);
        let idcom = make_idcom(1);
        let mut ids = StubIdentities::new();
        ids.insert(idcom, AuthAlg::Ed25519);
        let cmt = make_commitment(idcom, 0xAA, Slot(1));
        assert_eq!(
            pool.insert(cmt, &ids, &StubSig),
            CommitInsertOutcome::Admitted
        );
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn insert_rejects_wrong_slot() {
        let mut pool = CommitPool::new(CHAIN, Slot(1), 3);
        let idcom = make_idcom(1);
        let mut ids = StubIdentities::new();
        ids.insert(idcom, AuthAlg::Ed25519);
        let cmt = make_commitment(idcom, 0xAA, Slot(2));
        let outcome = pool.insert(cmt, &ids, &StubSig);
        assert!(matches!(
            outcome,
            CommitInsertOutcome::Rejected(CommitRejectReason::WrongSlot { .. })
        ));
    }

    #[test]
    fn insert_rejects_unknown_identity() {
        let mut pool = CommitPool::new(CHAIN, Slot(1), 3);
        let idcom = make_idcom(1);
        let ids = StubIdentities::new();
        let cmt = make_commitment(idcom, 0xAA, Slot(1));
        assert_eq!(
            pool.insert(cmt, &ids, &StubSig),
            CommitInsertOutcome::Rejected(CommitRejectReason::IdentityInactive)
        );
    }

    #[test]
    fn insert_rejects_bad_signature() {
        let mut pool = CommitPool::new(CHAIN, Slot(1), 3);
        let idcom = make_idcom(1);
        let mut ids = StubIdentities::new();
        ids.insert(idcom, AuthAlg::Ed25519);
        let mut cmt = make_commitment(idcom, 0xAA, Slot(1));
        cmt.sig_user = Signature(vec![0u8; 8]);
        assert_eq!(
            pool.insert(cmt, &ids, &StubSig),
            CommitInsertOutcome::Rejected(CommitRejectReason::InvalidSignature)
        );
    }

    /// M1 regression: a commitment signed for another chain id does not
    /// verify, and neither do receipts signed for another chain id.
    #[test]
    fn commitment_and_receipt_from_other_chain_are_rejected() {
        let idcom = make_idcom(1);
        let mut ids = StubIdentities::new();
        ids.insert(idcom, AuthAlg::Ed25519);
        let c = Hash32([0xAA; 32]);
        let foreign = commit_signing_input(CHAIN + 10, &idcom, &c, Slot(1), 0);
        let cmt = Commitment {
            idcom,
            c,
            slot: Slot(1),
            max_fee: 0,
            sig_user: Signature(foreign.clone()),
        };
        let mut pool = CommitPool::new(CHAIN, Slot(1), 3);
        assert_eq!(
            pool.insert(cmt, &ids, &ExactSig),
            CommitInsertOutcome::Rejected(CommitRejectReason::InvalidSignature)
        );

        let local = make_commitment(idcom, 0xAA, Slot(1));
        let mut local_exact = local.clone();
        local_exact.sig_user =
            Signature(commit_signing_input(CHAIN, &idcom, &c, Slot(1), 0));
        assert_eq!(
            pool.insert(local_exact, &ids, &ExactSig),
            CommitInsertOutcome::Admitted
        );
        let validators = StubValidators::new(4);
        assert_eq!(
            pool.add_receipt(
                &idcom,
                &c,
                CommitReceipt {
                    validator_idx: 0,
                    sig_val: Signature(foreign),
                },
                &validators,
                &ExactSig,
            ),
            CommitReceiptOutcome::InvalidSignature
        );
    }

    /// Signature stub that binds the whole message.
    struct ExactSig;
    impl SignatureScheme for ExactSig {
        fn algorithm(&self) -> AuthAlg {
            AuthAlg::Ed25519
        }
        fn verification_key_len(&self) -> Option<usize> {
            None
        }
        fn verify(&self, _vk: &VerificationKey, msg: &[u8], sig: &Signature) -> bool {
            sig.0 == msg
        }
    }

    #[test]
    fn insert_enforces_quota() {
        let mut pool = CommitPool::new(CHAIN, Slot(1), 2);
        let idcom = make_idcom(1);
        let mut ids = StubIdentities::new();
        ids.insert(idcom, AuthAlg::Ed25519);
        for b in 0..2 {
            let cmt = make_commitment(idcom, b, Slot(1));
            assert_eq!(
                pool.insert(cmt, &ids, &StubSig),
                CommitInsertOutcome::Admitted
            );
        }
        let over = make_commitment(idcom, 2, Slot(1));
        assert_eq!(
            pool.insert(over, &ids, &StubSig),
            CommitInsertOutcome::Rejected(CommitRejectReason::QuotaExceeded)
        );
    }

    #[test]
    fn insert_enforces_pool_max_size() {
        // Cap of 2 commitments total across identities.
        let mut pool = CommitPool::with_max_size(CHAIN, Slot(1), 4, 2);
        let id1 = make_idcom(1);
        let id2 = make_idcom(2);
        let id3 = make_idcom(3);
        let mut ids = StubIdentities::new();
        ids.insert(id1, AuthAlg::Ed25519);
        ids.insert(id2, AuthAlg::Ed25519);
        ids.insert(id3, AuthAlg::Ed25519);

        assert_eq!(
            pool.insert(make_commitment(id1, 0xAA, Slot(1)), &ids, &StubSig),
            CommitInsertOutcome::Admitted
        );
        assert_eq!(
            pool.insert(make_commitment(id2, 0xBB, Slot(1)), &ids, &StubSig),
            CommitInsertOutcome::Admitted
        );
        // Third distinct commitment is rejected before any signature
        // work because the pool is at its SPEC §13 global cap.
        assert_eq!(
            pool.insert(make_commitment(id3, 0xCC, Slot(1)), &ids, &StubSig),
            CommitInsertOutcome::Rejected(CommitRejectReason::PoolFull)
        );
        assert_eq!(pool.len(), 2);
    }

    #[test]
    fn idempotent_rebroadcast_is_not_blocked_by_pool_full() {
        // A duplicate commitment at capacity must NOT be rejected as
        // PoolFull — the idempotent-rebroadcast path precedes the cap.
        let mut pool = CommitPool::with_max_size(CHAIN, Slot(1), 4, 1);
        let idcom = make_idcom(1);
        let mut ids = StubIdentities::new();
        ids.insert(idcom, AuthAlg::Ed25519);
        let cmt = make_commitment(idcom, 0xAA, Slot(1));
        assert_eq!(
            pool.insert(cmt.clone(), &ids, &StubSig),
            CommitInsertOutcome::Admitted
        );
        assert_eq!(
            pool.insert(cmt, &ids, &StubSig),
            CommitInsertOutcome::Duplicate
        );
    }

    #[test]
    fn duplicate_rebroadcast_is_silent() {
        let mut pool = CommitPool::new(CHAIN, Slot(1), 3);
        let idcom = make_idcom(1);
        let mut ids = StubIdentities::new();
        ids.insert(idcom, AuthAlg::Ed25519);
        let cmt = make_commitment(idcom, 0xAA, Slot(1));
        let _ = pool.insert(cmt.clone(), &ids, &StubSig);
        assert_eq!(
            pool.insert(cmt, &ids, &StubSig),
            CommitInsertOutcome::Duplicate
        );
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn receipt_aggregation_reaches_threshold() {
        let mut pool = CommitPool::new(CHAIN, Slot(1), 3);
        let idcom = make_idcom(1);
        let mut ids = StubIdentities::new();
        ids.insert(idcom, AuthAlg::Ed25519);
        let cmt = make_commitment(idcom, 0xAA, Slot(1));
        let c = cmt.c;
        pool.insert(cmt, &ids, &StubSig);

        let validators = StubValidators::new(4); // quorum = 3 of 4

        for i in 0u32..2 {
            let r = make_commit_receipt(i, idcom, c, Slot(1));
            assert_eq!(
                pool.add_receipt(&idcom, &c, r, &validators, &StubSig),
                CommitReceiptOutcome::Aggregated {
                    total: (i + 1) as usize,
                    threshold_met: false
                }
            );
        }
        let r = make_commit_receipt(2, idcom, c, Slot(1));
        assert_eq!(
            pool.add_receipt(&idcom, &c, r, &validators, &StubSig),
            CommitReceiptOutcome::Aggregated {
                total: 3,
                threshold_met: true
            }
        );
        assert_eq!(pool.certified(&validators).count(), 1);
    }

    /// With three validators of equal weight a commitment is certified
    /// only once all three have signed.
    #[test]
    fn three_validators_need_all_receipts() {
        let mut pool = CommitPool::new(CHAIN, Slot(1), 3);
        let idcom = make_idcom(1);
        let mut ids = StubIdentities::new();
        ids.insert(idcom, AuthAlg::Ed25519);
        let cmt = make_commitment(idcom, 0xAA, Slot(1));
        let c = cmt.c;
        pool.insert(cmt, &ids, &StubSig);
        let validators = StubValidators::new(3);
        for i in 0u32..3 {
            let r = make_commit_receipt(i, idcom, c, Slot(1));
            assert_eq!(
                pool.add_receipt(&idcom, &c, r, &validators, &StubSig),
                CommitReceiptOutcome::Aggregated {
                    total: (i + 1) as usize,
                    threshold_met: i == 2,
                }
            );
        }
    }

    #[test]
    fn duplicate_validator_receipt_rejected() {
        let mut pool = CommitPool::new(CHAIN, Slot(1), 3);
        let idcom = make_idcom(1);
        let mut ids = StubIdentities::new();
        ids.insert(idcom, AuthAlg::Ed25519);
        let cmt = make_commitment(idcom, 0xAA, Slot(1));
        let c = cmt.c;
        pool.insert(cmt, &ids, &StubSig);

        let validators = StubValidators::new(4);
        let r1 = make_commit_receipt(0, idcom, c, Slot(1));
        let r2 = make_commit_receipt(0, idcom, c, Slot(1));
        pool.add_receipt(&idcom, &c, r1, &validators, &StubSig);
        assert_eq!(
            pool.add_receipt(&idcom, &c, r2, &validators, &StubSig),
            CommitReceiptOutcome::DuplicateValidator
        );
    }

    // === Open pool tests ===

    #[test]
    fn open_pool_admits_consistent_opening() {
        let idcom = make_idcom(1);
        let hasher = XorHasher;
        let tx = b"transfer 10 to alice".to_vec();
        let r = Nonce([0x11; 32]);

        // Compute c via the real payload hash input and the same hasher
        // the open pool will use.
        let payload = crate::types::payload_hash_input(&tx, &r, &idcom, Slot(1));
        let c = hasher.hash(&payload);
        let frozen = [CsetLeaf { idcom, c }];

        let mut opool = OpenPool::new(Slot(1));
        let opening = Opening {
            idcom,
            c,
            slot: Slot(1),
            tx,
            r,
        };
        assert_eq!(
            opool.insert(opening, &frozen, &hasher),
            OpenInsertOutcome::Admitted
        );
        assert_eq!(opool.len(), 1);
    }

    #[test]
    fn open_pool_rejects_hash_mismatch() {
        let idcom = make_idcom(1);
        let hasher = XorHasher;
        let r = Nonce([0x11; 32]);
        let c = hasher.hash(&crate::types::payload_hash_input(b"tx", &r, &idcom, Slot(1)));
        let frozen = [CsetLeaf { idcom, c }];

        let mut opool = OpenPool::new(Slot(1));
        let opening = Opening {
            idcom,
            c,
            slot: Slot(1),
            tx: b"other tx".to_vec(),
            r,
        };
        assert_eq!(
            opool.insert(opening, &frozen, &hasher),
            OpenInsertOutcome::Rejected(OpenRejectReason::HashMismatch)
        );
    }

    #[test]
    fn open_pool_rejects_commitment_outside_frozen_set() {
        // The commitment is consistent with the opening but is not a
        // member of the frozen admissible set, so the opening is rejected.
        let idcom = make_idcom(1);
        let hasher = XorHasher;
        let tx = b"tx".to_vec();
        let r = Nonce([0; 32]);
        let c = hasher.hash(&crate::types::payload_hash_input(&tx, &r, &idcom, Slot(1)));
        let frozen = [CsetLeaf {
            idcom: make_idcom(2),
            c: Hash32([0x22; 32]),
        }];

        let mut opool = OpenPool::new(Slot(1));
        let opening = Opening {
            idcom,
            c,
            slot: Slot(1),
            tx,
            r,
        };
        assert_eq!(
            opool.insert(opening, &frozen, &hasher),
            OpenInsertOutcome::Rejected(OpenRejectReason::NoMatchingCommitment)
        );
    }
}
