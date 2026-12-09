//! Per-batch state machine for the MEV-ACE batched pipeline profile
//! (SPEC §7.5).
//!
//! A [`SlotState`] is a validator's local view of one batch. A batch is
//! identified by its freeze height `F_b`; every commitment and opening of
//! the batch carries `slot = F_b`. The admissible and executable sets are
//! not chosen by a producer: they are the commit and open certificates the
//! chain executed, so every node recomputes them.
//!
//! 1. [`SlotPhase::Commit`]: gossip is fed to
//!    [`SlotState::handle_commitment`] / [`SlotState::handle_commit_receipt`].
//!    [`SlotState::commit_certificates`] yields the commitments whose
//!    receipts reached a quorum, for submission on chain. The host chain
//!    applies the receipt cutoff (by committed height) before signing.
//! 2. Close and freeze: the admissible set is the batch's commit
//!    certificates executed in blocks up to the closing block `F_b − 1`
//!    (the freeze block `F_b` may not carry them, see
//!    [`crate::timing::accepts_commit_certificate`]). When the freeze block
//!    executes, the chain decides whether the batch is void
//!    ([`crate::timing::void_reason`]) and builds the [`FrozenSet`]; every
//!    node calls [`SlotState::freeze`], which moves to [`SlotPhase::Open`]
//!    and returns the VDF input. The caller runs [`DelayFunction::eval`]
//!    on a dedicated worker. A void batch is never opened or executed;
//!    its deposits are refunded ([`FrozenSet::refunds`]).
//! 3. [`SlotPhase::Open`]: openings and open receipts for frozen members
//!    are accepted while the VDF runs; [`SlotState::open_certificates`]
//!    yields the openings that reached a quorum.
//! 4. Reveal deadline: the caller computes the local wall-clock deadline
//!    with [`crate::timing::open_deadline_ms`] and calls
//!    [`SlotState::close_openings`] ([`SlotPhase::Execute`]).
//! 5. [`SlotState::finish_ordering`] installs the VDF output whenever it
//!    becomes available, before or after the deadline;
//!    [`SlotState::execution_entry`] then yields the [`ExecutionEntry`]
//!    `(batch, y, proof)` for a block.
//!
//! Verifiers run [`verify_execution`] on an execution entry against the
//! batch's [`FrozenSet`] and its on-chain open certificates; σ, the
//! executed list and the forfeited deposits are recomputed from them.

use crate::canonical::{cset_root, CsetLeaf};
use crate::certificate::{CertifiedCommitment, CertifiedOpening};
use crate::messages::{CommitReceipt, Commitment, OpenReceipt, Opening};
use crate::pool::{
    CommitInsertOutcome, CommitPool, CommitReceiptOutcome, OpenInsertOutcome, OpenPool,
    OpenReceiptOutcome,
};
use crate::shuffle::fisher_yates;
use crate::timing::VoidReason;
use crate::traits::{
    BondedIdentityStore, DelayFunction, Hasher, SignatureRegistry, SlotPhase, ValidatorSet,
};
use crate::types::{vdf_input, Hash32, Idcom, Slot};

// ---------------------------------------------------------------------------
// Parameters
// ---------------------------------------------------------------------------

/// Default upper bound on the number of commitments in one batch's
/// admissible set. SPEC §13.
///
/// The cap bounds the size of a batch's commit certificates and the
/// verification cost against a sybil flood in which many identities each
/// fill their quota `ℓ`. With ML-DSA-44 user and receipt signatures and
/// three receipts a certificate is about 9.8 KB, so 512 certificates take
/// about 5.0 MB. Integrating chains set the value as a chain parameter
/// through [`SlotState::with_max_admissible_set_size`] and their
/// certificate admission rule.
pub const DEFAULT_MAX_ADMISSIBLE_SET_SIZE: usize = 512;

/// Default per-identity commitment quota `ℓ` per batch. SPEC §5.4.
pub const DEFAULT_PER_IDENTITY_QUOTA: usize = 4;

/// Deposit locked for a commit certificate: `max(max_fee, min_commit_deposit)`.
///
/// `min_commit_deposit` is a chain parameter that puts a floor under the
/// cost of filling the admissible set with commitments that are never
/// opened; an unopened commitment forfeits this amount.
pub fn commit_deposit(max_fee: u128, min_commit_deposit: u128) -> u128 {
    max_fee.max(min_commit_deposit)
}

// ---------------------------------------------------------------------------
// Frozen set and execution entry
// ---------------------------------------------------------------------------

/// One member of a frozen admissible set.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct FrozenMember {
    /// The leaf `(idcom, c)`.
    pub leaf: CsetLeaf,
    /// The member's user-signed `max_fee`.
    pub max_fee: u128,
}

/// A batch's admissible set, determined by the commit certificates the
/// chain executed in blocks up to the closing block `F_b − 1`, together
/// with the void decision taken when the freeze block executed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FrozenSet {
    batch: Slot,
    cset_root: Hash32,
    members: Vec<FrozenMember>,
    void: Option<VoidReason>,
}

impl FrozenSet {
    /// Build the frozen set of `batch` from the members (see
    /// [`crate::certificate::VerifiedCommitCertificate::member`]) of its
    /// commit certificates executed in blocks `F_b − L ..= F_b − 1`, and the
    /// result of [`crate::timing::void_reason`] for the batch. The members
    /// are sorted by `(idcom, c)` and the Merkle root computed.
    ///
    /// The chain admits commit certificates only in that block range
    /// ([`crate::timing::accepts_commit_certificate`]; a freeze block that
    /// carries one for its own batch is invalid) and admits each
    /// `(idcom, c)` of a batch at most once, so the members are distinct.
    pub fn new(
        batch: Slot,
        mut members: Vec<FrozenMember>,
        void: Option<VoidReason>,
        hasher: &dyn Hasher,
    ) -> Self {
        members.sort();
        let leaves: Vec<CsetLeaf> = members.iter().map(|m| m.leaf).collect();
        Self {
            batch,
            cset_root: cset_root(&leaves, hasher),
            members,
            void,
        }
    }

    /// Why the batch is void, if it is.
    pub fn void_reason(&self) -> Option<VoidReason> {
        self.void
    }

    /// Full refund of every member's deposit, for a void batch or an
    /// expired one (no valid VDF output by `F_b + K_max`). Nothing is
    /// forfeited in either case.
    pub fn refunds(&self, min_commit_deposit: u128) -> Vec<Refund> {
        self.members
            .iter()
            .map(|m| Refund {
                idcom: m.leaf.idcom,
                c: m.leaf.c,
                deposit: commit_deposit(m.max_fee, min_commit_deposit),
            })
            .collect()
    }

    /// Batch (freeze height).
    pub fn batch(&self) -> Slot {
        self.batch
    }

    /// Merkle root of the admissible set.
    pub fn cset_root(&self) -> Hash32 {
        self.cset_root
    }

    /// Members in canonical `(idcom, c)` order.
    pub fn members(&self) -> &[FrozenMember] {
        &self.members
    }

    /// Position of `leaf` in the canonical order, if it is a member.
    pub fn position(&self, leaf: &CsetLeaf) -> Option<usize> {
        self.members.binary_search_by(|m| m.leaf.cmp(leaf)).ok()
    }

    fn leaves(&self) -> Vec<CsetLeaf> {
        self.members.iter().map(|m| m.leaf).collect()
    }
}

/// Execution entry: the VDF output for a batch, carried by the block that
/// executes it. Everything else is recomputed from chain data.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutionEntry {
    /// Batch (freeze height) this entry executes.
    pub batch: Slot,
    /// VDF output seed.
    pub vdf_seed: Hash32,
    /// VDF proof.
    pub vdf_proof: Vec<u8>,
}

// ---------------------------------------------------------------------------
// SlotState
// ---------------------------------------------------------------------------

/// Per-batch MEV-ACE state.
pub struct SlotState {
    slot: Slot,
    phase: SlotPhase,
    commit_pool: CommitPool,
    open_pool: OpenPool,
    frozen: Option<Frozen>,
    ordering: Option<(Hash32, Vec<u8>)>,
}

struct Frozen {
    leaves: Vec<CsetLeaf>,
    vdf_input: Hash32,
}

/// Errors the state machine may return.
#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum StateError {
    /// An operation was invoked in a phase other than the one it requires.
    #[error("operation requires phase {required:?}, current is {current:?}")]
    WrongPhase {
        /// The phase the operation expects.
        required: SlotPhase,
        /// The phase the state machine is in.
        current: SlotPhase,
    },
    /// The frozen set passed to [`SlotState::freeze`] belongs to another
    /// batch.
    #[error("frozen set is for another batch")]
    BatchMismatch,
    /// The batch is void; it is not opened or executed.
    #[error("batch is void: {0:?}")]
    BatchVoid(VoidReason),
    /// `execution_entry` was called before `finish_ordering`.
    #[error("ordering material has not been computed")]
    OrderingNotReady,
    /// VDF evaluation returned an error.
    #[error("vdf evaluation failed")]
    VdfEvalFailed,
    /// The supplied VDF output/proof does not verify against the frozen
    /// batch's VDF input.
    #[error("vdf output does not match the frozen batch input")]
    InvalidVdfOutput,
}

impl SlotState {
    /// Create a fresh state for batch `slot` on chain `chain_id` (the
    /// [`crate::types::commit_signing_input`] chain identifier) with
    /// per-identity quota `ℓ = quota` and the default admissible-set cap
    /// [`DEFAULT_MAX_ADMISSIBLE_SET_SIZE`].
    pub fn new(chain_id: u64, slot: Slot, quota: usize) -> Self {
        Self::with_max_admissible_set_size(chain_id, slot, quota, DEFAULT_MAX_ADMISSIBLE_SET_SIZE)
    }

    /// Create a fresh state for batch `slot` on chain `chain_id` with
    /// per-identity quota `ℓ = quota` and a custom admissible-set cap
    /// (SPEC §13).
    pub fn with_max_admissible_set_size(
        chain_id: u64,
        slot: Slot,
        quota: usize,
        max_admissible_set_size: usize,
    ) -> Self {
        Self {
            slot,
            phase: SlotPhase::Commit,
            commit_pool: CommitPool::with_max_size(chain_id, slot, quota, max_admissible_set_size),
            open_pool: OpenPool::new(slot),
            frozen: None,
            ordering: None,
        }
    }

    /// Batch this state tracks (its freeze height).
    pub fn slot(&self) -> Slot {
        self.slot
    }

    /// Current phase.
    pub fn phase(&self) -> SlotPhase {
        self.phase
    }

    /// Immutable access to the commit pool.
    pub fn commit_pool(&self) -> &CommitPool {
        &self.commit_pool
    }

    /// Immutable access to the open pool.
    pub fn open_pool(&self) -> &OpenPool {
        &self.open_pool
    }

    /// Handle an incoming commitment. Must be in [`SlotPhase::Commit`].
    pub fn handle_commitment(
        &mut self,
        commitment: Commitment,
        identities: &dyn BondedIdentityStore,
        signatures: &dyn SignatureRegistry,
    ) -> Result<CommitInsertOutcome, StateError> {
        self.require_phase(SlotPhase::Commit)?;
        Ok(self.commit_pool.insert(commitment, identities, signatures))
    }

    /// Handle an incoming commit receipt. Must be in [`SlotPhase::Commit`].
    pub fn handle_commit_receipt(
        &mut self,
        idcom: &Idcom,
        c: &Hash32,
        receipt: CommitReceipt,
        validators: &dyn ValidatorSet,
        signatures: &dyn SignatureRegistry,
    ) -> Result<CommitReceiptOutcome, StateError> {
        self.require_phase(SlotPhase::Commit)?;
        Ok(self
            .commit_pool
            .add_receipt(idcom, c, receipt, validators, signatures))
    }

    /// Commit certificates for every pooled commitment whose receipts form
    /// a quorum, in canonical `(idcom, c)` order with receipts sorted by
    /// validator index.
    pub fn commit_certificates(&self, validators: &dyn ValidatorSet) -> Vec<CertifiedCommitment> {
        let mut certs: Vec<CertifiedCommitment> = self
            .commit_pool
            .certified(validators)
            .map(|e| {
                let mut receipts: Vec<CommitReceipt> = e.receipts().cloned().collect();
                receipts.sort_by_key(|r| r.validator_idx);
                CertifiedCommitment {
                    commitment: e.commitment.clone(),
                    receipts,
                }
            })
            .collect();
        certs.sort_by_key(|cert| cert.leaf());
        certs
    }

    /// Install the batch's frozen set, move to [`SlotPhase::Open`] and
    /// return the 32-byte VDF input
    /// `H("mev-ace/vdf-input" || hash(F_b − 1) || cset_root || F_b)`
    /// (SPEC §7.5), where `closing_block_hash` is the hash of the closing
    /// block `F_b − 1`; the input is fixed once the closing block is.
    /// Must be in [`SlotPhase::Commit`]. A void batch is rejected with
    /// [`StateError::BatchVoid`].
    ///
    /// This is the first half of the two-step ordering API: the caller
    /// hands the returned input to `vdf.eval` on a dedicated blocking
    /// worker and later installs the result with
    /// [`SlotState::finish_ordering`] (SPEC §7.2, §12).
    pub fn freeze(
        &mut self,
        frozen: &FrozenSet,
        closing_block_hash: &Hash32,
        hasher: &dyn Hasher,
    ) -> Result<Hash32, StateError> {
        self.require_phase(SlotPhase::Commit)?;
        if frozen.batch != self.slot {
            return Err(StateError::BatchMismatch);
        }
        if let Some(reason) = frozen.void {
            return Err(StateError::BatchVoid(reason));
        }
        let input = vdf_input(closing_block_hash, &frozen.cset_root, self.slot, hasher);
        self.frozen = Some(Frozen {
            leaves: frozen.leaves(),
            vdf_input: input,
        });
        self.phase = SlotPhase::Open;
        Ok(input)
    }

    /// Handle an incoming opening. Must be in [`SlotPhase::Open`]; the
    /// opening must reveal a member of the frozen set.
    pub fn handle_opening(
        &mut self,
        opening: Opening,
        hasher: &dyn Hasher,
    ) -> Result<OpenInsertOutcome, StateError> {
        self.require_phase(SlotPhase::Open)?;
        let frozen = self.frozen.as_ref().expect("Open phase implies a frozen batch");
        Ok(self.open_pool.insert(opening, &frozen.leaves, hasher))
    }

    /// Handle an incoming open receipt. Must be in [`SlotPhase::Open`].
    pub fn handle_open_receipt(
        &mut self,
        idcom: &Idcom,
        c: &Hash32,
        receipt: OpenReceipt,
        validators: &dyn ValidatorSet,
        signatures: &dyn SignatureRegistry,
    ) -> Result<OpenReceiptOutcome, StateError> {
        self.require_phase(SlotPhase::Open)?;
        Ok(self
            .open_pool
            .add_receipt(idcom, c, receipt, validators, signatures))
    }

    /// Open certificates for every pooled opening whose receipts form a
    /// quorum, in canonical `(idcom, c)` order with receipts sorted by
    /// validator index.
    pub fn open_certificates(&self, validators: &dyn ValidatorSet) -> Vec<CertifiedOpening> {
        let mut certs: Vec<CertifiedOpening> = self
            .open_pool
            .certified(validators)
            .map(|e| {
                let mut receipts: Vec<OpenReceipt> = e.receipts().cloned().collect();
                receipts.sort_by_key(|r| r.validator_idx);
                CertifiedOpening {
                    opening: e.opening.clone(),
                    receipts,
                }
            })
            .collect();
        certs.sort_by_key(|cert| cert.leaf());
        certs
    }

    /// Reveal deadline (local wall clock, computed by the caller): move
    /// from [`SlotPhase::Open`] to [`SlotPhase::Execute`]. Openings and
    /// open receipts are rejected afterwards.
    pub fn close_openings(&mut self) -> Result<(), StateError> {
        self.require_phase(SlotPhase::Open)?;
        self.phase = SlotPhase::Execute;
        Ok(())
    }

    /// Install the VDF output for the frozen batch. Allowed in
    /// [`SlotPhase::Open`] and [`SlotPhase::Execute`], so the output may
    /// arrive after the reveal deadline.
    pub fn finish_ordering(
        &mut self,
        vdf_seed: Hash32,
        vdf_proof: Vec<u8>,
        vdf: &dyn DelayFunction,
    ) -> Result<(), StateError> {
        let frozen = self.frozen.as_ref().ok_or(StateError::WrongPhase {
            required: SlotPhase::Open,
            current: self.phase,
        })?;
        if !vdf.verify(&frozen.vdf_input.0, &vdf_seed, &vdf_proof) {
            return Err(StateError::InvalidVdfOutput);
        }
        self.ordering = Some((vdf_seed, vdf_proof));
        Ok(())
    }

    /// Evaluate the VDF on the frozen batch input **synchronously** and
    /// install the result through [`SlotState::finish_ordering`].
    ///
    /// # Blocking
    ///
    /// A calibrated MEV-ACE VDF blocks for seconds. This wrapper exists
    /// for tests and single-threaded simulators only; production
    /// integrations run `vdf.eval` on a dedicated blocking worker and
    /// call [`SlotState::finish_ordering`] (SPEC §7.2, §12).
    pub fn compute_order(&mut self, vdf: &dyn DelayFunction) -> Result<(), StateError> {
        let frozen = self.frozen.as_ref().ok_or(StateError::WrongPhase {
            required: SlotPhase::Open,
            current: self.phase,
        })?;
        let (seed, proof) = vdf
            .eval(&frozen.vdf_input.0)
            .map_err(|_| StateError::VdfEvalFailed)?;
        self.finish_ordering(seed, proof, vdf)
    }

    /// The execution entry `(batch, y, proof)` once the VDF output is
    /// installed.
    pub fn execution_entry(&self) -> Result<ExecutionEntry, StateError> {
        let (seed, proof) = self.ordering.as_ref().ok_or(StateError::OrderingNotReady)?;
        Ok(ExecutionEntry {
            batch: self.slot,
            vdf_seed: *seed,
            vdf_proof: proof.clone(),
        })
    }

    fn require_phase(&self, required: SlotPhase) -> Result<(), StateError> {
        if self.phase == required {
            Ok(())
        } else {
            Err(StateError::WrongPhase {
                required,
                current: self.phase,
            })
        }
    }
}

// ---------------------------------------------------------------------------
// Execution verification
// ---------------------------------------------------------------------------

/// Errors returned by [`verify_execution`].
#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum ExecutionError {
    /// The entry's batch is not the frozen set's batch.
    #[error("execution entry is for another batch")]
    BatchMismatch,
    /// The batch is void and is never executed; its deposits are refunded.
    #[error("batch is void: {0:?}")]
    BatchVoid(VoidReason),
    /// V4: the VDF output does not verify on the frozen batch's input.
    #[error("invalid vdf proof")]
    InvalidVdfProof,
    /// An open certificate does not reveal a member of the frozen set.
    #[error("open certificate references a commitment outside the frozen set")]
    UnknownCommitment,
    /// Two open certificates reveal the same member.
    #[error("duplicate open certificate")]
    DuplicateOpening,
}

/// A deposit refunded in full (void or expired batch).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Refund {
    /// Owner identity.
    pub idcom: Idcom,
    /// Commitment hash.
    pub c: Hash32,
    /// Refunded amount, `max(max_fee, min_commit_deposit)`.
    pub deposit: u128,
}

/// A forfeited deposit of an unopened commitment (`UserNonOpening`).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Forfeiture {
    /// Owner identity.
    pub idcom: Idcom,
    /// Commitment hash.
    pub c: Hash32,
    /// Forfeited amount, `max(max_fee, min_commit_deposit)`.
    pub deposit: u128,
}

/// The recomputed execution of a batch: σ, the executed openings in the
/// order induced by σ over the frozen set, and the unopened members.
#[derive(Clone, Debug)]
pub struct VerifiedExecution<'a> {
    frozen: &'a FrozenSet,
    sigma: Vec<u32>,
    opened: Vec<Option<&'a CertifiedOpening>>,
}

impl<'a> VerifiedExecution<'a> {
    /// The batch's frozen set.
    pub fn frozen(&self) -> &'a FrozenSet {
        self.frozen
    }

    /// σ over the frozen set (SPEC §8).
    pub fn sigma(&self) -> &[u32] {
        &self.sigma
    }

    /// Executed openings in σ order. Within one identity the host chain
    /// orders them by account nonce (SPEC §7.5 step 7).
    pub fn executed(&self) -> Vec<&'a CertifiedOpening> {
        self.sigma
            .iter()
            .filter_map(|&pos| self.opened[pos as usize])
            .collect()
    }

    /// Deposits forfeited by frozen members without an open certificate,
    /// in canonical `(idcom, c)` order.
    pub fn forfeitures(&self, min_commit_deposit: u128) -> Vec<Forfeiture> {
        self.frozen
            .members
            .iter()
            .zip(&self.opened)
            .filter(|(_, o)| o.is_none())
            .map(|(m, _)| Forfeiture {
                idcom: m.leaf.idcom,
                c: m.leaf.c,
                deposit: commit_deposit(m.max_fee, min_commit_deposit),
            })
            .collect()
    }
}

/// Verify an execution entry and recompute the batch's execution.
///
/// `frozen` is the batch's frozen set and `opened` its open certificates
/// executed on chain (already checked with
/// [`crate::certificate::verify_open_certificate`] at admission).
/// `closing_block_hash` is the hash of the closing block `F_b − 1`. Each
/// open certificate must reveal a distinct member of `frozen`. A void
/// batch is rejected with [`ExecutionError::BatchVoid`], so nothing of it
/// is executed or forfeited.
pub fn verify_execution<'a>(
    entry: &ExecutionEntry,
    frozen: &'a FrozenSet,
    closing_block_hash: &Hash32,
    opened: &'a [CertifiedOpening],
    hasher: &dyn Hasher,
    vdf: &dyn DelayFunction,
) -> Result<VerifiedExecution<'a>, ExecutionError> {
    if entry.batch != frozen.batch {
        return Err(ExecutionError::BatchMismatch);
    }
    if let Some(reason) = frozen.void {
        return Err(ExecutionError::BatchVoid(reason));
    }
    let input = vdf_input(closing_block_hash, &frozen.cset_root, frozen.batch, hasher);
    if !vdf.verify(&input.0, &entry.vdf_seed, &entry.vdf_proof) {
        return Err(ExecutionError::InvalidVdfProof);
    }
    let mut slots: Vec<Option<&'a CertifiedOpening>> = vec![None; frozen.members.len()];
    for cert in opened {
        if cert.opening.slot != frozen.batch {
            return Err(ExecutionError::UnknownCommitment);
        }
        let pos = frozen
            .position(&cert.leaf())
            .ok_or(ExecutionError::UnknownCommitment)?;
        if slots[pos].is_some() {
            return Err(ExecutionError::DuplicateOpening);
        }
        slots[pos] = Some(cert);
    }
    Ok(VerifiedExecution {
        frozen,
        sigma: fisher_yates(&entry.vdf_seed, frozen.members.len() as u32, hasher),
        opened: slots,
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::certificate::{verify_commit_certificate, verify_open_certificate};
    use crate::pool::{CommitRejectReason, OpenRejectReason};
    use crate::traits::{DelayError, IdentityRecord, SignatureScheme};
    use crate::types::{
        commit_signing_input, open_signing_input, payload_hash_input, AuthAlg, Nonce,
        Signature, VerificationKey,
    };

    // === Stubs ===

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

    /// Stub scheme whose "signature" is the whole message, so that any
    /// change to the signed bytes (including `max_fee`) invalidates it.
    struct StubSig;
    impl SignatureScheme for StubSig {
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
    fn valid_sig(msg: &[u8]) -> Signature {
        Signature(msg.to_vec())
    }

    struct StubIds(HashMap<Idcom, IdentityRecord>);
    impl BondedIdentityStore for StubIds {
        fn get(&self, idcom: &Idcom) -> Option<IdentityRecord> {
            self.0.get(idcom).cloned()
        }
    }

    /// Four validators of weight 1: a quorum needs 3.
    struct StubValidators;
    static KEY: VerificationKey = VerificationKey(Vec::new());
    impl ValidatorSet for StubValidators {
        fn len(&self) -> usize {
            4
        }
        fn validator_weight(&self, i: u32) -> Option<u64> {
            (i < 4).then_some(1)
        }
        fn total_weight(&self) -> u64 {
            4
        }
        fn receipt_algorithm(&self) -> AuthAlg {
            AuthAlg::Ed25519
        }
        fn validator_key(&self, i: u32) -> Option<&VerificationKey> {
            (i < 4).then_some(&KEY)
        }
        fn leader_for(&self, _: Slot) -> u32 {
            0
        }
    }

    /// Deterministic "VDF" that simply hashes the input twice. Not a real
    /// VDF — it has no sequential delay guarantee — but sufficient to
    /// exercise the state machine's plumbing.
    struct StubVdf;
    impl DelayFunction for StubVdf {
        fn eval(&self, input: &[u8]) -> Result<(Hash32, Vec<u8>), DelayError> {
            let h = ToyHasher;
            let first = h.hash(input);
            let second = h.hash(&first.0);
            Ok((second, first.0.to_vec()))
        }
        fn verify(&self, input: &[u8], seed: &Hash32, proof: &[u8]) -> bool {
            let h = ToyHasher;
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

    // === Fixtures ===

    const CHAIN: u64 = 122_756;
    const BATCH: Slot = Slot(7);
    const PREV: Hash32 = Hash32([0xAA; 32]);

    fn id(byte: u8) -> Idcom {
        Idcom([byte; 32])
    }

    fn identities(bytes: &[u8]) -> StubIds {
        let mut map = HashMap::new();
        for &b in bytes {
            let idcom = id(b);
            map.insert(
                idcom,
                IdentityRecord {
                    idcom,
                    vk_auth: VerificationKey(vec![0u8; 32]),
                    alg: AuthAlg::Ed25519,
                    bond: 1,
                    activated_at: Slot(0),
                    revoked_at: None,
                },
            );
        }
        StubIds(map)
    }

    /// One user commitment of the test batch.
    struct UserTx {
        idcom: Idcom,
        tx: Vec<u8>,
        r: Nonce,
        max_fee: u128,
    }

    impl UserTx {
        fn new(b: u8, max_fee: u128) -> Self {
            Self {
                idcom: id(b),
                tx: vec![b; 8],
                r: Nonce([b; 32]),
                max_fee,
            }
        }
        fn c(&self) -> Hash32 {
            ToyHasher.hash(&payload_hash_input(&self.tx, &self.r, &self.idcom, BATCH))
        }
        fn commitment(&self) -> Commitment {
            let c = self.c();
            Commitment {
                idcom: self.idcom,
                c,
                slot: BATCH,
                max_fee: self.max_fee,
                sig_user: valid_sig(&commit_signing_input(CHAIN, &self.idcom, &c, BATCH, self.max_fee)),
            }
        }
        fn opening(&self) -> Opening {
            Opening {
                idcom: self.idcom,
                c: self.c(),
                slot: BATCH,
                tx: self.tx.clone(),
                r: self.r,
            }
        }
    }

    /// Commit every user and give each commitment three receipts.
    fn committed_state(users: &[UserTx]) -> SlotState {
        let ids = identities(&users.iter().map(|u| u.idcom.0[0]).collect::<Vec<_>>());
        let mut state = SlotState::new(CHAIN, BATCH, DEFAULT_PER_IDENTITY_QUOTA);
        for u in users {
            assert_eq!(
                state.handle_commitment(u.commitment(), &ids, &StubSig).unwrap(),
                CommitInsertOutcome::Admitted
            );
            let msg = commit_signing_input(CHAIN, &u.idcom, &u.c(), BATCH, u.max_fee);
            for vidx in 0u32..3 {
                state
                    .handle_commit_receipt(
                        &u.idcom,
                        &u.c(),
                        CommitReceipt {
                            validator_idx: vidx,
                            sig_val: valid_sig(&msg),
                        },
                        &StubValidators,
                        &StubSig,
                    )
                    .unwrap();
            }
        }
        state
    }

    /// The chain's view: verify each commit certificate and freeze them.
    fn frozen_from(certs: &[CertifiedCommitment], ids: &StubIds) -> FrozenSet {
        let members = certs
            .iter()
            .map(|c| {
                verify_commit_certificate(c, CHAIN, ids, &StubValidators, &StubSig)
                    .unwrap()
                    .member()
            })
            .collect();
        FrozenSet::new(BATCH, members, None, &ToyHasher)
    }

    /// Submit the user's opening and three open receipts.
    fn open(state: &mut SlotState, u: &UserTx) {
        assert_eq!(
            state.handle_opening(u.opening(), &ToyHasher).unwrap(),
            OpenInsertOutcome::Admitted
        );
        let msg = open_signing_input(&u.idcom, &u.c(), BATCH);
        for vidx in 0u32..3 {
            state
                .handle_open_receipt(
                    &u.idcom,
                    &u.c(),
                    OpenReceipt {
                        validator_idx: vidx,
                        sig_val: valid_sig(&msg),
                    },
                    &StubValidators,
                    &StubSig,
                )
                .unwrap();
        }
    }

    /// Commit, freeze, open the users selected by `opened`, close the
    /// reveal window and install the VDF output.
    fn run_batch(
        users: &[UserTx],
        opened: &[usize],
    ) -> (FrozenSet, ExecutionEntry, Vec<CertifiedOpening>) {
        let ids = identities(&users.iter().map(|u| u.idcom.0[0]).collect::<Vec<_>>());
        let mut state = committed_state(users);
        let frozen = frozen_from(&state.commit_certificates(&StubValidators), &ids);
        state.freeze(&frozen, &PREV, &ToyHasher).unwrap();
        for &i in opened {
            open(&mut state, &users[i]);
        }
        state.close_openings().unwrap();
        state.compute_order(&StubVdf).unwrap();
        let open_certs = state.open_certificates(&StubValidators);
        for cert in &open_certs {
            verify_open_certificate(cert, &StubValidators, &StubSig, &ToyHasher).unwrap();
        }
        (frozen, state.execution_entry().unwrap(), open_certs)
    }

    fn verify<'a>(
        entry: &ExecutionEntry,
        frozen: &'a FrozenSet,
        opened: &'a [CertifiedOpening],
    ) -> Result<VerifiedExecution<'a>, ExecutionError> {
        verify_execution(entry, frozen, &PREV, opened, &ToyHasher, &StubVdf)
    }

    // === Timing ===

    #[test]
    fn opening_before_freeze_is_rejected() {
        let users = [UserTx::new(1, 0)];
        let mut state = committed_state(&users);
        assert_eq!(
            state.handle_opening(users[0].opening(), &ToyHasher).unwrap_err(),
            StateError::WrongPhase {
                required: SlotPhase::Open,
                current: SlotPhase::Commit,
            }
        );
    }

    #[test]
    fn opening_after_freeze_is_accepted_before_the_seed_exists() {
        let users = [UserTx::new(1, 0)];
        let mut state = committed_state(&users);
        let frozen = frozen_from(&state.commit_certificates(&StubValidators), &identities(&[1]));
        state.freeze(&frozen, &PREV, &ToyHasher).unwrap();
        assert_eq!(state.phase(), SlotPhase::Open);
        assert_eq!(
            state.execution_entry().unwrap_err(),
            StateError::OrderingNotReady
        );
        open(&mut state, &users[0]);
        assert_eq!(state.open_certificates(&StubValidators).len(), 1);
    }

    #[test]
    fn opening_after_reveal_deadline_is_rejected() {
        let users = [UserTx::new(1, 0), UserTx::new(2, 0)];
        let mut state = committed_state(&users);
        let frozen =
            frozen_from(&state.commit_certificates(&StubValidators), &identities(&[1, 2]));
        state.freeze(&frozen, &PREV, &ToyHasher).unwrap();
        open(&mut state, &users[0]);
        state.close_openings().unwrap();
        let wrong_phase = StateError::WrongPhase {
            required: SlotPhase::Open,
            current: SlotPhase::Execute,
        };
        assert_eq!(
            state.handle_opening(users[1].opening(), &ToyHasher).unwrap_err(),
            wrong_phase
        );
        let msg = open_signing_input(&users[0].idcom, &users[0].c(), BATCH);
        assert_eq!(
            state
                .handle_open_receipt(
                    &users[0].idcom,
                    &users[0].c(),
                    OpenReceipt {
                        validator_idx: 3,
                        sig_val: valid_sig(&msg),
                    },
                    &StubValidators,
                    &StubSig,
                )
                .unwrap_err(),
            wrong_phase
        );
    }

    #[test]
    fn commitment_after_freeze_is_rejected() {
        let users = [UserTx::new(1, 0)];
        let mut state = committed_state(&users);
        let frozen = frozen_from(&state.commit_certificates(&StubValidators), &identities(&[1]));
        state.freeze(&frozen, &PREV, &ToyHasher).unwrap();
        let late = UserTx::new(2, 0);
        assert!(matches!(
            state.handle_commitment(late.commitment(), &identities(&[2]), &StubSig),
            Err(StateError::WrongPhase { .. })
        ));
    }

    /// The VDF output may arrive after the reveal deadline.
    #[test]
    fn finish_ordering_after_reveal_deadline_yields_valid_execution() {
        let users = [UserTx::new(1, 0), UserTx::new(2, 0)];
        let mut state = committed_state(&users);
        let frozen =
            frozen_from(&state.commit_certificates(&StubValidators), &identities(&[1, 2]));
        let input = state.freeze(&frozen, &PREV, &ToyHasher).unwrap();
        open(&mut state, &users[0]);
        open(&mut state, &users[1]);
        state.close_openings().unwrap();
        assert_eq!(
            state.execution_entry().unwrap_err(),
            StateError::OrderingNotReady
        );

        // The VDF worker finishes only now, after the deadline.
        let (seed, proof) = StubVdf.eval(&input.0).unwrap();
        state.finish_ordering(seed, proof, &StubVdf).unwrap();
        let entry = state.execution_entry().unwrap();
        let opened = state.open_certificates(&StubValidators);
        let verified = verify(&entry, &frozen, &opened).expect("valid execution");
        assert_eq!(verified.executed().len(), 2);
        assert!(verified.forfeitures(10).is_empty());
        assert_eq!(verified.sigma().len(), 2);
    }

    #[test]
    fn finish_ordering_before_freeze_is_rejected() {
        let mut state = SlotState::new(CHAIN, BATCH, DEFAULT_PER_IDENTITY_QUOTA);
        assert_eq!(
            state
                .finish_ordering(Hash32([0u8; 32]), vec![], &StubVdf)
                .unwrap_err(),
            StateError::WrongPhase {
                required: SlotPhase::Open,
                current: SlotPhase::Commit,
            }
        );
    }

    #[test]
    fn finish_rejects_vdf_result_for_different_input() {
        let users = [UserTx::new(1, 0)];
        let mut state = committed_state(&users);
        let frozen = frozen_from(&state.commit_certificates(&StubValidators), &identities(&[1]));
        state.freeze(&frozen, &PREV, &ToyHasher).unwrap();
        let wrong_input = vdf_input(&Hash32([0xBB; 32]), &frozen.cset_root(), BATCH, &ToyHasher);
        let (seed, proof) = StubVdf.eval(&wrong_input.0).unwrap();
        assert_eq!(
            state.finish_ordering(seed, proof, &StubVdf).unwrap_err(),
            StateError::InvalidVdfOutput
        );
    }

    #[test]
    fn freeze_rejects_set_of_another_batch() {
        let users = [UserTx::new(1, 0)];
        let mut state = committed_state(&users);
        let frozen = FrozenSet::new(Slot(BATCH.0 + 1), vec![], None, &ToyHasher);
        assert_eq!(
            state.freeze(&frozen, &PREV, &ToyHasher).unwrap_err(),
            StateError::BatchMismatch
        );
        assert_eq!(state.phase(), SlotPhase::Commit);
    }

    // === Frozen set ===

    #[test]
    fn frozen_set_is_canonical_regardless_of_certificate_order() {
        let users = [UserTx::new(2, 0), UserTx::new(1, 0)];
        let state = committed_state(&users);
        let ids = identities(&[1, 2]);
        let mut certs = state.commit_certificates(&StubValidators);
        let a = frozen_from(&certs, &ids);
        certs.reverse();
        let b = frozen_from(&certs, &ids);
        assert_eq!(a, b);
        assert!(a.members().windows(2).all(|w| w[0].leaf < w[1].leaf));
    }

    /// A commitment with a local quorum but no commit certificate on chain
    /// is not frozen and cannot be opened.
    #[test]
    fn opening_outside_frozen_set_is_rejected() {
        let users = [UserTx::new(1, 0), UserTx::new(2, 0)];
        let mut state = committed_state(&users);
        let mut certs = state.commit_certificates(&StubValidators);
        certs.retain(|c| c.commitment.idcom == id(1));
        let frozen = frozen_from(&certs, &identities(&[1, 2]));
        state.freeze(&frozen, &PREV, &ToyHasher).unwrap();
        assert_eq!(
            state.handle_opening(users[1].opening(), &ToyHasher).unwrap(),
            OpenInsertOutcome::Rejected(OpenRejectReason::NoMatchingCommitment)
        );
    }

    /// The executed set may only come from the frozen set.
    #[test]
    fn open_certificate_outside_frozen_set_is_rejected() {
        let users = [UserTx::new(1, 0)];
        let (frozen, entry, mut opened) = run_batch(&users, &[0]);
        verify(&entry, &frozen, &opened).expect("baseline is valid");

        let outsider = UserTx::new(2, 0);
        let msg = open_signing_input(&outsider.idcom, &outsider.c(), BATCH);
        opened.push(CertifiedOpening {
            opening: outsider.opening(),
            receipts: (0u32..3)
                .map(|i| OpenReceipt {
                    validator_idx: i,
                    sig_val: valid_sig(&msg),
                })
                .collect(),
        });
        assert_eq!(
            verify(&entry, &frozen, &opened).unwrap_err(),
            ExecutionError::UnknownCommitment
        );
    }

    #[test]
    fn duplicate_open_certificate_is_rejected() {
        let users = [UserTx::new(1, 0)];
        let (frozen, entry, mut opened) = run_batch(&users, &[0]);
        opened.push(opened[0].clone());
        assert_eq!(
            verify(&entry, &frozen, &opened).unwrap_err(),
            ExecutionError::DuplicateOpening
        );
    }

    #[test]
    fn execution_entry_for_another_batch_is_rejected() {
        let users = [UserTx::new(1, 0)];
        let (frozen, mut entry, opened) = run_batch(&users, &[0]);
        entry.batch = Slot(BATCH.0 + 1);
        assert_eq!(
            verify(&entry, &frozen, &opened).unwrap_err(),
            ExecutionError::BatchMismatch
        );
    }

    #[test]
    fn tampered_vdf_output_is_rejected() {
        let users = [UserTx::new(1, 0)];
        let (frozen, entry, opened) = run_batch(&users, &[0]);
        let mut bad_proof = entry.clone();
        bad_proof.vdf_proof[0] ^= 1;
        assert_eq!(
            verify(&bad_proof, &frozen, &opened).unwrap_err(),
            ExecutionError::InvalidVdfProof
        );
        let mut bad_seed = entry;
        bad_seed.vdf_seed.0[0] ^= 1;
        assert_eq!(
            verify(&bad_seed, &frozen, &opened).unwrap_err(),
            ExecutionError::InvalidVdfProof
        );
    }

    #[test]
    fn wrong_prev_block_hash_is_rejected() {
        let users = [UserTx::new(1, 0)];
        let (frozen, entry, opened) = run_batch(&users, &[0]);
        assert_eq!(
            verify_execution(&entry, &frozen, &Hash32([0xFF; 32]), &opened, &ToyHasher, &StubVdf)
                .unwrap_err(),
            ExecutionError::InvalidVdfProof
        );
    }

    #[test]
    fn executed_openings_follow_sigma() {
        let users: Vec<UserTx> = (1..=6u8).map(|b| UserTx::new(b, 0)).collect();
        let (frozen, entry, opened) = run_batch(&users, &[0, 2, 3, 5]);
        let v = verify(&entry, &frozen, &opened).unwrap();
        let expected: Vec<CsetLeaf> = v
            .sigma()
            .iter()
            .map(|&p| frozen.members()[p as usize].leaf)
            .filter(|leaf| opened.iter().any(|o| o.leaf() == *leaf))
            .collect();
        let got: Vec<CsetLeaf> = v.executed().iter().map(|o| o.leaf()).collect();
        assert_eq!(got.len(), 4);
        assert_eq!(got, expected);
    }

    // === max_fee ===

    #[test]
    fn changing_max_fee_invalidates_the_user_signature() {
        let u = UserTx::new(1, 50);
        let mut cmt = u.commitment();
        cmt.max_fee = 49;
        let mut state = SlotState::new(CHAIN, BATCH, DEFAULT_PER_IDENTITY_QUOTA);
        assert_eq!(
            state.handle_commitment(cmt, &identities(&[1]), &StubSig).unwrap(),
            CommitInsertOutcome::Rejected(CommitRejectReason::InvalidSignature)
        );
    }

    // === Deposits ===

    #[test]
    fn commit_deposit_is_max_of_fee_and_floor() {
        assert_eq!(commit_deposit(50, 10), 50);
        assert_eq!(commit_deposit(5, 10), 10);
    }

    #[test]
    fn unopened_commitments_forfeit_their_deposit() {
        let users = [UserTx::new(1, 50), UserTx::new(2, 5), UserTx::new(3, 70)];
        let (frozen, entry, opened) = run_batch(&users, &[2]);
        let v = verify(&entry, &frozen, &opened).unwrap();
        assert_eq!(
            v.forfeitures(10),
            vec![
                Forfeiture {
                    idcom: id(1),
                    c: users[0].c(),
                    deposit: 50,
                },
                Forfeiture {
                    idcom: id(2),
                    c: users[1].c(),
                    deposit: 10,
                },
            ]
        );
    }

    /// A void batch is neither opened nor executed, and every deposit is
    /// refunded in full: nothing is forfeited.
    #[test]
    fn void_batch_forfeits_nothing() {
        let users = [UserTx::new(1, 50), UserTx::new(2, 5)];
        let (live, entry, opened) = run_batch(&users, &[]);
        assert_eq!(verify(&entry, &live, &opened).unwrap().forfeitures(10).len(), 2);

        let members = live.members().to_vec();
        let void = FrozenSet::new(BATCH, members, Some(VoidReason::SlowClosing), &ToyHasher);
        assert_eq!(void.cset_root(), live.cset_root());
        assert_eq!(
            verify(&entry, &void, &opened).unwrap_err(),
            ExecutionError::BatchVoid(VoidReason::SlowClosing)
        );
        assert_eq!(
            void.refunds(10),
            vec![
                Refund {
                    idcom: id(1),
                    c: users[0].c(),
                    deposit: 50,
                },
                Refund {
                    idcom: id(2),
                    c: users[1].c(),
                    deposit: 10,
                },
            ]
        );
        let mut state = committed_state(&users);
        assert_eq!(
            state.freeze(&void, &PREV, &ToyHasher).unwrap_err(),
            StateError::BatchVoid(VoidReason::SlowClosing)
        );
        assert_eq!(state.phase(), SlotPhase::Commit);
    }

    /// The frozen set is built only from certificates the chain accepted
    /// up to the closing block: a certificate in the freeze block itself
    /// is not admissible and so never reaches the set.
    #[test]
    fn frozen_set_excludes_certificates_in_the_freeze_block() {
        use crate::timing::accepts_commit_certificate;
        const L: u64 = 4;
        let users = [UserTx::new(1, 0), UserTx::new(2, 0), UserTx::new(3, 0)];
        let state = committed_state(&users);
        let ids = identities(&[1, 2, 3]);
        let certs = state.commit_certificates(&StubValidators);
        // Inclusion heights: two in the window, one in the freeze block.
        let heights = [BATCH.0 - L, BATCH.0 - 1, BATCH.0];
        let members: Vec<FrozenMember> = certs
            .iter()
            .zip(heights)
            .filter(|(_, h)| accepts_commit_certificate(BATCH, L, *h))
            .map(|(c, _)| {
                verify_commit_certificate(c, CHAIN, &ids, &StubValidators, &StubSig)
                    .unwrap()
                    .member()
            })
            .collect();
        let frozen = FrozenSet::new(BATCH, members, None, &ToyHasher);
        assert_eq!(frozen.members().len(), 2);
        assert!(frozen.position(&certs[2].leaf()).is_none());
    }

    /// The two-step `freeze` / `finish_ordering` API produces the same
    /// execution entry as the `compute_order` convenience wrapper, and the
    /// output may be installed while openings are still accepted.
    #[test]
    fn two_step_ordering_matches_compute_order() {
        let users = [UserTx::new(1, 0), UserTx::new(2, 0)];
        let (_, entry_a, _) = run_batch(&users, &[0, 1]);

        let mut state = committed_state(&users);
        let frozen =
            frozen_from(&state.commit_certificates(&StubValidators), &identities(&[1, 2]));
        let input = state.freeze(&frozen, &PREV, &ToyHasher).unwrap();
        let (seed, proof) = StubVdf.eval(&input.0).unwrap();
        state.finish_ordering(seed, proof, &StubVdf).unwrap();
        open(&mut state, &users[0]);
        assert_eq!(state.execution_entry().unwrap(), entry_a);
    }
}
