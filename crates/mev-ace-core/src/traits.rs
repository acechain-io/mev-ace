//! Chain-integration trait surface for MEV-ACE.
//!
//! Every chain-specific concern — hashing, signatures, validator lookup,
//! identity lookup, slot clocking, gossip, and the VDF — is abstracted
//! through one of the traits in this module. A chain integrates MEV-ACE by
//! implementing each trait against its own types; the core state machine
//! remains byte-compatible with SPEC §12.
//!
//! ## Design notes
//!
//! * Traits use concrete error types rather than associated error types so
//!   that they are object-safe and can be composed through `Box<dyn Trait>`
//!   where useful.
//! * Traits that describe pure *verification* predicates return `bool`
//!   rather than a `Result`, because the caller never cares *why* a
//!   signature or VDF proof is invalid — only that the block is invalid.
//! * Traits that describe *I/O* return `Result` with a trait-specific
//!   error enum.
//! * All traits require `Send + Sync` so that a MEV-ACE node can be driven
//!   by any threaded runtime the host chain happens to use.

use crate::types::{AuthAlg, Hash32, Idcom, Signature, Slot, VerificationKey};

// ---------------------------------------------------------------------------
// Hashing
// ---------------------------------------------------------------------------

/// A 32-byte collision-resistant hash function used by MEV-ACE.
///
/// The default instantiation is SHA-256 (SPEC §3). Chains MAY substitute a
/// different hash as long as the replacement is collision-resistant and
/// produces a 32-byte digest; doing so produces a chain variant that is
/// **not** wire-compatible with the reference deployment.
pub trait Hasher: Send + Sync {
    /// Return the 32-byte digest of `input`.
    fn hash(&self, input: &[u8]) -> Hash32;
}

// ---------------------------------------------------------------------------
// Signatures
// ---------------------------------------------------------------------------

/// An EUF-CMA-secure signature scheme as used by MEV-ACE for either user
/// authentication signatures (SPEC §5.3) or validator receipt signatures.
///
/// The trait is verification-only. Signing keys are managed by the caller
/// (wallet, validator key store, etc.) and are never held by core.
pub trait SignatureScheme: Send + Sync {
    /// The algorithm identifier this implementation handles.
    fn algorithm(&self) -> AuthAlg;

    /// Return the expected length (in bytes) of verification keys for this
    /// scheme, or `None` if the scheme has no fixed length.
    fn verification_key_len(&self) -> Option<usize>;

    /// Return `true` iff `sig` is a valid signature on `msg` under `vk`.
    ///
    /// Implementations MUST be constant-time with respect to the signing
    /// key whenever the underlying primitive allows. MEV-ACE itself is not
    /// timing-sensitive in the verify path, but downstream users may be.
    fn verify(&self, vk: &VerificationKey, msg: &[u8], sig: &Signature) -> bool;
}

/// A registry of signature-verification backends, keyed by [`AuthAlg`].
///
/// MEV-ACE allows the user identity registry and the validator set to
/// contain keys under different signature algorithms (e.g. a PQC
/// migration that activates ML-DSA-44 for new registrations while
/// legacy Ed25519 identities stay live). Every verify path therefore
/// takes a *registry*, not a single scheme, so that each signature can
/// be dispatched to the backend that matches its declared algorithm:
///
/// * **User authentication signature**: dispatch on
///   [`IdentityRecord::alg`](crate::traits::IdentityRecord::alg).
/// * **Validator receipt signature**: dispatch on
///   [`ValidatorSet::validator_alg`].
///
/// Implementations MUST return `None` for algorithms the host chain does
/// not support; verifiers treat a missing backend the same as an
/// algorithm-mismatch failure.
///
/// Any concrete [`SignatureScheme`] automatically implements
/// `SignatureRegistry` via a blanket impl that exposes a single-entry
/// registry matching the scheme's own algorithm. Homogeneous deployments
/// can therefore keep passing a plain `&Ed25519Scheme` (or similar) where
/// a registry is expected; heterogeneous deployments should instead
/// build a custom implementation that dispatches on [`AuthAlg`].
pub trait SignatureRegistry: Send + Sync {
    /// Look up the verifier for `alg`, if any.
    fn scheme_for(&self, alg: AuthAlg) -> Option<&dyn SignatureScheme>;
}

impl<T: SignatureScheme> SignatureRegistry for T {
    fn scheme_for(&self, alg: AuthAlg) -> Option<&dyn SignatureScheme> {
        if self.algorithm() == alg {
            Some(self as &dyn SignatureScheme)
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------------------
// Validator set
// ---------------------------------------------------------------------------

/// Return `true` iff `weight` is more than two thirds of `total`
/// (`weight · 3 > total · 2`, computed in `u128`). A zero `total` never
/// has a quorum. This is the receipt quorum of SPEC §6.3: the same
/// "more than 2/3 of stake" rule as consensus votes.
pub fn exceeds_two_thirds(weight: u64, total: u64) -> bool {
    total != 0 && (weight as u128) * 3 > (total as u128) * 2
}

/// A snapshot of the validator set active for a specific slot.
///
/// Implementations MUST NOT allow membership or weight changes while a
/// MEV-ACE batch's state machine is running; the integrating chain is
/// responsible for freezing the validator set at batch boundaries.
///
/// Receipt bundles (commit and open) are valid iff their distinct signers
/// hold a quorum of the set's weight ([`ValidatorSet::has_quorum`]). The
/// core makes no assumption of the form `q = 2f + 1` on validator counts:
/// with `n = 3` equal weights a quorum needs all 3 validators.
pub trait ValidatorSet: Send + Sync {
    /// Total validator count.
    fn len(&self) -> usize;

    /// Return `true` iff the set is empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Voting weight (stake) of validator `index`, or `None` if the index
    /// is out of range.
    fn validator_weight(&self, index: u32) -> Option<u64>;

    /// Sum of all validator weights.
    fn total_weight(&self) -> u64;

    /// Return `true` iff signers holding `weight` form a receipt quorum:
    /// more than two thirds of [`ValidatorSet::total_weight`]. Chains
    /// whose consensus quorum rule differs in representation MAY override
    /// this to call their own quorum function, which MUST be the same
    /// "more than 2/3 of stake" rule.
    fn has_quorum(&self, weight: u64) -> bool {
        exceeds_two_thirds(weight, self.total_weight())
    }

    /// Default signature scheme used by validator receipts in this set.
    ///
    /// This is the algorithm newly-joined validators sign receipts with;
    /// it is also used as the fallback return value of the default
    /// [`validator_alg`](ValidatorSet::validator_alg) implementation. Chains
    /// that run a heterogeneous validator set (e.g. during a PQC
    /// migration) SHOULD override `validator_alg` to dispatch
    /// per-validator.
    fn receipt_algorithm(&self) -> AuthAlg;

    /// Signature algorithm of validator `index`, or `None` if the index is
    /// out of range.
    ///
    /// The default implementation assumes every validator uses
    /// [`receipt_algorithm`](ValidatorSet::receipt_algorithm). Chains that
    /// mix algorithms across validators MUST override it.
    fn validator_alg(&self, index: u32) -> Option<AuthAlg> {
        self.validator_key(index).map(|_| self.receipt_algorithm())
    }

    /// Return the verification key of validator `index`, or `None` if the
    /// index is out of range.
    fn validator_key(&self, index: u32) -> Option<&VerificationKey>;

    /// Return the index of the designated block producer for `slot`.
    ///
    /// Leader selection is chain-specific; MEV-ACE only needs a way to
    /// identify the current leader when validating a proposal envelope.
    fn leader_for(&self, slot: Slot) -> u32;
}

// ---------------------------------------------------------------------------
// Identity store
// ---------------------------------------------------------------------------

/// A single registered identity record. SPEC §5.2.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdentityRecord {
    /// Public identity commitment.
    pub idcom: Idcom,
    /// Authentication verification key.
    pub vk_auth: VerificationKey,
    /// Algorithm associated with `vk_auth`.
    pub alg: AuthAlg,
    /// Slashable user bond in the chain's native unit.
    pub bond: u128,
    /// Slot at which the bond locked in and the identity became eligible.
    pub activated_at: Slot,
    /// Slot at which the identity was revoked, if any.
    pub revoked_at: Option<Slot>,
}

impl IdentityRecord {
    /// Return `true` iff the identity is active in the given slot.
    pub fn is_active_at(&self, slot: Slot) -> bool {
        if slot.0 < self.activated_at.0 {
            return false;
        }
        !matches!(self.revoked_at, Some(r) if slot.0 >= r.0)
    }
}

/// Read-only access to the chain's registered-identity store.
///
/// Implementations MUST provide a consistent snapshot for the duration of
/// a slot's MEV-ACE state machine. Registrations and revocations that
/// occur mid-slot only take effect in subsequent slots.
pub trait BondedIdentityStore: Send + Sync {
    /// Look up the identity record for `idcom`, if any.
    fn get(&self, idcom: &Idcom) -> Option<IdentityRecord>;

    /// Return `true` iff the identity is currently active.
    fn is_active_at(&self, idcom: &Idcom, slot: Slot) -> bool {
        self.get(idcom).is_some_and(|r| r.is_active_at(slot))
    }
}

// ---------------------------------------------------------------------------
// Slot clock
// ---------------------------------------------------------------------------

/// The current phase of a MEV-ACE batch under the batched pipeline
/// profile (commit → freeze → open ∥ VDF → execute). A batch is
/// identified by its freeze height.
///
/// The VDF is not a phase: evaluation starts at the freeze and may finish
/// in either [`SlotPhase::Open`] or [`SlotPhase::Execute`].
#[derive(Copy, Clone, Eq, PartialEq, Debug, Hash)]
pub enum SlotPhase {
    /// Before the freeze. Users submit commitments and collect commit
    /// receipts.
    Commit,
    /// From the freeze up to the reveal deadline. The admissible set is
    /// frozen; users submit openings and collect open receipts while the
    /// VDF is evaluated. The reveal deadline is a local wall-clock time
    /// that the caller computes (SPEC §7.5) and applies with
    /// [`crate::state::SlotState::close_openings`].
    Open,
    /// After the reveal deadline. Openings and open receipts are no longer
    /// accepted.
    Execute,
}

/// Clock interface exposing slot numbers and phase boundaries.
pub trait SlotClock: Send + Sync {
    /// Return the current slot.
    fn current_slot(&self) -> Slot;

    /// Return the current phase within the current slot.
    fn current_phase(&self) -> SlotPhase;

    /// Unix-epoch millisecond timestamp of the start of `slot`.
    fn slot_start_ms(&self, slot: Slot) -> u64;

    /// Total slot duration in milliseconds.
    fn slot_duration_ms(&self) -> u64;
}

// ---------------------------------------------------------------------------
// Network
// ---------------------------------------------------------------------------

/// Outbound gossip interface for MEV-ACE wire objects.
///
/// MEV-ACE only *broadcasts* from this trait; inbound messages are delivered
/// to the state machine through explicit `handle_*` calls (see
/// `mev-ace-core::state`), so the network layer does not need to understand
/// protocol semantics.
///
/// The bytes passed to each method are the canonical protobuf serialization
/// of the corresponding message in `mev-ace-proto`.
pub trait MevNetwork: Send + Sync {
    /// Broadcast a serialized `Commitment` to the validator set.
    fn broadcast_commitment(&self, bytes: &[u8]) -> Result<(), NetworkError>;

    /// Broadcast a serialized `CommitReceipt`.
    fn broadcast_commit_receipt(&self, bytes: &[u8]) -> Result<(), NetworkError>;

    /// Broadcast a serialized `Opening`.
    fn broadcast_opening(&self, bytes: &[u8]) -> Result<(), NetworkError>;

    /// Broadcast a serialized `OpenReceipt`.
    fn broadcast_open_receipt(&self, bytes: &[u8]) -> Result<(), NetworkError>;

    /// Broadcast a serialized `OmissionProof` to the validator set.
    fn broadcast_omission_proof(&self, bytes: &[u8]) -> Result<(), NetworkError>;
}

/// Error type returned by [`MevNetwork`] broadcast methods.
#[derive(Debug, thiserror::Error)]
pub enum NetworkError {
    /// The underlying transport is shutting down.
    #[error("network is closing")]
    Closing,
    /// The payload exceeded the host chain's gossip limit.
    #[error("payload too large ({0} bytes)")]
    PayloadTooLarge(usize),
    /// Any other transport-layer failure.
    #[error("transport error: {0}")]
    Transport(String),
}

// ---------------------------------------------------------------------------
// Delay function
// ---------------------------------------------------------------------------

/// A verifiable delay function used to derive MEV-ACE's delayed randomness.
/// SPEC §6.7, §8.
///
/// The trait intentionally carries opaque `Vec<u8>` proofs: the shape of a
/// VDF proof depends heavily on the concrete construction (Wesolowski,
/// Pietrzak, MinRoot, etc.) and MEV-ACE does not need to inspect the proof
/// structure — only to hand it to `verify`.
///
/// # Blocking contract
///
/// [`eval`](DelayFunction::eval) is expected to take at least the
/// calibrated number of sequential steps (`Δ_v` in SPEC §7.2,
/// seconds-scale in practice) and it runs synchronously on the caller's
/// thread. Host chains MUST drive it through the two-step slot-state
/// API — [`crate::state::SlotState::freeze`] on the consensus task,
/// [`DelayFunction::eval`] on a dedicated blocking worker (OS thread,
/// `tokio::task::spawn_blocking`, `rayon::spawn`, …), and
/// [`crate::state::SlotState::finish_ordering`] back on the consensus
/// task — so that `eval` never runs on a consensus / networking /
/// async-runtime hot path. The convenience wrapper
/// [`crate::state::SlotState::compute_order`] is provided for tests
/// and single-threaded simulators only. See SPEC §7.2 "Integration"
/// and §12 for the full contract.
pub trait DelayFunction: Send + Sync {
    /// Evaluate the VDF on `input`, returning the 32-byte seed and the
    /// associated proof. Evaluation takes at least the calibrated number
    /// of sequential steps and blocks the calling thread for the
    /// duration; see the trait-level "Blocking contract" docs.
    fn eval(&self, input: &[u8]) -> Result<(Hash32, Vec<u8>), DelayError>;

    /// Return `true` iff `(seed, proof)` is a valid output of the VDF on
    /// `input`. Verification is polylogarithmic in the delay parameter.
    fn verify(&self, input: &[u8], seed: &Hash32, proof: &[u8]) -> bool;

    /// Delay parameter `T` (sequential steps) this instance is calibrated
    /// to. Informational only; the security argument depends on wall-clock
    /// delay, not raw step count (SPEC §13).
    fn difficulty(&self) -> u64;
}

/// Error type returned by [`DelayFunction::eval`].
#[derive(Debug, thiserror::Error)]
pub enum DelayError {
    /// Evaluation was cancelled (for example, the slot ended before the
    /// VDF finished).
    #[error("delay function evaluation cancelled")]
    Cancelled,
    /// The backend reported an internal failure.
    #[error("delay function backend error: {0}")]
    Backend(String),
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_record_active_window() {
        let r = IdentityRecord {
            idcom: Idcom([0u8; 32]),
            vk_auth: VerificationKey(vec![]),
            alg: AuthAlg::MlDsa44,
            bond: 0,
            activated_at: Slot(5),
            revoked_at: Some(Slot(10)),
        };
        assert!(!r.is_active_at(Slot(4)));
        assert!(r.is_active_at(Slot(5)));
        assert!(r.is_active_at(Slot(9)));
        assert!(!r.is_active_at(Slot(10)));
        assert!(!r.is_active_at(Slot(11)));
    }

    #[test]
    fn two_thirds_quorum_is_strict() {
        assert!(!exceeds_two_thirds(2, 3));
        assert!(exceeds_two_thirds(3, 3));
        assert!(!exceeds_two_thirds(1, 3));
        assert!(!exceeds_two_thirds(2, 4));
        assert!(exceeds_two_thirds(3, 4));
        // Exactly two thirds is not a quorum.
        assert!(!exceeds_two_thirds(200, 300));
        assert!(exceeds_two_thirds(201, 300));
        assert!(!exceeds_two_thirds(0, 0));
        assert!(exceeds_two_thirds(u64::MAX, u64::MAX));
    }

    #[test]
    fn identity_record_no_revoke() {
        let r = IdentityRecord {
            idcom: Idcom([0u8; 32]),
            vk_auth: VerificationKey(vec![]),
            alg: AuthAlg::Ed25519,
            bond: 0,
            activated_at: Slot(0),
            revoked_at: None,
        };
        assert!(r.is_active_at(Slot(0)));
        assert!(r.is_active_at(Slot(u64::MAX)));
    }

    // Object-safety smoke tests — these compile-fail if we accidentally
    // break object safety on any trait.
    #[allow(dead_code, clippy::too_many_arguments)]
    fn assert_object_safe(
        _h: &dyn Hasher,
        _s: &dyn SignatureScheme,
        _r: &dyn SignatureRegistry,
        _v: &dyn ValidatorSet,
        _i: &dyn BondedIdentityStore,
        _c: &dyn SlotClock,
        _n: &dyn MevNetwork,
        _d: &dyn DelayFunction,
    ) {
    }
}
