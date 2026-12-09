//! Omission-proof verification for the single-slot profile (SPEC §10).
//!
//! An [`OmissionProof`] is evidence that a producer left a user's commitment
//! out of a block proposal even though the commitment (and/or its opening)
//! reached a receipt quorum before the corresponding cutoff. Once
//! verified, an omission proof is grounds for slashing the producer
//! (SPEC §11).
//!
//! The batched pipeline profile (SPEC §7.5, used by ACE) does not use
//! omission proofs: its admissible and executable sets are the commit and
//! open certificates executed on chain, so an omission is a block-validity
//! failure that every verifier recomputes. This module is kept for the
//! single-slot profile, where the producer chooses the sets.
//!
//! Two kinds of omission are distinguished:
//!
//! * **Commit omission**: a commitment reached a commit-receipt quorum
//!   before the commit cutoff, yet it is absent from the proposal's
//!   admissible set. Target: [`OmissionTarget::Admissible`].
//!
//! * **Exec omission**: a commitment is in the admissible set and its
//!   opening reached an open-receipt quorum before the open cutoff, yet
//!   the producer marked it as omitted rather than executable. Target:
//!   [`OmissionTarget::Execution`].
//!
//! The target sets are passed as plain slices and are *not* re-verified
//! here; callers verify the proposal first. The same omission can be
//! proved against many proposals; the slashing layer (see `slashing.rs`)
//! deduplicates.

use crate::canonical::CsetLeaf;
use crate::certificate::{verify_receipt_bundle, ReceiptBundleError};
use crate::messages::{Commitment, CommitReceipt, OpenReceipt, Opening};
use crate::traits::{BondedIdentityStore, Hasher, SignatureRegistry, ValidatorSet};
use crate::types::{
    commit_signing_input, open_signing_input, payload_hash_input, Idcom, Slot,
};

/// What kind of omission an [`OmissionProof`] asserts.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum OmissionKind {
    /// The producer failed to include a certified commitment in the
    /// admissible set.
    Commit,
    /// The producer failed to mark a certified opening as executable,
    /// even though its commitment is admissible.
    Exec,
}

/// Evidence of a producer omission. SPEC §11.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OmissionProof {
    /// Which class of omission this proof asserts.
    pub kind: OmissionKind,
    /// Slot the proof targets.
    pub slot: Slot,
    /// The commitment at the center of the proof. Always required — even
    /// an exec omission needs the commitment bytes to re-derive `(idcom, c)`
    /// and to check user-signature validity.
    pub commitment: Commitment,
    /// Commit receipts certifying `commitment`; their signers must form a
    /// quorum.
    pub commit_receipts: Vec<CommitReceipt>,
    /// Opening bytes. `Some` iff `kind == OmissionKind::Exec`.
    pub opening: Option<Opening>,
    /// Open receipts. Empty unless `kind == Exec`, in which case their
    /// signers must form a quorum.
    pub open_receipts: Vec<OpenReceipt>,
}

/// The proposal sets an [`OmissionProof`] is checked against.
#[derive(Copy, Clone, Debug)]
pub enum OmissionTarget<'a> {
    /// A proposal's admissible set; challenged by a commit-kind proof.
    Admissible {
        /// Proposal slot.
        slot: Slot,
        /// Admissible leaves.
        admissible: &'a [CsetLeaf],
    },
    /// A proposal's admissible set, executable set and `omitted` list;
    /// challenged by an exec-kind proof.
    Execution {
        /// Proposal slot.
        slot: Slot,
        /// Admissible leaves.
        admissible: &'a [CsetLeaf],
        /// Leaves of the executable openings.
        executed: &'a [CsetLeaf],
        /// The proposal's `omitted` list.
        omitted: &'a [Idcom],
    },
}

impl OmissionTarget<'_> {
    fn slot(&self) -> Slot {
        match self {
            Self::Admissible { slot, .. } | Self::Execution { slot, .. } => *slot,
        }
    }
}

/// Failure modes for [`verify_omission_proof`]. Each variant documents a
/// specific way the proof could be invalid or non-applicable.
#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum OmissionError {
    /// The proof's slot does not match the target's slot.
    #[error("omission slot does not match proposal")]
    SlotMismatch,
    /// The proof kind does not apply to the target: commit-kind proofs
    /// challenge admissible sets, exec-kind proofs challenge executions.
    #[error("omission kind does not match target")]
    KindMismatch,
    /// The user signature on the commitment did not verify.
    #[error("user signature on commitment is invalid")]
    InvalidUserSignature,
    /// The registered identity for the commitment could not be found or
    /// was inactive at the claimed slot.
    #[error("identity not registered or inactive")]
    IdentityInactive,
    /// The commitment's algorithm does not match the configured scheme.
    #[error("algorithm mismatch between identity and signature scheme")]
    AlgorithmMismatch,
    /// The commit receipts' signers do not form a quorum.
    #[error("commit receipts below quorum")]
    InsufficientCommitReceipts,
    /// A commit receipt signature failed to verify, a validator index was
    /// out of range or repeated.
    #[error("invalid commit receipt")]
    InvalidCommitReceipt,
    /// An exec-omission proof was submitted but no opening was attached.
    #[error("exec omission proof missing opening")]
    MissingOpening,
    /// The opening's `(idcom, c)` does not match the commitment's.
    #[error("opening does not match commitment")]
    OpeningMismatch,
    /// The opening is inconsistent with its commitment hash.
    #[error("opening hash does not match commitment")]
    OpeningHashMismatch,
    /// The open receipts' signers do not form a quorum.
    #[error("open receipts below quorum")]
    InsufficientOpenReceipts,
    /// An open receipt signature failed to verify, a validator index was
    /// out of range or repeated.
    #[error("invalid open receipt")]
    InvalidOpenReceipt,
    /// The proof does not actually establish an omission: the commitment
    /// **is** present in the admissible set (for a commit-kind proof) or
    /// in the executable set (for an exec-kind proof).
    #[error("commitment is not omitted from the proposal")]
    NotOmitted,
    /// The proof claims an exec omission but the commitment is not in the
    /// admissible set at all — producer had no obligation to execute.
    #[error("commitment not admissible in proposal")]
    NotAdmissible,
}

/// Verify an [`OmissionProof`] against the proposal sets that are claimed
/// to have omitted the referenced commitment. On success, the caller MAY
/// use the proof to drive a slashing event against the producer.
pub fn verify_omission_proof(
    proof: &OmissionProof,
    target: OmissionTarget<'_>,
    chain_id: u64,
    identities: &dyn BondedIdentityStore,
    validators: &dyn ValidatorSet,
    signatures: &dyn SignatureRegistry,
    hasher: &dyn Hasher,
) -> Result<(), OmissionError> {
    let slot = target.slot();
    if proof.slot != slot || proof.commitment.slot != slot {
        return Err(OmissionError::SlotMismatch);
    }

    // Commitment → identity lookup and user-signature check.
    let record = match identities.get(&proof.commitment.idcom) {
        Some(r) if r.is_active_at(proof.slot) => r,
        _ => return Err(OmissionError::IdentityInactive),
    };
    let user_scheme = signatures
        .scheme_for(record.alg)
        .ok_or(OmissionError::AlgorithmMismatch)?;
    let commit_msg = commit_signing_input(
        chain_id,
        &proof.commitment.idcom,
        &proof.commitment.c,
        proof.slot,
        proof.commitment.max_fee,
    );
    if !user_scheme.verify(&record.vk_auth, &commit_msg, &proof.commitment.sig_user) {
        return Err(OmissionError::InvalidUserSignature);
    }

    verify_receipt_bundle(
        &commit_msg,
        proof.commit_receipts.iter().map(|r| (r.validator_idx, &r.sig_val)),
        validators,
        signatures,
    )
    .map_err(|e| match e {
        ReceiptBundleError::NoQuorum => OmissionError::InsufficientCommitReceipts,
        ReceiptBundleError::AlgorithmMismatch => OmissionError::AlgorithmMismatch,
        _ => OmissionError::InvalidCommitReceipt,
    })?;

    let leaf = CsetLeaf {
        idcom: proof.commitment.idcom,
        c: proof.commitment.c,
    };
    match (proof.kind, target) {
        (OmissionKind::Commit, OmissionTarget::Admissible { admissible, .. }) => {
            if admissible.contains(&leaf) {
                return Err(OmissionError::NotOmitted);
            }
            Ok(())
        }
        (
            OmissionKind::Exec,
            OmissionTarget::Execution {
                admissible,
                executed,
                omitted,
                ..
            },
        ) => verify_exec_kind(
            proof, leaf, admissible, executed, omitted, validators, signatures, hasher,
        ),
        _ => Err(OmissionError::KindMismatch),
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_exec_kind(
    proof: &OmissionProof,
    leaf: CsetLeaf,
    admissible: &[CsetLeaf],
    executed: &[CsetLeaf],
    omitted: &[Idcom],
    validators: &dyn ValidatorSet,
    signatures: &dyn SignatureRegistry,
    hasher: &dyn Hasher,
) -> Result<(), OmissionError> {
    let opening = proof.opening.as_ref().ok_or(OmissionError::MissingOpening)?;

    if opening.idcom != leaf.idcom || opening.c != leaf.c {
        return Err(OmissionError::OpeningMismatch);
    }
    if opening.slot != proof.slot {
        return Err(OmissionError::SlotMismatch);
    }

    // Opening must be consistent with c.
    let payload = payload_hash_input(&opening.tx, &opening.r, &opening.idcom, opening.slot);
    if hasher.hash(&payload) != opening.c {
        return Err(OmissionError::OpeningHashMismatch);
    }

    // Open receipts must form a quorum.
    verify_receipt_bundle(
        &open_signing_input(&opening.idcom, &opening.c, opening.slot),
        proof.open_receipts.iter().map(|r| (r.validator_idx, &r.sig_val)),
        validators,
        signatures,
    )
    .map_err(|e| match e {
        ReceiptBundleError::NoQuorum => OmissionError::InsufficientOpenReceipts,
        ReceiptBundleError::AlgorithmMismatch => OmissionError::AlgorithmMismatch,
        _ => OmissionError::InvalidOpenReceipt,
    })?;

    // For exec kind, the commitment MUST be in the admissible set…
    if !admissible.contains(&leaf) {
        return Err(OmissionError::NotAdmissible);
    }
    // …and MUST NOT be in the executable set.
    if executed.contains(&leaf) {
        return Err(OmissionError::NotOmitted);
    }
    // Positive consistency check vs V7: a well-formed proposal that
    // placed this leaf in `admissible` but not in `executable` must list
    // it in `omitted` (see SPEC §9 V7 multiset rule). We assert it here
    // so that omission proofs carry a self-contained witness even
    // against malformed inputs.
    if !omitted.contains(&opening.idcom) {
        return Err(OmissionError::NotOmitted);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::{IdentityRecord, SignatureScheme};
    use crate::types::{AuthAlg, Hash32, Nonce, Signature, VerificationKey};
    use std::collections::HashMap;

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
    struct StubValidators {
        keys: Vec<VerificationKey>,
    }
    impl ValidatorSet for StubValidators {
        fn len(&self) -> usize {
            self.keys.len()
        }
        fn validator_weight(&self, i: u32) -> Option<u64> {
            self.keys.get(i as usize).map(|_| 1)
        }
        fn total_weight(&self) -> u64 {
            self.keys.len() as u64
        }
        fn receipt_algorithm(&self) -> AuthAlg {
            AuthAlg::Ed25519
        }
        fn validator_key(&self, i: u32) -> Option<&VerificationKey> {
            self.keys.get(i as usize)
        }
        fn leader_for(&self, _: Slot) -> u32 {
            0
        }
    }

    // === Fixtures ===

    const CHAIN: u64 = 122_756;
    const SLOT: Slot = Slot(7);

    fn id(byte: u8) -> Idcom {
        Idcom([byte; 32])
    }

    fn ids_for(bytes: &[u8]) -> StubIds {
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

    fn make_commitment(idcom: Idcom, c: Hash32) -> Commitment {
        Commitment {
            idcom,
            c,
            slot: SLOT,
            max_fee: 0,
            sig_user: valid_sig(&commit_signing_input(CHAIN, &idcom, &c, SLOT, 0)),
        }
    }

    fn commit_receipts(idcom: Idcom, c: Hash32, n: u32) -> Vec<CommitReceipt> {
        let msg = commit_signing_input(CHAIN, &idcom, &c, SLOT, 0);
        (0..n)
            .map(|i| CommitReceipt {
                validator_idx: i,
                sig_val: valid_sig(&msg),
            })
            .collect()
    }

    fn open_receipts(idcom: Idcom, c: Hash32, n: u32) -> Vec<OpenReceipt> {
        let msg = open_signing_input(&idcom, &c, SLOT);
        (0..n)
            .map(|i| OpenReceipt {
                validator_idx: i,
                sig_val: valid_sig(&msg),
            })
            .collect()
    }

    fn validators() -> StubValidators {
        StubValidators {
            keys: (0..4).map(|_| VerificationKey(vec![0u8; 32])).collect(),
        }
    }

    fn commit_proof(idcom: Idcom, c: Hash32, receipts: u32) -> OmissionProof {
        OmissionProof {
            kind: OmissionKind::Commit,
            slot: SLOT,
            commitment: make_commitment(idcom, c),
            commit_receipts: commit_receipts(idcom, c, receipts),
            opening: None,
            open_receipts: vec![],
        }
    }

    /// An exec proof for a real opening of user 1.
    fn exec_fixture() -> (CsetLeaf, OmissionProof) {
        let idcom = id(1);
        let tx = b"pay bob".to_vec();
        let r = Nonce([0xAB; 32]);
        let c = ToyHasher.hash(&payload_hash_input(&tx, &r, &idcom, SLOT));
        let proof = OmissionProof {
            kind: OmissionKind::Exec,
            slot: SLOT,
            commitment: make_commitment(idcom, c),
            commit_receipts: commit_receipts(idcom, c, 3),
            opening: Some(Opening {
                idcom,
                c,
                slot: SLOT,
                tx,
                r,
            }),
            open_receipts: open_receipts(idcom, c, 3),
        };
        (CsetLeaf { idcom, c }, proof)
    }

    fn check(proof: &OmissionProof, target: OmissionTarget<'_>) -> Result<(), OmissionError> {
        verify_omission_proof(
            proof,
            target,
            CHAIN,
            &ids_for(&[1]),
            &validators(),
            &StubSig,
            &ToyHasher,
        )
    }

    fn admissible(leaves: &[CsetLeaf]) -> OmissionTarget<'_> {
        OmissionTarget::Admissible {
            slot: SLOT,
            admissible: leaves,
        }
    }

    // === Tests ===

    #[test]
    fn commit_omission_accepted_when_absent_from_admissible_set() {
        let proof = commit_proof(id(1), Hash32([0x33; 32]), 3);
        check(&proof, admissible(&[])).expect("valid commit omission");
    }

    #[test]
    fn commit_omission_rejected_when_present_in_admissible_set() {
        let (idcom, c) = (id(1), Hash32([0x33; 32]));
        let proof = commit_proof(idcom, c, 3);
        assert_eq!(
            check(&proof, admissible(&[CsetLeaf { idcom, c }])).unwrap_err(),
            OmissionError::NotOmitted
        );
    }

    #[test]
    fn commit_omission_rejected_below_quorum() {
        let proof = commit_proof(id(1), Hash32([0x33; 32]), 2); // 2 of 4 is not > 2/3
        assert_eq!(
            check(&proof, admissible(&[])).unwrap_err(),
            OmissionError::InsufficientCommitReceipts
        );
    }

    #[test]
    fn commit_omission_rejected_unknown_identity() {
        let proof = commit_proof(id(9), Hash32([0x55; 32]), 3);
        assert_eq!(
            check(&proof, admissible(&[])).unwrap_err(),
            OmissionError::IdentityInactive
        );
    }

    #[test]
    fn commit_omission_rejected_with_tampered_max_fee() {
        let mut proof = commit_proof(id(1), Hash32([0x33; 32]), 3);
        proof.commitment.max_fee = 1;
        assert_eq!(
            check(&proof, admissible(&[])).unwrap_err(),
            OmissionError::InvalidUserSignature
        );
    }

    #[test]
    fn exec_omission_accepted_when_admissible_but_not_executable() {
        let (leaf, proof) = exec_fixture();
        let target = OmissionTarget::Execution {
            slot: SLOT,
            admissible: &[leaf],
            executed: &[],
            omitted: &[leaf.idcom],
        };
        check(&proof, target).expect("valid exec omission");
    }

    #[test]
    fn exec_omission_rejected_when_proposal_not_consistent_with_v7() {
        // The leaf is admissible but neither executable nor omitted.
        let (leaf, proof) = exec_fixture();
        let target = OmissionTarget::Execution {
            slot: SLOT,
            admissible: &[leaf],
            executed: &[],
            omitted: &[],
        };
        assert_eq!(check(&proof, target).unwrap_err(), OmissionError::NotOmitted);
    }

    #[test]
    fn exec_omission_rejected_when_commitment_not_admissible() {
        let (_, proof) = exec_fixture();
        let target = OmissionTarget::Execution {
            slot: SLOT,
            admissible: &[],
            executed: &[],
            omitted: &[],
        };
        assert_eq!(check(&proof, target).unwrap_err(), OmissionError::NotAdmissible);
    }

    #[test]
    fn exec_omission_rejected_when_executable() {
        let (leaf, proof) = exec_fixture();
        let target = OmissionTarget::Execution {
            slot: SLOT,
            admissible: &[leaf],
            executed: &[leaf],
            omitted: &[],
        };
        assert_eq!(check(&proof, target).unwrap_err(), OmissionError::NotOmitted);
    }

    #[test]
    fn exec_omission_rejected_on_opening_hash_mismatch() {
        let (leaf, mut proof) = exec_fixture();
        proof.opening.as_mut().unwrap().tx = b"not pay bob".to_vec();
        let target = OmissionTarget::Execution {
            slot: SLOT,
            admissible: &[leaf],
            executed: &[],
            omitted: &[leaf.idcom],
        };
        assert_eq!(
            check(&proof, target).unwrap_err(),
            OmissionError::OpeningHashMismatch
        );
    }

    #[test]
    fn exec_omission_rejected_below_open_quorum() {
        let (leaf, mut proof) = exec_fixture();
        proof.open_receipts.truncate(2);
        let target = OmissionTarget::Execution {
            slot: SLOT,
            admissible: &[leaf],
            executed: &[],
            omitted: &[leaf.idcom],
        };
        assert_eq!(
            check(&proof, target).unwrap_err(),
            OmissionError::InsufficientOpenReceipts
        );
    }

    #[test]
    fn duplicate_validator_in_commit_bundle_rejected() {
        let (idcom, c) = (id(1), Hash32([0x33; 32]));
        let mut proof = commit_proof(idcom, c, 3);
        proof.commit_receipts[1].validator_idx = 0;
        assert_eq!(
            check(&proof, admissible(&[])).unwrap_err(),
            OmissionError::InvalidCommitReceipt
        );
    }

    #[test]
    fn commit_omission_does_not_apply_to_execution_target() {
        let proof = commit_proof(id(1), Hash32([0x33; 32]), 3);
        let target = OmissionTarget::Execution {
            slot: SLOT,
            admissible: &[],
            executed: &[],
            omitted: &[],
        };
        assert_eq!(check(&proof, target).unwrap_err(), OmissionError::KindMismatch);
    }
}
