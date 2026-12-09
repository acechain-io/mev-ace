//! Slashing event computation. SPEC §11.
//!
//! This module turns verified protocol evidence into a canonical set of
//! [`SlashingEvent`]s that the host chain can feed into its bond-slashing
//! logic. The core does not know what a "bond" is or how slashing money
//! actually moves; it only produces structured evidence records.
//!
//! The validator-side events of the SPEC §11 table are:
//!
//! 1. **`ValidatorQuotaViolation`** — the same validator signed more than
//!    `ℓ` commit receipts for the same `idcom` in the same slot (batch),
//!    violating the SPEC §7.1 per-identity quota rule. Proven by `ℓ + 1`
//!    receipts over distinct `c` values (each with the `max_fee` it was
//!    signed over), each verified under the validator's key. The event
//!    targets the signing validator ([`SlashTarget::Validator`]). Signing
//!    receipts for many different commitments in one slot is normal
//!    honest behaviour and is not a violation.
//! 2. **`ProducerCommitOmission`** / **`ProducerExecOmission`** — the core
//!    splits SPEC's `ProducerInvalidBlock` into commit- and exec-kind
//!    events so the host chain can attribute which omission triggered the
//!    slash. Both come from verified [`OmissionProof`]s and apply to the
//!    single-slot profile only; in the batched profile the sets are
//!    recomputed from on-chain certificates (see `omission.rs`).
//!
//! Note that SPEC §11 deliberately does NOT list "user equivocation":
//! the per-slot quota `ℓ` permits an identity to submit up to `ℓ`
//! distinct commitments, so producing two different `c` values in the
//! same slot is legal behaviour (see paper §4.2 and SPEC §5.4). The user
//! is penalised only for failing to open a frozen commitment; that
//! `UserNonOpening` penalty is the deposit forfeiture reported by
//! [`crate::state::VerifiedExecution::forfeitures`], not an event of this
//! module.
//!
//! The module is stateless: callers provide the entry under scrutiny,
//! any omission proofs, and the candidate quota-violation proofs. Deduplication
//! of events across multiple calls is left to the caller's slashing ledger.

use crate::messages::CommitReceipt;
use crate::omission::{
    verify_omission_proof, OmissionError, OmissionKind, OmissionProof, OmissionTarget,
};
use crate::traits::{BondedIdentityStore, Hasher, SignatureRegistry, ValidatorSet};
use crate::types::{commit_signing_input, Hash32, Idcom, Slot};

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

/// The party to be slashed by a [`SlashingEvent`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum SlashTarget {
    /// A validator identified by its index in the slot's validator set:
    /// the receipt signer for a quota violation, the block producer for
    /// an omission.
    Validator(u32),
}

/// Why a party is being slashed.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum SlashingReason {
    /// The same validator signed more than `ℓ` commit receipts for the
    /// same `idcom` in the same slot. SPEC §11 row `ValidatorQuotaViolation`.
    ValidatorQuotaViolation,
    /// A commitment reached a commit-receipt quorum before the commit
    /// cutoff but the producer omitted it from the admissible set
    /// (single-slot profile). SPEC §11 row
    /// `ProducerInvalidBlock`, narrowed to the commit-omission case.
    ProducerCommitOmission,
    /// An opening reached an open-receipt quorum before the open cutoff
    /// but the producer marked its commitment as omitted rather than
    /// executable (single-slot profile). SPEC §11
    /// row `ProducerInvalidBlock`, narrowed to the exec-omission case.
    ProducerExecOmission,
}

/// A structured slashing event. The host chain is responsible for
/// translating this into an on-chain bond reduction.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct SlashingEvent {
    /// Slot in which the fault occurred.
    pub slot: Slot,
    /// Who is being slashed.
    pub target: SlashTarget,
    /// Why.
    pub reason: SlashingReason,
}

// ---------------------------------------------------------------------------
// Validator receipt quota violation
// ---------------------------------------------------------------------------

/// One commit receipt in a [`QuotaViolationProof`], with the commitment
/// fields it was signed over besides `idcom` and slot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuotaReceipt {
    /// Commitment hash.
    pub c: Hash32,
    /// The commitment's `max_fee`, part of the commit signing input.
    pub max_fee: u128,
    /// The validator's receipt.
    pub receipt: CommitReceipt,
}

/// Portable proof that one validator signed more than `ℓ` commit receipts
/// for the same `idcom` in the same slot. SPEC §7.1, §11.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuotaViolationProof {
    /// Slot (batch) the receipts were issued in.
    pub slot: Slot,
    /// Identity the receipts were issued for.
    pub idcom: Idcom,
    /// Receipts; every receipt is by the same validator and every `c` is
    /// distinct.
    pub receipts: Vec<QuotaReceipt>,
}

/// Errors returned by [`verify_validator_quota_violation`].
#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum QuotaViolationError {
    /// The proof carries no more than `ℓ` receipts.
    #[error("proof does not exceed the per-identity quota")]
    WithinQuota,
    /// The receipts are attributed to different validators.
    #[error("validator indices do not match")]
    ValidatorMismatch,
    /// Two receipts are over the same `c`; they count as one receipt.
    #[error("duplicate commitment in proof")]
    DuplicateCommitment,
    /// The validator index is out of range for the supplied validator set.
    #[error("validator index out of range")]
    UnknownValidator,
    /// The signature registry has no backend for the validator's declared
    /// algorithm.
    #[error("algorithm mismatch")]
    AlgorithmMismatch,
    /// A receipt signature did not verify under the validator's
    /// registered key.
    #[error("receipt signature did not verify")]
    InvalidSignature,
}

/// Verify a [`QuotaViolationProof`] against the per-identity quota
/// `quota` (`ℓ`). SPEC §7.1, §11.
///
/// The function succeeds iff:
///
/// 1. The proof carries more than `quota` receipts.
/// 2. All receipts carry the same `validator_idx`.
/// 3. All `c` values are distinct.
/// 4. The validator index is registered in `validators` and `signatures`
///    has a backend for its declared algorithm.
/// 5. Every receipt signature verifies under the validator's key over
///    `commit_signing_input(chain_id, idcom, c, slot, max_fee)`, where
///    `chain_id` is the verifier's chain identifier.
///
/// On success a [`SlashingEvent`] targeting the validator is returned.
pub fn verify_validator_quota_violation(
    proof: &QuotaViolationProof,
    chain_id: u64,
    quota: usize,
    validators: &dyn ValidatorSet,
    signatures: &dyn SignatureRegistry,
) -> Result<SlashingEvent, QuotaViolationError> {
    if proof.receipts.len() <= quota {
        return Err(QuotaViolationError::WithinQuota);
    }
    let validator_idx = proof.receipts[0].receipt.validator_idx;
    if proof
        .receipts
        .iter()
        .any(|q| q.receipt.validator_idx != validator_idx)
    {
        return Err(QuotaViolationError::ValidatorMismatch);
    }
    let mut cs: Vec<Hash32> = proof.receipts.iter().map(|q| q.c).collect();
    cs.sort();
    if cs.windows(2).any(|w| w[0] == w[1]) {
        return Err(QuotaViolationError::DuplicateCommitment);
    }
    let vk = validators
        .validator_key(validator_idx)
        .ok_or(QuotaViolationError::UnknownValidator)?;
    let alg = validators
        .validator_alg(validator_idx)
        .ok_or(QuotaViolationError::UnknownValidator)?;
    let scheme = signatures
        .scheme_for(alg)
        .ok_or(QuotaViolationError::AlgorithmMismatch)?;
    for q in &proof.receipts {
        let msg = commit_signing_input(chain_id, &proof.idcom, &q.c, proof.slot, q.max_fee);
        if !scheme.verify(vk, &msg, &q.receipt.sig_val) {
            return Err(QuotaViolationError::InvalidSignature);
        }
    }
    Ok(SlashingEvent {
        slot: proof.slot,
        target: SlashTarget::Validator(validator_idx),
        reason: SlashingReason::ValidatorQuotaViolation,
    })
}

// ---------------------------------------------------------------------------
// Producer omission
// ---------------------------------------------------------------------------

/// Verify an [`OmissionProof`] and, on success, return the corresponding
/// producer [`SlashingEvent`].
///
/// The producer is identified via `validators.leader_for(proof.slot)`;
/// a verified proof's slot equals the target entry's batch.
/// Callers that want to slash a different accountable party (e.g. a
/// rotating committee) must translate the event themselves.
#[allow(clippy::too_many_arguments)]
pub fn slash_producer_for_omission(
    proof: &OmissionProof,
    target: OmissionTarget<'_>,
    chain_id: u64,
    identities: &dyn BondedIdentityStore,
    validators: &dyn ValidatorSet,
    signatures: &dyn SignatureRegistry,
    hasher: &dyn Hasher,
) -> Result<SlashingEvent, OmissionError> {
    verify_omission_proof(proof, target, chain_id, identities, validators, signatures, hasher)?;
    let producer = validators.leader_for(proof.slot);
    let reason = match proof.kind {
        OmissionKind::Commit => SlashingReason::ProducerCommitOmission,
        OmissionKind::Exec => SlashingReason::ProducerExecOmission,
    };
    Ok(SlashingEvent {
        slot: proof.slot,
        target: SlashTarget::Validator(producer),
        reason,
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical::CsetLeaf;
    use crate::messages::{Commitment, OpenReceipt, Opening};
    use crate::traits::{Hasher, IdentityRecord, SignatureScheme};
    use crate::types::{payload_hash_input, AuthAlg, Nonce, Signature, VerificationKey};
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
            sig.0.len() >= 4 && sig.0[..4] == msg[..4.min(msg.len())]
        }
    }
    fn valid_sig(msg: &[u8]) -> Signature {
        Signature(msg[..4.min(msg.len())].to_vec())
    }

    struct StubIds(HashMap<Idcom, IdentityRecord>);
    impl BondedIdentityStore for StubIds {
        fn get(&self, idcom: &Idcom) -> Option<IdentityRecord> {
            self.0.get(idcom).cloned()
        }
    }

    /// Validators of weight 1 each.
    struct StubValidators {
        keys: Vec<VerificationKey>,
        leader: u32,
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
            self.leader
        }
    }

    fn validators(leader: u32) -> StubValidators {
        StubValidators {
            keys: (0..4).map(|_| VerificationKey(vec![0u8; 32])).collect(),
            leader,
        }
    }

    const CHAIN: u64 = 122_756;

    fn id(b: u8) -> Idcom {
        Idcom([b; 32])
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

    fn make_commitment(idcom: Idcom, c: Hash32, slot: Slot) -> Commitment {
        let msg = commit_signing_input(CHAIN, &idcom, &c, slot, 0);
        Commitment {
            idcom,
            c,
            slot,
            max_fee: 0,
            sig_user: valid_sig(&msg),
        }
    }

    fn commit_receipts(idcom: Idcom, c: Hash32, slot: Slot, n: u32) -> Vec<CommitReceipt> {
        let msg = commit_signing_input(CHAIN, &idcom, &c, slot, 0);
        (0..n)
            .map(|i| CommitReceipt {
                validator_idx: i,
                sig_val: valid_sig(&msg),
            })
            .collect()
    }

    fn open_receipts(idcom: Idcom, c: Hash32, slot: Slot, n: u32) -> Vec<OpenReceipt> {
        use crate::types::open_signing_input;
        let msg = open_signing_input(&idcom, &c, slot);
        (0..n)
            .map(|i| OpenReceipt {
                validator_idx: i,
                sig_val: valid_sig(&msg),
            })
            .collect()
    }

    // === Validator receipt quota violation ===

    /// Signature stub that binds the whole signed message, so receipts
    /// over a different `idcom`, `c` or slot do not verify.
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

    fn quota_receipt(validator_idx: u32, idcom: Idcom, c: Hash32, slot: Slot) -> QuotaReceipt {
        let max_fee = 25;
        QuotaReceipt {
            c,
            max_fee,
            receipt: CommitReceipt {
                validator_idx,
                sig_val: Signature(commit_signing_input(CHAIN, &idcom, &c, slot, max_fee)),
            },
        }
    }

    fn quota_proof(validator_idx: u32, idcom: Idcom, slot: Slot, n: u8) -> QuotaViolationProof {
        QuotaViolationProof {
            slot,
            idcom,
            receipts: (0..n)
                .map(|i| quota_receipt(validator_idx, idcom, Hash32([0xA0 + i; 32]), slot))
                .collect(),
        }
    }

    /// G25 regression: an honest validator signs receipts for two
    /// different identities in the same slot. That is not a violation.
    #[test]
    fn receipts_for_two_different_idcoms_are_not_a_violation() {
        let slot = Slot(7);
        let quota = 1;
        let a = quota_proof(3, id(1), slot, 1);
        let c_b = Hash32([0xBB; 32]);
        let b = QuotaViolationProof {
            slot,
            idcom: id(2),
            receipts: vec![quota_receipt(3, id(2), c_b, slot)],
        };
        for proof in [&a, &b] {
            assert_eq!(
                verify_validator_quota_violation(proof, CHAIN, quota, &validators(0), &ExactSig),
                Err(QuotaViolationError::WithinQuota)
            );
        }
        // Mixing the two identities' receipts into one proof cannot
        // succeed either: the signatures are bound to their own idcom.
        let mixed = QuotaViolationProof {
            slot,
            idcom: id(1),
            receipts: vec![a.receipts[0].clone(), b.receipts[0].clone()],
        };
        assert_eq!(
            verify_validator_quota_violation(&mixed, CHAIN, quota, &validators(0), &ExactSig),
            Err(QuotaViolationError::InvalidSignature)
        );
    }

    #[test]
    fn quota_plus_one_receipts_for_same_idcom_is_a_violation() {
        let slot = Slot(7);
        let quota = 4;
        let proof = quota_proof(3, id(1), slot, 5);
        let ev = verify_validator_quota_violation(&proof, CHAIN, quota, &validators(0), &ExactSig)
            .expect("violation proven");
        assert_eq!(ev.slot, slot);
        assert_eq!(ev.target, SlashTarget::Validator(3));
        assert_eq!(ev.reason, SlashingReason::ValidatorQuotaViolation);
    }

    #[test]
    fn quota_receipts_for_same_idcom_is_not_a_violation() {
        let proof = quota_proof(3, id(1), Slot(7), 4);
        assert_eq!(
            verify_validator_quota_violation(&proof, CHAIN, 4, &validators(0), &ExactSig),
            Err(QuotaViolationError::WithinQuota)
        );
    }

    #[test]
    fn quota_violation_rejects_forged_signature() {
        let mut proof = quota_proof(3, id(1), Slot(7), 5);
        proof.receipts[4].receipt.sig_val = Signature(vec![0xFF, 0xFF, 0xFF, 0xFF]);
        assert_eq!(
            verify_validator_quota_violation(&proof, CHAIN, 4, &validators(0), &ExactSig),
            Err(QuotaViolationError::InvalidSignature)
        );
    }

    #[test]
    fn quota_violation_rejects_receipts_from_other_slot() {
        let slot = Slot(7);
        let mut proof = quota_proof(3, id(1), slot, 5);
        // Last receipt was signed in a different slot (batch).
        let c = proof.receipts[4].c;
        proof.receipts[4] = quota_receipt(3, id(1), c, Slot(8));
        assert_eq!(
            verify_validator_quota_violation(&proof, CHAIN, 4, &validators(0), &ExactSig),
            Err(QuotaViolationError::InvalidSignature)
        );
    }

    #[test]
    fn quota_violation_rejects_wrong_max_fee() {
        let mut proof = quota_proof(3, id(1), Slot(7), 5);
        proof.receipts[4].max_fee += 1;
        assert_eq!(
            verify_validator_quota_violation(&proof, CHAIN, 4, &validators(0), &ExactSig),
            Err(QuotaViolationError::InvalidSignature)
        );
    }

    #[test]
    fn quota_violation_rejects_duplicate_commitment() {
        let mut proof = quota_proof(3, id(1), Slot(7), 4);
        let dup = proof.receipts[0].clone();
        proof.receipts.push(dup);
        assert_eq!(
            verify_validator_quota_violation(&proof, CHAIN, 4, &validators(0), &ExactSig),
            Err(QuotaViolationError::DuplicateCommitment)
        );
    }

    #[test]
    fn quota_violation_rejects_mismatched_validators() {
        let slot = Slot(7);
        let mut proof = quota_proof(3, id(1), slot, 5);
        let c = proof.receipts[4].c;
        proof.receipts[4] = quota_receipt(2, id(1), c, slot);
        assert_eq!(
            verify_validator_quota_violation(&proof, CHAIN, 4, &validators(0), &ExactSig),
            Err(QuotaViolationError::ValidatorMismatch)
        );
    }

    // === Producer omission → slashing event ===

    #[test]
    fn producer_commit_omission_produces_event() {
        let slot = Slot(7);
        let idcom = id(1);
        let c = Hash32([0x33; 32]);
        let proof = OmissionProof {
            kind: OmissionKind::Commit,
            slot,
            commitment: make_commitment(idcom, c, slot),
            commit_receipts: commit_receipts(idcom, c, slot, 3),
            opening: None,
            open_receipts: vec![],
        };
        let ev = slash_producer_for_omission(
            &proof,
            OmissionTarget::Admissible {
                slot,
                admissible: &[],
            },
            CHAIN,
            &ids_for(&[1]),
            &validators(2),
            &StubSig,
            &ToyHasher,
        )
        .unwrap();
        assert_eq!(ev.target, SlashTarget::Validator(2));
        assert_eq!(ev.reason, SlashingReason::ProducerCommitOmission);
        assert_eq!(ev.slot, slot);
    }

    #[test]
    fn producer_exec_omission_produces_event() {
        let slot = Slot(7);
        let idcom = id(1);
        let hasher = ToyHasher;
        let tx = b"pay bob".to_vec();
        let r = Nonce([0xAB; 32]);
        let payload = payload_hash_input(&tx, &r, &idcom, slot);
        let c = hasher.hash(&payload);

        // V7: admissible but not executable ⇒ must be listed in omitted.
        let admissible = [CsetLeaf { idcom, c }];
        let omitted = [idcom];

        let proof = OmissionProof {
            kind: OmissionKind::Exec,
            slot,
            commitment: make_commitment(idcom, c, slot),
            commit_receipts: commit_receipts(idcom, c, slot, 3),
            opening: Some(Opening {
                idcom,
                c,
                slot,
                tx,
                r,
            }),
            open_receipts: open_receipts(idcom, c, slot, 3),
        };
        let ev = slash_producer_for_omission(
            &proof,
            OmissionTarget::Execution {
                slot,
                admissible: &admissible,
                executed: &[],
                omitted: &omitted,
            },
            CHAIN,
            &ids_for(&[1]),
            &validators(0),
            &StubSig,
            &hasher,
        )
        .unwrap();
        assert_eq!(ev.target, SlashTarget::Validator(0));
        assert_eq!(ev.reason, SlashingReason::ProducerExecOmission);
    }

    #[test]
    fn invalid_omission_proof_does_not_slash_producer() {
        let slot = Slot(7);
        let idcom = id(1);
        let c = Hash32([0x33; 32]);
        // Only 2 receipts of 4 — not more than 2/3 of the weight.
        let proof = OmissionProof {
            kind: OmissionKind::Commit,
            slot,
            commitment: make_commitment(idcom, c, slot),
            commit_receipts: commit_receipts(idcom, c, slot, 2),
            opening: None,
            open_receipts: vec![],
        };
        assert!(matches!(
            slash_producer_for_omission(
                &proof,
                OmissionTarget::Admissible {
                    slot,
                    admissible: &[],
                },
                CHAIN,
                &ids_for(&[1]),
                &validators(0),
                &StubSig,
                &ToyHasher,
            ),
            Err(OmissionError::InsufficientCommitReceipts)
        ));
    }
}
