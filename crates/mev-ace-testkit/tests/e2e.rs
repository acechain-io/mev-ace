//! End-to-end integration tests for MEV-ACE.
//!
//! These tests drive full batch lifecycles through the simulator and then
//! poke the result in ways that exercise the batched-profile verification
//! rules (SPEC §7.5, §9–§11). They run against real SHA-256
//! (`mev-ace-crypto`) and real Ed25519 (`ed25519-dalek`), so they double as
//! an interop smoke test for the default crypto backends.

use mev_ace_core::certificate::{
    verify_commit_certificate, verify_open_certificate, CertificateError, ReceiptBundleError,
};
use mev_ace_core::messages::{Commitment, CommitReceipt};
use mev_ace_core::omission::{OmissionKind, OmissionProof, OmissionTarget};
use mev_ace_core::slashing::{slash_producer_for_omission, SlashTarget, SlashingReason};
use mev_ace_core::state::{
    verify_execution, ExecutionError, FrozenMember, FrozenSet, VerifiedExecution,
};
use mev_ace_core::traits::ValidatorSet;
use mev_ace_core::types::{
    commit_signing_input, open_signing_input, Hash32, Nonce, Signature, Slot,
};
use ed25519_dalek::Signer;
use mev_ace_crypto::{Ed25519Scheme, Sha256Hasher};
use mev_ace_testkit::{
    HashTwiceVdf, MemIdentityStore, MemValidatorSet, Scenario, SimulatorReport, UserKey,
    UserWallet, ValidatorKeyring,
};

fn setup(n_validators: usize, n_users: usize) -> Harness {
    let hasher = Sha256Hasher;
    let vdf = HashTwiceVdf;
    let keyring = ValidatorKeyring::deterministic(n_validators);
    let validators = MemValidatorSet::from_keyring(&keyring, 0);
    let mut identities = MemIdentityStore::new();
    let users: Vec<UserWallet> = (1..=n_users as u8)
        .map(|seed| {
            let key = UserKey::from_seed(seed, &hasher);
            identities.register(&key, 100, Slot(0));
            UserWallet::new(key)
        })
        .collect();
    let payloads: Vec<Vec<u8>> = (0..n_users)
        .map(|i| format!("tx-{}", i).into_bytes())
        .collect();
    Harness {
        hasher,
        vdf,
        keyring,
        validators,
        identities,
        users,
        payloads,
    }
}

struct Harness {
    hasher: Sha256Hasher,
    vdf: HashTwiceVdf,
    keyring: ValidatorKeyring,
    validators: MemValidatorSet,
    identities: MemIdentityStore,
    users: Vec<UserWallet>,
    payloads: Vec<Vec<u8>>,
}

const PREV: Hash32 = Hash32([0u8; 32]);
const CHAIN: u64 = 122_756;

impl Harness {
    fn scenario(&self, slot: Slot) -> Scenario<'_> {
        Scenario {
            chain_id: CHAIN,
            slot,
            quota: 4,
            max_admissible_set_size:
                mev_ace_core::state::DEFAULT_MAX_ADMISSIBLE_SET_SIZE,
            closing_block_hash: PREV,
            keyring: &self.keyring,
            validators: &self.validators,
            identities: &self.identities,
            users: &self.users,
            payloads: &self.payloads,
            hasher: &self.hasher,
            vdf: &self.vdf,
        }
    }

    fn execute<'a>(
        &self,
        report: &SimulatorReport,
        frozen: &'a FrozenSet,
        opened: &'a [mev_ace_core::certificate::CertifiedOpening],
    ) -> Result<VerifiedExecution<'a>, ExecutionError> {
        verify_execution(&report.execution, frozen, &PREV, opened, &self.hasher, &self.vdf)
    }

    fn check_commit(
        &self,
        cert: &mev_ace_core::certificate::CertifiedCommitment,
    ) -> Result<(), CertificateError> {
        verify_commit_certificate(cert, CHAIN, &self.identities, &self.validators, &Ed25519Scheme)
            .map(|_| ())
    }

    fn check_open(
        &self,
        cert: &mev_ace_core::certificate::CertifiedOpening,
    ) -> Result<(), CertificateError> {
        verify_open_certificate(cert, &self.validators, &Ed25519Scheme, &self.hasher)
    }

    fn commitment_for(&self, user: &UserWallet, c: Hash32, slot: Slot) -> Commitment {
        let idcom = user.key.idcom;
        let msg = commit_signing_input(CHAIN, &idcom, &c, slot, 0);
        let sig_user = Signature(user.key.signing_key.sign(&msg).to_bytes().to_vec());
        Commitment {
            idcom,
            c,
            slot,
            max_fee: 0,
            sig_user,
        }
    }
}

// === Happy path at realistic scale ===

#[test]
fn e2e_four_validators_ten_users() {
    let h = setup(4, 10);
    let report = h.scenario(Slot(100)).run().expect("scenario runs");
    assert_eq!(report.commit_certificates.len(), 10);
    assert_eq!(report.frozen.members().len(), 10);
    assert_eq!(report.open_certificates.len(), 10);
    let v = h
        .execute(&report, &report.frozen, &report.open_certificates)
        .unwrap();
    assert_eq!(v.executed().len(), 10);
    assert!(v.forfeitures(1).is_empty());

    // Every element of sigma is unique and in [0, 10).
    let mut seen = [false; 10];
    for &p in v.sigma() {
        assert!(p < 10);
        assert!(!seen[p as usize]);
        seen[p as usize] = true;
    }
}

#[test]
fn e2e_deterministic_across_runs() {
    let h = setup(4, 6);
    let a = h.scenario(Slot(1)).run().expect("run a");
    let b = h.scenario(Slot(1)).run().expect("run b");
    assert_eq!(a.commit_certificates, b.commit_certificates);
    assert_eq!(a.frozen, b.frozen);
    assert_eq!(a.open_certificates, b.open_certificates);
    assert_eq!(a.execution, b.execution);
}

#[test]
fn e2e_distinct_slots_give_distinct_orderings() {
    let h = setup(4, 6);
    let a = h.scenario(Slot(1)).run().expect("run a");
    let b = h.scenario(Slot(2)).run().expect("run b");
    // With different slots, the VDF input differs and σ diverges.
    assert_ne!(a.execution.vdf_seed, b.execution.vdf_seed);
    let va = h.execute(&a, &a.frozen, &a.open_certificates).unwrap();
    let vb = h.execute(&b, &b.frozen, &b.open_certificates).unwrap();
    assert_ne!(va.sigma(), vb.sigma());
}

/// With three validators of equal weight, a single validator (and two of
/// three) cannot complete a commit certificate; all three can.
#[test]
fn e2e_three_validators_single_receipt_cannot_certify() {
    let h = setup(3, 1);
    let report = h.scenario(Slot(4)).run().expect("scenario runs");
    let full = &report.commit_certificates[0];
    assert_eq!(full.receipts.len(), 3);
    h.check_commit(full).expect("three of three is a quorum");
    for keep in [1usize, 2] {
        let mut cert = full.clone();
        cert.receipts.truncate(keep);
        assert_eq!(
            h.check_commit(&cert),
            Err(CertificateError::Receipts(ReceiptBundleError::NoQuorum))
        );
    }
}

// === Adversarial: tampered chain data ===

/// The VDF input binds the frozen set: a set built from different
/// certificates (here: one certificate dropped) does not match the entry.
#[test]
fn adversarial_different_frozen_set() {
    let h = setup(4, 5);
    let report = h.scenario(Slot(3)).run().expect("baseline");
    let members: Vec<FrozenMember> = report.frozen.members()[1..].to_vec();
    let other = FrozenSet::new(Slot(3), members, None, &h.hasher);
    assert_ne!(other.cset_root(), report.frozen.cset_root());
    assert_eq!(
        h.execute(&report, &other, &[]).unwrap_err(),
        ExecutionError::InvalidVdfProof
    );
}

#[test]
fn adversarial_tampered_vdf_seed() {
    let h = setup(4, 5);
    let mut report = h.scenario(Slot(3)).run().expect("baseline");
    report.execution.vdf_seed.0[0] ^= 0xFF;
    assert_eq!(
        h.execute(&report, &report.frozen, &report.open_certificates)
            .unwrap_err(),
        ExecutionError::InvalidVdfProof
    );
}

#[test]
fn adversarial_wrong_closing_block_hash() {
    let h = setup(4, 5);
    let report = h.scenario(Slot(3)).run().expect("baseline");
    let err = verify_execution(
        &report.execution,
        &report.frozen,
        &Hash32([0xFF; 32]), // wrong prev
        &report.open_certificates,
        &h.hasher,
        &h.vdf,
    )
    .unwrap_err();
    assert_eq!(err, ExecutionError::InvalidVdfProof);
}

#[test]
fn adversarial_dropped_receipt_below_quorum() {
    let h = setup(4, 3);
    let report = h.scenario(Slot(3)).run().expect("baseline");
    // 4 validators gossip, so each certificate carries 4 receipts and a
    // quorum needs 3. Drop two to push below it.
    let mut cert = report.commit_certificates[0].clone();
    cert.receipts.pop();
    cert.receipts.pop();
    assert_eq!(
        h.check_commit(&cert),
        Err(CertificateError::Receipts(ReceiptBundleError::NoQuorum))
    );
}

#[test]
fn adversarial_forged_receipt_signature() {
    let h = setup(4, 3);
    let report = h.scenario(Slot(3)).run().expect("baseline");
    let mut cert = report.commit_certificates[0].clone();
    cert.receipts[0].sig_val.0[0] ^= 0xAA;
    assert_eq!(
        h.check_commit(&cert),
        Err(CertificateError::Receipts(ReceiptBundleError::InvalidSignature))
    );
}

/// M1 regression with real Ed25519: a certificate produced on one chain
/// does not verify on another chain id.
#[test]
fn certificate_does_not_verify_on_another_chain() {
    let h = setup(4, 1);
    let report = h.scenario(Slot(3)).run().expect("baseline");
    let cert = &report.commit_certificates[0];
    h.check_commit(cert).expect("valid on its own chain");
    assert!(matches!(
        verify_commit_certificate(cert, CHAIN + 10, &h.identities, &h.validators, &Ed25519Scheme),
        Err(CertificateError::InvalidUserSignature)
    ));
}

#[test]
fn adversarial_forged_user_signature() {
    let h = setup(4, 3);
    let report = h.scenario(Slot(3)).run().expect("baseline");
    let mut cert = report.commit_certificates[0].clone();
    cert.commitment.sig_user.0[0] ^= 0xAA;
    assert_eq!(h.check_commit(&cert), Err(CertificateError::InvalidUserSignature));
    cert.commitment.sig_user = Signature(Vec::new());
    assert_eq!(h.check_commit(&cert), Err(CertificateError::InvalidUserSignature));
}

/// The frozen set is canonical: certificate order on chain does not
/// change it.
#[test]
fn adversarial_certificates_reordered() {
    let h = setup(4, 4);
    let report = h.scenario(Slot(3)).run().expect("baseline");
    let mut members: Vec<FrozenMember> = report.frozen.members().to_vec();
    members.reverse();
    assert_eq!(FrozenSet::new(Slot(3), members, None, &h.hasher), report.frozen);
}

#[test]
fn adversarial_tampered_opening_payload() {
    let h = setup(4, 3);
    let report = h.scenario(Slot(3)).run().expect("baseline");
    let mut cert = report.open_certificates[0].clone();
    cert.opening.tx[0] ^= 0xFF;
    assert_eq!(h.check_open(&cert), Err(CertificateError::OpeningHashMismatch));
}

/// An opening whose certificate never reached the chain is unopened: the
/// execution still verifies and the commitment forfeits its deposit.
#[test]
fn adversarial_missing_open_certificate() {
    let h = setup(4, 3);
    let report = h.scenario(Slot(3)).run().expect("baseline");
    let opened = &report.open_certificates[..2];
    let v = h.execute(&report, &report.frozen, opened).unwrap();
    assert_eq!(v.executed().len(), 2);
    assert_eq!(v.forfeitures(1).len(), 1);
}

#[test]
fn execution_entry_for_another_batch_is_rejected() {
    let h = setup(4, 3);
    let mut report = h.scenario(Slot(3)).run().expect("baseline");
    report.execution.batch = Slot(4);
    assert_eq!(
        h.execute(&report, &report.frozen, &report.open_certificates)
            .unwrap_err(),
        ExecutionError::BatchMismatch
    );
}

/// The executed set can only come from the frozen set: an open certificate
/// of a commitment that was never frozen is rejected.
#[test]
fn open_certificate_outside_frozen_set_is_rejected() {
    let h = setup(4, 3);
    let report = h.scenario(Slot(3)).run().expect("baseline");
    let other = h.scenario(Slot(4)).run().expect("other batch");
    let mut opened = report.open_certificates.clone();
    opened.push(other.open_certificates[0].clone());
    assert_eq!(
        h.execute(&report, &report.frozen, &opened).unwrap_err(),
        ExecutionError::UnknownCommitment
    );
}

// === Deposits and slashing ===

#[test]
fn slashing_catches_user_non_opening() {
    // SPEC §11 UserNonOpening: every frozen commitment without an open
    // certificate forfeits its deposit `max(max_fee, min_commit_deposit)`,
    // reported by `VerifiedExecution::forfeitures`.
    let h = setup(4, 3);
    let report = h.scenario(Slot(5)).run().expect("baseline");
    let dropped = report.open_certificates[2].leaf();
    let opened = &report.open_certificates[..2];
    let v = h.execute(&report, &report.frozen, opened).unwrap();

    // The scenario signs every commitment with max_fee = 0, so the
    // forfeited deposit equals the floor.
    let forfeitures = v.forfeitures(7);
    assert_eq!(forfeitures.len(), 1);
    assert_eq!(forfeitures[0].idcom, dropped.idcom);
    assert_eq!(forfeitures[0].c, dropped.c);
    assert_eq!(forfeitures[0].deposit, 7);
}

/// Single-slot profile: a certified commitment missing from a proposal's
/// admissible set is a provable producer omission.
#[test]
fn slashing_catches_producer_commit_omission() {
    let h = setup(4, 2);
    let slot = Slot(5);
    // Run the scenario with only the first user; the second user's
    // commitment is certified separately and proven omitted.
    let mut scenario = h.scenario(slot);
    scenario.users = &h.users[..1];
    scenario.payloads = &h.payloads[..1];
    let report = scenario.run().expect("baseline");
    assert_eq!(report.frozen.members().len(), 1);
    let admissible: Vec<_> = report.frozen.members().iter().map(|m| m.leaf).collect();

    let user1 = &h.users[1];
    let (cmt1, _) = user1.prepare(b"extra".to_vec(), Nonce([9; 32]), slot, CHAIN, 0, &h.hasher);
    let msg = commit_signing_input(CHAIN, &cmt1.idcom, &cmt1.c, slot, cmt1.max_fee);
    let receipts: Vec<CommitReceipt> = (0..h.validators.len() as u32)
        .map(|i| CommitReceipt {
            validator_idx: i,
            sig_val: Signature(h.keyring.sign(i, &msg).0),
        })
        .collect();

    let proof = OmissionProof {
        kind: OmissionKind::Commit,
        slot,
        commitment: cmt1,
        commit_receipts: receipts,
        opening: None,
        open_receipts: vec![],
    };

    let ev = slash_producer_for_omission(
        &proof,
        OmissionTarget::Admissible {
            slot,
            admissible: &admissible,
        },
        CHAIN,
        &h.identities,
        &h.validators,
        &Ed25519Scheme,
        &h.hasher,
    )
    .expect("valid omission proof");
    assert_eq!(ev.target, SlashTarget::Validator(0));
    assert_eq!(ev.reason, SlashingReason::ProducerCommitOmission);
    assert_eq!(ev.slot, slot);
}

#[test]
fn slashing_rejects_stale_commit_omission_proof() {
    // If the producer actually DID include the commitment in the
    // admissible set, a commit-omission proof must fail.
    let h = setup(4, 2);
    let slot = Slot(5);
    let report = h.scenario(slot).run().expect("baseline");
    let admissible: Vec<_> = report.frozen.members().iter().map(|m| m.leaf).collect();
    let cert = &report.commit_certificates[0];
    let user = h
        .users
        .iter()
        .find(|u| u.key.idcom == cert.commitment.idcom)
        .unwrap();
    let proof = OmissionProof {
        kind: OmissionKind::Commit,
        slot,
        commitment: h.commitment_for(user, cert.commitment.c, slot),
        commit_receipts: cert.receipts.clone(),
        opening: None,
        open_receipts: vec![],
    };
    let res = slash_producer_for_omission(
        &proof,
        OmissionTarget::Admissible {
            slot,
            admissible: &admissible,
        },
        CHAIN,
        &h.identities,
        &h.validators,
        &Ed25519Scheme,
        &h.hasher,
    );
    assert_eq!(res.unwrap_err(), mev_ace_core::omission::OmissionError::NotOmitted);
}

// === Open-receipt tamper detection ===

#[test]
fn adversarial_forged_open_receipt_signature() {
    let h = setup(4, 2);
    let report = h.scenario(Slot(3)).run().expect("baseline");
    let mut cert = report.open_certificates[0].clone();
    cert.receipts[0].sig_val.0[0] ^= 0xAA;
    assert_eq!(
        h.check_open(&cert),
        Err(CertificateError::Receipts(ReceiptBundleError::InvalidSignature))
    );
}

#[test]
fn adversarial_open_receipt_for_wrong_message() {
    // Attach an open receipt whose signature is valid but over a
    // different (idcom, c).
    let h = setup(4, 2);
    let report = h.scenario(Slot(3)).run().expect("baseline");
    let mut cert = report.open_certificates[0].clone();
    cert.receipts[0].sig_val = report.open_certificates[1].receipts[0].sig_val.clone();
    assert_eq!(
        h.check_open(&cert),
        Err(CertificateError::Receipts(ReceiptBundleError::InvalidSignature))
    );
}

// Sanity: the expected shape of the signing inputs is stable.
#[test]
fn commit_and_open_signing_inputs_differ_for_same_leaf() {
    let h = setup(4, 1);
    let slot = Slot(1);
    let user = &h.users[0];
    let (cmt, _) = user.prepare(b"x".to_vec(), Nonce([0; 32]), slot, CHAIN, 0, &h.hasher);
    let ci = commit_signing_input(CHAIN, &cmt.idcom, &cmt.c, slot, cmt.max_fee);
    let oi = open_signing_input(&cmt.idcom, &cmt.c, slot);
    assert_ne!(ci, oi);
}

/// A batch voided by the chain-data rules is not executed and refunds every
/// deposit in full.
#[test]
fn void_batch_is_refunded_not_executed() {
    use mev_ace_core::timing::{void_reason, BatchTiming, VoidParams, VoidReason};
    let h = setup(4, 3);
    let report = h.scenario(Slot(14)).run().expect("baseline");
    let params = VoidParams {
        gap_max_ms: 1000,
        confirm_bound_ms: 500,
        open_window_ms: 1000,
        open_window_min_ms: 500,
    };
    // The closing block was committed in round 1 (V-a).
    let timing = BatchTiming {
        closing_commit_round: 1,
        ts_before_closing_ms: 10_000,
        ts_closing_ms: 10_500,
        ts_freeze_ms: 11_000,
    };
    let reason = void_reason(&timing, &params);
    assert_eq!(reason, Some(VoidReason::ClosingCommitRound));
    let void = FrozenSet::new(Slot(14), report.frozen.members().to_vec(), reason, &h.hasher);
    assert_eq!(
        h.execute(&report, &void, &report.open_certificates).unwrap_err(),
        ExecutionError::BatchVoid(VoidReason::ClosingCommitRound)
    );
    let refunds = void.refunds(7);
    assert_eq!(refunds.len(), 3);
    assert!(refunds.iter().all(|r| r.deposit == 7));
}
