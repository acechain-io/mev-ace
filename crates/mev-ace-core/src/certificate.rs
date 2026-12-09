//! Commit and open certificates (batched pipeline profile, SPEC §7.5).
//!
//! A certificate is a user message plus a receipt bundle whose distinct
//! signers hold a quorum of validator weight (more than two thirds,
//! [`ValidatorSet::has_quorum`]). Certificates are submitted on chain by
//! anyone; the admissible set of a batch is the set of commit
//! certificates executed up to the freeze height, and the executable set
//! is the set of open certificates executed in the open-certificate
//! window.
//!
//! Two independent properties are checked for a commit certificate:
//!
//! * the receipt quorum attests the timing properties only receipts can
//!   attest (the commitment was seen by honest validators before the
//!   receipt cutoff, within the per-identity quota); it relies on less
//!   than one third of the weight being Byzantine;
//! * `sig_user` authorises the deposit debit and is checked directly
//!   under the identity's current key; it relies on no trust assumption.
//!
//! Neither check can replace the other, so both are required. Deposits
//! are only available from a [`VerifiedCommitCertificate`].

use std::collections::HashSet;

use crate::canonical::CsetLeaf;
use crate::messages::{CommitReceipt, Commitment, OpenReceipt, Opening};
use crate::traits::{BondedIdentityStore, Hasher, SignatureRegistry, ValidatorSet};
use crate::types::{commit_signing_input, open_signing_input, payload_hash_input, Signature};

/// Errors in a receipt bundle.
#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum ReceiptBundleError {
    /// Two receipts carry the same validator index.
    #[error("duplicate validator in receipt bundle")]
    DuplicateValidator,
    /// A validator index is out of range.
    #[error("unknown validator in receipt bundle")]
    UnknownValidator,
    /// The registry has no backend for a validator's algorithm.
    #[error("algorithm mismatch")]
    AlgorithmMismatch,
    /// A receipt signature does not verify.
    #[error("invalid receipt signature")]
    InvalidSignature,
    /// The signers do not hold more than two thirds of the weight.
    #[error("receipt signers do not form a quorum")]
    NoQuorum,
}

/// Verify that `receipts` (validator index, signature) are distinct,
/// valid signatures over `msg`, and that their signers form a quorum.
pub fn verify_receipt_bundle<'a>(
    msg: &[u8],
    receipts: impl IntoIterator<Item = (u32, &'a Signature)>,
    validators: &dyn ValidatorSet,
    signatures: &dyn SignatureRegistry,
) -> Result<(), ReceiptBundleError> {
    let mut seen: HashSet<u32> = HashSet::new();
    let mut weight: u64 = 0;
    for (idx, sig) in receipts {
        if !seen.insert(idx) {
            return Err(ReceiptBundleError::DuplicateValidator);
        }
        let vk = validators
            .validator_key(idx)
            .ok_or(ReceiptBundleError::UnknownValidator)?;
        let alg = validators
            .validator_alg(idx)
            .ok_or(ReceiptBundleError::UnknownValidator)?;
        let w = validators
            .validator_weight(idx)
            .ok_or(ReceiptBundleError::UnknownValidator)?;
        let scheme = signatures
            .scheme_for(alg)
            .ok_or(ReceiptBundleError::AlgorithmMismatch)?;
        if !scheme.verify(vk, msg, sig) {
            return Err(ReceiptBundleError::InvalidSignature);
        }
        weight = weight.saturating_add(w);
    }
    if !validators.has_quorum(weight) {
        return Err(ReceiptBundleError::NoQuorum);
    }
    Ok(())
}

/// Commit certificate: the user commitment (with `max_fee` and
/// `sig_user`) and its commit receipts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertifiedCommitment {
    /// The user-signed commitment; `commitment.slot` is the batch.
    pub commitment: Commitment,
    /// Commit receipts, sorted by validator index when produced by the
    /// core.
    pub receipts: Vec<CommitReceipt>,
}

impl CertifiedCommitment {
    /// The admissible-set leaf `(idcom, c)`.
    pub fn leaf(&self) -> CsetLeaf {
        CsetLeaf {
            idcom: self.commitment.idcom,
            c: self.commitment.c,
        }
    }
}

/// Open certificate: the opening and its open receipts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertifiedOpening {
    /// The opening; `opening.slot` is the batch.
    pub opening: Opening,
    /// Open receipts, sorted by validator index when produced by the core.
    pub receipts: Vec<OpenReceipt>,
}

impl CertifiedOpening {
    /// The admissible-set leaf `(idcom, c)` this opening reveals.
    pub fn leaf(&self) -> CsetLeaf {
        CsetLeaf {
            idcom: self.opening.idcom,
            c: self.opening.c,
        }
    }
}

/// Errors returned by the certificate verifiers.
#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum CertificateError {
    /// The identity is not registered or not active in the batch.
    #[error("identity not registered or inactive")]
    IdentityInactive,
    /// The registry has no backend for the identity's algorithm.
    #[error("algorithm mismatch")]
    AlgorithmMismatch,
    /// `sig_user` is missing or does not verify under the identity's key.
    #[error("invalid user signature")]
    InvalidUserSignature,
    /// The opening does not hash to its commitment.
    #[error("opening does not match commitment hash")]
    OpeningHashMismatch,
    /// The receipt bundle is invalid or below quorum.
    #[error("receipt bundle: {0}")]
    Receipts(#[from] ReceiptBundleError),
}

/// A commit certificate that passed [`verify_commit_certificate`].
#[derive(Copy, Clone, Debug)]
pub struct VerifiedCommitCertificate<'a> {
    cert: &'a CertifiedCommitment,
}

impl<'a> VerifiedCommitCertificate<'a> {
    /// The verified certificate.
    pub fn certificate(&self) -> &'a CertifiedCommitment {
        self.cert
    }

    /// Deposit to debit when the certificate executes:
    /// `max(max_fee, min_commit_deposit)`.
    pub fn deposit(&self, min_commit_deposit: u128) -> u128 {
        crate::state::commit_deposit(self.cert.commitment.max_fee, min_commit_deposit)
    }

    /// The frozen-set member this certificate contributes.
    pub fn member(&self) -> crate::state::FrozenMember {
        crate::state::FrozenMember {
            leaf: self.cert.leaf(),
            max_fee: self.cert.commitment.max_fee,
        }
    }
}

/// Verify a commit certificate for chain `chain_id`: the identity is
/// active in the batch, `sig_user` verifies under its current key over
/// `commit_signing_input(chain_id, idcom, c, batch, max_fee)`, and the
/// receipts over the same input form a quorum. `chain_id` is the
/// verifier's own chain identifier, so a certificate signed for another
/// chain cannot debit a deposit here. The chain-side admission rules (receipt
/// window, per-identity quota, batch cap, balance) are the host chain's.
pub fn verify_commit_certificate<'a>(
    cert: &'a CertifiedCommitment,
    chain_id: u64,
    identities: &dyn BondedIdentityStore,
    validators: &dyn ValidatorSet,
    signatures: &dyn SignatureRegistry,
) -> Result<VerifiedCommitCertificate<'a>, CertificateError> {
    let cmt = &cert.commitment;
    let record = match identities.get(&cmt.idcom) {
        Some(r) if r.is_active_at(cmt.slot) => r,
        _ => return Err(CertificateError::IdentityInactive),
    };
    let scheme = signatures
        .scheme_for(record.alg)
        .ok_or(CertificateError::AlgorithmMismatch)?;
    let msg = commit_signing_input(chain_id, &cmt.idcom, &cmt.c, cmt.slot, cmt.max_fee);
    if !scheme.verify(&record.vk_auth, &msg, &cmt.sig_user) {
        return Err(CertificateError::InvalidUserSignature);
    }
    verify_receipt_bundle(
        &msg,
        cert.receipts.iter().map(|r| (r.validator_idx, &r.sig_val)),
        validators,
        signatures,
    )?;
    Ok(VerifiedCommitCertificate { cert })
}

/// Verify an open certificate: the opening hashes to its commitment and
/// the receipts over `open_signing_input(idcom, c, batch)` form a quorum.
/// Membership in the batch's frozen set is checked by
/// [`crate::state::verify_execution`] and by the host chain at admission.
pub fn verify_open_certificate(
    cert: &CertifiedOpening,
    validators: &dyn ValidatorSet,
    signatures: &dyn SignatureRegistry,
    hasher: &dyn Hasher,
) -> Result<(), CertificateError> {
    let o = &cert.opening;
    if hasher.hash(&payload_hash_input(&o.tx, &o.r, &o.idcom, o.slot)) != o.c {
        return Err(CertificateError::OpeningHashMismatch);
    }
    verify_receipt_bundle(
        &open_signing_input(&o.idcom, &o.c, o.slot),
        cert.receipts.iter().map(|r| (r.validator_idx, &r.sig_val)),
        validators,
        signatures,
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::traits::{IdentityRecord, SignatureScheme};
    use crate::types::{AuthAlg, Hash32, Idcom, Nonce, Slot, VerificationKey};

    struct ToyHasher;
    impl Hasher for ToyHasher {
        fn hash(&self, input: &[u8]) -> Hash32 {
            let mut out = [0u8; 32];
            for (i, b) in input.iter().enumerate() {
                out[i % 32] = out[i % 32].wrapping_mul(31).wrapping_add(*b);
            }
            Hash32(out)
        }
    }

    /// The "signature" is the whole message.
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

    /// Validators with the given weights.
    struct Weighted {
        keys: Vec<VerificationKey>,
        weights: Vec<u64>,
    }
    impl Weighted {
        fn new(weights: &[u64]) -> Self {
            Self {
                keys: weights.iter().map(|_| VerificationKey(vec![0; 32])).collect(),
                weights: weights.to_vec(),
            }
        }
    }
    impl ValidatorSet for Weighted {
        fn len(&self) -> usize {
            self.keys.len()
        }
        fn validator_weight(&self, i: u32) -> Option<u64> {
            self.weights.get(i as usize).copied()
        }
        fn total_weight(&self) -> u64 {
            self.weights.iter().sum()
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

    struct Ids(HashMap<Idcom, IdentityRecord>);
    impl BondedIdentityStore for Ids {
        fn get(&self, idcom: &Idcom) -> Option<IdentityRecord> {
            self.0.get(idcom).cloned()
        }
    }

    const CHAIN: u64 = 122_756;
    const BATCH: Slot = Slot(14);
    const IDCOM: Idcom = Idcom([1; 32]);
    const C: Hash32 = Hash32([2; 32]);

    fn ids() -> Ids {
        let mut m = HashMap::new();
        m.insert(
            IDCOM,
            IdentityRecord {
                idcom: IDCOM,
                vk_auth: VerificationKey(vec![0; 32]),
                alg: AuthAlg::Ed25519,
                bond: 0,
                activated_at: Slot(0),
                revoked_at: None,
            },
        );
        Ids(m)
    }

    /// A commit certificate with `max_fee = 30`, signed by the user and by
    /// the validators in `signers`.
    fn commit_cert(signers: &[u32]) -> CertifiedCommitment {
        let msg = commit_signing_input(CHAIN, &IDCOM, &C, BATCH, 30);
        CertifiedCommitment {
            commitment: Commitment {
                idcom: IDCOM,
                c: C,
                slot: BATCH,
                max_fee: 30,
                sig_user: Signature(msg.clone()),
            },
            receipts: signers
                .iter()
                .map(|&i| CommitReceipt {
                    validator_idx: i,
                    sig_val: Signature(msg.clone()),
                })
                .collect(),
        }
    }

    fn check(cert: &CertifiedCommitment, v: &Weighted) -> Result<(), CertificateError> {
        verify_commit_certificate(cert, CHAIN, &ids(), v, &ExactSig).map(|_| ())
    }

    /// 4.10 regression: with three validators a single validator cannot
    /// complete a certificate (the old `2f + 1` rule gave `q_c = 1`).
    #[test]
    fn single_validator_cannot_certify_with_three_validators() {
        let v = Weighted::new(&[1, 1, 1]);
        for signers in [&[0u32][..], &[2], &[0, 1]] {
            assert_eq!(
                check(&commit_cert(signers), &v),
                Err(CertificateError::Receipts(ReceiptBundleError::NoQuorum))
            );
        }
        check(&commit_cert(&[0, 1, 2]), &v).expect("all three validators form a quorum");
    }

    #[test]
    fn exactly_two_thirds_of_weight_is_not_a_quorum() {
        let v = Weighted::new(&[2, 1, 3]); // total 6
        assert_eq!(
            check(&commit_cert(&[1, 2]), &v), // weight 4 = 2/3
            Err(CertificateError::Receipts(ReceiptBundleError::NoQuorum))
        );
        check(&commit_cert(&[0, 2]), &v).expect("weight 5 > 2/3");
    }

    #[test]
    fn repeated_signer_counts_once() {
        let v = Weighted::new(&[1, 1, 1]);
        assert_eq!(
            check(&commit_cert(&[0, 1, 1]), &v),
            Err(CertificateError::Receipts(ReceiptBundleError::DuplicateValidator))
        );
    }

    /// 4.10 regression: a certificate without a valid `sig_user` yields no
    /// verified certificate, hence no deposit.
    #[test]
    fn missing_or_invalid_sig_user_cannot_debit_a_deposit() {
        let v = Weighted::new(&[1, 1, 1]);
        let mut missing = commit_cert(&[0, 1, 2]);
        missing.commitment.sig_user = Signature(Vec::new());
        assert!(matches!(
            verify_commit_certificate(&missing, CHAIN, &ids(), &v, &ExactSig),
            Err(CertificateError::InvalidUserSignature)
        ));
        let mut forged = commit_cert(&[0, 1, 2]);
        forged.commitment.sig_user = Signature(vec![0xFF; 16]);
        assert!(matches!(
            verify_commit_certificate(&forged, CHAIN, &ids(), &v, &ExactSig),
            Err(CertificateError::InvalidUserSignature)
        ));

        let valid = commit_cert(&[0, 1, 2]);
        let verified = verify_commit_certificate(&valid, CHAIN, &ids(), &v, &ExactSig).unwrap();
        assert_eq!(verified.deposit(10), 30);
        assert_eq!(verified.deposit(50), 50);
        assert_eq!(verified.member().max_fee, 30);
    }

    /// 4.10 regression: tampering `max_fee` breaks both `sig_user` and the
    /// receipts.
    #[test]
    fn tampered_max_fee_fails_sig_user_and_receipts() {
        let v = Weighted::new(&[1, 1, 1]);
        let mut cert = commit_cert(&[0, 1, 2]);
        cert.commitment.max_fee = 31;
        assert_eq!(check(&cert, &v), Err(CertificateError::InvalidUserSignature));
        // Even with a user signature over the new value, the receipts were
        // signed over the old one.
        cert.commitment.sig_user =
            Signature(commit_signing_input(CHAIN, &IDCOM, &C, BATCH, 31));
        assert_eq!(
            check(&cert, &v),
            Err(CertificateError::Receipts(ReceiptBundleError::InvalidSignature))
        );
    }

    /// M1 regression: a certificate made for one chain id cannot debit a
    /// deposit on another. Both `sig_user` and the receipts fail.
    #[test]
    fn certificate_from_another_chain_is_rejected() {
        let v = Weighted::new(&[1, 1, 1]);
        let cert = commit_cert(&[0, 1, 2]);
        let other = CHAIN + 10;
        assert!(matches!(
            verify_commit_certificate(&cert, other, &ids(), &v, &ExactSig),
            Err(CertificateError::InvalidUserSignature)
        ));
        // Even with a user signature for the other chain, the receipts were
        // signed for this one.
        let mut resigned = cert.clone();
        resigned.commitment.sig_user = Signature(commit_signing_input(other, &IDCOM, &C, BATCH, 30));
        assert!(matches!(
            verify_commit_certificate(&resigned, other, &ids(), &v, &ExactSig),
            Err(CertificateError::Receipts(ReceiptBundleError::InvalidSignature))
        ));
    }

    #[test]
    fn inactive_identity_is_rejected() {
        let v = Weighted::new(&[1, 1, 1]);
        let mut cert = commit_cert(&[0, 1, 2]);
        cert.commitment.idcom = Idcom([9; 32]);
        assert_eq!(check(&cert, &v), Err(CertificateError::IdentityInactive));
    }

    fn open_cert(tx: &[u8], signers: &[u32]) -> CertifiedOpening {
        let r = Nonce([3; 32]);
        let c = ToyHasher.hash(&payload_hash_input(b"swap", &r, &IDCOM, BATCH));
        let msg = open_signing_input(&IDCOM, &c, BATCH);
        CertifiedOpening {
            opening: Opening {
                idcom: IDCOM,
                c,
                slot: BATCH,
                tx: tx.to_vec(),
                r,
            },
            receipts: signers
                .iter()
                .map(|&i| OpenReceipt {
                    validator_idx: i,
                    sig_val: Signature(msg.clone()),
                })
                .collect(),
        }
    }

    #[test]
    fn open_certificate_checks_hash_and_quorum() {
        let v = Weighted::new(&[1, 1, 1]);
        verify_open_certificate(&open_cert(b"swap", &[0, 1, 2]), &v, &ExactSig, &ToyHasher)
            .expect("valid open certificate");
        assert_eq!(
            verify_open_certificate(&open_cert(b"swap", &[0]), &v, &ExactSig, &ToyHasher),
            Err(CertificateError::Receipts(ReceiptBundleError::NoQuorum))
        );
        assert_eq!(
            verify_open_certificate(&open_cert(b"other", &[0, 1, 2]), &v, &ExactSig, &ToyHasher),
            Err(CertificateError::OpeningHashMismatch)
        );
    }
}
