//! Wire-format ↔ native conversion layer.
//!
//! This module is only compiled when the `convert` feature is enabled.
//! It exposes `TryFrom` impls that translate decoded protobuf messages
//! (`crate::v1::*`) into the strongly-typed equivalents in
//! `mev-ace-core::messages`, `mev-ace-core::state`,
//! `mev-ace-core::traits`, and `mev-ace-core::omission` so that a host
//! chain's ingress path can move bytes → native with a single conversion
//! hop and then hand the result directly to the state machine
//! (`SlotState::handle_*`), entry verifiers, or omission verifier.
//!
//! All conversions:
//!
//! * verify the `version` field equals [`crate::WIRE_VERSION`]
//!   (SPEC §16);
//! * verify every fixed-length byte field has the expected length
//!   (32 bytes for `idcom`, `c`, `r`, etc.);
//! * reject unexpected proto3 enum variants with
//!   [`ConvertError::UnknownEnum`];
//! * propagate missing nested messages as
//!   [`ConvertError::MissingField`].
//!
//! They do **not** validate any SPEC semantic — signature verification,
//! identity lookup, threshold checks — callers MUST still run the
//! appropriate native verifier afterwards.

use mev_ace_core::certificate::{
    CertifiedCommitment as NCertifiedCommitment, CertifiedOpening as NCertifiedOpening,
};
use mev_ace_core::messages::{
    Commitment as NCommitment, CommitReceipt as NCommitReceipt,
    OpenReceipt as NOpenReceipt, Opening as NOpening,
};
use mev_ace_core::omission::{
    OmissionKind as NOmissionKind, OmissionProof as NOmissionProof,
};
use mev_ace_core::state::ExecutionEntry as NExecutionEntry;
use mev_ace_core::traits::IdentityRecord as NIdentityRecord;
use mev_ace_core::types::{
    AuthAlg as NAuthAlg, Hash32, Idcom, Nonce, Signature, Slot, VerificationKey,
    HASH_LEN, NONCE_LEN,
};

use crate::v1;
use crate::WIRE_VERSION;

/// Failure modes for wire → native conversion. Each variant identifies
/// a specific shape problem in the decoded protobuf message; none of
/// them imply semantic invalidity (for that, the caller must run the
/// native verifier).
#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum ConvertError {
    /// The message's `version` field does not match the wire format
    /// version this build speaks.
    #[error("unsupported wire version {found} (expected {expected})")]
    VersionMismatch {
        /// The version the decoder found on the wire.
        found: u32,
        /// The version the decoder expected ([`crate::WIRE_VERSION`]).
        expected: u32,
    },
    /// A fixed-length byte field had the wrong length.
    #[error("field {field} has wrong length: expected {expected}, found {found}")]
    WrongLength {
        /// Human-readable field name (e.g. "idcom", "c", "r").
        field: &'static str,
        /// Length required by the SPEC.
        expected: usize,
        /// Length actually found on the wire.
        found: usize,
    },
    /// A required nested message or optional field was absent.
    #[error("missing required field {0}")]
    MissingField(&'static str),
    /// A proto3 enum field carried an unrecognised variant
    /// (including `UNSPECIFIED`, which is reserved for "invalid").
    #[error("unknown enum variant for {field}: {value}")]
    UnknownEnum {
        /// Human-readable field name.
        field: &'static str,
        /// Raw enum value read from the wire.
        value: i32,
    },
}

// ---------------------------------------------------------------------------
// Leaf helpers
// ---------------------------------------------------------------------------

fn require_version(version: u32) -> Result<(), ConvertError> {
    if version == WIRE_VERSION {
        Ok(())
    } else {
        Err(ConvertError::VersionMismatch {
            found: version,
            expected: WIRE_VERSION,
        })
    }
}

fn bytes_to_hash32(bytes: &[u8], field: &'static str) -> Result<Hash32, ConvertError> {
    if bytes.len() != HASH_LEN {
        return Err(ConvertError::WrongLength {
            field,
            expected: HASH_LEN,
            found: bytes.len(),
        });
    }
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(bytes);
    Ok(Hash32(out))
}

fn bytes_to_idcom(bytes: &[u8]) -> Result<Idcom, ConvertError> {
    if bytes.len() != HASH_LEN {
        return Err(ConvertError::WrongLength {
            field: "idcom",
            expected: HASH_LEN,
            found: bytes.len(),
        });
    }
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(bytes);
    Ok(Idcom(out))
}

fn bytes_to_nonce(bytes: &[u8]) -> Result<Nonce, ConvertError> {
    if bytes.len() != NONCE_LEN {
        return Err(ConvertError::WrongLength {
            field: "r",
            expected: NONCE_LEN,
            found: bytes.len(),
        });
    }
    let mut out = [0u8; NONCE_LEN];
    out.copy_from_slice(bytes);
    Ok(Nonce(out))
}

fn bytes_to_u128(bytes: &[u8], field: &'static str) -> Result<u128, ConvertError> {
    if bytes.len() != 16 {
        return Err(ConvertError::WrongLength {
            field,
            expected: 16,
            found: bytes.len(),
        });
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(bytes);
    Ok(u128::from_be_bytes(out))
}

fn auth_alg_from_wire(raw: i32, field: &'static str) -> Result<NAuthAlg, ConvertError> {
    match v1::AuthAlg::try_from(raw) {
        Ok(v1::AuthAlg::MlDsa44) => Ok(NAuthAlg::MlDsa44),
        Ok(v1::AuthAlg::Ed25519) => Ok(NAuthAlg::Ed25519),
        Ok(v1::AuthAlg::Unspecified) | Err(_) => Err(ConvertError::UnknownEnum {
            field,
            value: raw,
        }),
    }
}

fn commit_receipts_from_bundle(
    bundle: &v1::CommitReceiptBundle,
) -> Result<Vec<NCommitReceipt>, ConvertError> {
    let mut out = Vec::with_capacity(bundle.receipts.len());
    for r in &bundle.receipts {
        out.push(NCommitReceipt::try_from(r)?);
    }
    Ok(out)
}

fn open_receipts_from_bundle(
    bundle: &v1::OpenReceiptBundle,
) -> Result<Vec<NOpenReceipt>, ConvertError> {
    let mut out = Vec::with_capacity(bundle.receipts.len());
    for r in &bundle.receipts {
        out.push(NOpenReceipt::try_from(r)?);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Identity
// ---------------------------------------------------------------------------

impl TryFrom<&v1::RegisteredIdentity> for NIdentityRecord {
    type Error = ConvertError;

    fn try_from(w: &v1::RegisteredIdentity) -> Result<Self, Self::Error> {
        require_version(w.version)?;
        Ok(NIdentityRecord {
            idcom: bytes_to_idcom(&w.idcom)?,
            vk_auth: VerificationKey(w.vk_auth.clone()),
            alg: auth_alg_from_wire(w.vk_auth_alg, "vk_auth_alg")?,
            bond: bytes_to_u128(&w.bond, "bond")?,
            activated_at: Slot(w.activated_at),
            revoked_at: w.revoked_at.map(Slot),
        })
    }
}

// ---------------------------------------------------------------------------
// Commitment / CommitReceipt
// ---------------------------------------------------------------------------

impl TryFrom<&v1::Commitment> for NCommitment {
    type Error = ConvertError;

    fn try_from(w: &v1::Commitment) -> Result<Self, Self::Error> {
        require_version(w.version)?;
        Ok(NCommitment {
            idcom: bytes_to_idcom(&w.idcom)?,
            c: bytes_to_hash32(&w.c, "c")?,
            slot: Slot(w.slot),
            max_fee: bytes_to_u128(&w.max_fee, "max_fee")?,
            sig_user: Signature(w.sig_user.clone()),
        })
    }
}

impl TryFrom<&v1::CommitReceipt> for NCommitReceipt {
    type Error = ConvertError;

    fn try_from(w: &v1::CommitReceipt) -> Result<Self, Self::Error> {
        require_version(w.version)?;
        Ok(NCommitReceipt {
            validator_idx: w.validator_idx,
            sig_val: Signature(w.sig_val.clone()),
        })
    }
}

// ---------------------------------------------------------------------------
// Opening / OpenReceipt
// ---------------------------------------------------------------------------

impl TryFrom<&v1::Opening> for NOpening {
    type Error = ConvertError;

    fn try_from(w: &v1::Opening) -> Result<Self, Self::Error> {
        require_version(w.version)?;
        Ok(NOpening {
            idcom: bytes_to_idcom(&w.idcom)?,
            c: bytes_to_hash32(&w.c, "c")?,
            slot: Slot(w.slot),
            tx: w.tx.clone(),
            r: bytes_to_nonce(&w.r)?,
        })
    }
}

impl TryFrom<&v1::OpenReceipt> for NOpenReceipt {
    type Error = ConvertError;

    fn try_from(w: &v1::OpenReceipt) -> Result<Self, Self::Error> {
        require_version(w.version)?;
        Ok(NOpenReceipt {
            validator_idx: w.validator_idx,
            sig_val: Signature(w.sig_val.clone()),
        })
    }
}

// ---------------------------------------------------------------------------
// Certificates / ExecutionEntry
// ---------------------------------------------------------------------------

impl TryFrom<&v1::CommitCertificate> for NCertifiedCommitment {
    type Error = ConvertError;

    fn try_from(w: &v1::CommitCertificate) -> Result<Self, Self::Error> {
        require_version(w.version)?;
        let commitment = w
            .commitment
            .as_ref()
            .ok_or(ConvertError::MissingField("commitment"))?;
        let bundle = w
            .bundle
            .as_ref()
            .ok_or(ConvertError::MissingField("bundle"))?;
        Ok(NCertifiedCommitment {
            commitment: NCommitment::try_from(commitment)?,
            receipts: commit_receipts_from_bundle(bundle)?,
        })
    }
}

impl TryFrom<&v1::OpenCertificate> for NCertifiedOpening {
    type Error = ConvertError;

    fn try_from(w: &v1::OpenCertificate) -> Result<Self, Self::Error> {
        require_version(w.version)?;
        let opening = w
            .opening
            .as_ref()
            .ok_or(ConvertError::MissingField("opening"))?;
        let bundle = w
            .bundle
            .as_ref()
            .ok_or(ConvertError::MissingField("bundle"))?;
        Ok(NCertifiedOpening {
            opening: NOpening::try_from(opening)?,
            receipts: open_receipts_from_bundle(bundle)?,
        })
    }
}

impl TryFrom<&v1::ExecutionEntry> for NExecutionEntry {
    type Error = ConvertError;

    fn try_from(w: &v1::ExecutionEntry) -> Result<Self, Self::Error> {
        require_version(w.version)?;
        Ok(NExecutionEntry {
            batch: Slot(w.batch),
            vdf_seed: bytes_to_hash32(&w.vdf_seed, "vdf_seed")?,
            vdf_proof: w.vdf_proof.clone(),
        })
    }
}

// ---------------------------------------------------------------------------
// OmissionProof
// ---------------------------------------------------------------------------
//
// The wire form carries the commitment as individual fields
// `(idcom, c, slot, max_fee, sig_user)` and the opening for exec-kind proofs as
// `(tx, r)` plus the slot and (idcom, c) already present. Because the
// native layer stores full `Commitment` / `Opening` structs, the
// conversion below materialises them from the flat wire fields. The
// receipt bundles are translated element-by-element; nested receipt
// `version` fields are checked through `TryFrom<&v1::CommitReceipt>` /
// `TryFrom<&v1::OpenReceipt>`.

impl TryFrom<&v1::OmissionProof> for NOmissionProof {
    type Error = ConvertError;

    fn try_from(w: &v1::OmissionProof) -> Result<Self, Self::Error> {
        require_version(w.version)?;

        let kind = match v1::OmissionKind::try_from(w.kind) {
            Ok(v1::OmissionKind::Commit) => NOmissionKind::Commit,
            Ok(v1::OmissionKind::Exec) => NOmissionKind::Exec,
            Ok(v1::OmissionKind::Unspecified) | Err(_) => {
                return Err(ConvertError::UnknownEnum {
                    field: "kind",
                    value: w.kind,
                });
            }
        };

        let slot = Slot(w.slot);
        let idcom = bytes_to_idcom(&w.idcom)?;
        let c = bytes_to_hash32(&w.c, "c")?;
        let sig_user = Signature(w.sig_user.clone());

        let commitment = NCommitment {
            idcom,
            c,
            slot,
            max_fee: bytes_to_u128(&w.max_fee, "max_fee")?,
            sig_user,
        };

        let bundle_c = w
            .bundle_c
            .as_ref()
            .ok_or(ConvertError::MissingField("bundle_c"))?;
        let commit_receipts = commit_receipts_from_bundle(bundle_c)?;

        let (opening, open_receipts) = match kind {
            NOmissionKind::Commit => (None, Vec::new()),
            NOmissionKind::Exec => {
                let tx = w
                    .tx
                    .as_ref()
                    .ok_or(ConvertError::MissingField("tx"))?
                    .clone();
                let r = w.r.as_ref().ok_or(ConvertError::MissingField("r"))?;
                let nonce = bytes_to_nonce(r)?;
                let bundle_o = w
                    .bundle_o
                    .as_ref()
                    .ok_or(ConvertError::MissingField("bundle_o"))?;
                let open_receipts = open_receipts_from_bundle(bundle_o)?;
                let opening = NOpening {
                    idcom,
                    c,
                    slot,
                    tx,
                    r: nonce,
                };
                (Some(opening), open_receipts)
            }
        };

        Ok(NOmissionProof {
            kind,
            slot,
            commitment,
            commit_receipts,
            opening,
            open_receipts,
        })
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // --- RegisteredIdentity ---

    #[test]
    fn registered_identity_round_trip_shape() {
        let w = v1::RegisteredIdentity {
            version: WIRE_VERSION,
            idcom: vec![0x11; 32],
            vk_auth: vec![0x22; 32],
            vk_auth_alg: v1::AuthAlg::Ed25519 as i32,
            bond: 123u128.to_be_bytes().to_vec(),
            activated_at: 7,
            revoked_at: Some(9),
        };
        let n = NIdentityRecord::try_from(&w).unwrap();
        assert_eq!(n.idcom.0, [0x11; 32]);
        assert_eq!(n.vk_auth.0, vec![0x22; 32]);
        assert_eq!(n.alg, NAuthAlg::Ed25519);
        assert_eq!(n.bond, 123);
        assert_eq!(n.activated_at.0, 7);
        assert_eq!(n.revoked_at, Some(Slot(9)));
    }

    #[test]
    fn registered_identity_rejects_short_bond() {
        let w = v1::RegisteredIdentity {
            version: WIRE_VERSION,
            idcom: vec![0; 32],
            vk_auth: vec![],
            vk_auth_alg: v1::AuthAlg::MlDsa44 as i32,
            bond: vec![0; 8],
            activated_at: 0,
            revoked_at: None,
        };
        let err = NIdentityRecord::try_from(&w).unwrap_err();
        assert!(matches!(
            err,
            ConvertError::WrongLength {
                field: "bond",
                expected: 16,
                found: 8
            }
        ));
    }

    // --- Commitment / CommitReceipt ---

    #[test]
    fn commitment_round_trip_shape() {
        let w = v1::Commitment {
            version: WIRE_VERSION,
            idcom: vec![0x11; 32],
            c: vec![0x22; 32],
            slot: 7,
            sig_user: vec![0x33, 0x34, 0x35, 0x36],
            max_fee: 500u128.to_be_bytes().to_vec(),
        };
        let n = NCommitment::try_from(&w).unwrap();
        assert_eq!(n.idcom.0, [0x11; 32]);
        assert_eq!(n.c.0, [0x22; 32]);
        assert_eq!(n.slot.0, 7);
        assert_eq!(n.max_fee, 500);
        assert_eq!(n.sig_user.0, vec![0x33, 0x34, 0x35, 0x36]);
    }

    #[test]
    fn commitment_rejects_missing_max_fee() {
        let w = v1::Commitment {
            version: WIRE_VERSION,
            idcom: vec![0; 32],
            c: vec![0; 32],
            slot: 0,
            sig_user: vec![],
            max_fee: vec![],
        };
        assert!(matches!(
            NCommitment::try_from(&w).unwrap_err(),
            ConvertError::WrongLength {
                field: "max_fee",
                expected: 16,
                found: 0,
            }
        ));
    }

    #[test]
    fn commitment_rejects_wrong_version() {
        let w = v1::Commitment {
            version: 0,
            idcom: vec![0; 32],
            c: vec![0; 32],
            slot: 0,
            sig_user: vec![],
            max_fee: vec![0; 16],
        };
        let err = NCommitment::try_from(&w).unwrap_err();
        assert!(matches!(
            err,
            ConvertError::VersionMismatch { found: 0, expected: 2 }
        ));
    }

    #[test]
    fn commitment_rejects_short_idcom() {
        let w = v1::Commitment {
            version: WIRE_VERSION,
            idcom: vec![0; 16],
            c: vec![0; 32],
            slot: 0,
            sig_user: vec![],
            max_fee: vec![0; 16],
        };
        let err = NCommitment::try_from(&w).unwrap_err();
        assert!(matches!(
            err,
            ConvertError::WrongLength {
                field: "idcom",
                expected: 32,
                found: 16,
            }
        ));
    }

    #[test]
    fn commit_receipt_round_trip_shape() {
        let w = v1::CommitReceipt {
            version: WIRE_VERSION,
            validator_idx: 3,
            sig_val: vec![0xAA; 8],
        };
        let n = NCommitReceipt::try_from(&w).unwrap();
        assert_eq!(n.validator_idx, 3);
        assert_eq!(n.sig_val.0, vec![0xAA; 8]);
    }

    // --- Opening / OpenReceipt ---

    #[test]
    fn opening_round_trip_shape() {
        let w = v1::Opening {
            version: WIRE_VERSION,
            idcom: vec![0x55; 32],
            c: vec![0x66; 32],
            slot: 9,
            tx: b"hello".to_vec(),
            r: vec![0x77; 32],
        };
        let n = NOpening::try_from(&w).unwrap();
        assert_eq!(n.idcom.0, [0x55; 32]);
        assert_eq!(n.c.0, [0x66; 32]);
        assert_eq!(n.slot.0, 9);
        assert_eq!(n.tx, b"hello");
        assert_eq!(n.r.0, [0x77; 32]);
    }

    #[test]
    fn opening_rejects_short_nonce() {
        let w = v1::Opening {
            version: WIRE_VERSION,
            idcom: vec![0; 32],
            c: vec![0; 32],
            slot: 0,
            tx: vec![],
            r: vec![0; 8],
        };
        let err = NOpening::try_from(&w).unwrap_err();
        assert!(matches!(
            err,
            ConvertError::WrongLength {
                field: "r",
                expected: 32,
                found: 8,
            }
        ));
    }

    // --- Certificates / ExecutionEntry ---

    fn sample_commitment() -> v1::Commitment {
        v1::Commitment {
            version: WIRE_VERSION,
            idcom: vec![0x11; 32],
            c: vec![0x22; 32],
            slot: 8,
            sig_user: vec![0x33; 16],
            max_fee: 42u128.to_be_bytes().to_vec(),
        }
    }

    fn sample_opening() -> v1::Opening {
        v1::Opening {
            version: WIRE_VERSION,
            idcom: vec![0x11; 32],
            c: vec![0x22; 32],
            slot: 8,
            tx: b"payload".to_vec(),
            r: vec![0x33; 32],
        }
    }

    #[test]
    fn commit_certificate_round_trip_shape() {
        let w = v1::CommitCertificate {
            version: WIRE_VERSION,
            commitment: Some(sample_commitment()),
            bundle: Some(sample_bundle_c()),
        };
        let n = NCertifiedCommitment::try_from(&w).unwrap();
        assert_eq!(n.commitment.idcom.0, [0x11; 32]);
        assert_eq!(n.commitment.max_fee, 42);
        assert_eq!(n.commitment.sig_user.0, vec![0x33; 16]);
        assert_eq!(n.receipts.len(), 2);
    }

    #[test]
    fn commit_certificate_requires_commitment_and_bundle() {
        let w = v1::CommitCertificate {
            version: WIRE_VERSION,
            commitment: None,
            bundle: Some(sample_bundle_c()),
        };
        assert_eq!(
            NCertifiedCommitment::try_from(&w).unwrap_err(),
            ConvertError::MissingField("commitment")
        );
        let w = v1::CommitCertificate {
            version: WIRE_VERSION,
            commitment: Some(sample_commitment()),
            bundle: None,
        };
        assert_eq!(
            NCertifiedCommitment::try_from(&w).unwrap_err(),
            ConvertError::MissingField("bundle")
        );
    }

    #[test]
    fn open_certificate_round_trip_shape() {
        let w = v1::OpenCertificate {
            version: WIRE_VERSION,
            opening: Some(sample_opening()),
            bundle: Some(v1::OpenReceiptBundle {
                receipts: vec![v1::OpenReceipt {
                    version: WIRE_VERSION,
                    validator_idx: 2,
                    sig_val: vec![0x44; 5],
                }],
            }),
        };
        let n = NCertifiedOpening::try_from(&w).unwrap();
        assert_eq!(n.opening.tx, b"payload");
        assert_eq!(n.receipts[0].validator_idx, 2);
    }

    #[test]
    fn open_certificate_requires_bundle() {
        let w = v1::OpenCertificate {
            version: WIRE_VERSION,
            opening: Some(sample_opening()),
            bundle: None,
        };
        assert_eq!(
            NCertifiedOpening::try_from(&w).unwrap_err(),
            ConvertError::MissingField("bundle")
        );
    }

    #[test]
    fn execution_entry_round_trip_shape() {
        let w = v1::ExecutionEntry {
            version: WIRE_VERSION,
            batch: 8,
            vdf_seed: vec![0x20; 32],
            vdf_proof: vec![0x30; 6],
        };
        let n = NExecutionEntry::try_from(&w).unwrap();
        assert_eq!(n.batch.0, 8);
        assert_eq!(n.vdf_seed.0, [0x20; 32]);
        assert_eq!(n.vdf_proof, vec![0x30; 6]);
    }

    #[test]
    fn execution_entry_rejects_short_seed() {
        let w = v1::ExecutionEntry {
            version: WIRE_VERSION,
            batch: 8,
            vdf_seed: vec![0x20; 16],
            vdf_proof: vec![],
        };
        assert!(matches!(
            NExecutionEntry::try_from(&w).unwrap_err(),
            ConvertError::WrongLength {
                field: "vdf_seed",
                ..
            }
        ));
    }

    /// Messages encoded under the previous wire format (`version = 1`) are
    /// rejected.
    #[test]
    fn wire_version_one_is_rejected() {
        let mut c = sample_commitment();
        c.version = 1;
        assert_eq!(
            NCommitment::try_from(&c).unwrap_err(),
            ConvertError::VersionMismatch {
                found: 1,
                expected: 2
            }
        );
        let cert = v1::CommitCertificate {
            version: 1,
            commitment: Some(sample_commitment()),
            bundle: Some(sample_bundle_c()),
        };
        assert!(matches!(
            NCertifiedCommitment::try_from(&cert).unwrap_err(),
            ConvertError::VersionMismatch { found: 1, .. }
        ));
        let entry = v1::ExecutionEntry {
            version: 1,
            ..Default::default()
        };
        assert!(matches!(
            NExecutionEntry::try_from(&entry).unwrap_err(),
            ConvertError::VersionMismatch { found: 1, .. }
        ));
    }

    // --- OmissionProof ---

    fn sample_bundle_c() -> v1::CommitReceiptBundle {
        v1::CommitReceiptBundle {
            receipts: vec![
                v1::CommitReceipt {
                    version: WIRE_VERSION,
                    validator_idx: 0,
                    sig_val: vec![0xCC; 4],
                },
                v1::CommitReceipt {
                    version: WIRE_VERSION,
                    validator_idx: 1,
                    sig_val: vec![0xDD; 4],
                },
            ],
        }
    }

    #[test]
    fn omission_commit_kind_round_trips() {
        let w = v1::OmissionProof {
            version: WIRE_VERSION,
            slot: 5,
            kind: v1::OmissionKind::Commit as i32,
            idcom: vec![0x11; 32],
            c: vec![0x22; 32],
            sig_user: vec![0x33; 16],
            bundle_c: Some(sample_bundle_c()),
            bundle_o: None,
            tx: None,
            r: None,
            max_fee: vec![0; 16],
        };
        let n = NOmissionProof::try_from(&w).unwrap();
        assert_eq!(n.kind, NOmissionKind::Commit);
        assert_eq!(n.slot.0, 5);
        assert_eq!(n.commitment.idcom.0, [0x11; 32]);
        assert_eq!(n.commitment.c.0, [0x22; 32]);
        assert_eq!(n.commitment.slot.0, 5);
        assert_eq!(n.commitment.sig_user.0, vec![0x33; 16]);
        assert_eq!(n.commit_receipts.len(), 2);
        assert!(n.opening.is_none());
        assert!(n.open_receipts.is_empty());
    }

    #[test]
    fn omission_exec_kind_round_trips() {
        let w = v1::OmissionProof {
            version: WIRE_VERSION,
            slot: 6,
            kind: v1::OmissionKind::Exec as i32,
            idcom: vec![0x44; 32],
            c: vec![0x55; 32],
            sig_user: vec![0x66; 16],
            bundle_c: Some(sample_bundle_c()),
            bundle_o: Some(v1::OpenReceiptBundle {
                receipts: vec![v1::OpenReceipt {
                    version: WIRE_VERSION,
                    validator_idx: 2,
                    sig_val: vec![0xEE; 4],
                }],
            }),
            tx: Some(b"payload".to_vec()),
            r: Some(vec![0x77; 32]),
            max_fee: vec![0; 16],
        };
        let n = NOmissionProof::try_from(&w).unwrap();
        assert_eq!(n.kind, NOmissionKind::Exec);
        let op = n.opening.expect("exec kind carries an opening");
        assert_eq!(op.tx, b"payload");
        assert_eq!(op.r.0, [0x77; 32]);
        assert_eq!(op.idcom.0, [0x44; 32]);
        assert_eq!(op.c.0, [0x55; 32]);
        assert_eq!(op.slot.0, 6);
        assert_eq!(n.open_receipts.len(), 1);
        assert_eq!(n.open_receipts[0].validator_idx, 2);
    }

    #[test]
    fn omission_exec_kind_requires_opening_fields() {
        let base = v1::OmissionProof {
            version: WIRE_VERSION,
            slot: 6,
            kind: v1::OmissionKind::Exec as i32,
            idcom: vec![0x44; 32],
            c: vec![0x55; 32],
            sig_user: vec![0x66; 16],
            bundle_c: Some(sample_bundle_c()),
            bundle_o: Some(v1::OpenReceiptBundle { receipts: vec![] }),
            tx: Some(vec![]),
            r: Some(vec![0x77; 32]),
            max_fee: vec![0; 16],
        };

        // Missing tx.
        let mut w = base.clone();
        w.tx = None;
        assert_eq!(
            NOmissionProof::try_from(&w).unwrap_err(),
            ConvertError::MissingField("tx")
        );

        // Missing r.
        let mut w = base.clone();
        w.r = None;
        assert_eq!(
            NOmissionProof::try_from(&w).unwrap_err(),
            ConvertError::MissingField("r")
        );

        // Missing bundle_o.
        let mut w = base.clone();
        w.bundle_o = None;
        assert_eq!(
            NOmissionProof::try_from(&w).unwrap_err(),
            ConvertError::MissingField("bundle_o")
        );
    }

    #[test]
    fn omission_rejects_unspecified_kind() {
        let w = v1::OmissionProof {
            version: WIRE_VERSION,
            slot: 1,
            kind: v1::OmissionKind::Unspecified as i32,
            idcom: vec![0; 32],
            c: vec![0; 32],
            sig_user: vec![],
            bundle_c: Some(v1::CommitReceiptBundle { receipts: vec![] }),
            bundle_o: None,
            tx: None,
            r: None,
            max_fee: vec![0; 16],
        };
        let err = NOmissionProof::try_from(&w).unwrap_err();
        assert!(matches!(
            err,
            ConvertError::UnknownEnum { field: "kind", value: 0 }
        ));
    }

    #[test]
    fn omission_requires_bundle_c() {
        let w = v1::OmissionProof {
            version: WIRE_VERSION,
            slot: 1,
            kind: v1::OmissionKind::Commit as i32,
            idcom: vec![0; 32],
            c: vec![0; 32],
            sig_user: vec![],
            bundle_c: None,
            bundle_o: None,
            tx: None,
            r: None,
            max_fee: vec![0; 16],
        };
        assert_eq!(
            NOmissionProof::try_from(&w).unwrap_err(),
            ConvertError::MissingField("bundle_c")
        );
    }
}
