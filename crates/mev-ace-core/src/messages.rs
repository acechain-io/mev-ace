//! Native composite message types used by the MEV-ACE state machine.
//!
//! These mirror the protobuf schemas in `mev-ace-proto` one-to-one, but use
//! strongly-typed primitives from [`crate::types`] (e.g. [`Idcom`] instead of
//! `Vec<u8>`). Wire → native conversion helpers live in
//! `mev_ace_proto::convert` behind the `convert` cargo feature; enabling
//! that feature gives every `v1::*` message a `TryFrom` into the
//! corresponding type in this module.

use crate::types::{Hash32, Idcom, Nonce, Signature, Slot};

/// A user commitment. SPEC §6.1.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Commitment {
    /// User identity commitment.
    pub idcom: Idcom,
    /// Commitment hash `c = H("mev-ace/payload" || tx || r || idcom || slot)`.
    pub c: Hash32,
    /// Batch the commitment targets (its freeze height).
    pub slot: Slot,
    /// User-chosen fee ceiling. The commitment deposit is
    /// `max(max_fee, min_commit_deposit)`.
    pub max_fee: u128,
    /// User's authentication signature over the commit signing input.
    pub sig_user: Signature,
}

/// A validator commit receipt. SPEC §6.2.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitReceipt {
    /// Validator index within the slot's validator set.
    pub validator_idx: u32,
    /// Validator signature over the commit signing input.
    pub sig_val: Signature,
}

/// A user opening. SPEC §6.4.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Opening {
    /// User identity commitment.
    pub idcom: Idcom,
    /// Commitment hash the opening reveals.
    pub c: Hash32,
    /// Slot the opening targets.
    pub slot: Slot,
    /// Host-chain transaction payload.
    pub tx: Vec<u8>,
    /// Fresh opening nonce sampled at commit time.
    pub r: Nonce,
}

/// A validator open receipt. SPEC §6.5.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenReceipt {
    /// Validator index within the slot's validator set.
    pub validator_idx: u32,
    /// Validator signature over the open signing input.
    pub sig_val: Signature,
}
