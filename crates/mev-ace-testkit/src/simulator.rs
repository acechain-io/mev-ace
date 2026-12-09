//! Multi-node single-batch simulator.
//!
//! [`Scenario`] drives `n` validator nodes through one MEV-ACE batch in
//! the batched pipeline order commit → freeze → open → execute, with
//! certificates on chain (SPEC §7.5):
//!
//! 1. Each user commitment is broadcast to every node and each node
//!    issues a commit receipt, which is then fanned out to every other
//!    node. This simulates perfect gossip.
//! 2. The commit certificates collected by the leader are verified as the
//!    chain would ([`verify_commit_certificate`]) and treated as executed
//!    in blocks up to the closing block `F_b − 1`; the batch's live
//!    [`FrozenSet`] is built from them and every node installs it with
//!    [`freeze`](mev_ace_core::state::SlotState::freeze). The simulator
//!    models an on-time batch (no void rule triggers).
//! 3. Each user opening is broadcast and each node issues an open receipt;
//!    receipts are fanned out again. The reveal window then closes.
//! 4. Every node runs
//!    [`compute_order`](mev_ace_core::state::SlotState::compute_order) on
//!    the frozen input.
//! 5. The open certificates are verified ([`verify_open_certificate`]);
//!    the leader's execution entry is verified by every other node with
//!    [`verify_execution`] against the frozen set and the open
//!    certificates.
//!
//! The simulator is **synchronous and deterministic**. It does not model
//! message loss, reordering, or adversarial timing; those are the
//! responsibility of higher-level fuzz/integration tests that manipulate
//! the node list directly.

use mev_ace_core::certificate::{
    verify_commit_certificate, verify_open_certificate, CertificateError, CertifiedCommitment,
    CertifiedOpening,
};
use mev_ace_core::messages::{CommitReceipt, Opening, OpenReceipt};
use mev_ace_core::state::{
    verify_execution, ExecutionEntry, ExecutionError, FrozenMember, FrozenSet, SlotState,
    StateError,
};
use mev_ace_core::traits::{DelayFunction, Hasher, ValidatorSet};
use mev_ace_core::types::{
    commit_signing_input, open_signing_input, Hash32, Signature, Slot,
};

use crate::identity::MemIdentityStore;
use crate::user::UserWallet;
use crate::validator_set::{MemValidatorSet, ValidatorKeyring};

/// One validator node in the simulator.
pub struct Node {
    /// This node's index in the validator set.
    pub index: u32,
    /// Slot state machine.
    pub state: SlotState,
}

/// Scenario configuration for a single batch.
pub struct Scenario<'a> {
    /// Chain identifier bound into commit signatures.
    pub chain_id: u64,
    /// Batch being simulated (its freeze height).
    pub slot: Slot,
    /// Per-identity quota (`ℓ`).
    pub quota: usize,
    /// Global admissible-set cap (SPEC §13 `max_admissible_set_size`).
    pub max_admissible_set_size: usize,
    /// Hash of the closing block `F_b − 1`, fed into the VDF input.
    pub closing_block_hash: Hash32,
    /// Validator signing keys.
    pub keyring: &'a ValidatorKeyring,
    /// Validator set (derived from the keyring).
    pub validators: &'a MemValidatorSet,
    /// Identity store.
    pub identities: &'a MemIdentityStore,
    /// User wallets participating in this slot.
    pub users: &'a [UserWallet],
    /// Host-chain payloads, one per user, sharing order with `users`.
    pub payloads: &'a [Vec<u8>],
    /// Hasher.
    pub hasher: &'a dyn Hasher,
    /// VDF.
    pub vdf: &'a dyn DelayFunction,
}

/// Outcome of running a [`Scenario`].
pub struct SimulatorReport {
    /// Commit certificates submitted on chain.
    pub commit_certificates: Vec<CertifiedCommitment>,
    /// The batch's frozen set, built from the commit certificates.
    pub frozen: FrozenSet,
    /// Open certificates submitted on chain.
    pub open_certificates: Vec<CertifiedOpening>,
    /// The leader's execution entry.
    pub execution: ExecutionEntry,
    /// Number of commitments admitted to every node.
    pub commitments_admitted: usize,
    /// Number of openings admitted to every node.
    pub openings_admitted: usize,
}

/// Errors returned by the simulator when it hits an unexpected state.
#[derive(Debug, thiserror::Error)]
pub enum SimulatorError {
    /// A node rejected a phase transition.
    #[error("phase transition failed: {0}")]
    State(StateError),
    /// A certificate failed verification.
    #[error("certificate failed verification: {0}")]
    Certificate(CertificateError),
    /// The leader's execution entry did not verify on a follower.
    #[error("execution failed verification: {0}")]
    Execution(ExecutionError),
    /// The scenario was misconfigured.
    #[error("{0}")]
    Config(String),
}

impl From<StateError> for SimulatorError {
    fn from(e: StateError) -> Self {
        SimulatorError::State(e)
    }
}

impl From<CertificateError> for SimulatorError {
    fn from(e: CertificateError) -> Self {
        SimulatorError::Certificate(e)
    }
}

impl From<ExecutionError> for SimulatorError {
    fn from(e: ExecutionError) -> Self {
        SimulatorError::Execution(e)
    }
}

impl<'a> Scenario<'a> {
    /// Create `n` nodes and run the batch to completion. Returns the
    /// certificates, the frozen set and the execution entry together with
    /// a small summary.
    pub fn run(&self) -> Result<SimulatorReport, SimulatorError> {
        if self.users.len() != self.payloads.len() {
            return Err(SimulatorError::Config(
                "users and payloads length mismatch".into(),
            ));
        }

        // Spin up nodes.
        let n = self.validators.len();
        let mut nodes: Vec<Node> = (0..n)
            .map(|i| Node {
                index: i as u32,
                state: SlotState::with_max_admissible_set_size(
                    self.chain_id,
                    self.slot,
                    self.quota,
                    self.max_admissible_set_size,
                ),
            })
            .collect();

        use mev_ace_crypto::Ed25519Scheme;
        let sig = Ed25519Scheme;

        // === Commit phase ===
        let mut prepared: Vec<(mev_ace_core::messages::Commitment, Opening)> =
            Vec::with_capacity(self.users.len());
        for (i, user) in self.users.iter().enumerate() {
            let r = deterministic_nonce(i);
            let (cmt, opening) = user.prepare(
                self.payloads[i].clone(),
                r,
                self.slot,
                self.chain_id,
                0,
                self.hasher,
            );
            prepared.push((cmt, opening));
        }

        let mut commitments_admitted = 0usize;
        for (cmt, _) in &prepared {
            for node in nodes.iter_mut() {
                let outcome = node.state.handle_commitment(
                    cmt.clone(),
                    self.identities,
                    &sig,
                )?;
                if matches!(
                    outcome,
                    mev_ace_core::pool::CommitInsertOutcome::Admitted
                ) {
                    commitments_admitted += 1;
                }
            }

            // Receipt fan-out: each node signs a commit receipt and every
            // node attaches that receipt.
            let msg = commit_signing_input(self.chain_id, &cmt.idcom, &cmt.c, self.slot, cmt.max_fee);
            let receipts: Vec<CommitReceipt> = (0..n as u32)
                .map(|idx| CommitReceipt {
                    validator_idx: idx,
                    sig_val: Signature(
                        self.keyring
                            .sign(idx, &msg)
                            .0,
                    ),
                })
                .collect();
            for rec in receipts {
                for node in nodes.iter_mut() {
                    let _ = node.state.handle_commit_receipt(
                        &cmt.idcom,
                        &cmt.c,
                        rec.clone(),
                        self.validators,
                        &sig,
                    )?;
                }
            }
        }

        // === Freeze (commit certificates on chain) ===
        let leader_index = self.validators.leader_for(self.slot) as usize;
        let commit_certificates = nodes[leader_index].state.commit_certificates(self.validators);
        let mut members: Vec<FrozenMember> = Vec::with_capacity(commit_certificates.len());
        for cert in &commit_certificates {
            members.push(
                verify_commit_certificate(cert, self.chain_id, self.identities, self.validators, &sig)?.member(),
            );
        }
        let frozen = FrozenSet::new(self.slot, members, None, self.hasher);
        for node in nodes.iter_mut() {
            node.state.freeze(&frozen, &self.closing_block_hash, self.hasher)?;
        }

        // === Open phase ===

        let mut openings_admitted = 0usize;
        for (cmt, opening) in &prepared {
            for node in nodes.iter_mut() {
                let outcome = node.state.handle_opening(opening.clone(), self.hasher)?;
                if matches!(
                    outcome,
                    mev_ace_core::pool::OpenInsertOutcome::Admitted
                ) {
                    openings_admitted += 1;
                }
            }
            let msg = open_signing_input(&cmt.idcom, &cmt.c, self.slot);
            let receipts: Vec<OpenReceipt> = (0..n as u32)
                .map(|idx| OpenReceipt {
                    validator_idx: idx,
                    sig_val: self.keyring.sign(idx, &msg),
                })
                .collect();
            for rec in receipts {
                for node in nodes.iter_mut() {
                    let _ = node.state.handle_open_receipt(
                        &cmt.idcom,
                        &cmt.c,
                        rec.clone(),
                        self.validators,
                        &sig,
                    )?;
                }
            }
        }

        // === Reveal deadline, VDF, open certificates, execute ===
        for node in nodes.iter_mut() {
            node.state.close_openings()?;
            node.state.compute_order(self.vdf)?;
        }

        let open_certificates = nodes[leader_index].state.open_certificates(self.validators);
        for cert in &open_certificates {
            verify_open_certificate(cert, self.validators, &sig, self.hasher)?;
        }
        let execution = nodes[leader_index].state.execution_entry()?;

        // Every other node verifies.
        for (i, node) in nodes.iter().enumerate() {
            if i == leader_index {
                continue;
            }
            verify_execution(
                &execution,
                &frozen,
                &self.closing_block_hash,
                &open_certificates,
                self.hasher,
                self.vdf,
            )?;
            // Silences unused-node warnings.
            let _ = node.index;
        }

        Ok(SimulatorReport {
            commit_certificates,
            frozen,
            open_certificates,
            execution,
            commitments_admitted,
            openings_admitted,
        })
    }
}

fn deterministic_nonce(i: usize) -> mev_ace_core::types::Nonce {
    let mut bytes = [0u8; 32];
    bytes[0..8].copy_from_slice(&(i as u64).to_be_bytes());
    mev_ace_core::types::Nonce(bytes)
}

// Keep a tiny sanity test here; the real integration tests live in
// `tests/` once the crate is depended on.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::UserKey;
    use mev_ace_crypto::Sha256Hasher;

    use crate::vdf::HashTwiceVdf;

    #[test]
    fn four_node_happy_path() {
        let hasher = Sha256Hasher;
        let vdf = HashTwiceVdf;
        let keyring = ValidatorKeyring::deterministic(4);
        let validators = MemValidatorSet::from_keyring(&keyring, 0);

        let mut ids = MemIdentityStore::new();
        let users: Vec<UserWallet> = (1..=3u8)
            .map(|seed| {
                let key = UserKey::from_seed(seed, &hasher);
                ids.register(&key, 10, Slot(0));
                UserWallet::new(key)
            })
            .collect();

        let payloads: Vec<Vec<u8>> = (1..=3u8)
            .map(|i| format!("payload {}", i).into_bytes())
            .collect();

        let scenario = Scenario {
            chain_id: 122_756,
            slot: Slot(42),
            quota: 4,
            max_admissible_set_size: mev_ace_core::state::DEFAULT_MAX_ADMISSIBLE_SET_SIZE,
            closing_block_hash: Hash32([0xAA; 32]),
            keyring: &keyring,
            validators: &validators,
            identities: &ids,
            users: &users,
            payloads: &payloads,
            hasher: &hasher,
            vdf: &vdf,
        };

        let report = scenario.run().expect("scenario runs cleanly");
        assert_eq!(report.frozen.members().len(), 3);
        assert_eq!(report.open_certificates.len(), 3);
        assert_eq!(report.execution.batch, Slot(42));
    }
}
