//! In-memory [`MevNetwork`] fake.
//!
//! All broadcasts are logged to an append-only vector. The testkit
//! simulator does not use the network layer for transport — nodes are
//! driven by direct `handle_*` calls — but several integration tests need
//! to assert that the producer *attempted* to broadcast the expected
//! envelope, so this fake records the raw bytes per category.

use std::sync::Mutex;

use mev_ace_core::traits::{MevNetwork, NetworkError};

/// Category tag for [`MemNetwork`] log entries.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum MsgKind {
    /// A commitment was broadcast.
    Commitment,
    /// A commit receipt was broadcast.
    CommitReceipt,
    /// An opening was broadcast.
    Opening,
    /// An open receipt was broadcast.
    OpenReceipt,
    /// An omission proof was broadcast.
    OmissionProof,
}

/// An in-memory network that records broadcast bytes.
#[derive(Debug, Default)]
pub struct MemNetwork {
    log: Mutex<Vec<(MsgKind, Vec<u8>)>>,
}

impl MemNetwork {
    /// Create an empty network.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return a copy of the log.
    pub fn log(&self) -> Vec<(MsgKind, Vec<u8>)> {
        self.log.lock().expect("network mutex poisoned").clone()
    }

    /// Count messages of `kind`.
    pub fn count(&self, kind: MsgKind) -> usize {
        self.log
            .lock()
            .expect("network mutex poisoned")
            .iter()
            .filter(|(k, _)| *k == kind)
            .count()
    }
}

impl MevNetwork for MemNetwork {
    fn broadcast_commitment(&self, bytes: &[u8]) -> Result<(), NetworkError> {
        self.log
            .lock()
            .expect("network mutex poisoned")
            .push((MsgKind::Commitment, bytes.to_vec()));
        Ok(())
    }
    fn broadcast_commit_receipt(&self, bytes: &[u8]) -> Result<(), NetworkError> {
        self.log
            .lock()
            .expect("network mutex poisoned")
            .push((MsgKind::CommitReceipt, bytes.to_vec()));
        Ok(())
    }
    fn broadcast_opening(&self, bytes: &[u8]) -> Result<(), NetworkError> {
        self.log
            .lock()
            .expect("network mutex poisoned")
            .push((MsgKind::Opening, bytes.to_vec()));
        Ok(())
    }
    fn broadcast_open_receipt(&self, bytes: &[u8]) -> Result<(), NetworkError> {
        self.log
            .lock()
            .expect("network mutex poisoned")
            .push((MsgKind::OpenReceipt, bytes.to_vec()));
        Ok(())
    }
    fn broadcast_omission_proof(&self, bytes: &[u8]) -> Result<(), NetworkError> {
        self.log
            .lock()
            .expect("network mutex poisoned")
            .push((MsgKind::OmissionProof, bytes.to_vec()));
        Ok(())
    }
}
