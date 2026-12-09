//! # mev-ace-testkit
//!
//! Testing utilities for `mev-ace-core` integrators: in-memory fakes for
//! the [`ValidatorSet`](mev_ace_core::traits::ValidatorSet),
//! [`BondedIdentityStore`](mev_ace_core::traits::BondedIdentityStore),
//! [`SlotClock`](mev_ace_core::traits::SlotClock),
//! [`MevNetwork`](mev_ace_core::traits::MevNetwork), and
//! [`DelayFunction`](mev_ace_core::traits::DelayFunction) traits, plus a
//! multi-node simulator harness for end-to-end protocol scenarios.
//!
//! The fakes deliberately make poor production code — the VDF has no
//! delay guarantee, the network is synchronous, the clock is manual —
//! but together they let integration tests drive the full MEV-ACE state
//! machine across many nodes in a single process.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod identity;
pub mod network;
pub mod simulator;
pub mod user;
pub mod validator_set;
pub mod vdf;

pub use identity::{MemIdentityStore, UserKey};
pub use network::MemNetwork;
pub use simulator::{Node, Scenario, SimulatorError, SimulatorReport};
pub use user::UserWallet;
pub use validator_set::{MemValidatorSet, ValidatorKeyring};
pub use vdf::HashTwiceVdf;
