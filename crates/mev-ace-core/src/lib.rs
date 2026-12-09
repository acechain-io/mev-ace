//! # mev-ace-core
//!
//! Chain-agnostic core for the MEV-ACE fair-ordering protocol.
//!
//! This crate defines the protocol's data types, traits, and state machine
//! without committing to any particular chain, signature scheme, hash function,
//! storage backend, network layer, or verifiable delay function. Concrete
//! implementations of those abstractions are provided by sibling crates and
//! by chain integrators.
//!
//! See `docs/SPEC.md` in the workspace root for the protocol specification.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod canonical;
pub mod certificate;
pub mod messages;
pub mod omission;
pub mod pool;
pub mod shuffle;
pub mod slashing;
pub mod state;
pub mod timing;
pub mod traits;
pub mod types;
