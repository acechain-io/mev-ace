//! # mev-ace-crypto
//!
//! Default cryptographic backends for `mev-ace-core` traits.
//!
//! Each backend is gated behind a Cargo feature so consumers only pull in
//! the algorithms they need:
//!
//! - `sha256` — SHA-256 [`Hasher`] implementation (default)
//! - `blake3` — BLAKE3 [`Hasher`] implementation
//! - `ed25519` — Ed25519 [`SignatureScheme`] implementation (default)
//! - `ml-dsa` — ML-DSA-44 (FIPS 204) [`SignatureScheme`] implementation
//!
//! ## ML-DSA-44 (FIPS 204)
//!
//! The canonical MEV-ACE signature scheme is ML-DSA-44 (SPEC §5.3). A
//! backend is available behind the non-default `ml-dsa` feature, backed
//! by the [`fips204`] crate. It is gated off by default because many
//! consumers of this crate only need hashing, and the post-quantum crate
//! is substantially larger than an Ed25519 dependency. Integrators who
//! ship validators and users with ML-DSA-44 should opt in explicitly:
//!
//! ```toml
//! mev-ace-crypto = { version = "0.1", features = ["ml-dsa"] }
//! ```
//!
//! Downstream projects with stricter auditing requirements are free to
//! implement [`SignatureScheme`] over another audited FIPS 204 library;
//! the core state machine is oblivious to the underlying scheme.
//!
//! [`Hasher`]: mev_ace_core::traits::Hasher
//! [`SignatureScheme`]: mev_ace_core::traits::SignatureScheme

#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "sha256")]
pub mod sha256;

#[cfg(feature = "blake3")]
pub mod blake3_hash;

#[cfg(feature = "ed25519")]
pub mod ed25519;

#[cfg(feature = "ml-dsa")]
pub mod mldsa44;

#[cfg(feature = "sha256")]
pub use sha256::Sha256Hasher;

#[cfg(feature = "blake3")]
pub use blake3_hash::Blake3Hasher;

#[cfg(feature = "ed25519")]
pub use ed25519::Ed25519Scheme;

#[cfg(feature = "ml-dsa")]
pub use mldsa44::MlDsa44Scheme;
