//! # mev-ace-proto
//!
//! Protobuf wire schemas for the MEV-ACE fair-ordering protocol. The schemas
//! are defined in `proto/mev_ace.proto` and compiled at build time by
//! `build.rs` using a vendored `protoc`.
//!
//! The Rust types live under [`v1`] and mirror the message names declared in
//! the `.proto` file one-to-one. They intentionally do **not** enforce the
//! semantic invariants from `docs/SPEC.md`; verifiers MUST run the SPEC rules
//! in addition to wire-format validation.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Wire types for MEV-ACE protocol package `v1` (`WIRE_VERSION` 2).
pub mod v1 {
    #![allow(missing_docs)]
    include!(concat!(env!("OUT_DIR"), "/mev_ace.v1.rs"));
}

#[cfg(feature = "convert")]
#[cfg_attr(docsrs, doc(cfg(feature = "convert")))]
pub mod convert;

/// Current wire-format version. See `proto/mev_ace.proto` and SPEC §16.
///
/// Every top-level message carries a `version` field at tag 1 and every
/// decoder MUST reject messages whose `version` does not equal this constant.
/// Version `0` is reserved for "unspecified / invalid".
pub const WIRE_VERSION: u32 = 2;

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    // Tag 1, wire-type 0 (varint) = (1 << 3) | 0 = 0x08.
    const VERSION_TAG_VARINT_0: u8 = 0x08;

    #[test]
    fn wire_version_is_two() {
        assert_eq!(WIRE_VERSION, 2);
    }

    /// Every top-level message places the `version` field at tag 1 so that
    /// proto3 canonical encoding emits it first. A conforming producer that
    /// sets `version = WIRE_VERSION` on a freshly-constructed message MUST
    /// therefore begin its serialisation with the bytes `0x08 0x01`.
    #[test]
    fn top_level_messages_encode_version_first() {
        fn assert_version_first<M: Message>(m: &M, name: &str) {
            let mut buf = Vec::new();
            m.encode(&mut buf).expect("encode");
            assert!(
                buf.len() >= 2,
                "{name}: encoded form too short: {buf:?}"
            );
            assert_eq!(
                buf[0], VERSION_TAG_VARINT_0,
                "{name}: first byte is not the version tag; got {:#04x}",
                buf[0]
            );
            assert_eq!(
                buf[1], WIRE_VERSION as u8,
                "{name}: version value byte mismatch; got {:#04x}",
                buf[1]
            );
        }

        assert_version_first(
            &v1::RegisteredIdentity {
                version: WIRE_VERSION,
                ..Default::default()
            },
            "RegisteredIdentity",
        );
        assert_version_first(
            &v1::Commitment {
                version: WIRE_VERSION,
                ..Default::default()
            },
            "Commitment",
        );
        assert_version_first(
            &v1::CommitReceipt {
                version: WIRE_VERSION,
                ..Default::default()
            },
            "CommitReceipt",
        );
        assert_version_first(
            &v1::Opening {
                version: WIRE_VERSION,
                ..Default::default()
            },
            "Opening",
        );
        assert_version_first(
            &v1::OpenReceipt {
                version: WIRE_VERSION,
                ..Default::default()
            },
            "OpenReceipt",
        );
        assert_version_first(
            &v1::CommitCertificate {
                version: WIRE_VERSION,
                ..Default::default()
            },
            "CommitCertificate",
        );
        assert_version_first(
            &v1::OpenCertificate {
                version: WIRE_VERSION,
                ..Default::default()
            },
            "OpenCertificate",
        );
        assert_version_first(
            &v1::ExecutionEntry {
                version: WIRE_VERSION,
                ..Default::default()
            },
            "ExecutionEntry",
        );
        assert_version_first(
            &v1::OmissionProof {
                version: WIRE_VERSION,
                ..Default::default()
            },
            "OmissionProof",
        );
    }

    /// Sanity check: version `0` MUST round-trip as "unspecified / invalid",
    /// meaning an all-default encoding is empty (prost omits default scalars)
    /// and therefore lacks the mandatory version tag. A decoder that requires
    /// `version == WIRE_VERSION` will correctly reject it.
    #[test]
    fn default_version_is_omitted_from_encoding() {
        let m = v1::Commitment::default();
        let mut buf = Vec::new();
        m.encode(&mut buf).unwrap();
        assert!(
            buf.is_empty(),
            "default Commitment must encode to empty bytes, got {buf:?}"
        );
    }
}
