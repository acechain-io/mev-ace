//! ML-DSA-44 (FIPS 204) [`SignatureScheme`](mev_ace_core::traits::SignatureScheme) backend.
//!
//! This is the canonical authentication scheme specified in SPEC §5.3 and
//! the MEV-ACE paper §5. It is backed by the [`fips204`] crate, which
//! implements FIPS 204 directly in safe, `no_std` Rust.
//!
//! ## Context string
//!
//! FIPS 204 allows an optional `context` byte string to be mixed into
//! both signing and verification. MEV-ACE does not use the context field
//! — all domain separation happens inside the `msg` argument via
//! [`crate`'s signing-input helpers](mev_ace_core::types) — so we always
//! pass an empty context.
//!
//! ## Enabling
//!
//! This backend is gated behind the non-default `ml-dsa` feature:
//!
//! ```toml
//! mev-ace-crypto = { version = "0.1", features = ["ml-dsa"] }
//! ```
//!
//! It is deliberately not in the default feature set so that crates
//! depending on `mev-ace-crypto` purely for hashing do not have to pull in
//! a large post-quantum crate.

use fips204::ml_dsa_44;
use fips204::traits::{SerDes, Verifier};
use mev_ace_core::traits::SignatureScheme;
use mev_ace_core::types::{AuthAlg, Signature, VerificationKey};

/// Byte length of an ML-DSA-44 verification (public) key. FIPS 204 §4.
pub const PK_LEN: usize = ml_dsa_44::PK_LEN;
/// Byte length of an ML-DSA-44 signing (secret) key. FIPS 204 §4.
pub const SK_LEN: usize = ml_dsa_44::SK_LEN;
/// Byte length of an ML-DSA-44 signature. FIPS 204 §4.
pub const SIG_LEN: usize = ml_dsa_44::SIG_LEN;

/// ML-DSA-44 signature scheme backend.
#[derive(Copy, Clone, Debug, Default)]
pub struct MlDsa44Scheme;

impl MlDsa44Scheme {
    /// Deterministically derive an ML-DSA-44 keypair from a 32-byte seed
    /// (FIPS 204 `ML-DSA.KeyGen_internal` with `ξ = seed`). Returns the
    /// verification key and the serialised (expanded) secret key bytes.
    ///
    /// This is the producer/validator/user-side key-generation primitive:
    /// the protocol itself only ever verifies (see
    /// [`SignatureScheme::verify`]), but participants must be able to
    /// generate keys and sign their own commitments, openings, receipts,
    /// and proposals. ACE-GF wallets sign through `mev-ace-acegf` instead,
    /// which never exposes the seed.
    pub fn keypair_from_seed(seed: &[u8; 32]) -> (VerificationKey, Vec<u8>) {
        use fips204::ml_dsa_44::KG;
        use fips204::traits::{KeyGen, SerDes};
        let (pk, sk) = KG::keygen_from_seed(seed);
        (
            VerificationKey(pk.into_bytes().to_vec()),
            sk.into_bytes().to_vec(),
        )
    }

    /// Sign `msg` with serialised ML-DSA-44 secret-key bytes (empty FIPS
    /// 204 context — MEV-ACE carries domain separation inside `msg`).
    /// Returns `None` if `sk_bytes` is malformed or signing fails.
    pub fn sign(sk_bytes: &[u8], msg: &[u8]) -> Option<Signature> {
        use fips204::ml_dsa_44;
        use fips204::traits::{SerDes, Signer};
        if sk_bytes.len() != SK_LEN {
            return None;
        }
        let mut b = [0u8; SK_LEN];
        b.copy_from_slice(sk_bytes);
        let sk = ml_dsa_44::PrivateKey::try_from_bytes(b).ok()?;
        sk.try_sign(msg, &[]).ok().map(|s| Signature(s.to_vec()))
    }
}

impl SignatureScheme for MlDsa44Scheme {
    fn algorithm(&self) -> AuthAlg {
        AuthAlg::MlDsa44
    }

    fn verification_key_len(&self) -> Option<usize> {
        Some(PK_LEN)
    }

    fn verify(&self, vk: &VerificationKey, msg: &[u8], sig: &Signature) -> bool {
        if vk.0.len() != PK_LEN || sig.0.len() != SIG_LEN {
            return false;
        }
        let mut vk_bytes = [0u8; PK_LEN];
        vk_bytes.copy_from_slice(&vk.0);
        let pk = match ml_dsa_44::PublicKey::try_from_bytes(vk_bytes) {
            Ok(p) => p,
            Err(_) => return false,
        };
        let mut sig_bytes = [0u8; SIG_LEN];
        sig_bytes.copy_from_slice(&sig.0);
        // Empty context — MEV-ACE handles domain separation inside `msg`.
        pk.verify(msg, &sig_bytes, &[])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips204::traits::Signer;

    fn keypair() -> (ml_dsa_44::PublicKey, ml_dsa_44::PrivateKey) {
        ml_dsa_44::try_keygen().expect("ml-dsa-44 keygen")
    }

    #[test]
    fn verify_accepts_valid_signature() {
        let (pk, sk) = keypair();
        let msg = b"hello, ace";
        let sig_bytes = sk.try_sign(msg, &[]).expect("sign");
        let vk = VerificationKey(pk.into_bytes().to_vec());
        let sig = Signature(sig_bytes.to_vec());
        let scheme = MlDsa44Scheme;
        assert!(scheme.verify(&vk, msg, &sig));
    }

    #[test]
    fn verify_rejects_tampered_signature() {
        let (pk, sk) = keypair();
        let msg = b"hello, ace";
        let mut sig_bytes = sk.try_sign(msg, &[]).expect("sign");
        sig_bytes[0] ^= 0x01;
        let vk = VerificationKey(pk.into_bytes().to_vec());
        let sig = Signature(sig_bytes.to_vec());
        let scheme = MlDsa44Scheme;
        assert!(!scheme.verify(&vk, msg, &sig));
    }

    #[test]
    fn verify_rejects_wrong_message() {
        let (pk, sk) = keypair();
        let sig_bytes = sk.try_sign(b"alpha", &[]).expect("sign");
        let vk = VerificationKey(pk.into_bytes().to_vec());
        let sig = Signature(sig_bytes.to_vec());
        let scheme = MlDsa44Scheme;
        assert!(!scheme.verify(&vk, b"beta", &sig));
    }

    #[test]
    fn verify_rejects_wrong_length() {
        let scheme = MlDsa44Scheme;
        let vk = VerificationKey(vec![0u8; PK_LEN - 1]);
        let sig = Signature(vec![0u8; SIG_LEN]);
        assert!(!scheme.verify(&vk, b"x", &sig));
        let vk = VerificationKey(vec![0u8; PK_LEN]);
        let sig = Signature(vec![0u8; SIG_LEN - 1]);
        assert!(!scheme.verify(&vk, b"x", &sig));
    }

    #[test]
    fn keypair_from_seed_is_deterministic_and_signs() {
        let seed = [0x42u8; 32];
        let (vk, sk) = MlDsa44Scheme::keypair_from_seed(&seed);
        let (vk2, _) = MlDsa44Scheme::keypair_from_seed(&seed);
        assert_eq!(vk, vk2, "keygen from seed must be deterministic");
        assert_eq!(vk.0.len(), PK_LEN);
        assert_eq!(sk.len(), SK_LEN);

        let msg = b"mev-ace/commit payload";
        let sig = MlDsa44Scheme::sign(&sk, msg).expect("sign");
        let scheme = MlDsa44Scheme;
        assert!(scheme.verify(&vk, msg, &sig));
        assert!(!scheme.verify(&vk, b"other message", &sig));
    }

    #[test]
    fn sign_rejects_malformed_secret_key() {
        assert!(MlDsa44Scheme::sign(&[0u8; 10], b"x").is_none());
    }

    #[test]
    fn algorithm_identifier_is_mldsa44() {
        assert_eq!(MlDsa44Scheme.algorithm(), AuthAlg::MlDsa44);
        assert_eq!(MlDsa44Scheme.verification_key_len(), Some(PK_LEN));
    }
}
