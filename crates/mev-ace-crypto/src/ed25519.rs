//! Ed25519 [`SignatureScheme`](mev_ace_core::traits::SignatureScheme) backend.
//!
//! Used by MEV-ACE integration tests, the testkit simulator, and any
//! chain deployment that is willing to accept a pre-quantum scheme.

use ed25519_dalek::{
    Signature as DalekSignature, Signer, SigningKey, Verifier, VerifyingKey,
};
use mev_ace_core::traits::SignatureScheme;
use mev_ace_core::types::{AuthAlg, Signature, VerificationKey};

/// Ed25519 signature scheme backend.
#[derive(Copy, Clone, Debug, Default)]
pub struct Ed25519Scheme;

impl Ed25519Scheme {
    /// Deterministically derive an Ed25519 keypair from a 32-byte seed.
    /// Returns the verification key and the 32-byte secret seed (which is
    /// the dalek signing key).
    pub fn keypair_from_seed(seed: &[u8; 32]) -> (VerificationKey, [u8; 32]) {
        let sk = SigningKey::from_bytes(seed);
        (VerificationKey(sk.verifying_key().to_bytes().to_vec()), *seed)
    }

    /// Sign `msg` with a 32-byte Ed25519 secret seed.
    pub fn sign(sk_seed: &[u8; 32], msg: &[u8]) -> Signature {
        let sk = SigningKey::from_bytes(sk_seed);
        Signature(sk.sign(msg).to_bytes().to_vec())
    }
}

impl SignatureScheme for Ed25519Scheme {
    fn algorithm(&self) -> AuthAlg {
        AuthAlg::Ed25519
    }

    fn verification_key_len(&self) -> Option<usize> {
        Some(32)
    }

    fn verify(&self, vk: &VerificationKey, msg: &[u8], sig: &Signature) -> bool {
        if vk.0.len() != 32 || sig.0.len() != 64 {
            return false;
        }
        let mut vk_bytes = [0u8; 32];
        vk_bytes.copy_from_slice(&vk.0);
        let vk = match VerifyingKey::from_bytes(&vk_bytes) {
            Ok(v) => v,
            Err(_) => return false,
        };
        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&sig.0);
        let sig = DalekSignature::from_bytes(&sig_bytes);
        vk.verify(msg, &sig).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn signing_key_from_seed(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn verify_accepts_valid_signature() {
        let sk = signing_key_from_seed(7);
        let vk = VerificationKey(sk.verifying_key().to_bytes().to_vec());
        let msg = b"hello, ace";
        let sig_bytes = sk.sign(msg).to_bytes();
        let sig = Signature(sig_bytes.to_vec());
        let scheme = Ed25519Scheme;
        assert!(scheme.verify(&vk, msg, &sig));
    }

    #[test]
    fn verify_rejects_tampered_signature() {
        let sk = signing_key_from_seed(7);
        let vk = VerificationKey(sk.verifying_key().to_bytes().to_vec());
        let msg = b"hello, ace";
        let mut sig_bytes = sk.sign(msg).to_bytes();
        sig_bytes[0] ^= 0x01;
        let sig = Signature(sig_bytes.to_vec());
        let scheme = Ed25519Scheme;
        assert!(!scheme.verify(&vk, msg, &sig));
    }

    #[test]
    fn verify_rejects_wrong_message() {
        let sk = signing_key_from_seed(7);
        let vk = VerificationKey(sk.verifying_key().to_bytes().to_vec());
        let sig_bytes = sk.sign(b"alpha").to_bytes();
        let sig = Signature(sig_bytes.to_vec());
        let scheme = Ed25519Scheme;
        assert!(!scheme.verify(&vk, b"beta", &sig));
    }

    #[test]
    fn verify_rejects_wrong_length() {
        let scheme = Ed25519Scheme;
        let vk = VerificationKey(vec![0u8; 31]);
        let sig = Signature(vec![0u8; 64]);
        assert!(!scheme.verify(&vk, b"x", &sig));
        let vk = VerificationKey(vec![0u8; 32]);
        let sig = Signature(vec![0u8; 63]);
        assert!(!scheme.verify(&vk, b"x", &sig));
    }
}
