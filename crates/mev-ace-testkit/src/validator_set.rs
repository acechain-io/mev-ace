//! In-memory [`ValidatorSet`] fake.

use ed25519_dalek::{Signer, SigningKey};
use mev_ace_core::traits::ValidatorSet;
use mev_ace_core::types::{AuthAlg, Signature, Slot, VerificationKey};

/// A deterministic keyring of Ed25519 validator keys. Each validator is
/// indexed from `0..n` and has its signing key derived from `[seed; 32]`
/// with `seed = start + i` to keep tests reproducible.
#[derive(Clone, Debug)]
pub struct ValidatorKeyring {
    signing_keys: Vec<SigningKey>,
}

impl ValidatorKeyring {
    /// Build a keyring of `n` validators using seed bytes `1, 2, …, n`.
    pub fn deterministic(n: usize) -> Self {
        let signing_keys = (0..n)
            .map(|i| SigningKey::from_bytes(&[(i as u8).wrapping_add(1); 32]))
            .collect();
        Self { signing_keys }
    }

    /// Number of validators.
    pub fn len(&self) -> usize {
        self.signing_keys.len()
    }

    /// Whether the keyring is empty.
    pub fn is_empty(&self) -> bool {
        self.signing_keys.is_empty()
    }

    /// Sign `msg` as validator `index`, returning the 64-byte signature
    /// wrapped in the protocol's [`Signature`] type.
    pub fn sign(&self, index: u32, msg: &[u8]) -> Signature {
        let sk = &self.signing_keys[index as usize];
        let sig = sk.sign(msg);
        Signature(sig.to_bytes().to_vec())
    }

    /// Return the 32-byte Ed25519 verification key of validator `index`.
    pub fn verification_key(&self, index: u32) -> VerificationKey {
        VerificationKey(
            self.signing_keys[index as usize]
                .verifying_key()
                .to_bytes()
                .to_vec(),
        )
    }
}

/// A minimal in-memory [`ValidatorSet`] implementation backed by a
/// [`ValidatorKeyring`]. Every validator has weight 1, so a receipt quorum
/// is more than two thirds of the validators.
#[derive(Clone, Debug)]
pub struct MemValidatorSet {
    keys: Vec<VerificationKey>,
    leader_index: u32,
}

impl MemValidatorSet {
    /// Build an equal-weight validator set from `keyring`.
    pub fn from_keyring(keyring: &ValidatorKeyring, leader_index: u32) -> Self {
        let keys: Vec<VerificationKey> = (0..keyring.len() as u32)
            .map(|i| keyring.verification_key(i))
            .collect();
        assert!((leader_index as usize) < keys.len(), "leader out of range");
        Self { keys, leader_index }
    }
}

impl ValidatorSet for MemValidatorSet {
    fn len(&self) -> usize {
        self.keys.len()
    }
    fn validator_weight(&self, index: u32) -> Option<u64> {
        self.keys.get(index as usize).map(|_| 1)
    }
    fn total_weight(&self) -> u64 {
        self.keys.len() as u64
    }
    fn receipt_algorithm(&self) -> AuthAlg {
        AuthAlg::Ed25519
    }
    fn validator_key(&self, index: u32) -> Option<&VerificationKey> {
        self.keys.get(index as usize)
    }
    fn leader_for(&self, _slot: Slot) -> u32 {
        self.leader_index
    }
}
