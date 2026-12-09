//! In-memory [`BondedIdentityStore`] fake and user-wallet key helper.

use std::collections::HashMap;

use ed25519_dalek::SigningKey;
use mev_ace_core::traits::{BondedIdentityStore, Hasher, IdentityRecord};
use mev_ace_core::types::{
    idcom_hash_input, AuthAlg, Idcom, Slot, VerificationKey,
};

/// An ed25519-backed user key with its derived `idcom`.
#[derive(Clone, Debug)]
pub struct UserKey {
    /// Ed25519 signing key.
    pub signing_key: SigningKey,
    /// Raw 32-byte verification key.
    pub vk_bytes: [u8; 32],
    /// `idcom = H("mev-ace/idcom" || alg || vk_auth)`.
    pub idcom: Idcom,
}

impl UserKey {
    /// Derive a user key from a deterministic seed byte and a hasher.
    pub fn from_seed(seed: u8, hasher: &dyn Hasher) -> Self {
        let signing_key = SigningKey::from_bytes(&[seed; 32]);
        let vk_bytes = signing_key.verifying_key().to_bytes();
        let input = idcom_hash_input(
            AuthAlg::Ed25519,
            &VerificationKey(vk_bytes.to_vec()),
        );
        let idcom = Idcom(hasher.hash(&input).0);
        Self {
            signing_key,
            vk_bytes,
            idcom,
        }
    }

    /// Return the protocol-wrapped verification key.
    pub fn verification_key(&self) -> VerificationKey {
        VerificationKey(self.vk_bytes.to_vec())
    }
}

/// In-memory [`BondedIdentityStore`].
#[derive(Clone, Debug, Default)]
pub struct MemIdentityStore {
    records: HashMap<Idcom, IdentityRecord>,
}

impl MemIdentityStore {
    /// Create an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a user, activated at `activated_at`.
    pub fn register(&mut self, user: &UserKey, bond: u128, activated_at: Slot) {
        self.records.insert(
            user.idcom,
            IdentityRecord {
                idcom: user.idcom,
                vk_auth: user.verification_key(),
                alg: AuthAlg::Ed25519,
                bond,
                activated_at,
                revoked_at: None,
            },
        );
    }

    /// Revoke an identity at `slot`.
    pub fn revoke(&mut self, idcom: &Idcom, slot: Slot) {
        if let Some(r) = self.records.get_mut(idcom) {
            r.revoked_at = Some(slot);
        }
    }

    /// Number of registered identities.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether the store is empty.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

impl BondedIdentityStore for MemIdentityStore {
    fn get(&self, idcom: &Idcom) -> Option<IdentityRecord> {
        self.records.get(idcom).cloned()
    }
}
