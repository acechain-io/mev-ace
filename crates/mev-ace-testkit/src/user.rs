//! User-side helpers that build commitments and openings from raw
//! payload bytes.

use ed25519_dalek::Signer;
use mev_ace_core::messages::{Commitment, Opening};
use mev_ace_core::traits::Hasher;
use mev_ace_core::types::{
    commit_signing_input, payload_hash_input, Nonce, Signature, Slot,
};

use crate::identity::UserKey;

/// Convenience wallet around a [`UserKey`] that produces commitment and
/// opening pairs.
#[derive(Clone, Debug)]
pub struct UserWallet {
    /// The underlying key material and derived `idcom`.
    pub key: UserKey,
}

impl UserWallet {
    /// Wrap a [`UserKey`] in a wallet.
    pub fn new(key: UserKey) -> Self {
        Self { key }
    }

    /// Build a `(Commitment, Opening)` pair for `tx` in batch `slot` of
    /// chain `chain_id`, with the user-signed fee ceiling `max_fee`.
    ///
    /// The nonce `r` is supplied by the caller so tests stay deterministic;
    /// production wallets would sample freshly.
    pub fn prepare(
        &self,
        tx: Vec<u8>,
        r: Nonce,
        slot: Slot,
        chain_id: u64,
        max_fee: u128,
        hasher: &dyn Hasher,
    ) -> (Commitment, Opening) {
        let payload = payload_hash_input(&tx, &r, &self.key.idcom, slot);
        let c = hasher.hash(&payload);

        let msg = commit_signing_input(chain_id, &self.key.idcom, &c, slot, max_fee);
        let sig = self.key.signing_key.sign(&msg);
        let sig_user = Signature(sig.to_bytes().to_vec());

        let commitment = Commitment {
            idcom: self.key.idcom,
            c,
            slot,
            max_fee,
            sig_user,
        };
        let opening = Opening {
            idcom: self.key.idcom,
            c,
            slot,
            tx,
            r,
        };
        (commitment, opening)
    }
}
