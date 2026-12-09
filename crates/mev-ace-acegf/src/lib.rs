//! ACE-GF wallet binding for MEV-ACE authentication keys (SPEC §5.1–5.2).
//!
//! This crate is a thin adapter: it passes the MEV-specific vault context to
//! an open ACE-GF [`Session`] and maps the public outputs onto MEV-ACE protocol
//! types. The identity material and the ML-DSA secret key never leave the
//! ACE-GF crate.
//!
//! ```text
//! vk_auth = session.ml_dsa_44_public_key_with_context(MEV_AUTH_CONTEXT)
//! idcom   = H("mev-ace/idcom" || alg || vk_auth)
//! sig     = session.ml_dsa_44_sign_with_context(MEV_AUTH_CONTEXT, msg)
//! ```

#![forbid(unsafe_code)]

use acegf::session::Session;

use mev_ace_core::traits::Hasher;
use mev_ace_core::types::{idcom_hash_input, AuthAlg, Idcom, Signature, VerificationKey};
use mev_ace_crypto::Sha256Hasher;

/// ACE-GF derivation context for MEV-ACE authentication keys (SPEC §5.1).
pub const MEV_AUTH_CONTEXT: &[u8] = b"mev-ace/auth";

/// Derive the MEV authentication verification key of an open wallet session.
pub fn mev_auth_pubkey(session: &Session) -> Result<VerificationKey, String> {
    let pk = session
        .ml_dsa_44_public_key_with_context(MEV_AUTH_CONTEXT)
        .map_err(|e| format!("ACE-GF MEV auth pubkey derivation failed: {e}"))?;
    Ok(VerificationKey(pk.to_vec()))
}

/// Sign a MEV-ACE message (e.g. from `commit_signing_input`) under the wallet's
/// context-isolated MEV authentication key.
pub fn mev_auth_sign(session: &Session, msg: &[u8]) -> Result<Signature, String> {
    let sig = session
        .ml_dsa_44_sign_with_context(MEV_AUTH_CONTEXT, msg)
        .map_err(|e| format!("ACE-GF MEV auth signing failed: {e}"))?;
    Ok(Signature(sig.to_vec()))
}

/// Compute `idcom` from a verification key using SPEC §5.2 domain separation.
pub fn idcom_from_vk(vk: &VerificationKey) -> Idcom {
    Idcom(
        Sha256Hasher
            .hash(&idcom_hash_input(AuthAlg::MlDsa44, vk))
            .0,
    )
}

/// Derive `(vk_auth, idcom)` for a wallet without exposing secret key material.
pub fn mev_auth_identity(session: &Session) -> Result<(VerificationKey, Idcom), String> {
    let vk = mev_auth_pubkey(session)?;
    let idcom = idcom_from_vk(&vk);
    Ok((vk, idcom))
}

#[cfg(test)]
mod tests {
    use super::*;
    use acegf::acegf_core::ACEGFCore;
    use mev_ace_core::traits::SignatureScheme;
    use mev_ace_crypto::MlDsa44Scheme;
    use mev_ace_core::types::{commit_signing_input, Hash32, Slot};

    const TEST_PASSPHRASE: &str = "mev-ace-test-pass";

    /// ACE-GF's canonical test wallet. It is sealed under the `kdf-dev` Argon2
    /// profile, which the dev-dependency enables. It has never held funds.
    const CANONICAL_MNEMONIC: &str = "express number monitor cigar clown fat ethics emotion claw busy alien begin hotel scare avocado action alley lucky tunnel grape token aim usual increase";
    const CANONICAL_PASSPHRASE: &str = "1qazxsw2";

    /// Golden outputs for the canonical wallet under [`MEV_AUTH_CONTEXT`].
    const CANONICAL_MEV_AUTH_VK_HEX: &str = "483aa96dec35e72b6507d2f09a1e9c0cdd23824719e54dbd34367499076331b26a3cb0d0fc0cc3b32c6206b391d6cd1bf79dc5c3c5b768ddd713e434952402c3d4dd7b672b5aae7a3a4ea3012f299713fcc005c47da2e77556543b0ae64988dcc76ff5c951fd277d30f1175771232c7d8d62745137d36d4d57f80f9ec94f40ce7b4f3314b74752d401f588f01938858281671e3a4ca0188ef71d8d2c35637521d79b0d9e97bf70dffa8db78439d77859f31f0e47350f09d59a8dbde9c1eb4ab924f2718ab8825190ecca9e4e863bee2f517723944199fd88396888b29372b2f76cd56d622f5eafe1fa256f55f24927dd545a4e334a7bcba0a6a79c368307883060668f838bd6698a58d05f2f581573d6867b21c47c515448a5d9f82688f39f8bb30f4687104f685cf7a67447e40409a4260436921dace2888e4f55dfa1cf58387b816b176690efd5f13c62df92a63022fa22075ee11d4a448e636816795e97f5aff7abca4d7c077ec7fe5e53c89feab9ea4c60f523f458442e50b1cc2a8b43213bf9290794471ea312604426a11a538029bb90b57f8f7554b51a2c7432fcc4d96775ac8c01cc581cc0f8700e9529241d3fb5730fef7846bcc728076475b9abc330b0d49efab8229d3b0fc313fa0073ff9d1d0bf5dbf1516721948bbaff526ab46b8405b3c55efc1d1c6f8d0ddab8027f490e79d0294b69f509c62436ac8316fab37ddc198e2dc3635944bd18b7899624b5279f8583945210b0cb42ddca027a9fdb56ccc1bc6a2ed11374b24aaaf7c2bec74870e04da2f212b3c03a6e5359a00a9ca7deaa74f13d0643be2f7f45159cea73f21556bb7c4adb88e8145c924729529ede96cb497e8f780e5b2ad2bf9d63001410b9c9f2ebaa8f542736fb930655818a976f9e2a5e3398cea0156ec35f2b6ca6bfca84b7ea833f83b09bc9eba54187621c23d8bde22fe81185ada40ebac90d918f8230a031145ca6cfbc6244476c45abb57f8e17fd8e6b0f08f00678e8c3a9a52e04e4c668f7e46849fde3d6df4c508e42f5db4dd851e5756de0fe5a3cc92edefe0252ae4047d169ef410c5f6a856d74201f87fe932c0694474e45f6d151966acff8de2061de76936847e56d0c0d53b960e74eb571cdc8e394d7fab16d853c1f24aeb338958ea12f25905006dfd26e23e4d4bfaa2b1d353badc03e3855bc00bc1ebfa6fe6e736beb78e3624f3dde8ca9fbda247213f41491816514719465e0283511ab9e48288677266076157f8940d342fbc14872af7d24e7cba8b6e465c78d6abc9e614cc41fe2f3b8f160c1ec3c18b84c1bf86a28c86d849f4d07e4ead72db099453c74514964239249aea41101fcec735f06c702702d792a7b83d06254fca3efd158f202c2fa3ad12a99a474f5fc0eadf35a2cf9afa85c5a068ed86af8ee5b40fe27d3ce861c46026c71f36d84dfee8aea6bba37b9c4c144b5493fb628954aa3f2b9d8b7a27ebfa7e73ad2f3a31b000fbd859f0e344581ee4a85c6faed1e735b3120c02c074d7e6b512998f25d8e051d63c33703ac8df0d378f70edfeddee716543002a8ecc0e78771c0cde1ecf174663c3254f53314bc4984b435c341e70fff531af80a0bd1a524d9a19aec83deed894a7996faa7d3eb36cfa123f0d9c68a50f434da1ac7b675a596e545baa470ef544e6dfb87cef2365f09893d3f42cae86b6fb7bf6615af4db1fdfd4f5392e46131de373845ecd58986b9f148c489bc8dafdc9aff3578b4370e70373f8de9d131c1943b7e38622bb617bc8463dd356c411b9a046dccfc8a07dc243a82729e3bc605a8ba14dbfaa5723dc5445621ceb3d435c28199351b3ed42c4e27613b39";
    const CANONICAL_MEV_AUTH_IDCOM_HEX: &str = "376a7f173bd9da3986ee67ee0fd1e391ccf683c0d59d57b74f525762d17e2b70";

    fn open(mnemonic: &str, passphrase: &str) -> Session {
        Session::open(mnemonic, passphrase, None).expect("session must open")
    }

    fn test_session() -> Session {
        let mnemonic = ACEGFCore::generate_ace_internal(TEST_PASSPHRASE, None)
            .expect("wallet generation must succeed")
            .mnemonic
            .to_string();
        open(&mnemonic, TEST_PASSPHRASE)
    }

    #[test]
    #[ignore = "manual: print MEV auth golden values"]
    fn print_mev_auth_golden() {
        let (vk, idcom) = mev_auth_identity(&open(CANONICAL_MNEMONIC, CANONICAL_PASSPHRASE)).unwrap();
        println!("MEV_AUTH_VK_HEX: {}", hex::encode(&vk.0));
        println!("MEV_AUTH_IDCOM_HEX: {}", hex::encode(idcom.0));
    }

    #[test]
    fn canonical_wallet_mev_auth_is_stable() {
        let (vk, idcom) = mev_auth_identity(&open(CANONICAL_MNEMONIC, CANONICAL_PASSPHRASE)).unwrap();
        assert_eq!(hex::encode(&vk.0), CANONICAL_MEV_AUTH_VK_HEX);
        assert_eq!(hex::encode(idcom.0), CANONICAL_MEV_AUTH_IDCOM_HEX);
    }

    #[test]
    fn pubkey_derivation_is_deterministic() {
        let session = test_session();
        assert_eq!(mev_auth_pubkey(&session).unwrap(), mev_auth_pubkey(&session).unwrap());
    }

    #[test]
    fn mev_key_is_bound_to_its_context() {
        let session = test_session();
        let vk = mev_auth_pubkey(&session).unwrap();
        assert_ne!(vk.0, session.ml_dsa_44_public_key_with_context(b"other").unwrap().to_vec());
    }

    #[test]
    fn distinct_wallets_yield_distinct_idcom() {
        let b_mnemonic = ACEGFCore::generate_ace_internal("other-pass", None)
            .unwrap()
            .mnemonic
            .to_string();
        let (_, idcom_a) = mev_auth_identity(&test_session()).unwrap();
        let (_, idcom_b) = mev_auth_identity(&open(&b_mnemonic, "other-pass")).unwrap();
        assert_ne!(idcom_a, idcom_b);
    }

    #[test]
    fn idcom_matches_spec_recomputation() {
        let (vk, idcom) = mev_auth_identity(&test_session()).unwrap();
        assert_eq!(idcom, idcom_from_vk(&vk));
    }

    #[test]
    fn wallet_signs_and_verifies_a_commit() {
        let session = test_session();
        let (vk, idcom) = mev_auth_identity(&session).unwrap();
        let c = Hash32([0xAB; 32]);
        let msg = commit_signing_input(1, &idcom, &c, Slot(42), 0);
        let sig = mev_auth_sign(&session, &msg).unwrap();
        assert!(MlDsa44Scheme.verify(&vk, &msg, &sig));
        let bad = commit_signing_input(1, &idcom, &Hash32([0xCD; 32]), Slot(42), 0);
        assert!(!MlDsa44Scheme.verify(&vk, &bad, &sig));
    }
}
