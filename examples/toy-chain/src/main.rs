//! Minimal demo chain that drives a four-validator MEV-ACE batch end-to-end
//! via `mev-ace-testkit`. Prints the canonical ordering artefacts so a
//! reader can see the protocol actually runs.

use mev_ace_core::state::verify_execution;
use mev_ace_core::types::{Hash32, Slot};
use mev_ace_crypto::Sha256Hasher;
use mev_ace_testkit::{
    HashTwiceVdf, MemIdentityStore, MemValidatorSet, Scenario, UserKey,
    UserWallet, ValidatorKeyring,
};

fn main() {
    let hasher = Sha256Hasher;
    let vdf = HashTwiceVdf;

    // 4 validators, f = 1, leader is validator 0.
    let keyring = ValidatorKeyring::deterministic(4);
    let validators = MemValidatorSet::from_keyring(&keyring, 0);

    // Register 5 bonded users activated from slot 0.
    let mut identities = MemIdentityStore::new();
    let users: Vec<UserWallet> = (1..=5u8)
        .map(|seed| {
            let key = UserKey::from_seed(seed, &hasher);
            identities.register(&key, 100, Slot(0));
            UserWallet::new(key)
        })
        .collect();

    let payloads: Vec<Vec<u8>> = (1..=5u8)
        .map(|i| format!("transfer {} units", i).into_bytes())
        .collect();

    let slot = Slot(1);
    let scenario = Scenario {
        chain_id: 122_756, // local devnet
        slot,
        quota: 4,
        max_admissible_set_size: mev_ace_core::state::DEFAULT_MAX_ADMISSIBLE_SET_SIZE,
        closing_block_hash: Hash32([0u8; 32]),
        keyring: &keyring,
        validators: &validators,
        identities: &identities,
        users: &users,
        payloads: &payloads,
        hasher: &hasher,
        vdf: &vdf,
    };

    println!("=== mev-ace toy-chain demo ===");
    println!("slot        : {:?}", slot);
    println!("validators  : {} (weight 1 each; receipt quorum > 2/3, i.e. 3)", 4);
    println!("users       : {}", users.len());
    println!("quota (ℓ)   : 4");
    println!();

    let report = scenario.run().expect("scenario runs cleanly");

    let frozen = &report.frozen;
    let verified = verify_execution(
        &report.execution,
        frozen,
        &Hash32([0u8; 32]),
        &report.open_certificates,
        &hasher,
        &vdf,
    )
    .expect("followers fully verify the execution entry");

    println!("== frozen set (from {} commit certificates) ==", report.commit_certificates.len());
    println!("cset_root       : {:02x?}", frozen.cset_root().0);
    println!("members         : {}", frozen.members().len());
    println!();
    println!("== execution entry ==");
    println!("vdf_seed        : {:02x?}", report.execution.vdf_seed.0);
    println!(
        "vdf_proof len   : {} bytes",
        report.execution.vdf_proof.len()
    );
    println!("open certs      : {}", report.open_certificates.len());
    println!("forfeitures     : {}", verified.forfeitures(0).len());
    println!("sigma (σ)       : {:?}", verified.sigma());
    println!();

    println!("== execution order ==");
    for (rank, cert) in verified.executed().iter().enumerate() {
        let leaf = cert.leaf();
        println!(
            "  #{:02}  idcom={:02x}{:02x}…{:02x}{:02x}  c={:02x}{:02x}…{:02x}{:02x}",
            rank,
            leaf.idcom.0[0],
            leaf.idcom.0[1],
            leaf.idcom.0[30],
            leaf.idcom.0[31],
            leaf.c.0[0],
            leaf.c.0[1],
            leaf.c.0[30],
            leaf.c.0[31],
        );
    }
    println!();

    println!(
        "committed {} commitments × {} nodes, opened {} × {} nodes",
        users.len(),
        4,
        users.len(),
        4,
    );
    assert_eq!(report.commitments_admitted, users.len() * 4);
    assert_eq!(report.openings_admitted, users.len() * 4);

    println!("batch fully verified by all followers ✓");
}
