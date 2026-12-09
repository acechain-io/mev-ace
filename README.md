# mev-ace

Identity-authenticated fair-ordering protocol for proposer-controlled MEV
mitigation.

`mev-ace` is a chain-agnostic Rust library that lets a blockchain constrain its
block producer's discretion over transaction ordering and inclusion within a
slot. It combines:

1. **Registered economic identities** — bonded participants whose authentication
   keys are derived from a per-protocol context, so commitment authority is
   slashable and isolated from other applications.
2. **Authenticated commit / open with validator receipt thresholds** — a
   commitment is admissible only after at least `q_c ≥ 2f+1` validators sign
   a receipt, and an opening is executable only after at least `q_o ≥ 2f+1`
   validators sign an opening receipt. Both bundles are portable evidence.
3. **Verifiable-delay randomness** — the execution permutation is derived only
   after the admissible commitment set is locked, via a VDF whose calibrated
   sequential delay prevents the producer from learning the order before
   commitment decisions are irrevocable. The ACE Chain deployment has retired
   this commit-reveal + VDF protocol in favour of the threshold-encrypted lane
   of `docs/SPEC.md` §17; the reference crates keep it as the record of the
   paper's protocol.
4. **Receipt-backed accountable inclusion** — any observer holding the receipt
   bundles of an omitted commitment or executable opening can produce a
   portable omission proof that any validator can verify, and offending
   blocks are rejected.

Together these mechanisms close the front-running, sandwich, and censorship
attack surfaces against any transaction that has crossed the protocol's
admissibility and executability thresholds.

## Status

Pre-alpha. The protocol specification is `docs/SPEC.md`; the reference
implementation is `crates/mev-ace-core`, which ACE Chain uses to validate
blocks.

## Workspace layout

```
mev-ace/
├── crates/
│   ├── mev-ace-core/      # Chain-agnostic traits, types, state machine
│   ├── mev-ace-crypto/    # Default Hasher / Signer backends (feature-gated)
│   ├── mev-ace-acegf/     # ACE-GF wallet binding for authentication keys
│   ├── mev-ace-proto/     # Protobuf wire schemas
│   └── mev-ace-testkit/   # Fakes and a multi-node simulator harness
├── examples/
│   └── toy-chain/         # Minimal end-to-end integration demo
└── docs/
    └── SPEC.md            # Protocol specification
```

## Design goals

- **Chain agnostic.** Every chain-specific concern (signature scheme, hash
  function, validator set, slot clock, gossip layer, persistent storage,
  verifiable delay function) is exposed as a trait. The same `mev-ace-core`
  binary can drive any chain that implements the trait surface.
- **Post-quantum friendly.** No mandatory non-PQC primitives. The default
  signer backend is ML-DSA-44 (FIPS 204); BLS aggregation is explicitly not
  required.
- **Wire-format portable.** Messages are defined by protobuf schemas in
  `crates/mev-ace-proto/proto/`, so non-Rust chains can interoperate.
- **Auditable.** The state machine is a pure function over inputs and the
  current pool state; the simulator harness in `mev-ace-testkit` can replay
  arbitrary adversarial scenarios deterministically.

## License

Licensed under the Business Source License 1.1. See [LICENSE](LICENSE).
`mev-ace-acegf` depends on ACE-GF (`https://github.com/acechain-io/acegf-wallet`),
which is licensed under the Apache License 2.0.
