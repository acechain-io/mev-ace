# MEV-ACE Protocol Specification

**Version:** 0.0.3 (draft)
**Status:** Pre-alpha. This document is normative for the `mev-ace` reference
implementation. It is the implementation companion to the academic paper
*MEV-ACE: Identity-Authenticated Fair Ordering for Proposer-Controlled MEV
Mitigation* (April 2026), and resolves details the paper deliberately leaves
open.

**Retirement notice (2026-11-27).** The ACE deployment no longer uses the
commit-reveal + VDF protocol. The batched pipeline profile (§7.5) is
retired outright. The commit-reveal + VDF protocol of §4–§14 (commitments,
openings, receipts, VDF-derived permutation, omission proofs and the
related slashing events) is retired for the ACE deployment and is kept only
as the record of paper v1 and of the existing reference crates; it is not
normative for ACE. The ACE deployment protects transaction contents with
the encrypted lane of §17, whose authoritative design is the ACE Chain
threshold-encryption design of 2026-11-27 (cited below as "the design").
The design is an internal ACE Chain document that has not been published;
until it is, the ACE Chain implementation
(`https://github.com/acechain-io/ace-chain`) is the public reference for it. Fair ordering of the plaintext lane on ACE
(`mev_ace_activation_slot`) is unchanged and is not specified here.

In case of conflict between this document and the paper, this document is
authoritative for the reference implementation; the paper is authoritative for
security claims and proofs.

---

## 1. Scope

MEV-ACE is a chain-agnostic fair-ordering protocol that constrains a block
producer's discretion over the *ordering* and *inclusion* of transactions
within a slot. It targets **proposer-controlled ordering MEV** (front-running,
sandwiching, censorship). It does **not** target information-based MEV
(cross-domain arbitrage, oracle back-running).

This specification defines:

1. The wire-format objects exchanged between users, validators, and producers.
2. The validator state machine for accepting commitments, openings, and
   omission proofs.
3. The producer state machine for constructing the admissible set, computing
   delayed randomness, and emitting block proposals.
4. The verification rules a full node MUST run on a proposal to decide
   acceptance.
5. The set of trait surfaces an integrating chain MUST implement.
6. The configuration parameters and their constraints.

This specification does **not** define:

- The host chain's BFT consensus algorithm. MEV-ACE assumes the chain provides
  a `3f+1` validator set, a slot clock, and a finality gadget.
- The host chain's transaction execution semantics. MEV-ACE only orders and
  schedules transactions; the host chain executes them.
- A specific VDF construction. MEV-ACE specifies the trait surface and the
  security calibration rule; concrete VDF backends are pluggable.

---

## 2. Roles

| Role | Symbol | Responsibilities |
|---|---|---|
| User | $u_i$ | Holds a registered identity. Submits commitments and openings. |
| Validator | $v_j$ | Verifies commitments and openings. Issues receipts. Verifies omission proofs. Votes on proposals. |
| Block producer | $\mathcal{P}_s$ | Designated leader for slot $s$. Aggregates the admissible set, computes the VDF, schedules execution. |
| Observer | — | Any party able to read the gossip stream. May submit omission proofs. |

A validator MAY also act as a producer in slots where it is leader. A user MAY
be a validator. The roles are logical, not physical.

The validator set $\mathcal{V}$ has cardinality $n = 3f+1$. The protocol
tolerates up to $f$ Byzantine validators.

---

## 3. Notation and primitives

| Symbol | Meaning |
|---|---|
| $H$ | A collision-resistant hash function. Default: SHA-256. |
| $\Sigma_{\mathsf{auth}}$ | An EUF-CMA-secure signature scheme. Default: ML-DSA-44 (FIPS 204). |
| $\Sigma_{\mathsf{val}}$ | The validator signature scheme used for receipts. Default: ML-DSA-44. |
| $\mathsf{VDF}$ | A verifiable delay function with $(\mathsf{Setup}, \mathsf{Eval}, \mathsf{Verify})$. |
| $\mathsf{idcom}_i$ | Public identity commitment of user $i$. Defined as $H(vk_i^{\mathsf{auth}})$. |
| $sk_i^{\mathsf{auth}}, vk_i^{\mathsf{auth}}$ | User $i$'s authentication key pair. |
| $sk_j^{\mathsf{val}}, vk_j^{\mathsf{val}}$ | Validator $j$'s receipt-issuing key pair. |
| $D_{\mathsf{stake}}$ | Slashable user bond locked at registration. |
| $B_{\mathsf{prod}}$ | Slashable producer bond. |
| $\ell$ | Maximum admissible commitments per identity per slot. |
| $q_c, q_o$ | Receipt quorums for commit and open phases: signers holding more than two thirds of the validator stake (§6.3). |
| $\Delta_c, \Delta_v, \Delta_o$ | Commit, VDF, and open phase durations. |
| $\Delta_{\mathsf{margin}}$ | Slot scheduling slack. |
| $\Delta_{\mathsf{slot}}$ | Total slot duration. $= \Delta_c + \Delta_v + \Delta_o + \Delta_{\mathsf{margin}}$. |
| $s$ | Slot number, encoded as a fixed-width unsigned integer. |
| $\|$ | Octet-string concatenation (defined precisely in §4). |

All integers on the wire are encoded big-endian. All hashes are 32 bytes
(SHA-256). All signatures are length-prefixed by their 2-byte big-endian byte
length so the framing is independent of the underlying scheme.

The specification refers to identifiers like `"commit"` and `"open"` as US-ASCII
octet strings (no terminator).

---

## 4. Domain separation and message encoding

### 4.1 Encoding rules

A *signing input* is a sequence of typed fields concatenated without
separators, where each field has a fixed length determined by the protocol.
Variable-length fields (none in v0.0.1) MUST carry an explicit big-endian
length prefix. Implementations MUST NOT use a different encoding for signing
inputs than for hashing inputs of the same logical message.

### 4.2 Message tags

Signing and hashing inputs always begin with a domain-separation tag from the
following table. A validator MUST reject any message whose tag does not match
the context in which it is being verified.

| Tag (ASCII) | Use |
|---|---|
| `"mev-ace/commit"` | User commitment authentication; validator commit receipt. |
| `"mev-ace/open"` | Validator open receipt. |
| `"mev-ace/cset"` | Admissible commitment set, empty-tree marker (`H(tag)` is the root of an empty admissible set). |
| `"mev-ace/cset-leaf"` | Admissible-set Merkle leaf input. |
| `"mev-ace/cset-node"` | Admissible-set Merkle internal-node input. |
| `"mev-ace/vdf-input"` | Input to the VDF in a slot. |
| `"mev-ace/proposal"` | Producer-signed block proposal envelope. |

Tags are ASCII octet strings of varying length (12–17 bytes) and are prepended
to every signing input verbatim. Domain separation is provided by (1) distinct
tag bytes per context, and (2) a fixed field structure per context, so two
distinct (context, fields) pairs cannot produce identical byte strings except
by a collision in $H$. Tags are **not** the same as the protobuf field names.

### 4.3 Slot encoding

`s` is encoded as `u64` big-endian. Slot 0 is reserved for protocol genesis and
MUST NOT contain MEV-ACE-managed transactions.

---

## 5. Identity registration

### 5.1 Authentication key derivation

Users SHOULD derive their authentication key from an ACE-GF Root Entropy Value
under the context string `"mev-ace/auth"`. The reference implementation exposes
a default derivation through the `mev-ace-acegf` crate, but the protocol does
not require this: any signing key whose verification key is registered on
chain is acceptable.

### 5.2 Registration record

A registered identity is an on-chain record:

```
RegisteredIdentity {
    idcom:        bytes(32)         // = H(vk_auth)
    vk_auth:      bytes(N)          // length depends on signature scheme
    vk_auth_alg:  u16                // algorithm identifier (see §5.3)
    bond:         u128              // D_stake, in chain's native unit
    activated_at: u64                // slot at which the bond locked in
    revoked_at:   u64 | null         // slot at which the identity was revoked
}
```

`idcom` MUST equal `H("mev-ace/idcom" || vk_auth_alg || vk_auth)`. The host
chain's identity store MUST refuse to register two records with the same
`idcom`.

### 5.3 Algorithm registry

| `vk_auth_alg` | Scheme | Verification key length (bytes) |
|---|---|---|
| `0x0001` | ML-DSA-44 (FIPS 204) | 1312 |
| `0x0002` | Ed25519 | 32 (test/integration only; not PQC) |

New algorithms MUST be added by updating the registry and the
`mev-ace-crypto` crate together.

### 5.4 Activation, revocation, and quotas

An identity is *active in slot $s$* iff:

- `activated_at ≤ s`,
- `revoked_at` is null or `revoked_at > s`, and
- the identity has not exceeded its commitment quota $\ell$ in slot $s$.

The protocol does not define the activation or revocation latency: this is
governed by the host chain. Implementations MUST treat the registered identity
store as read-only within a single slot's MEV-ACE state machine.

---

## 6. Wire objects

### 6.1 Commitment

```
Commitment {
    idcom:    bytes(32)
    c:        bytes(32)             // = H("mev-ace/payload" || tx || r || idcom || s)
    slot:     u64
    max_fee:  u128                  // deposit cap the user authorises (§7.5)
    sig_user: bytes(N)              // = Sign_auth(sk_user, signing_input)
}
```

The signing input is:

```
"mev-ace/commit" || chain_id || idcom || c || slot || max_fee
```

(14 + 8 + 32 + 32 + 8 + 16 = 110 octets; `chain_id`, `slot` and `max_fee`
big-endian.) `max_fee` is covered by the user signature because, under the
batched profile (§7.5), a certified commitment authorises a deposit debit
of `max(max_fee, min_commit_deposit)` from the identity's account.

`chain_id` (`u64`) identifies the host chain. It is not carried in the
message: every signer and verifier supplies its own chain's value. Without
it, a commitment signed on one chain (for example a testnet with the same
identities and batch numbering) could be certified on another and debit a
deposit there. The ACE deployment uses its EVM-style chain id (122776
mainnet, 122766 testnet, a distinct value for the local devnet), which
wallets already know and the runtime carries in every execution domain; a
genesis hash would have to be fetched by every wallet. The ACE testnet
keeps its chain id across resets, so a commitment from before a reset could
only be replayed on the reset testnet itself.

Validators MUST reject a commitment if:

1. `idcom` is not active in slot `slot`,
2. `slot` is not the current slot,
3. `sig_user` does not verify under the registered `vk_auth`,
4. the same `idcom` has already supplied $\ell$ commitments in slot `slot`,
5. the commitment payload is byte-equal to one already accepted from the same
   `idcom` in the same slot (idempotent rebroadcast is permitted; duplicates
   are discarded silently and do **not** consume quota).

### 6.2 Commit receipt

```
CommitReceipt {
    validator_idx: u32              // index in the slot's validator set
    sig_val:       bytes(M)         // = Sign_val(sk_val, signing_input)
}
```

Signing input:

```
"mev-ace/commit" || chain_id || idcom || c || slot || max_fee
```

The signing input for a commit receipt is **byte-identical** to the user
authentication signing input. This is intentional: it lets a user, validator,
or third party concatenate $(\text{user sig}, \text{validator sigs})$ over a
single message.

### 6.3 Receipt bundle

```
ReceiptBundle {
    receipts: [CommitReceipt | OpenReceipt; q]
}
```

A bundle is *valid for $(idcom, c, slot)$* iff:

1. its distinct signers hold **more than two thirds of the stake** of the
   active validator set for slot $s$ (the same quorum rule as the host
   chain's consensus votes; with equal stake, more than $2n/3$ signers),
2. each entry is from a distinct validator in the active validator set for
   slot $s$,
3. each `sig_val` verifies against the relevant signing input under the
   validator's registered $vk^{\mathsf{val}}$.

A bundle above the quorum is valid; producers MAY truncate it to a minimal
quorum for size, but verifiers MUST accept any bundle that meets it. Earlier
drafts used a count threshold $q = 2f+1$ with $f = \lfloor (n-1)/3 \rfloor$;
for $n = 3$ that gives $q = 1$, so a single validator could certify a
commitment on its own. The stake quorum replaces it. Wherever this document
writes $q_c$ or $q_o$, it means this quorum.

### 6.4 Opening

```
Opening {
    idcom:    bytes(32)
    c:        bytes(32)
    slot:     u64
    tx:       bytes(*)              // host-chain transaction payload
    r:        bytes(32)             // user-chosen opening nonce
}
```

An opening is *consistent with* a commitment iff:

```
c == H("mev-ace/payload" || tx || r || idcom || slot)
```

Validators MUST reject an opening if it is not consistent with a commitment
that already collected a valid commit receipt bundle.

### 6.5 Open receipt

```
OpenReceipt {
    validator_idx: u32
    sig_val:       bytes(M)
}
```

Signing input:

```
"mev-ace/open" || idcom || c || slot
```

Note that the open receipt does **not** sign over `tx` directly. The validator
binds itself only to `(idcom, c, slot)` because `c` already commits to the
transaction by collision resistance, and this lets receipt aggregation reuse
the same byte structure as commit receipts.

### 6.6 Admissible commitment set leaf

```
CommitLeaf {
    idcom: bytes(32)
    c:     bytes(32)
}
```

The leaf hash is:

```
leaf_hash = H("mev-ace/cset-leaf" || idcom || c)
```

The admissible set Merkle root is computed over leaves sorted by
`(idcom, c)` lexicographically. The Merkle tree is binary, balanced by
duplicating the last leaf if the count is odd, and uses

```
node = H("mev-ace/cset-node" || left || right)
```

for internal nodes. Leaves and internal nodes MUST use distinct domain
tags so that no leaf byte-sequence can coincide with an internal-node
byte-sequence; this rules out second-preimage attacks where an
attacker reinterprets a `(left, right)` node as a `(idcom, c)` leaf or
vice versa.

The root of an empty admissible set is `H("mev-ace/cset")`, a
deterministic constant that serves as the empty-slot marker and uses a
third domain tag distinct from both leaf and node tags.

### 6.7 VDF input

```
vdf_input = H("mev-ace/vdf-input" || prev_block_hash || cset_root || slot)
```

`prev_block_hash` is provided by the host chain and MUST be a 32-byte digest.
If the host chain's block hash is not 32 bytes, the integrating adapter MUST
hash it down with SHA-256 first.

### 6.8 Block proposal envelope

Single-slot profile only. The envelope is an abstract object that the host
chain carries in its own block format; `WIRE_VERSION = 2` defines no
protobuf type for it. Under the batched profile (§7.5) a block carries
`ExecutionEntry { batch, vdf_seed, vdf_proof }` instead, and the producer's
authentication is the host chain's block signature.

The producer signs an envelope describing the slot:

```
ProposalEnvelope {
    slot:        u64
    cset_root:   bytes(32)
    vdf_seed:    bytes(*)
    vdf_proof:   bytes(*)
    sigma:       [u32; m]           // execution permutation
    omitted:     [bytes(32); k]     // idcoms of admitted commitments not opened
    sig_proposer: bytes(N)
}
```

Signing input:

```
"mev-ace/proposal" || slot || cset_root || H(vdf_seed) || H(vdf_proof) ||
H("mev-ace/perm" || sigma_serialized) || H("mev-ace/omit" || omitted_serialized)
```

The producer's verification key is the same `vk^{\mathsf{val}}` it uses to
issue receipts.

### 6.9 Omission proof

```
OmissionProof {
    slot:     u64
    kind:     u8                     // 1 = commit-omission, 2 = exec-omission
    idcom:    bytes(32)
    c:        bytes(32)
    sig_user: bytes(*)               // user auth signature over the commitment
    bundle_c: ReceiptBundle          // commit-receipt bundle
    bundle_o: ReceiptBundle | null   // open-receipt bundle (kind = 2 only)
    tx:       bytes(*) | null        // (kind = 2 only)
    r:        bytes(32) | null       // (kind = 2 only)
}
```

`sig_user` is the user's authentication signature on the
`mev-ace/commit` signing input `(chain_id, idcom, c, slot, max_fee)`,
where `max_fee` is the commitment's value — i.e. the exact
signature the user previously sent as part of their `Commitment`
message. Carrying it in the proof is mandatory: a verifier MUST be able
to reconstruct the original signed commitment, re-check the user
signature under the identity record's `vk_auth`, and reject any proof
whose `sig_user` does not verify. Omission proofs that drop `sig_user`
are not portable.

A `kind = 1` omission proof attacks a block whose `cset_root` does not include
the asserted leaf. A `kind = 2` proof attacks a block whose execution does
not include the asserted transaction at the canonical position induced by
$\sigma_s$ over the executable opening set.

---

## 7. Slot lifecycle

A slot $s$ runs four logical phases. The wall-clock boundaries are governed
by the host chain's slot clock.

```
[ slot start ] ──── Δ_c ────[ commit cutoff ]──── Δ_v ────[ vdf cutoff ]
                                                                │
                                                                ▼
                                                  ──── Δ_o ────[ open cutoff ]
                                                                │
                                                                ▼
                                                       [ proposal & vote ]
```

### 7.1 Phase 1 — commit

**User actions.**

1. Sample a fresh 32-byte nonce $r_i$.
2. Compute $c_i = H(\text{"mev-ace/payload"} || tx_i || r_i || \mathsf{idcom}_i || s)$.
3. Sign the commit signing input with $sk_i^{\mathsf{auth}}$.
4. Broadcast the `Commitment` to the validator set.
5. Collect at least $q_c$ valid `CommitReceipt`s into a `ReceiptBundle`.

Step 5 MAY be performed by the user, by an aggregator, or by a watching
validator. Aggregation does not require trust because every receipt is
independently verifiable.

**Validator actions.**

On receiving a `Commitment`, the validator runs the rejection rules in §6.1.
If accepted, the validator inserts the commitment into its commit pool, signs
a `CommitReceipt`, and gossips the receipt. The validator MUST sign at most
one receipt per `(idcom, c, slot)` tuple. A second commitment from the same
identity that pushes it past $\ell$ MUST be rejected without a receipt.

**Cutoff.** At wall-clock time `slot_start + Δ_c`, the validator freezes its
commit pool. Any commitment received after the cutoff is dropped, even if
fully signed.

### 7.2 Phase 2 — order

**Producer actions.**

1. Read the commit pool. Build the *certified set*

   $$\mathcal{C}_s^* = \{(\mathsf{idcom}_i, c_i) : \text{exists valid bundle of size} \ge q_c\}.$$

2. Sort by `(idcom, c)` and compute `cset_root`.
3. Compute `vdf_input` per §6.7.
4. Run `VDF.Eval(pp, vdf_input)` for the calibrated $T$ steps to obtain
   `(vdf_seed, vdf_proof)`.
5. Derive the permutation $\sigma_s$ on $|\mathcal{C}_s^*|$ elements via the
   Fisher–Yates procedure of §8.

The order phase ends at `slot_start + Δ_c + Δ_v`.

**Integration: VDF evaluation MUST NOT block the consensus task.**
`VDF.Eval` is a CPU-bound sequential computation calibrated to last the
entire $\Delta_v$ window (seconds, not milliseconds). Every integrating
chain MUST dispatch the evaluation to a dedicated OS thread (or its
runtime's equivalent blocking-pool primitive, e.g.
`tokio::task::spawn_blocking`). To this end the reference
`mev-ace-core` crate exposes a two-step ordering API:

* `SlotState::begin_ordering` (consensus task) freezes the admissible
  set, computes `cset_root`, derives the 32-byte `vdf_input`, and
  returns it to the caller.
* `DelayFunction::eval` (blocking worker) consumes `vdf_input` and
  produces `(vdf_seed, vdf_proof)` over the full $\Delta_v$ window
  without holding a reference to `SlotState`.
* `SlotState::finish_ordering` (consensus task) installs
  `(vdf_seed, vdf_proof)` and derives the permutation $\sigma_s$.

`SlotState::compute_order` is a single-threaded convenience wrapper
that performs all three steps synchronously and is intended for tests
and simulators only. Production integrations MUST use the two-step
API. See SPEC §12 for the trait-surface contract.

### 7.3 Phase 3 — open

**User actions.**

1. Broadcast the `Opening` corresponding to each admissible commitment the
   user wishes to execute.
2. Collect at least $q_o$ `OpenReceipt`s into a bundle.

A user MAY refuse to open. The user is then slashed by $\delta_{\mathsf{user}}
\cdot D_{\mathsf{stake}}$ for that unopened admissible commitment.

**Validator actions.**

On receiving an `Opening`, the validator checks the consistency rule in §6.4
against its commit pool and, if valid, signs an `OpenReceipt`. As in Phase 1,
the validator MUST sign at most one receipt per `(idcom, c, slot)` tuple.

**Cutoff.** At `slot_start + Δ_c + Δ_v + Δ_o`, the open pool is frozen.

### 7.4 Phase 4 — propose and vote

The producer assembles `ProposalEnvelope` (§6.8). The proposed block contains:

- the certified admissible set,
- the VDF output and proof,
- the permutation $\sigma_s$,
- the executable opening set (those admissible commitments that received a
  valid open bundle before cutoff),
- the `omitted` list of `idcom`s of admitted-but-unopened commitments (used to
  drive user-side slashing),
- ordered transaction execution payloads.

Each validator runs the verification rules in §9 and votes per the host
chain's BFT protocol. A block that fails any verification rule in §9 MUST be
voted against.

---

### 7.5 Batched pipeline profile (retired)

**Retired (2026-11-27).** This profile is not normative for any
deployment. The ACE deployment replaced it with the encrypted lane of §17;
see the design (§2.1 for the reasons and §7.2 for the retired components). The text below
is retained only as a record and MUST NOT be implemented.

This profile replaces the single-slot phase order of §7.1–§7.4
(commit → order → open → propose) with
commit → close → (open ∥ VDF) → execute, and moves commit and open
certificates on chain. It was specified for deployments that set
`profile = batched`; no deployment uses it.

**Motivation.** In the single-slot order, users open *after* σ is known,
so a user, or a producer acting through its own identities, can decide
whether to open based on its position. The paper prices this option with
`δ_user · D_stake > G_open`. Once the admissible set is fixed, σ is
uniquely determined by the VDF output, and revealing contents cannot
change it. Closing the open window before any party can evaluate the VDF
removes the position-conditioned option structurally. Putting
certificates on chain makes the admissible and executable sets
deterministic functions of the chain, so omission becomes a validity
failure rather than an after-the-fact proof: receipts carry no time, and
an omission proof cannot show that the producer had seen the receipts.

**Quorum and authorisation.** A receipt bundle is valid iff its signers
hold more than two thirds of the validator set's stake, as for consensus
votes. `CertifiedCommitment` carries `sig_user`; verifiers MUST check it
under the identity's current key and the host chain identifier (§6.1),
because the commitment authorises a deposit debit. The quorum and the
user signature protect different properties (timing attested by honest
validators; authorisation of the debit) and are both required.

**Batches.** Batch `b` is identified by its freeze height `F_b`, with
`F_b = F_{b−1} + L` and `L ≥ 2`. Block `F_b − 1` is the *closing block*
and block `F_b` the *freeze block*.

1. *Commit receipts.* A validator signs commit receipts for batch `b`
   only while its highest committed height `h` satisfies
   `F_{b−1} − 2 ≤ h < F_b − 2`, and MUST persist its per-`(b, idcom)`
   receipt count before releasing a receipt.
2. *Commit certificates.* Anyone MAY submit a commit certificate
   (commitment, `sig_user`, quorum receipts) as a transaction in blocks
   `F_{b−1} ..= F_b − 1`. Executing it records the certificate and debits
   the deposit `max(max_fee, min_commit_deposit)`; it fails without effect
   if the balance, the per-identity quota `ℓ` or the batch cap would be
   exceeded. A freeze block that contains a commit certificate for its own
   batch is invalid.
3. *Close.* The admissible set of `b` is the set of commit certificates
   for `b` executed in blocks up to the closing block `F_b − 1`, sorted by
   `(idcom, c)`. The closing block fixes
   `vdf_input_b = H("mev-ace/vdf-input" || hash(F_b − 1) || cset_root_b || F_b)`.
   No deadline applies to the closing block: a delayed closing block is
   handled by voiding (V-a, V-c), not by a prevote rule.
4. *Freeze.* The freeze block MUST carry the closing block's commit
   certificate (its commit round and precommits signed by more than two
   thirds of the stake). Validators check the freeze block's timestamp
   against their local clock (not earlier than their entry into the
   height minus `clock_margin_ms`, not later than receipt plus
   `clock_margin_ms`; re-proposals with a proof of lock are exempt) but
   apply no deadline to it.
5. *Voiding.* When the freeze block executes, every node decides from
   chain data alone, never from its local clock, whether batch `b` is
   void. It is void if any of the following holds:
   - **V-a**: the closing block's commit round is not 0;
   - **V-b**: `ts(F_b) − ts(F_b − 1) > confirm_bound_ms + open_window_ms − open_window_min_ms`;
   - **V-c**: `ts(F_b − 1) − ts(F_b − 2) > gap_max_ms`.

   A void batch refunds every deposit in full, drops its openings, and
   its users MAY commit again to a later batch.
6. *Open receipts.* A validator signs open receipts for `b` from the
   moment it observes the closing block committed (`t_seen`) until
   `min(t_seen, ts(F_b − 1) + confirm_bound_ms) + open_window_ms` on its
   local clock. Honest validators MUST gossip every valid opening they
   receive together with their open receipts. Any validator that holds a
   quorum MUST submit the open certificate, so a user cannot withhold a
   completed certificate to choose when it lands.
7. *Open certificates.* Anyone MAY submit an open certificate (opening,
   quorum receipts) in blocks `F_b ..= F_b + K_oc`. The executable set of
   `b` is the set of open certificates executed in that range.
8. *Execute.* The first block at height `≥ F_b + K_oc + 1` that carries a
   valid `(y, π)` for a non-void batch `b` executes the executable set in
   the order induced by σ, in ascending account nonce within one
   identity. Verifiers recompute σ and the executed list; any mismatch
   invalidates the block. Deposits of unopened commitments are forfeited.
9. *Expiry.* Without a valid output by `F_b + K_max`, the batch is
   cancelled and deposits are refunded.

**Timing constraint.** The closing-block producer can build candidate
closing blocks, and so candidate VDF inputs, once it knows the hash of
block `F_b − 2`. Assuming that two consecutive heights do not both have
Byzantine producers, that hash is not known before `ts(F_b − 2)`. The
last honest open receipt is signed no later than
`ts(F_b − 1) + confirm_bound_ms + open_window_ms`, up to clock skew.
With V-c bounding `ts(F_b − 1) − ts(F_b − 2)`,

    W = gap_max_ms + confirm_bound_ms + open_window_ms + clock_margin_ms
    T ≥ s_adv · W

guarantees that no party can know σ before every honest validator has
stopped signing open receipts. Because a quorum contains honest receipts,
no open certificate can be completed after σ is computable. V-a removes
re-proposals, whose input was fixed in an earlier round. If `k`
consecutive producers collude, each extra colluder adds at most
`gap_max_ms` to the lead, so deployments that cannot assume `k = 1` MUST
use `W = k · gap_max_ms + confirm_bound_ms + open_window_ms + clock_margin_ms`. Deployments
record `s_adv` with `T` and check the inequality at genesis.

(ACE: W = 1000 + 500 + 1000 + 500 = 3000 ms, s_adv = 2·10^6/s,
T = 6·10^6.)

**VDF requirements.** The backend MUST be unique. The ACE deployment
uses Wesolowski proofs over class groups of imaginary quadratic fields
with a fresh 1024-bit negative prime discriminant per batch. Group
elements are 100-byte canonical encodings, and decoders reject any other
length.

**Residual option.** A user can still decline to open after seeing other
users' openings (not their positions). Deposit forfeiture prices this
and, with `min_commit_deposit`, bounds the cost of stuffing the set.

---

## 8. Permutation derivation

Given a 32-byte `vdf_seed` and an integer $m \ge 0$, the canonical execution
permutation $\sigma$ is the result of seeded Fisher–Yates over `[0, m)`:

```
function FisherYates(seed: bytes(32), m: u32) -> [u32; m]:
    a ← [0, 1, 2, ..., m-1]
    for i in (m-1).downTo(1):
        j ← UniformBelow(seed, i, i+1)     // returns integer in [0, i+1)
        swap a[i], a[j]
    return a
```

`UniformBelow(seed, i, bound)` is implemented as:

```
function UniformBelow(seed, i, bound):
    counter ← 0
    loop:
        block ← H("mev-ace/perm" || seed || u32_be(i) || u64_be(counter))
        x ← u64_be_decode(block[0..8])
        // rejection sampling to remove modulo bias
        if x < (2^64 - (2^64 mod bound)):
            return x mod bound
        counter += 1
```

The rejection-sampling loop guarantees a uniform distribution over
`[0, bound)`. Verifiers MUST recompute the permutation byte-for-byte from
`vdf_seed` and reject any proposal whose $\sigma$ does not match.

---

## 9. Block verification rules

A full node accepts a `ProposalEnvelope` for slot $s$ iff **all** of the
following hold:

**V1. Producer signature.** `sig_proposer` verifies under the registered
`vk^{\mathsf{val}}` of the slot leader.

**V2. Admissible-set well-formedness.** Every `(idcom, c)` in the
proposal's admissible set is sorted lexicographically, has no duplicates,
and is accompanied by a `ReceiptBundle` valid at threshold $q_c$.

**V3. Admissible-set root.** `cset_root` equals the Merkle root computed
from the proposal's admissible set per §6.6.

**V4. VDF correctness.** `VDF.Verify(pp, vdf_input, vdf_seed, vdf_proof)`
returns true, where `vdf_input` is recomputed per §6.7 from the host
chain's `prev_block_hash`, the proposed `cset_root`, and `slot`.

**V5. Permutation correctness.** $\sigma$ matches the byte-for-byte output
of the procedure in §8.

**V6. Executable-set well-formedness.** Every transaction the proposal
executes is accompanied by an `Opening` consistent with an admissible
commitment, plus a `ReceiptBundle` valid at threshold $q_o$.

**V7. Execution order.** The transactions are executed in the order induced
by $\sigma$ over the admissible set, skipping admitted-but-unopened
positions.

**V8. Omission resistance.** No omission proof submitted to honest
validators before vote-cast falsifies the proposal. Specifically:

- For every commit-omission proof presented to the validator before
  voting, the asserted `(idcom, c)` MUST appear in the admissible set.
- For every exec-omission proof presented before voting, the asserted
  transaction MUST appear in the executed transaction list at its
  canonical position under $\sigma$.

**V9. Quota.** No identity contributes more than $\ell$ commitments to the
admissible set.

**V10. Slot bound.** All admissible-set members carry `slot == s`.

Under the retired batched profile (§7.5), V2, V6 and V8 are replaced by
deterministic recomputation: the admissible set and the executable set are
derived from the commit and open certificates on chain, and a block whose
execution entry disagrees with the recomputed σ or executed list is invalid.

A block that fails any of V1–V10 MUST NOT receive a vote and MUST be
considered invalid by any honest full node.

---

## 10. Omission proofs

This section applies to the single-slot profile (§7.1–§7.4). Under the
retired batched profile (§7.5) the sets were fixed by on-chain certificates and
omission proofs were not used: receipts carry no time, so an omission proof
cannot show that the producer had seen them before proposing.

**Limitation.** The same limitation holds in the single-slot profile. A
valid omission proof shows that a quorum signed receipts, not that the
producer received them before it proposed; receipts that reached the
producer late, or never, still yield a valid proof. An honest producer can
therefore be slashed for an omission it could not have avoided.
Deployments that enable producer-omission slashing in the single-slot
profile accept this risk; the batched profile avoids it.

### 10.1 Verification

`OmissionProof` is verified independently of any block. Verification
succeeds iff:

- `bundle_c` is a valid commit receipt bundle for `(idcom, c, slot)`
  at threshold $q_c$,
- if `kind == 2`: `bundle_o` is a valid open receipt bundle for
  `(idcom, c, slot)` at threshold $q_o$, and
  `c == H("mev-ace/payload" || tx || r || idcom || slot)`.

### 10.2 Acceptance window

An honest validator MUST accept omission proofs received before it casts a
vote on the slot's proposal. After voting, it MAY ignore further proofs for
that slot. The host chain's BFT layer is responsible for actually rejecting
the offending proposal; MEV-ACE only supplies the verification predicate.

### 10.3 Slashing trigger

Verified omission proofs are forwarded to the slashing module
(`mev-ace-core::slashing`), which emits a `ProducerSlashEvent` per offending
slot. The slashing module is purely functional: it computes the event but
does not apply it. The host chain's staking module is the sink.

---

## 11. Slashing events

The slashing module distinguishes the following event types:

| Event | Trigger | Magnitude |
|---|---|---|
| `ProducerInvalidBlock` | Any V1–V10 failure on a finalized-rejected block | $\delta_{\mathsf{prod}} \cdot B_{\mathsf{prod}}$ |
| `UserNonOpening` | Admissible commitment with no valid open bundle | $\delta_{\mathsf{user}} \cdot D_{\mathsf{stake}}$ per unopened commitment; under the retired batched profile (§7.5), forfeiture of the commitment deposit (`VerifiedExecution::forfeitures`) |
| `ValidatorQuotaViolation` | One validator signed commit receipts for more than $\ell$ distinct commitments of the same `idcom` in the same slot (batch) | host-chain dependent; the target is `SlashTarget::Validator` |

The slashing module does not police equivocation outside of MEV-ACE's wire
objects. If the host chain has its own equivocation handling, MEV-ACE's
events MUST compose with it; the integrating adapter is responsible for
forwarding them.

---

## 12. Integrating-chain trait surface

The reference Rust implementation exposes the following traits in
`mev-ace-core`. A chain integrates MEV-ACE by providing one impl per trait.

| Trait | Purpose |
|---|---|
| `Hasher` | 32-byte digest function used throughout the protocol. |
| `Signer` | User authentication signature scheme. |
| `ValidatorSigner` | Receipt-issuing signature scheme. |
| `ValidatorSet` | Look up validator $j$'s key, count, and threshold $q$. |
| `BondedIdentityStore` | Look up registered identities and quota state. |
| `SlotClock` | Convert wall clock to slot phase. |
| `MevNetwork` | Gossip primitive for commitments, openings, receipts, and omission proofs. |
| `DelayFunction` | VDF backend (`Setup`, `Eval`, `Verify`). |

`Hasher` and `Signer` MAY be the same object if the chain uses the same
primitive for both user and validator signatures, but MEV-ACE does not
assume so.

The `mev-ace-crypto` crate provides default implementations of `Hasher`
(SHA-256, BLAKE3) and `Signer` (ML-DSA-44, Ed25519). The
`mev-ace-testkit` crate provides in-memory fakes for the remaining traits
plus a multi-node simulator harness.

---

## 13. Configuration parameters

```
struct Params {
    chain_id:                  u64   // host chain identifier (§6.1)
    quota_per_identity:        u32   // ℓ
    max_admissible_set_size:   u32   // global cap on |A_s|
    delta_c_ms:                u64
    delta_v_ms:                u64
    delta_o_ms:                u64
    delta_margin_ms:           u64
    user_bond:                 u128  // D_stake
    producer_bond:             u128  // B_prod
    slash_user_frac:           u32   // numerator over 10_000 (basis points)
    slash_producer_frac:       u32   // numerator over 10_000 (basis points)
    vdf_difficulty:            u64   // T (sequential steps)
}
```

Constraints:

- There is no receipt-threshold parameter: `q_c` and `q_o` are the stake
  quorum of §6.3 (more than two thirds of the validator stake), computed
  from the validator set's weights.
- Retired batched profile (§7.5) parameters: `batch_length` (`L`, at least 2),
  `open_window_ms`, `open_window_min_ms`, `confirm_bound_ms`,
  `clock_margin_ms`, `gap_max_ms`,
  `open_cert_inclusion_blocks` (`K_oc`), `exec_deadline_blocks` (`K_max`),
  `min_commit_deposit` and the assumed adversarial rate `s_adv`. They MUST
  satisfy `vdf_difficulty >= s_adv * (gap_max_ms + confirm_bound_ms +
  open_window_ms + clock_margin_ms) / 1000`, `open_window_min_ms <=
  open_window_ms` and `K_max > K_oc`; the
  `delta_*_ms` sum rule above applies only to the single-slot profile.
- `delta_c_ms + delta_v_ms + delta_o_ms + delta_margin_ms` MUST equal the
  host chain's slot duration.
- `delta_v_ms` MUST exceed the producer's maximum timing advantage in
  learning the final admissible-set root before the commit cutoff. This is
  a deployment-specific calibration; see paper §6.2.
- `max_admissible_set_size` MUST be finite and calibrated so that
  `O(max_admissible_set_size · q_o)` signature verifications and an
  equal number of hashes fit comfortably inside `delta_o_ms` on the
  slowest validator hardware in the deployment. The reference default
  in `mev-ace-core` is `65_536`.
- `slash_user_frac >= ceil(G_open / D_stake * 10_000)`.
- `slash_producer_frac * producer_bond > G_invalid` per the paper's
  Theorem 4 (producer best-response).

The reference implementation does not enforce the last two inequalities at
runtime; they are policy-level constraints validated by the chain operator.

#### DoS bound for the admissible set

`max_admissible_set_size` is MEV-ACE's primary defence against a sybil
flooding attack: an adversary that registers many cheap identities —
each within its per-slot quota `ℓ` — can otherwise make the certified
set arbitrarily large and push honest `verify_proposal_basic` runs past
the opening window `delta_o_ms`. The cap is enforced in two places:

1. At **admission time**, `CommitPool` rejects any insertion that would
   push the pool above the cap with reason `PoolFull`. The check is
   performed before any signature work, so each rejected commitment
   costs an adversary `O(1)` on a saturated node.
2. At **verification time**, `verify_proposal_basic` rejects any
   proposal whose `admissible_set` exceeds the cap with
   `AdmissibleSetTooLarge`, again before running any per-leaf
   signature or hash work.

Integrating chains MUST pick a value small enough that verification of
a worst-case proposal still fits in `delta_o_ms` with margin, and large
enough to accommodate legitimate demand plus the per-identity quota
`ℓ` across all active identities.

---

## 14. Security assumptions

The protocol is secure under the following assumptions:

1. **Cryptographic.**
   - $\Sigma_{\mathsf{auth}}$ and $\Sigma_{\mathsf{val}}$ are EUF-CMA secure.
   - $H$ is collision-resistant and (for the order-unpredictability proof)
     modeled as a random oracle.
   - The VDF satisfies the sequential computation assumption with the
     calibrated parameter $T$.

2. **Consensus.**
   - The host chain's BFT layer has more than $2/3$ honest stake
     ($> 2f$ of $3f+1$).
   - Omission proofs propagate to honest validators before they cast votes
     on the slot.

3. **Economic.**
   - The producer's bond $B_{\mathsf{prod}}$ and slashing fraction satisfy
     the invalid-block deviation bound (paper Theorem 4(1)).
   - The user bond and slashing fraction satisfy the selective-non-opening
     bound (Theorem 4(2)).
   - The quota and stake satisfy the stuffing-cost bound (Theorem 4(3)).

The protocol is **not** secure if any of the above fails. In particular:

- A VDF that runs faster than calibrated voids order-unpredictability.
- An asynchronous network that drops omission proofs voids accountable
  inclusion.
- Under-bonded users void selective-non-opening resistance.

---

## 15. Out-of-scope items

The following are explicitly **not** part of MEV-ACE v0.0.1:

- **Receipt aggregation.** v0.0.1 carries receipts as individual signatures.
  A future version may add a pluggable aggregation layer (e.g.
  STARK-of-signatures over ML-DSA-44, or a subcommittee scheme). v0.0.1
  remains fully PQC.
- **Fee market integration.** Producers may charge fees for receipt
  inclusion via the host chain's fee mechanism, but MEV-ACE does not
  define a priority gas auction.
- **Cross-slot pipelining.** The batched profile of §7.5 is retired; no
  pipelining scheme for commit-reveal is specified.
- **Information-based MEV.** Out of scope, by design. See paper §1.
- **Encrypted execution in the commit-reveal protocol.** The commit-reveal
  protocol of §4–§14 does not hide transaction contents during the open
  phase. The ACE deployment hides contents until their order is final with
  the encrypted lane of §17, which replaces commit-reveal there and is not
  combined with it.

---

## 16. Versioning

Wire-format breaking changes increment the spec major version. The
`mev-ace-core` crate version tracks the spec version one-for-one until
v0.1.0, after which the crate may version independently subject to
semver.

The current version is **0.0.2**, and the matching wire-format version
constant is `WIRE_VERSION = 2` (0.0.2 adds `max_fee` to `Commitment`,
`sig_user` to certified commitments, and the batched profile of §7.5;
version-1 messages MUST be rejected) (exported from `mev-ace-proto` as
`WIRE_VERSION`). Every top-level protobuf message in
`crates/mev-ace-proto/proto/mev_ace.proto` carries a `uint32 version = 1;`
field at tag number 1 so that it appears first in the canonical proto3
encoding (prost serialises fields in ascending tag order). Decoders MUST
reject any top-level message whose `version` is not equal to
`WIRE_VERSION`; in particular, version `0` is reserved for "unspecified /
invalid" and is never a valid wire value.

The top-level messages are `RegisteredIdentity`, `Commitment`,
`CommitReceipt`, `Opening`, `OpenReceipt`, `CommitCertificate`,
`OpenCertificate`, `ExecutionEntry` and `OmissionProof`. The nested
container messages `CommitReceiptBundle` and `OpenReceiptBundle` do **not**
carry their own `version` field and instead inherit their enclosing
parent's version (`CommitCertificate`, `OpenCertificate`,
`OmissionProof`), so a parent-version mismatch implicitly invalidates every
nested container transitively contained in it. Messages nested inside a
certificate (`Commitment`, `Opening`, receipts) carry their own `version`,
which MUST also equal `WIRE_VERSION`.

Version **0.0.3** adds the encrypted lane (§17) and retires the batched
profile (§7.5) and, for the ACE deployment, the commit-reveal + VDF
protocol of §4–§14. The encrypted lane defines no `mev-ace-proto`
message: its objects are encoded as specified in §17.2 (the design, §4.1)
and are implemented by the ACE `ace-te` crate. `WIRE_VERSION` is therefore
unchanged at `2`, and 0.0.2 messages remain valid for the reference
crates.

---

## 17. Encrypted lane (ACE deployment)

This section is normative for the ACE deployment. It summarises the
design (see the retirement notice at the top of this document); where this section and the design differ, the design is authoritative,
and every byte-level encoding is defined by the design's §4.1 only.
Section numbers of the form "design §x" refer to that document.

### 17.1 Construction

The encrypted lane uses a share-then-KEM construction (design §1, §4.3).
The wallet samples a fresh 32-byte key `k`, encrypts the inner payload
under a key derived from `k`, splits `k` with Shamir threshold sharing over
GF(2^8) into one share per committee member, and wraps each share under
that member's ML-KEM-768 (FIPS 203) encapsulation key. The polynomial
coefficients, the per-member encapsulation seeds and the symmetric key are
all derived from `k`. Block N includes and orders ciphertexts only;
validators release their shares for block N only after verifying block
N's commit certificate; block N+1 MUST carry a deterministic verdict for
every ciphertext of block N and MUST execute the decrypted transactions
before any plaintext transaction.

The lane relies only on ML-KEM-768, ML-DSA-44 (consensus votes, key
registrations and decryption responses), SHA-256, HKDF-SHA-256 and
AES-256-GCM-SIV. It uses no pairing or discrete-logarithm assumption and
needs no distributed key generation: each validator registers its own
ML-KEM-768 encapsulation key. ACE-GF supplies only the key life cycle
(derivation from the validator's root entropy REV, rotation by period,
recovery from the mnemonic); the threshold property comes from Shamir
sharing. Share-then-encrypt is a known construction, not a new primitive.

### 17.2 Encodings, hashes and domain separation

All encodings, hashes, domain tags, KDF parameters and padding rules are
those of design §4.1. In summary:

- Integers are fixed-width big-endian: `chain_id` is `u32`; `period`,
  `nonce`, heights and slots are `u64`; committee position `x`, member
  count `n`, threshold `t` and size-bucket index are `u8`. Variable-length
  fields carry a `u32` big-endian length prefix.
- A domain tag is encoded as a `u8` length followed by its ASCII bytes, so
  no tag encoding is a prefix of another. The tags are those listed in
  design §4.1 (`ace/te/v1/hdr` … `ace/te/v1/committee`, the signature tags
  `ace/te/v1/sig-envelope`, `ace/te/v1/sig-response`,
  `ace/te/v1/sig-kem-register`, and the ACE-GF context tag
  `ace/te-kem/v1`). Signature inputs differ from consensus vote inputs.
- `H` is SHA-256. `KDF(label, info, ikm, L) = HKDF-SHA-256(salt = empty,
  IKM = ikm, info = tag(label) || info, L)`.
- The design §4.1 defines `committee_root`, `H(entries)`, `env_hash`,
  `encrypted_root`, the resolution-material hash (also computed, by the
  same formula, for a block with no envelopes; there is no all-zero
  special value), `pad`, the envelope signature input and the response
  item encoding. Implementations MUST follow those definitions byte for
  byte.

### 17.3 Committee, threshold and committee roots

- The committee of block N is the consensus validator set of block N,
  capped at `max_committee_size = 64`. There is no sampling. A member entry
  is `(x, id_com, signing_pubkey, ek, key_period)`, where `signing_pubkey`
  is the 1312-byte raw ML-DSA-44 consensus key, `ek` the member's current
  ML-KEM-768 encapsulation key and `key_period` the period under which
  `ek` was registered. Members are sorted by ascending `id_com`; position
  `x` is the 1-based index. Shamir abscissae, responses and verdicts use
  `x`, never `Validator.index`.
- When the lane is enabled, every validator has the same voting power
  (`APPROVED_VALIDATOR_STAKE`; genesis enforces this), so counts and
  voting power agree. `q` is the smallest member count satisfying
  `has_quorum` (more than two thirds), `f` the largest integer with
  `3f < n`, and the threshold is `t = q − f` (`n = 3`: `t = 3`;
  `n = 4`: `t = 2`; `n = 3f + 1`: `t = f + 1`). `t` is computed, not
  configured.
- `committee_root` commits to `genesis_hash`, `chain_id`, `n`, `t` and
  every member entry in position order (design §4.1).
- Every block header carries `next_committee_root`: the committee root
  that applies to the next block after this block's execution. It is
  covered by the block hash and recomputed by every validator. The root
  applicable to block N, `CR(N)`, is the parent's `next_committee_root`;
  the genesis root is computed from the genesis validators and keys. From
  the network reset that enables the lane, the header field `round` is
  also covered by `BlockHeader::hash`.
- All governance effects that feed `next_committee_root` (admissions,
  exit requests, period switches) are processed by the single block
  execution function shared by proposal preview, commit and sync, so a
  validator can compute and check `next_committee_root` before voting and
  votes nil on a mismatch.
- **No-inclusion rule.** A block whose execution yields
  `next_committee_root ≠ CR(N)` MUST NOT include envelopes. This single
  rule covers every committee change; the specification does not
  enumerate them. Consequently the committee of a block N that includes
  envelopes equals the consensus set that votes on and resolves block
  N+1.
- **Invariant.** Every committee member entry carries a valid registered
  encapsulation key, and the committee of every block equals that block's
  consensus set.

### 17.4 Key registration and key periods

- When the lane is enabled, genesis validation and every admission path
  (including `OP_BOOTSTRAP_ADMIT`) require an ML-DSA-44 consensus key and
  an ML-KEM-768 key with its registration signature; other algorithms and
  missing keys are rejected.
- A validator's ML-KEM-768 key for period `p` is derived by ACE-GF from
  its REV under the context
  `tag("ace/te-kem/v1") || genesis_hash || chain_id || period`. Only the
  encapsulation key appears on chain.
- `RegisterKemKey { validator, period, ek, signature }` is signed with the
  consensus key over
  `tag("ace/te/v1/sig-kem-register") || genesis_hash || chain_id || period || validator || ek`.
  The chain verifies the signature and runs the FIPS 203 §7.2 input
  check; it performs no duplicate-key check. Only `period = current
  period + 1` is accepted, once per `(validator, period)`. An admission
  carries one key whose period is any value not greater than the current
  period of the executing block.
- `period(B) = slot(B) / kem_period_blocks` (integer division). The period
  switch block is the first block whose period exceeds its parent's; slot
  gaps do not affect this. At the end of that block, each member's current
  key becomes its latest registered key with period not greater than the
  new period. A member that did not register for the new period keeps its
  latest key and its `key_period`; the committee size does not change.
- A validator retains the decapsulation key of period `p` until the block
  carrying the verdicts for the last block that used a period-`p` key is
  committed. The retention period has no upper bound if a validator does
  not register new keys, but the key can be re-derived from REV at any
  time.
- After a committee-root change, mempool envelopes whose `committee_root`
  no longer matches are evicted, and wallets re-encrypt.

### 17.5 Envelope

An `EncryptedEnvelope` is not an ordinary transaction. It is carried in the
separate block field `Block.encrypted` and does not enter the fair-ordering
lane. Its public fields are:

| Field | Meaning |
|---|---|
| `chain_id` | Chain identifier. |
| `committee_root` | `CR` of the including block. |
| `payer` | Paying account (`id_com`); also the sender of the inner transaction. |
| `nonce` | Payer account sequence number, consumed at inclusion. |
| `size_bucket` | Padded plaintext size: 512 B, 2 KiB, 8 KiB, 32 KiB or 128 KiB; each bucket has a public gas cap. |
| `entries[n]` | One entry per committee position: `(ct_x: 1088 B, w_x: 32 B, c_x: 32 B)`. |
| `body` | AEAD ciphertext of the padded inner payload. |
| `credential` | Payer signature (Ed25519 or ML-DSA-44) over the envelope signature input. |

`hdr = H(tag("ace/te/v1/hdr") || chain_id || committee_root || payer || nonce || size_bucket)`.
The instructions, target, amount and actual gas use of the inner
transaction are not public.

Encryption (wallet), with a verified committee (§17.9) and threshold `t`:

1. `k ← CSPRNG(32)` (operating-system CSPRNG; `crypto.getRandomValues`
   under wasm).
2. `a_1..a_{t−1} = KDF("ace/te/v1/coef", hdr, k, 32·(t−1))`; per byte of
   `k`, `f(x) = k + a_1 x + … + a_{t−1} x^{t−1}` over GF(2^8) (table-free,
   constant-time multiplication); `s_x = f(x)`.
3. `m_x = KDF("ace/te/v1/kem", hdr || x, k, 32)`;
   `(ss_x, ct_x) = ML-KEM-768.Encaps_internal(ek_x, m_x)`.
4. `w_x = s_x ⊕ KDF("ace/te/v1/wrap", hdr || x || ct_x, ss_x, 32)`.
5. `c_x = H(tag("ace/te/v1/share") || hdr || x || s_x)`.
6. `K = KDF("ace/te/v1/aead", hdr, k, 32)`;
   `body = AES-256-GCM-SIV(K, nonce = 0, ad = hdr || H(entries), pad(P, size_bucket))`.
   `K` is used once.
7. The payer signs the envelope.

Step 3 uses the FIPS 203 §6 internal (deterministic) encapsulation
interface, which the standard does not intend for applications. The
deviation is deliberate (each seed is derived from the uniform `k` by a
domain-separated KDF per position and used once) and is a mandatory item
of the external review.

### 17.6 Inclusion (block N)

- Block N executes, in order: (1) the decrypted transactions of block
  N−1 (§17.8); (2) inclusion processing of block N's envelopes;
  (3) plaintext transactions in fair order.
- Inclusion processing checks: correct `chain_id`; `committee_root =
  CR(N)`; `n` entries; a valid bucket; a valid signature; `nonce` equal
  to the account sequence number; balance sufficient for the inclusion
  fee. On success it debits the fee and consumes the sequence number. Any
  failure makes the block invalid.
- Within one block, a payer's plaintext transactions MUST carry sequence
  numbers greater than those of all its envelopes in that block.
- Envelopes count toward `MAX_TXS_PER_BLOCK` of block N. Their bucket gas
  caps count toward the execution budget of block N+1, whose plaintext
  transactions may use only the remainder. The bytes of `Block.encrypted`
  and of the resolution material count toward `MAX_BLOCK_BYTES`. In
  addition, `Block.encrypted` is bounded by `max_encrypted_bytes_per_block`
  and `B_N · n ≤ reencap_budget_per_block`.
- `mev_ace_material_hash` binds both the resolution material and
  `encrypted_root` (design §4.1, §4.4).
- The position of an envelope within `Block.encrypted` does not affect
  execution order.

### 17.7 Share release and resolution verdicts

**Release.** A validator decapsulates its entries of block N only after
verifying a `CommitCertificate` for that exact `block_hash` with precommits
of more than two thirds of the voting power. Storing, applying, syncing or
replaying a block never triggers decapsulation. Commit certificates and
responses are verified against `CR(N)`, never against a local engine set.
On a valid `c_x` check the decapsulated share is released; otherwise the
item is "unavailable". The validator signs, with its ML-DSA-44 consensus
key, one `DecryptionResponse { chain_id, height: N, block_hash, position:
x, items: [Share(s_x) | Unavailable; B_N], signature }` per block, resends
it in every new round until block N+1 is committed, and answers
`DecryptionResponseRequest { height }` from its cache. Ciphertexts that
were never included are never decapsulated.

**Verdicts.** Block N+1 (the next block, irrespective of slot gaps) MUST
carry, in `EncryptedLaneResolution`, one verdict for every envelope of
block N:

| Verdict | Content | Check | Effect |
|---|---|---|---|
| `Valid(k)` | `k` | Recomputing steps 2–6 of §17.5 from `k` reproduces the on-chain envelope byte for byte; `body` decrypts; the payload parses; the inner type is whitelisted. | The inner transaction executes; `k` enters `seed_N`. |
| `Invalid(shares)` | `t` pairs `(x, s_x)` with distinct `x`, each matching `c_x` | Interpolation yields `k*` whose re-encryption differs from the envelope, or the payload does not parse, or the inner type is not whitelisted. | Not executed. |
| `Undecryptable` | Reference to the response set `R` carried in the block | `R` has at most one response per position, each validly signed by a member of block N's committee; the distinct positions hold more than two thirds of the voting power (`has_quorum`); fewer than `t` valid shares for this envelope. | Not executed. |

- `R` is present iff some verdict is `Undecryptable`; otherwise it MUST be
  empty, so the canonical form is unique.
- A block N+1 that omits any verdict is invalid; there is no timeout
  exemption.
- With `t = q − f`, any quorum response set contains at least `t` honest
  shares, so for `n ≥ 4` the producer of block N+1 cannot resolve an
  honestly formed envelope as `Invalid` or `Undecryptable`; a wrong `k`
  fails the `Valid` check and invalidates the block. For a malformed
  envelope, `Invalid` and `Undecryptable` have the same effect.
- Exceeding the bucket gas cap during execution does not change the
  verdict: it remains `Valid`, `k` still enters `seed_N`, and the inner
  transaction fails.

### 17.8 Execution order, context, fees and nonces

- Block N+1 first executes the envelopes of block N resolved as `Valid`,
  in the order given by
  `seed_N = H(tag("ace/te/v1/order") || N || the k of each Valid envelope, concatenated in ascending env_hash order)`
  and the sort key
  `(H(tag("ace/te/v1/order-key") || seed_N || payer), nonce)`: one payer's
  envelopes run consecutively in ascending nonce; different payers are
  shuffled by the seed.
- Decrypted transactions execute in the execution context of block N: the
  block timestamp, slot and height they read are those of block N.
- Inclusion fee: `TX_FEE + encrypted_byte_fee × envelope bytes +` the
  execution fee of the bucket gas cap, debited once at inclusion and never
  refunded. Execution charges no further fee.
- Plaintext transactions and envelopes share one account sequence-number
  space; the mempool admits at most one pending item per `(payer, nonce)`.
- Inner transactions use a dedicated execution path: no replay key, no
  payload signature check (the envelope signature authorises them), no
  read or write of the account sequence number; wherever inner semantics
  read a sequence number, the envelope `nonce` is used. Success commits
  the state changes; failure (including exceeding the bucket gas cap)
  reverts them and yields a failed receipt with the sequence number
  unchanged. Example: with sequence number 5, envelopes 5, 6 and 7 are
  included (sequence number 8); if 6 fails, the sequence number is still
  8 and no transaction with nonce 5, 6 or 7 can be included again.
- Whitelist: ordinary transfers, contract calls and asset operations only.
  Nested envelopes, `RegisterKemKey`, governance and validator operations
  and evidence transactions are `Invalid`. The inner sender is `payer`;
  native Ed25519 and ML-DSA-44 accounts may use the lane; ZK-ACE
  authentication and foreign-chain raw transactions may not.
- The inner payload carries no signature and cannot be submitted to the
  plaintext lane; an envelope cannot be included twice because its
  sequence number is consumed.
- The set of envelopes awaiting verdicts is part of `state_root`; the key
  registration table is part of the governance state and of
  `governance_checkpoint`.

### 17.9 Wallet verification and trust assumptions

A wallet does not trust its RPC endpoint for the committee (design §5.6).

- **Anchor.** Each wallet release embeds a recent committee checkpoint:
  `genesis_hash`, `chain_id`, checkpoint height and time, and the member
  entries applicable at that height. If the checkpoint time is earlier
  than the local clock minus `wallet_checkpoint_max_age` (7 days), the
  wallet refuses to encrypt and asks for an upgrade.
- **Proof.** `ace_getCommitteeProof(from_height)` returns, for every block
  after the checkpoint that changes the committee root, its header `H_i`,
  its parent header `P_i`, the commit certificate of `H_i` and the member
  entries of the new root, plus the current head header, its parent header
  and its commit certificate.
- **Check.** Holding the known committee `C` and root `r`, the wallet
  (1) for each `H_i`: checks `hash(P_i) = H_i.parent_hash` and
  `P_i.next_committee_root = r` (detecting omitted, including implicit,
  changes); checks that precommits valid under the ML-DSA-44 keys of `C`
  hold more than two thirds; checks that the supplied entries hash, with
  the checkpoint's `genesis_hash` and `chain_id`, to
  `H_i.next_committee_root` (rejecting cross-reset replay); then sets
  `C` and `r` to the new values; (2) for the head: checks that both the
  parent's and the head's own `next_committee_root` equal `r`, checks the
  head's commit certificate, and requires the head timestamp to be no
  earlier than the local clock minus `wallet_head_freshness_ms`
  (60 seconds). Wallets implement only ML-DSA-44 verification and the
  block-header hash (both compiled to wasm).
- **Trust assumptions.** Confidentiality does not depend on an honest RPC
  endpoint, but it depends on two explicit assumptions:
  - *Freshness window.* A malicious endpoint can serve a head up to
    60 seconds old and so hide a committee change within that window. The
    wallet then encrypts to the previous committee; confidentiality rests
    on that committee not containing `t` colluders, and the envelope is
    rejected at inclusion because its `committee_root` no longer matches.
  - *Long-range collusion.* Keys of exited validators can still sign
    forged history. The wallet assumes that no committee after the
    checkpoint has more than two thirds of its members collude after exit
    to forge a committee-change chain. The 7-day checkpoint age is shorter
    than the exit unbonding period (7 reward epochs, about 8.75 days), so
    signers of a forged chain are still unbonding while the checkpoint is
    valid and a conflicting signature, once submitted, is double-sign
    evidence.

  Under these assumptions a malicious endpoint cannot make the wallet
  accept a forged committee; beyond them, confidentiality falls back to
  the threshold assumption of the committee concerned.

### 17.10 Known limits

1. **Early-decryption collusion bound.** Any `t = q − f` committee members
   (more than one third of the voting power for `n = 3f + 1`) can decrypt
   an envelope while it is still in the mempool, before inclusion. This
   equals the BFT liveness threshold and is below the BFT safety threshold
   (two thirds); it is the cost of this construction relative to a
   threshold-BLS scheme with `t = q`.
2. **Computational, not information-theoretic.** Because the Shamir
   coefficients are derived from `k`, threshold confidentiality is
   computational (random-oracle model, about 128-bit security against
   quantum adversaries).
3. **Authorisation.** Envelope authorisation by an account with an Ed25519
   authentication key is not post-quantum; confidentiality still is.
4. **Metadata visibility.** `payer`, `nonce` and `size_bucket` (and hence
   the envelope size) are public, as is the time an envelope is submitted. A producer can drop envelopes only on this
   metadata; the probability that a given envelope is deliberately dropped
   by Byzantine leaders for `j` consecutive heights is at most `(1/3)^j`
   while Byzantine voting power is below one third. The bound does not
   apply to congestion. Anyone can submit speculative envelopes based on
   public metadata; execution order is random and such speculation is
   bounded only by the inclusion fee. There is no forced inclusion.
5. **Plaintext exposure before execution.** Once block N is committed and
   shares are released, the decrypted transactions of block N are visible
   to the network before block N+1 executes them: normally a few hundred
   milliseconds, and up to one round change (about 8–21 seconds) if a
   Byzantine N+1 proposer delays. The on-chain order cannot change in that
   window; off-chain follow-up transactions cannot be prevented, and
   plaintext transactions of block N+1 can only follow the decrypted ones.
6. **`n = 3` exception.** With `n = 3`, `f = 0` and `t = q = 3`. A single
   validator that has received the other two shares and seen the
   plaintext can unprovably declare its share unavailable for any
   envelope, which then resolves as `Undecryptable`; by choosing which
   envelopes to void it can choose among the corresponding values of
   `seed_N`. The lane is enabled at `n = 3` as on any other size; at least
   four validators are recommended for mainnet.
7. **Leader schedule.** The leader seed is fixed to `genesis_hash`, so the
   leader sequence is predictable in advance.
8. **No forward secrecy.** ML-KEM keys are derived from REV; compromise of
   a validator's REV exposes its keys for all periods. The remedy is to
   register, for the next period, a key not derived from that REV; the
   exposure then lasts at most about one period (216,000 slots, about
   30 hours). Consensus signing keys should be derived independently of
   that REV.
9. **Deterministic encapsulation** deviates from the FIPS 203 interface
   convention (§17.5) and requires review acceptance.
10. **Cost.** Each committee member adds 1152 bytes per envelope (about
    6.5 KB for the smallest bucket at `n = 3` with an ML-DSA-44
    signature), and verifying block N+1 costs `n` re-encapsulations per
    envelope. The committee is limited to 64 members.
11. **No lane-specific slashing.** A wrong share fails its `c_x` check and
    is equivalent to no response; early share release is not attributable.
    The bond ledger is used only for double-sign and liveness slashing.

### 17.11 Public statement

Public descriptions of the lane MUST match the following text (design
§3.2) in substance and MUST NOT claim more:

> Transactions in the ACE encrypted lane stay confidential until their
> order is final, unless validators holding more than one third of the
> voting power collude. Encryption uses only the NIST-standardized
> post-quantum KEM ML-KEM-768 and symmetric primitives, and validators sign
> consensus votes and key registrations with ML-DSA-44; the confidentiality
> of an envelope does not rely on elliptic-curve or pairing assumptions,
> while the authorization of an envelope signed with an Ed25519 account key
> is not post-quantum. Execution order is randomized by the
> protocol; with four or more validators it cannot be chosen by the block
> producer, while with three validators a single validator can choose among
> a few possible orders by voiding some envelopes. Once the order is final,
> transaction contents become public shortly before execution.

The boundaries of limits 2 and 3 in §17.10 (computational threshold
confidentiality; Ed25519-authorised envelopes are confidential but their
authorisation is not post-quantum) MUST be stated wherever post-quantum
security is claimed.

### 17.12 Activation and parameters

The genesis parameter group `mev_ace_encrypted` enables the lane from
genesis, identically on testnet and mainnet; there is no node
configuration switch (design §8).

| Parameter | Suggested value | Genesis check |
|---|---|---|
| `kem_period_blocks` | 216,000 | `> 0` |
| `max_committee_size` | 64 | `1 ≤ value ≤ 64`; genesis and post-admission sets do not exceed it |
| `max_encrypted_bytes_per_block` | 8 MiB | `0 < value ≤ MAX_BLOCK_BYTES` |
| `reencap_budget_per_block` | 8192 (provisional, to be fixed by benchmark) | `≥ max_committee_size` |
| `max_pending_envelopes_per_payer` | 16 | `> 0` |
| `max_encrypted_mempool_bytes` | 256 MiB | `≥ max_encrypted_bytes_per_block` |
| `size_buckets` and bucket gas caps | 512 / 2048 / 8192 / 32768 / 131072 bytes; gas caps to be decided | byte sizes equal `ace_te::SIZE_BUCKETS`; the largest bucket with 64 entries fits in `max_encrypted_bytes_per_block` |
| `encrypted_byte_fee` | to be decided | `> 0` |

Genesis additionally requires every genesis validator to have stake
`APPROVED_VALIDATOR_STAKE`, an ML-DSA-44 consensus key and a period-0
ML-KEM-768 key with a valid registration signature, and computes the
genesis `next_committee_root` per design §4.1. `wallet_head_freshness_ms`
(60 s) and `wallet_checkpoint_max_age` (7 days) are wallet constants, not
chain parameters.

RPC methods: `ace_getEncryptionCommittee`, `ace_getCommitteeProof`,
`ace_sendEncryptedTransaction`, `ace_getEncryptedTxStatus`. The methods
`ace_submitMevCommitment` and `ace_submitMevOpening` are removed.

---

## 18. Reference

The full security analysis lives in:

> J. S. Wang, *MEV-ACE: Identity-Authenticated Fair Ordering for
> Proposer-Controlled MEV Mitigation*, April 2026.

This specification is its implementation companion. Deviations from the
paper's notation are intentional and reflect implementation requirements
(domain separation tags, length prefixes, big-endian encoding) that the
paper omits for clarity.
