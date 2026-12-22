# Kleidi Zero-Trust Specification (Draft 0.1)

> **Status:** Draft for review. No code implements this document yet.
> **Scope:** A dual-custody, hardware-attested key custody protocol for Kleidi, a provider architecture to deliver it, a threat model, and a phased plan.
> **Naming:** All names (modes, components, CLI) are working names, to be adapted as the direction firms up.
> **Related:** [kleidiv2.md](../kleidiv2.md), [tpm2.md](tpm2.md), [tpm2-evaluation.md](tpm2-evaluation.md), [architecture.md](architecture.md), [security.md](security.md)

---

## 1. Problem and Goal

Systems such as Vault, cloud KMSs and most secret managers need a **secret zero**: a first credential (token, AppRole secret-id, API key, PAT) used to obtain every other secret. That credential is stored somewhere, copied, over-shared, and leaked. Single-root alternatives have the opposite weakness: a TPM alone is exposed to physical tampering, and a remote KMS alone is exposed to credential theft and network compromise.

**Goal:** a custody model where

1. no bearer credential exists that, if stolen, unlocks anything;
2. the master seed is **never stored whole**. It exists only in volatile memory during authorized use;
3. recovering the seed requires **both** a hardware-bound local share **and** a remote authorization, so neither the hardware nor the remote authority is sufficient alone;
4. tampering with the platform makes the seed unrecoverable (fail closed);
5. a central operator can **suspend or revoke** access regardless of local hardware health;
6. non-malicious node failure is survivable (clusters), and recoverable by explicit, audited procedures.

**Non-goals (v1 of this spec):** preventing abuse by root on a *live, healthy, attested* node (see [§7](#7-threat-model), mitigated, not eliminated); replacing a general secrets platform; defending against a compromised TPM manufacturer root.

### 1.1 Design decisions (from review)

| # | Decision |
| --- | --- |
| D1 | The remote authority **authenticates the TPM itself** (remote attestation), never a stored token. |
| D2 | Stay technology-agnostic: Kleidi owns its **own peer channel, key management, and authority service**. Vault, PKCS#11, cloud KMS and HSMs are **pluggable KEK backends**, not the trust protocol. |
| D3 | "Quorum-derived local share" is a naming placeholder only. Any `t` valid shards reconstruct the same value. This spec uses **local share (L)** and a *degraded* operational state instead. |
| D4 | Nodes must survive any **non-tampering** event. Several recovery options are specified ([§6.4](#64-recovery-options)). |
| D5 | Full **CRUD** over keys, nodes, policies and bindings, with safe-by-default destructive flows and a **three-step "are you sure?"** ([§5.9](#59-safe-operations-crud-and-the-three-step-confirmation)). |
| D6 | The asset-management function is a **Kleidi management plane**, offered **self-hosted and SaaS** ([§8](#8-kleidi-management-plane)). |
| D7 | PCR binding must use **signed PCR policies** so approved OS/firmware updates do not brick custody. |
| D8 | Split with **XOR**, derive with **HKDF** (§4.2). |
| D9 | No dependency on Kubernetes (etcd) for Kleidi's own state, which avoids the cold-boot circular dependency. |
| D10 | Dependencies are MIT/Apache-2.0 and well maintained. Otherwise rewrite in Go. |

---

## 2. Terminology

| Term | Meaning |
| --- | --- |
| **Seed (S)** | 32-byte master secret. Root of all Kleidi KEKs. Never persisted whole. |
| **Local share (L)** | Random 32 bytes bound to local hardware (standalone mode) or Shamir-split across node TPMs (cluster mode). |
| **Remote share (R)** | `R = S XOR L`. Persisted only as ciphertext `R_ct`, wrapped by the Authority's KEK. |
| **Shard** | One Shamir fragment of L (cluster mode). |
| **Agent** | The Kleidi process on a node (today's `kleidi` binary). |
| **Authority** | Kleidi service that verifies attestation and unwraps R. Holds the per-device or per-cluster **KEK**. |
| **Management plane** | Authority + Fleet Registry + Policy + Approvals + Audit, self-hosted or SaaS ([§8](#8-kleidi-management-plane)). |
| **Roster** | Signed list of cluster members (EK hashes), threshold `t`, size `n`, and `epoch`. |
| **Epoch** | Monotonic version of the roster and shard set. |
| **Key ring** | The set of seed versions (`key_id`) retained so old ciphertext still decrypts. |
| **Standalone mode** | One computing device. L is sealed in its TPM. (Was "SCDM".) |
| **Cluster mode** | Multiple devices. L is Shamir-split across TPMs. (Was "MCDM".) |
| **Evidence** | TPM quote + measured-boot event log + key certification. |

---

## 3. Cryptographic Building Blocks

| Primitive | Use | Source |
| --- | --- | --- |
| CSPRNG | Seed and share generation. TPM `GetRandom` mixed with OS CSPRNG. | `crypto/rand` + `go-tpm` |
| XOR split | `R = S XOR L`. Information-theoretically secure if L is uniform. | In-house (trivial, tested) |
| HKDF-SHA256 | Derive per-version, per-purpose keys from S with domain separation. | Go stdlib `crypto/hkdf` |
| AES-256-GCM | Envelope wrap of R, state AEAD, key-ring. | Go stdlib |
| Shamir secret sharing | `t`-of-`n` split of L (cluster mode). | **In-house Go** (see §9.2) |
| Feldman/Pedersen VSS | Verifiable shares for proactive resharing (Phase 3). | In-house or vetted MIT/Apache lib (spike) |
| TPM 2.0 | Seal, quote, certify, NV counter, credential activation. | `github.com/google/go-tpm` (Apache-2.0) |
| Attestation helpers | EK cert chain, event-log replay, quote verify. | `go-attestation`, `go-tpm-tools` (Apache-2.0, to be vetted) |
| HPKE / ECIES | Encrypt R and shards **to a TPM-certified ephemeral key**. | Go stdlib `crypto/hpke` / `crypto/ecdh` (or `crypto/ecdh` + HKDF + AEAD) |

---

## 4. Protocol

### 4.1 Overview

```text
                 Seed S (volatile only)
                          │
            ┌─────────────┴─────────────┐
            │  S = L XOR R              │
     Local share L                Remote share R
  TPM-sealed against        wrapped by Authority KEK, released
  signed PCR policy         only to a TPM that proves its state
  (cluster: t-of-n shards
   in n different TPMs)
```

`S` is reconstructed only if **(a)** L is recovered (the local TPM or a quorum of attested peer TPMs agree the platform is unmodified) **and** **(b)** R is released (the Authority verifies fresh attestation and policy and the KEK is not suspended).

### 4.2 Key hierarchy

```text
S  (32 B, random)           one S per key version (key_id)
 └─ HKDF(S, "kleidi/kek/v1" || key_id || purpose)   ->  KEK_k   (KMSv2 KEK)
 └─ HKDF(S, "kleidi/check/v1")[:16]                 ->  key-check value (verifies S rebuilt correctly)
 └─ HKDF(S, "kleidi/state/v1")                      ->  state AEAD key (key ring / audit)
```

* **Refinement:** the seed is generated first and split (`R = S XOR L`); HKDF is applied to **S**, not to `L || R`. Re-splitting with fresh `L'`, `R'` therefore **does not change S or any derived key**. This enables share refresh and re-custody ([§4.9](#49-rebalance-reshare-and-re-custody)) without re-encrypting data.
* Each rotation creates a **new S** (new `key_id`, KMSv2 `Status.key_id`). Old versions stay in the key ring with their own custody records until retired.

### 4.3 Custody record (on-disk state)

One record per key version, stored under `/var/lib/kleidi/custody/` (not in etcd).

```text
CustodyRecord {
  version, key_id, mode (standalone|cluster), created_at, state (active|retired|suspended|...)
  kdf     { alg: "HKDF-SHA256", info_version, check_value }
  local   { sealed_blob | {shard_index, sealed_shard}, pcr_policy_ref, epoch }
  remote  { authority_id, device_or_cluster_id, wrapped_share (R_ct), kek_ref }
  roster_ref (cluster) | tpm_nv_counter_ref
}
```

`R_ct` and sealed blobs are ciphertext and safe to back up and replicate.

### 4.4 Enrollment (identity without secret zero)

No enrollment token exists. Identity is the **EK** (Endorsement Key). The operator verifies it **out of band**, like an SSH host-key fingerprint.

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent (node)
    participant T as Node TPM
    participant AU as Authority
    participant O as Operator

    A->>T: Create AK under EK, read EK cert
    A->>AU: EnrollRequest(EK cert, AK public, device facts)
    AU->>AU: Verify EK cert chain to configured TPM CA bundle (or pre-registered EK hash)
    AU->>T: MakeCredential challenge (via Agent)
    T-->>AU: ActivateCredential proof (AK resident with EK)
    AU-->>A: Pending, claim code derived from AK name
    A->>O: Display claim code and EK fingerprint
    O->>AU: Approve device (claim code, policy, key scope)
    Note over O,AU: Destructive/high-impact ops use 3-step confirmation (5.9)
    AU->>AU: Register device (EK hash, AK, policy ref, KEK ref)
    AU-->>A: EnrollmentRecord, signed by Authority, reference PCR policy
```

* **Trust anchors are configurable per environment:** manufacturer EK CA chains for physical TPMs, the cloud provider's vTPM EK CA for cloud VMs, or an explicit pre-registered EK hash list (e.g. from procurement).
* **vTPM caveat:** a vTPM is trusted only as far as the hypervisor. Confidential VMs (SEV-SNP/TDX) with a vTPM raise the bar, and are recommended.

### 4.5 Generate, split, seal (standalone mode)

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent
    participant T as Node TPM
    participant AU as Authority
    participant D as Local disk

    A->>T: GetRandom, mix with OS CSPRNG
    A->>A: S = random(32), L = random(32), R = S XOR L
    A->>T: Seal(L) under SRK with signed-PCR policy (PolicyAuthorize)
    T-->>A: sealed_L
    A->>AU: Wrap(R, device_id, key_id) with Evidence (quote + log)
    AU->>AU: Verify evidence and policy, wrap R under device KEK
    AU-->>A: R_ct
    A->>D: Write CustodyRecord {sealed_L, R_ct, check_value}
    A->>A: Derive KEKs from S, zeroize S, L, R
```

### 4.6 Reconstruct (standalone mode), the attested unwrap

The unwrap is the core of D1. R is returned encrypted to a key that **lives in the requesting TPM** and is certified by the AK. A network attacker, or software impersonating the node, cannot use it.

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent
    participant T as Node TPM
    participant AU as Authority

    A->>T: Unseal(sealed_L) under PCR policy
    alt PCR state differs from policy
        T-->>A: Failure, fail closed
    else PCR state valid
        T-->>A: L
    end
    A->>AU: UnwrapBegin(device_id, key_id)
    AU-->>A: nonce, revocation_epoch
    A->>T: Create ephemeral decrypt key E (fixedTPM, PCR-policy bound)
    A->>T: Quote(AK, PCRs, nonce || H(E_pub)) and Certify(AK, E)
    A->>AU: UnwrapComplete(R_ct, quote, event log, cert(E))
    AU->>AU: Verify AK sig, nonce, PCRs vs policy, event log replay
    AU->>AU: Check device not revoked, KEK active, revocation_epoch current
    AU->>AU: R = Unwrap(R_ct) under KEK
    AU-->>A: HPKE-Encrypt(R) to E_pub, lease_ttl
    A->>T: Decrypt with E
    A->>A: S = L XOR R, verify check_value, derive KEKs, mlock, zeroize L and R
```

**Memory handling for S/KEKs:** `mlock`, `PR_SET_DUMPABLE=0`, `MADV_DONTDUMP`, no swap, explicit zeroization on shutdown and lease expiry, no secrets in logs, env vars or command lines.

**Lease modes (policy):**

| Mode | Behavior | Trade-off |
| --- | --- | --- |
| `boot-only` (default) | Authority needed only to (re)start the agent. | Revocation takes effect at next restart. An Authority outage never stops a running cluster. |
| `leased` | Agent re-attests and renews every `lease_ttl`. On failure it zeroizes S and reports unhealthy. | Strongest kill switch. Authority outage becomes a service outage after TTL. Needs HA Authority. |
| `grace-cache` (optional) | Short TPM-sealed lease cache permits restart during an Authority outage for ≤ N minutes. | Weakens revocation by N minutes. Explicit policy only. |

### 4.7 Cluster mode: generate, split, distribute

Cluster mode splits **L** with Shamir `t`-of-`n` over the roster. **R remains a single remote share.** Example: `n = 5`, `t = 3`.

```mermaid
sequenceDiagram
    autonumber
    participant D as Dealer agent (node 1)
    participant P as Peers 2..n (agents + TPMs)
    participant AU as Authority

    D->>D: Verify roster (signed by Authority), epoch e
    D->>P: Attested channel, mutual quote verification against roster policy
    D->>D: S, L random, R = S XOR L, shards = Shamir(L, t, n)
    loop each member i
        D->>P: Shard_i encrypted to member i's TPM-certified key
        P->>P: Seal(Shard_i) under signed-PCR policy, tag epoch e
        P-->>D: Signed receipt (member, epoch, shard digest)
    end
    D->>AU: Wrap(R, cluster_id, key_id, roster epoch e) with Evidence
    AU-->>D: R_ct
    D->>P: Replicate CustodyRecord (R_ct is ciphertext, safe to copy)
    D->>D: Derive KEKs, zeroize S, L, R, all shards
```

**Dealer trust:** the dealer briefly holds S and all shards inside an attested agent process. A dealer-free generation (distributed key generation, Pedersen DKG) is a later hardening option ([§10](#10-phased-delivery-plan), Phase 3 spike).

### 4.8 Cluster mode: reconstruct and recover

```mermaid
sequenceDiagram
    autonumber
    participant X as Restarting agent X
    participant P as >= t-1 peers
    participant AU as Authority

    X->>P: Mutually attested connection (roster epoch e)
    P->>P: Verify X quote vs roster policy, X not revoked, epoch current
    P->>P: Unseal own shard under PCR policy
    P-->>X: Shard encrypted to X's certified TPM key
    X->>X: Add own shard, Shamir-combine, L, verify
    X->>AU: UnwrapBegin / UnwrapComplete (same as 4.6)
    AU-->>X: R encrypted to X's TPM key
    X->>X: S = L XOR R, verify check_value
    Note over X,P: Peers need only the agent running, not S nor Kubernetes. Full cold boot works with >= t agents up.
```

* **Degraded state:** reconstruct succeeds with only `t` of `n` shards. Agents then raise `degraded` (metric/alert) and, per policy, start recovery ([§4.9](#49-rebalance-reshare-and-re-custody), [§6.4](#64-recovery-options)). This replaces the previous "quorum-derived share" label (D3).
* **Peer admission:** a peer releases a shard only to a node that is in the current roster, passes quote verification, and is not revoked. The roster is signed by the Authority (or by a quorum of members in self-sufficient mode).

### 4.9 Rebalance, reshare and re-custody

Two operations are distinct:

| Operation | Changes | Purpose | Seed exposure |
| --- | --- | --- | --- |
| **Refresh / reshare** | New polynomial and **new shards for the same L**, new `n`, `t`, epoch | Node loss, node add, shard invalidation after membership change | None to any single node with VSS/resharing (Phase 3). Interim: a dealer holds L briefly. |
| **Re-custody** | **New L' and R'** (`R' = S XOR L'`), same S | A node is quarantined/removed and old shards must be useless even in same-epoch combination, or Authority KEK change | S held briefly in one attested agent. |
| **Rotation** | New S (new `key_id`) | Suspected live exposure, scheduled hygiene | n/a (new key version) |

```mermaid
sequenceDiagram
    autonumber
    participant S1 as Survivors (>= t)
    participant N as New or remaining members
    participant AU as Authority
    participant M as Management plane

    M->>S1: Roster change proposal (remove failed nodes, add replacement), signed
    Note over M: Approval per 5.9 (plan, acknowledge, approve)
    S1->>S1: Verify >= t shards available, attested
    S1->>S1: Reshare: zero-constant polynomial refresh (new shards, same L)
    S1->>N: New shards encrypted to each member's TPM key, tag epoch e+1
    N->>N: Seal shards, return signed receipts
    S1->>AU: Commit roster e+1 (signed), Authority records new epoch
    S1->>S1: After all receipts: delete epoch e shards, bump TPM NV counter
    Note over S1,N: Epoch e shards cannot combine with epoch e+1 shards
```

**Rules**

* **Threshold floor:** `t_min` is policy (default `ceil(n_original / 2) + 1`, never below 2). Lowering `t` below the floor needs an explicit three-step approval.
* **Two-phase:** `prepare` (write new shards) → `commit` (switch epoch) → `cleanup` (delete old). Failure at any step keeps epoch `e` valid.
* **Rollback protection:** each agent stores `epoch` in a **TPM NV monotonic counter**. Restoring old sealed state from backup cannot downgrade the epoch.
* **Quorum exhaustion:** reshare must occur before losing `t` nodes. See [§6.4](#64-recovery-options) for the safety nets that remain if it does not.

### 4.10 Revoke

```mermaid
sequenceDiagram
    autonumber
    participant M as Management plane
    participant O as Operator (+ approver)
    participant AU as Authority
    participant AG as Agents and peers

    M->>M: Detect compromise (attestation mismatch, health, operator report)
    M->>O: Alert with recommended action
    O->>M: Suspend device/cluster (3-step flow, 5.9)
    M->>AU: Suspend KEK, bump revocation_epoch
    AU-->>AG: Next UnwrapBegin or lease renewal rejected
    AG->>AG: Peers refuse shards to revoked members (signed roster/epoch)
    AG->>AG: leased mode: zeroize S at lease expiry
    opt Live exposure suspected
        O->>M: Rotate seed (new key_id) and re-encrypt data
        M->>AG: Re-custody and rotation workflow
    end
    opt After cool-off, confirmed
        O->>M: Destroy KEK (irreversible, 3-step, second approver)
    end
```

**What revocation does and does not do:** it prevents future recovery of S (restart, rebuild, copied disk, new node). It does **not** erase a seed already in a compromised live node's memory. Containment therefore also requires **rotation** and re-encryption of data under the new key (e.g. Kubernetes Secret rewrite).

---

## 5. Components and Interfaces

### 5.1 Agent

The existing `kleidi` binary extended with the custody layer. Runs as `kleidi.service` (systemd, `Type=notify`) or a static pod. Frontends: KMSv2 gRPC (today). A generic local API is future work.

### 5.2 Authority

Single Go binary, self-hosted first (`kleidi-authority`):

* enrollment (EK verification, credential activation, claim codes);
* evidence verification (AK signature, nonce, PCR policy, event-log replay);
* `Wrap` / `Unwrap` of R under per-device or per-cluster KEK;
* roster signing, revocation epoch, lease issuance;
* audit log;
* **pluggable KEK backends** (D2): `local` (software KEK sealed to the Authority host's TPM), `hvault` (Transit), `pkcs11` (HSM/SoftHSM), `cloudkms` (later). The backend only wraps/unwraps. The **attestation protocol is Kleidi's own**.

### 5.3 Kleidi peer channel

gRPC over mTLS between agents:

* node certificates derived from the TPM AK (key never leaves the TPM), validated against the signed roster rather than a public CA;
* messages: `ShardRequest`, `ShardDeliver`, `ReshareProposal/Prepare/Commit`, `Heartbeat`, `RosterSync`;
* **no dependency on the Kubernetes API, etcd, or DNS service discovery** (D9). Peers come from the roster (addresses are static or announced by the management plane).

### 5.4 State store

Local, per node: `/var/lib/kleidi/custody/*.record` plus sealed blobs, AEAD-protected and versioned. Replication of non-secret ciphertext between peers is done over the peer channel.

### 5.5 Audit log

Append-only, hash-chained entries signed by the agent's AK (and by the Authority for its decisions). Exported via the existing OpenTelemetry/Prometheus plumbing and optionally to syslog/SIEM.

### 5.6 CLI and API

`kleidictl` (working name) over the Authority/management API and local agent socket. All write operations go through the safe-operations framework (§5.9).

### 5.7 Policy

```text
Policy {
  pcr_policy: signed PCR policy (PolicyAuthorize) with signing key held by the policy authority
  reference_values: allowed {firmware, bootloader, kernel, kleidi binary} measurement sets
  mode: standalone | cluster, t, n, t_min
  lease: boot-only | leased(ttl) | grace-cache(max)
  recovery: [ options enabled, see 6.4 ]
  approvals: who may approve what, quorum, cool-off durations
}
```

**Signed PCR policies (D7):** the policy authority signs "PCR set X is acceptable" for each approved update. Sealed objects use `PolicyAuthorize`, so a signed update does not re-seal the blob. Tamper without a valid signature still fails closed.

### 5.8 Authenticating the Authority to the agent

The Authority's TLS identity is pinned at enrollment (and rotated by signed updates). A public CA is not trusted for this channel.

### 5.9 Safe operations (CRUD) and the three-step confirmation

All resource types (**Key**, **Node/Device**, **Cluster/Roster**, **Policy**, **Authority binding**, **Operator/Approver**, **Escrow**) support Create, Read, Update, Delete with these invariants:

* **Read never returns secret material**, only metadata, state, health, and dependency graph.
* **Update** of security-relevant fields (policy, threshold, PCR reference) is **staged** (propose → verify → activate) with a dry-run.
* **Delete is a lifecycle**, not a command:

```mermaid
stateDiagram-v2
    [*] --> Active
    Active --> Suspended: suspend (reversible, immediate)
    Suspended --> Active: resume
    Suspended --> PendingDestroy: request destroy (3-step)
    PendingDestroy --> Suspended: cancel (anytime during cool-off)
    PendingDestroy --> Destroyed: cool-off elapsed + approval
    Destroyed --> [*]
```

**Three-step confirmation** for every destructive or weakening operation (suspend of a cluster, destroy, threshold lowering, escrow removal, policy loosening, authority unbind):

| Step | What happens |
| --- | --- |
| **1. Plan (dry-run)** | The system prints a **blast-radius report**: which keys, nodes, clusters and data stores depend on the resource, quorum impact (`t`, `n`, floor), last verified backup/escrow, whether recovery is still possible, and what is irreversible. A **plan hash** is produced. No change is made. |
| **2. Acknowledge** | The operator re-types the exact resource ID and operation (not "y"), and receives a single-use, time-limited token bound to the plan hash. If the state changed since step 1, the token is rejected and the plan is regenerated. |
| **3. Approve and execute** | For destroy-class operations, a **second, different operator** approves (4-eyes). Execution is delayed by the **cool-off** (default 7 days, configurable) and can be cancelled until then. Reversible operations (suspend) execute immediately after step 2 and can be reversed. |

**Hard guardrails**

* The last remaining recovery path (escrow or quorum) cannot be removed without an explicit override flag that is itself logged.
* Rate limits on destructive operations. Anomalous bursts auto-lock approvers pending review.
* Every step is audit-logged with operator identity, plan hash, and outcome.
* **Break-glass** is a documented, separately-credentialed, audited path. It still honors cool-off for destroy.

---

## 6. Provider Architecture

### 6.1 Layering

```mermaid
flowchart TD
    subgraph Frontends
        KMS["KMSv2 gRPC (today)"]
        GEN["Generic local API (future)"]
    end
    subgraph Core
        P["core.Provider (existing)"]
        KR["Key ring and rotation"]
    end
    subgraph Custody["custody (new)"]
        CM["Custody Manager"]
        SP["Splitter: XOR, Shamir"]
        DV["Deriver: HKDF"]
        LC["LocalCustodian: TPM seal, shards"]
        RC["RemoteCustodian: Authority client"]
        PC["Peer channel (cluster)"]
        ST["State store + NV counter"]
        AT["Attester: quote, certify"]
        AUD["Audit"]
    end
    subgraph Backends
        TPM["tpm2 (existing, go-tpm)"]
        AUTH["kleidi-authority"]
        KEK["KEK backends: local, hvault, pkcs11, cloudkms"]
    end
    KMS --> P --> CM
    GEN --> CM
    CM --> KR
    CM --> SP
    CM --> DV
    CM --> LC --> TPM
    CM --> RC --> AUTH --> KEK
    CM --> PC
    CM --> ST
    LC --> AT --> TPM
    CM --> AUD
```

### 6.2 Proposed Go interfaces (sketch, not final)

```go
// package custody

// Splitter turns a secret into shares and back (xor, shamir).
type Splitter interface {
    Split(secret []byte, p SplitParams) ([]Share, error)
    Combine(shares []Share) ([]byte, error)
}

// Sealer binds a secret to local hardware state.
type Sealer interface {
    Seal(ctx context.Context, secret []byte, pol SealPolicy) (Blob, error)
    Unseal(ctx context.Context, b Blob) ([]byte, error)
}

// Attester produces evidence from the local TPM.
type Attester interface {
    Evidence(ctx context.Context, nonce []byte, pcrs []int) (Evidence, error)
    CertifiedEphemeralKey(ctx context.Context, nonce []byte) (EphemeralKey, error)
}

// RemoteCustodian is the Authority client. Returns R encrypted to the TPM key.
type RemoteCustodian interface {
    Wrap(ctx context.Context, req WrapRequest, ev Evidence) (WrappedShare, error)
    Unwrap(ctx context.Context, w WrappedShare, ev Evidence, e EphemeralKey) (EncryptedToTPM, error)
    Status(ctx context.Context) (RemoteStatus, error)
}

// PeerChannel carries shard and reshare traffic between agents (cluster mode).
type PeerChannel interface {
    RequestShards(ctx context.Context, epoch uint64, from []MemberID) ([]EncryptedShard, error)
    Reshare(ctx context.Context, p ResharePlan) error
}

// Manager composes the above and implements the seed lifecycle.
type Manager interface {
    Generate(ctx context.Context) (KeyID, error)
    Reconstruct(ctx context.Context, id KeyID) (SecretHandle, error)
    Rotate(ctx context.Context) (KeyID, error)
    Reshare(ctx context.Context, plan ResharePlan) error
    Recustody(ctx context.Context, id KeyID) error
}
```

A new `core.Provider` implementation (working name `custody` or `dual`) wraps `Manager` and exposes KMSv2 (`Status`, `Encrypt`, `Decrypt`) exactly as the `tpm2` provider does today.

### 6.3 Mapping onto the existing code

| New capability | Reuses | New work |
| --- | --- | --- |
| Local seal | `internal/providers/tpm2` SRK/seal, ADR-8 PCR policy | Signed-PCR (`PolicyAuthorize`), NV counter, quote/certify |
| Remote custody | `hvault`, `pkcs11` as **KEK backends** | `kleidi-authority`, attestation verifier, HPKE-to-TPM-key response |
| Key ring and rotation | tpm2 versioned KEK history | Per-version custody records |
| Escrow | PBKDF2 + AES-GCM escrow (`TestTPM2DisasterRecoveryEscrow`) | Escrow of **L** (not S), custodian split |
| Packaging | `deploy/systemd`, nfpm | Authority unit, `kleidictl`, peer-channel ports |
| Observability | OTel, Prometheus | Custody/attestation/epoch metrics |

> **Note on Vault:** Vault has no native TPM-quote auth. In this design Vault Transit is a KEK backend behind `kleidi-authority`, which performs the attestation. A weaker interim ([§10](#10-phased-delivery-plan), Phase 1a) uses mTLS to Vault with a TPM-resident client key. That proves possession of the *device* but not its *software state*.

### 6.4 Recovery options

**Classification first.** The system distinguishes:

| Class | Evidence | Policy |
| --- | --- | --- |
| **Failed** | Silent, power/TPM/disk failure, no attestation mismatch | Recoverable by the options below |
| **Tampered** | Quote invalid, PCR/event-log mismatch, failed credential activation, integrity alarms | **Quarantine**, no recovery of that node, re-custody and optionally rotation |

A silent node is only "suspected failed" until an operator **fences** it (confirms it is down or retires its enrollment, via the 3-step flow). If it later reappears, its old shard is already excluded by the new epoch.

| Option | Applies | Description | Notes |
| --- | --- | --- | --- |
| **R1. Auto/approved reshare** | Cluster | With `>= t` survivors, reshare to the remaining/replacement members. | Default for cluster mode. Approval or automatic by policy. |
| **R2. Witness / spare nodes** | Cluster | Extra enrolled members in other failure domains hold shards so `n` is larger than active nodes (e.g. 5 active + 2 witnesses; `t=4` of 7). | Increases tolerated simultaneous loss. Witnesses need not run workloads. |
| **R3. Offline escrow of L** | Both | L is split `m`-of-`k` among human/HSM custodians (or PBKDF2 passphrase, as today). **Alone it is useless**: R still needs the Authority. | Restores after total loss. Dual custody is preserved because R is still required. |
| **R4. TPM/host replacement** | Standalone | New TPM enrolled and approved, L recovered from escrow (R3), re-sealed to new TPM, R re-wrapped for the new device. | The only recovery path for a single device. Without R3 enabled, device loss means data loss by design. |
| **R5. Authority-side rebinding** | Both | Authority rebinds `R_ct` from a failed device to a replacement after approvals. | Never gives the Authority L. It cannot decrypt anything alone. |
| **R6. Dealer-free regeneration** | Cluster (later) | DKG-based resharing without ever reconstructing L in one place. | Phase 3 spike. |

> **Intentionally excluded:** escrowing L (or S) **to the Authority in a form the Authority can decrypt**. That would collapse dual custody into single custody.

Default per mode: standalone, **R3 + R4** (recommended on); cluster, **R1 + R3**, with R2 for larger sites.

---

## 7. Threat Model

### 7.1 Assets

`S`, `L`, shards, `R`, `R_ct`, Authority KEK, EK/AK, signed roster and policy, PCR-policy signing key, audit log, approver identities.

### 7.2 Trust assumptions

* TPM correctly implements TPM 2.0 and its EK certificate chains to a trusted CA (or the EK was registered via a trusted channel).
* Go stdlib and chosen libraries are correct.
* The Authority is operated honestly, **or** its compromise is bounded (it holds the KEK but never L).
* Operators' approval identities (including 4-eyes) are not simultaneously compromised.

### 7.3 Adversaries and outcomes

| # | Adversary / event | Outcome | Why | Residual risk |
| --- | --- | --- | --- | --- |
| T1 | Stolen disk / VM image / backup | **Protected** | L sealed to a TPM that is not there. `R_ct` unusable without Authority. | None for data at rest. |
| T2 | Stolen server (powered off, TPM intact) | **Protected if PCR/signing policy holds, and revocation is applied** | Needs booting the same software state **and** an Authority unwrap, which operator suspends. | Window before the theft is noticed in `boot-only` mode when attacker boots the **same** signed software. Mitigate: suspend on report, optional PIN/`PolicyAuthValue`. |
| T3 | Stolen operator/CI/API credentials | **No impact on custody** | Custody uses no bearer credentials. Management ops need approvals (4-eyes). | Compromised approver pair can suspend or schedule destroy. Cool-off gives time to cancel. |
| T4 | Network attacker (MITM, replay) | **Protected** | Pinned TLS, fresh nonce, quote bound to nonce and ephemeral key, R encrypted to TPM-resident key. | DoS. |
| T5 | Compromised/malicious Authority operator (incl. SaaS staff) | **Cannot recover S alone** | Holds KEK, not `L` or `R_ct` (agent-held). Cannot produce valid attestation without the hardware. | Can **withhold** service or approve rogue devices. Mitigate with customer-held KEK (BYOK), audit, and enrollment approvals on customer side ([§8](#8-kleidi-management-plane)). |
| T6 | Evil maid / firmware / bootloader / kernel tamper | **Protected (fail closed)** | PCR change blocks local unseal and Authority policy check. | Attack that restores PCRs from a compromised-but-signed image. Mitigate via reference-value hygiene, secure boot, revocation of vulnerable versions. |
| T7 | Physical TPM attack (bus sniffing, fault injection) | **Reduced** | Cluster mode: attacker needs `t` TPMs **and** the Authority. | Discrete-TPM bus sniffing in standalone mode exposes L during unseal. Prefer fTPM/SPI with encrypted sessions (parameter encryption), CVMs. |
| T8 | `t-1` nodes fully compromised | **Protected** | Insufficient shards. | n/a |
| T9 | `>= t` nodes compromised (live or physically) | **L obtained, S not** | R requires Authority and attestation. | Live nodes that are still attested **can** request R. Detect and suspend quickly. |
| T10 | Live root on a healthy attested node | **Not prevented** | Root can ask the agent or read memory. | Mitigate (below). |
| T11 | Authority KEK + all agent disks stolen | **S recoverable only with L** | L requires TPMs. | Escrow of L (R3) must be protected as a separate custody. |
| T12 | State rollback (restore old blobs/roster) | **Protected** | TPM NV counter for epoch, Authority `revocation_epoch`. | NV counter loss on TPM reset. Re-enroll. |
| T13 | Rogue or mistaken administrator | **Constrained** | Three-step flow, 4-eyes, cool-off, last-recovery guardrail. | Two colluding approvers. |
| T14 | Malicious peer / dealer | **Bounded** | Mutual attestation, signed roster, VSS (Phase 3). Dealer exposure only inside attested agent. | Phase 2 dealer holds L briefly, DKG later. |
| T15 | Authority down or unreachable | **Availability impact** | `boot-only` mode keeps running nodes up. | Cold start blocked. HA Authority, `grace-cache`. |
| T16 | PCR brittleness (update bricks custody) | **Mitigated** | Signed PCR policies, staged policy update (D7). | Mistakes in policy signing. Test channel and canary. |

### 7.4 Mitigating live compromise (T10)

A management plane **reduces** the risk but cannot eliminate it, because a healthy attested host can legitimately use the seed.

| Control | Effect |
| --- | --- |
| Continuous attestation (heartbeats with fresh quotes, optionally IMA/runtime measurement) | Detects drift **after** boot. Triggers auto-suspend. |
| `leased` mode with short TTL | Compromised node loses S within TTL after suspend. |
| Anomaly rules (unusual request rate, new source, off-hours) | Early warning to the management plane. |
| Automatic **rotation** + re-encryption on confirmed compromise | Restores confidentiality of **future** data and shrinks exposure of old DEKs. |
| Process hardening (non-dumpable, seccomp/AppArmor/SELinux, systemd sandboxing, dedicated user) | Raises cost of memory read. |
| Scope: per-purpose derived keys | Limits what a single stolen KEK exposes. |

**Residual:** data and keys exposed *before* detection remain exposed. This is explicitly out of the guarantees.

---

## 8. Kleidi Management Plane

### 8.1 Responsibilities

| Component | Function |
| --- | --- |
| **Authority** | Attestation verification, wrap/unwrap, KEK custody, roster and lease signing. |
| **Fleet registry** | Inventory of agents, mapping of **hardware IDs (EK hash) ↔ node ↔ cluster ↔ Authority/KEK**. Health, version, last attestation. |
| **Policy engine** | Reference values, signed PCR policies, thresholds, lease modes, recovery options. |
| **Approvals/workflow** | Three-step flow, 4-eyes, cool-off, break-glass. |
| **Audit** | Hash-chained, exportable, verifiable log. |
| **API / CLI / UI** | `kleidictl`, gRPC/REST, optional web console. |

**Design rule:** **control plane vs data plane**. Running agents depend on the Authority only for start-up and (if enabled) lease renewal. A management UI outage never stops a running cluster.

### 8.2 Deployment topologies

| Topology | Control plane | Authority + KEK | Best for |
| --- | --- | --- | --- |
| **A. Self-hosted** | Customer | Customer | Regulated, air-gapped, sovereign |
| **B. SaaS** | Kleidi-operated, multi-tenant | Kleidi-operated, **per-tenant KEK wrapped by customer-managed key (BYOK/CMK)** in the customer's KMS/HSM | Fast adoption, small teams |
| **C. Hybrid** | SaaS (registry, policy, UI, approvals) | **Customer-hosted Authority** | Central visibility, customer-held custody |

### 8.3 SaaS security properties

* The SaaS holds **neither L nor `R_ct`** (those stay on agents and, optionally, escrow custodians). Compromise of SaaS alone cannot reconstruct S (T5).
* With **BYOK/CMK**, each unwrap calls the customer's key service, so the customer can revoke independently of Kleidi (a customer-side kill switch).
* Approvals can be **signed on the customer side** (approver keys held by the customer), so the SaaS cannot forge approvals.
* Tenant isolation: per-tenant KEK, per-tenant audit chains, per-tenant policy signing key.
* **Bootstrapping the Authority's own root** (self-hosted): its KEK is protected by an HSM/Vault/cloud KMS backend or by a Kleidi cluster-mode custody with a **separate, offline-anchored root ceremony**, which terminates the "who protects the protector" recursion.

---

## 9. Implementation Considerations

### 9.1 Compatibility

* KMSv2 behavior unchanged: `key_id`, `Status`, `Encrypt`, `Decrypt` semantics, rotation visibility. Existing `tpm2`, `hvault`, `pkcs11` providers stay and continue to work. The custody provider is opt-in.
* Provider selection and config added to the existing config file schema with versioning.

### 9.2 Dependencies and licensing (D10)

| Need | Choice | License | Note |
| --- | --- | --- | --- |
| TPM | `github.com/google/go-tpm` | Apache-2.0 | Already in use |
| Attestation | `github.com/google/go-attestation`, `go-tpm-tools` | Apache-2.0 | Vet maintenance status in Phase 1 spike |
| KDF/AEAD/HPKE | Go stdlib | BSD-3 (Go) | Stdlib only |
| gRPC, protobuf | existing | Apache-2.0 / BSD-3 | Already in use |
| Shamir | **In-house** | MIT/Apache (project) | HashiCorp's `shamir` is MPL-2.0: not used |
| VSS / resharing | In-house or vetted MIT/Apache lib | n/a | Phase 3 spike |
| Vault client (backend only) | `hashicorp/vault/api` | MPL-2.0 | Pre-existing. Isolated to the `hvault` backend. Review against the project rule |

**Shamir field choice (open):** GF(2^8) is simplest. A prime field (e.g. P-256 scalar field) supports Feldman VSS and proactive refresh with verifiability. Recommendation: decide in the Phase 2 spike and use the **final** field from the start to avoid a wire-format change.

### 9.3 Testing (hard requirement)

* **Unit tests** for every package (splitter property tests: any `t` of `n` combine, any `t-1` reveal nothing testable, tamper detection), run with `-race`.
* **swtpm integration tests** for seal/unseal, PCR drift, quote/certify, NV counter, credential activation.
* **Negative tests:** replayed nonce, wrong AK, revoked device, stale epoch, tampered blob, wrong PCRs, truncated state.
* **Fuzzing** of record/wire parsers.
* **Multi-node harness:** 3-, 5- and 7-node `swtpm` clusters with partitions, node loss, replacement, reshare, cold-start.
* **QA matrix** extension of `docs/resilience-dr-test-matrix.md` and `scripts/qa/*`, including real hardware (`HW-*`).
* `go vet`, `gosec` (0 issues), `grype`, CGO and non-CGO builds in CI.

---

## 10. Phased Delivery Plan

| Phase | Name | Delivers | Exit criteria |
| --- | --- | --- | --- |
| **1a** | Interim | Standalone custody: XOR split + HKDF, `tpm2` local seal, `hvault` as direct remote with TPM-resident mTLS key. | Unit + swtpm tests pass. Documented as *device-possession only*, not state attestation. |
| **1** | **Standalone mode** | Custody package, signed-PCR policy, `kleidi-authority` v0 (enrollment, credential activation, quote verification, TPM-bound unwrap, KEK backends `local`/`hvault`/`pkcs11`), `custody` KMSv2 provider, NV-counter rollback protection, escrow of L (R3/R4), `kleidictl` with safe CRUD and 3-step flow, audit log, lease modes, systemd packaging. | Negative-test suite green. e2e on kind + `.deb`/`.rpm` VMs. Real TPM validation (`HW-*`). `gosec`/`grype` clean. |
| **2** | **Cluster mode** | Shamir shards, signed roster, Kleidi peer channel (TPM-bound mTLS), peer attestation, quorum reconstruct, cold-boot recovery, failure classification, recovery options R1, R2, R3, replacement-node enrollment. Dealer-based generation. | 3/5/7-node harness green incl. partitions and full cold boot. No Kubernetes dependency. Threshold-floor and rollback tests. |
| **3** | **Proactive resharing** | Verifiable shares, share refresh (same L), re-custody (new L/R), dynamic rebalancing, epochs with two-phase commit, optional dealer-free DKG (R6). | Property tests: old-epoch shards cannot combine with new. No single node sees L during reshare. Chaos tests (crash mid-reshare). |
| **4** | **Management plane** | Fleet registry, continuous attestation, policy engine, approval workflow (4-eyes, cool-off), revocation automation, HA Authority, self-hosted and SaaS topologies (BYOK, hybrid), web console, SIEM export. | Multi-tenant isolation tests. Customer-side revoke drill. Live-compromise response drill (suspend → rotate → re-encrypt). |
| *Later* | Generic frontends | Local API and integrations (systemd credentials, LUKS, SOPS/age, Vault/OpenBao auto-unseal, SPIRE TPM attestor, SSH CA) built on the custody core. | Out of scope for this spec. |

> **Note:** the safe-CRUD/3-step mechanics ship in Phase 1 (local, single-operator, with cool-off). Phase 4 adds the multi-operator approval workflow and fleet-wide revocation.

---

## 11. Open Questions

1. **Shamir field** (GF(2^8) vs prime field) and VSS library vs in-house.
2. **Authority HA design** (Raft vs external database), and the root ceremony for the self-hosted Authority's own KEK.
3. **Default lease mode** for Kubernetes control planes (`boot-only` recommended).
4. **Approval identity** for operators: OIDC, hardware tokens (FIDO2), or both.
5. **vTPM policy:** which cloud EK trust anchors ship by default, and whether CVM attestation (SEV-SNP/TDX) is required in SaaS.
6. **Peer-channel discovery** in dynamic environments (static roster addresses vs announced by management plane).
7. **Final working names** for the mode, the custody provider, and the CLI.
