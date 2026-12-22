# NEXUS-Q — Security Model

> **Status:** Living reference document
> **Audience:** Contributors, security reviewers, architects
> **Scope:** Security guarantees, trust components, session and audit model

---

## 1. Purpose

This document specifies **the security model of NEXUS-Q**: what it means
for the system to be "secure", which components are trusted, how sessions
and authorization work, and how the audit chain provides tamper-evidence.

Where `THREAT_MODEL.md` says "against whom we protect", this document
says "how the protection is organized".

---

## 2. Definitions

### 2.1 What "secure" means here

NEXUS-Q is **secure** if, under the assumptions in
`THREAT_MODEL.md` §8 and the trust model in §3 below:

1. Confidentiality holds: data encrypted under a key cannot be read by
   anyone who does not possess the key.
2. Integrity holds: any modification of protected data is detected
   before the data is used.
3. Authenticity holds: signatures verify only for the actual signer.
4. Availability holds: operations fail closed, never open.
5. Auditability holds: security-relevant events are recorded and cannot
   be tampered with undetectably.

Each of these is defined more precisely in the sections that follow.

### 2.2 Non-goals

NEXUS-Q does **not** attempt to be:

- A general-purpose OS security layer (no SELinux, no seccomp policy).
- A network security layer (no firewall, no TLS termination).
- A user authentication system (it consumes credentials, does not
  provide them).
- A code-signing or sandboxing layer for other applications.

---

## 3. Trust model

### 3.1 Trusted components

The following components are **trusted** in the security model:

| Component                | Why trusted |
|--------------------------|-------------|
| NEXUS-Q library code     | Our code; reviewed, tested, fuzzed |
| Rust standard library    | Widely reviewed; part of our TCB |
| Chosen crypto crates     | Audited, minimal, pinned (see CRYPTOGRAPHY.md) |
| OS CSPRNG (when healthy) | Foundation of all randomness |
| Hardware backends        | Trusted when attested; see §3.3 |

### 3.2 Untrusted components

The following are **not trusted**:

| Component | Notes |
|-----------|-------|
| Network             | Assume hostile; all inputs validated |
| Filesystem          | Assume attacker can read/write if disk is stolen |
| Other processes     | Same machine, different user = hostile |
| The OS itself       | Assume possible compromise; hardware mitigations apply |
| User input          | Assume malformed or malicious |
| System clock        | Assume can be manipulated by local attacker |

### 3.3 Hardware trust assumptions

When a hardware backend is used:

- We trust it **only** if attestation succeeds (Fase 9).
- Attestation is only as good as the hardware vendor's implementation.
- We document per-vendor trust assumptions.
- We do not trust "trust us, we're secure" claims; attestation must be
  cryptographic and verifiable.

### 3.4 Trust boundary recap

From `ARCHITECTURE.md` §4, the four layers are:

- **L4 Consumers** (untrusted — public API validates everything)
- **L3 Core** (trusted — our code)
- **L2 Backends** (semi-trusted — software is our code, hardware is
  attested)
- **L1 Platform** (untrusted — OS, drivers, devices)

---

## 4. Vault states and sessions

The vault has a small state machine, and access is granted via sessions.

### 4.1 Vault states

A `Session` exists in exactly one of `Unlocked`, `Sealed`, or
`Compromised`. `Locked` describes a `Vault` handle that has not been
unlocked; a session is never observed in it. Sealed/unlocked are
in-memory only and are not persisted. The enforced matrix is:

| Operation class | Unlocked | Sealed | Compromised |
|---|---|---|---|
| Non-secret summaries and counts (`list_keys`, `find_key`, `key_count`, `list_identities`, `find_identity`, `identity_count`), `cipher`, `audit_epoch_info`, `audit_dir`, `has_audit`, `policies`, `vault` handle | allowed | allowed | denied (`StateDenied`) |
| Public verification (`identity_verify`, `verify_credential`) | allowed, audited when a log is configured | allowed, **not** audited (no log write) | denied |
| `verify_audit` | allowed | allowed | denied |
| Sensitive detail (`metadata`, `key_record(s)`, `identity_record(s)`, `audit_events`) | allowed | denied | denied |
| Writes and secret-using operations (key/identity lifecycle, sign, issue/revoke credential, encrypt/decrypt and file variants, policy changes, audit configure/remove/rotate, cipher migration) | allowed | denied | denied |
| Backup export | allowed (see §4.4) | denied | denied |
| `seal` / `unseal` | seal allowed | unseal allowed | denied (terminal) |
| `lock` / `close_discard` | allowed | allowed | see §4.3 |

**Transitions:** `Locked ──unlock──► Unlocked ──seal──► Sealed
──unseal──► Unlocked`; `Unlocked ──lock──► Locked`; `Unlocked` or
`Sealed ──mark_compromised──► Compromised` (terminal: no outgoing
transition, including back to `Locked` as a healthy vault). Sealed
cannot go directly to `Locked` in the state machine; `lock()` on a
sealed session persists and ends the session without an intermediate
unseal.

### 4.2 Sessions

A session is created by `Vault::unlock` and ends by `lock()`,
`close_discard()`, or drop. There is no inactivity timeout in the
current implementation. Sessions do not carry raw password material
(held in zeroizing buffers by adapters, borrowed by the core only for
KEK derivation), DEKs beyond an operation, or long-lived tokens.

### 4.3 Compromise, quarantine tombstone, and session end

`mark_compromised()` wipes in-memory secrets first, then, under the
vault advisory lock, atomically replaces the vault file with a
quarantine **tombstone** (`NQCOMP1` magic plus a marker/timestamp; no
vault body). Quarantine is idempotent: an existing tombstone is
re-synced and reported as already quarantined. A tombstone is rejected
by `Vault::create` (refusing to overwrite it), `Vault::open`, and
`unlock` before any password/KDF work, and generation revalidation
rejects it in append/persist paths. If quarantine cannot be confirmed
durable, the session stays `Compromised`, `lock()`/`lock_recoverable()`
retry quarantine and return the session on failure, and
`close_discard()` refuses until quarantine is confirmed; only then
does locking a compromised session return a quarantined `Vault`
handle, which can never be unlocked. The tombstone protects only that
file: copies, backups, snapshots, or an already-unlocked session in
another process are not revoked by it (see §7.10).

Normal `lock()` (Unlocked or Sealed, audit configured): deferred
events are flushed first (§7.8); under vault→audit locks it appends
`vault_locked` (`commit=pending_persist`), persists the body, then
best-effort appends `session_ended` (`commit=durable`). A failure of
that final informational append does not invalidate the durable lock.
If body persistence fails, a `session_ended` failure event
(`commit=none`, with the failure class) is attempted and the error is
returned with the session retained (`lock_recoverable`). Secrets are
then wiped (best-effort, §8.4). `close_discard()` ends the session
without persistence or audit append, discarding unpersisted in-memory
changes; it is the exit path when `audit_failed` blocks `lock()`.

### 4.4 The `audit_failed` overlay

`audit_failed` is a per-session poison flag, orthogonal to the state
above, set when an audit append or a coupled persist fails for a
reason other than lock contention. While set: all writes and
secret-using operations are denied (`AuditWriteFailed`), `unseal` and
normal `lock()` are denied, and backup export is denied, so an
unaudited in-memory mutation can never become durable or leave the
session. Restrictive/read paths remain: `seal` is allowed without
fabricating an audit event, non-secret summaries and public
verification remain available (verification is not audited in this
state), and `close_discard()` discards the session. Backup export is
additionally denied while deferred events are queued or a
`pending_audit_operation` is outstanding.

---

## 5. Authentication and authorization

### 5.1 Authentication

Authentication is **how a caller proves who they are**. NEXUS-Q supports:

- **Password-based**: user provides a password; Argon2id derives a KEK
  and proves the user can decrypt the vault.
- **Hardware-backed**: user authenticates to a TPM/SE with a PIN or
  biometric; the hardware then allows access to the handle.
- **Identity-based**: a caller presents a signed challenge using an
  identity key (Fase 6).

Authentication **does not** grant access to specific operations. That is
authorization.

### 5.2 Authorization

Authorization is **what an authenticated caller is allowed to do**. It is
implemented by the **policy engine** (Fase 11).

Policy decisions consider:

- The caller's identity.
- The requested operation (SIGN, DECRYPT, ...).
- The key's purpose and status.
- The current vault state.
- Context: time of day, process, hardware attestation, prior operations.

Default policy: **deny**. Access is granted only by explicit policy.

### 5.3 Separation of authentication and authorization

We keep them separate because:

- A user may be authenticated but not authorized for a specific key.
- Authorization can be changed without re-authenticating.
- Policies can be tested independently of authentication mechanisms.

---

## 6. Failure model

### 6.1 Fail closed

Any error in any security-relevant operation results in **denial**:

- Parse error: reject input, do not partially process.
- Integrity failure: reject data, do not return partial plaintext.
- Policy denial: return error, do not fall back to a weaker operation.
- Hardware failure: deny operation, do not silently use software.
- Randomness failure: refuse to generate keys, do not use low entropy.

### 6.2 No partial results

NEXUS-Q never returns "partial" results. If a decrypt operation fails,
the caller gets an error and **no plaintext**. If a signature
verification fails, the caller gets an error and no "maybe".

### 6.3 Error messages

Error messages must not leak secrets or side information:

- "Decryption failed" — not "padding error" vs "MAC error" (avoids
  padding oracle attacks).
- "Authentication failed" — not "unknown user" vs "wrong password"
  (avoids username enumeration).
- "Operation denied" — not "policy X failed at step Y" (avoids policy
  fingerprinting).

Detailed errors are logged internally (in the audit log) but not returned
to the caller.

### 6.4 Panic policy

The library **must not panic** on untrusted input. All parsing must
return `Result`. Panics are allowed only for:

- Programming errors (unreachable states, invariant violations).
- Failed allocations that indicate OOM.

Any panic reachable from untrusted input is a **bug** and must be fixed.

---

## 7. Audit chain

The audit log is not just a log; it is a **tamper-evident chain**.

### 7.1 Structure

Each audit event contains:

```

event_n = {
index:        n (monotonic, starts at 1),
timestamp:    UTC,
event_type:   e.g., KEY_CREATED,
actor:        identity or process,
subject:      KeyId, VaultId, etc.,
outcome:      success | failure | denied,
context:      minimal, non-secret details,
prev_hash:    H(event_{n-1}),
hash:         HMAC-SHA256(audit_key, canonical_serialize(event_n without hash) || prev_hash)
}

```

Where `H` is SHA-256 (see `CRYPTOGRAPHY.md` §4.2), and
`canonical_serialize` produces a deterministic byte sequence (sorted keys,
explicit types, no whitespace).

### 7.2 Tamper detection

To verify the chain:

1. Read events in order.
2. Recompute each HMAC with the vault-derived audit key and compare.
3. Verify `prev_hash` matches the previous event's authenticated hash.
4. Verify `index` is strictly increasing.
5. Verify both the encrypted vault-side audit anchor and the authenticated audit-tail commitment are still consistent with the complete on-disk log.

Any mismatch = tampering or rollback detected. Verification is fail-closed
and requires the vault-derived audit key.

### 7.3 Append-only

The audit log is append-only at the application level:

- No API modifies or deletes individual events.
- Segment files are rewritten atomically as logical append-only records.
- The log is HMAC-authenticated with a vault-derived key.
- The encrypted vault body stores an audit-event anchor at the last
  successful vault persistence; unlock rejects a log that no longer
  contains that anchor.
- There is currently no retention/snapshot API.

### 7.4 What is never logged

- Private keys or any key material.
- Plaintext of user data.
- Passwords or password-derived material.
- Full ciphertexts (only hashes or KeyIds).

### 7.5 Current audit event coverage

When auditing is enabled, the current implementation records key lifecycle
events (key_created, key_activated, key_rotated, key_revoked, key_destroyed,
key_access_denied), identity lifecycle/signature events, credential
issue/verify/revoke events, envelope seal/open events, policy changes,
vault_unlocked, vault_sealed, vault_locked, session_ended,
audit_configured, audit_removed, audit key rotation, and
migration_performed.

The implementation does not emit every historical event name from older
design documents. This document describes only behavior that the code
actually emits.

### 7.6 Audit-key lifecycle and rotation

Legacy audit logs derive epoch zero from the unlocked vault KEK using
HKDF-SHA256 and the domain-separation label `nexusq-audit-log-v2`. New
independent epochs use random 256-bit keys generated by the OS CSPRNG. Their
16-byte random identifiers and key material are stored in the AEAD-encrypted
vault body; key bytes are redacted from debug output and zeroized when the
key-epoch owner is dropped.

F-04 segment format v3 binds the epoch identifier into the segment HMAC
commitment. Version-2 segments are still verified with the legacy epoch-zero
formula. The NQA4 tail anchor authenticates the current segment number, epoch
identifier, and segment hash; legacy NQA3 anchors remain readable. Unknown or
missing epoch keys fail closed.

`Session::rotate_audit_key()` first persists the expanded encrypted keyring and
new current-epoch marker, then creates a new segment linked to the previous
segment hash, and finally records the rotation event under the new key. This
ordering permits recovery if the process stops before segment creation or
after the new empty segment is durable but before its anchor replacement.
Old epoch keys are retained because historical segments still depend on them;
rotation switches the write key but does not provide historical-key deletion,
cryptographic revocation, KMS/HSM integration, or an external checkpoint.

The implementation and regression matrix are specified in
[`security/AUDIT_LOG_KEY_LIFECYCLE.md`](security/AUDIT_LOG_KEY_LIFECYCLE.md).

### 7.7 Failure to log = failure to operate

If the audit log cannot be written (disk full, permission denied), the
operation returns an error and the session is poisoned
(`audit_failed`, §4.4): the in-memory mutation is never persisted and
no further writes or secret-using operations are allowed. There is no
rollback of the in-memory mutation itself; `close_discard()` is how
the caller abandons it. Lock contention is the one exception, handled
by deferral (§7.8).

### 7.8 Commit classes and deferred events (`pending_events`)

Every event context starts with a commit class stating what the event
does and does not prove about durability:

| Class | Meaning | Events (success outcome) |
|---|---|---|
| `commit=none` | No state was committed; the operation was denied or failed. | Any non-success outcome, including a failed `session_ended`. |
| `commit=session` | The change exists only in the session's in-memory body; it becomes durable only if a later `lock()` persists it. The event alone does not prove persistence. | Default: key/identity lifecycle, policy changes, vault_unlocked, vault_sealed, audit_configured, credential revocation, etc. (`audit_removed` also carries this class, appended before the detach persist in §7.9.) |
| `commit=external` | The effect leaves the vault (signature, credential, envelope, plaintext, exported backup) and is not represented in the persisted body. | identity_signed, credential_issued, credential_verified, envelope_sealed, envelope_opened, key_used, key_exported, backup_exported, backup_imported. |
| `commit=pending_persist` | Appended immediately before the body persist it announces; the persist may still fail. | vault_locked. |
| `commit=durable` | The announced change was already durable when the event was appended. | session_ended after a successful lock persist; migration_performed, whose migrated body plus pending intention commit atomically before the event (recovered on next unlock if interrupted). |

If an append hits advisory-lock contention (`VaultBusy`), the event
is queued in the in-memory `pending_events` queue, in order, and the
operation returns `VaultBusy`. Queued events flush, in order, before
any later event, before unsealing, and before lock persistence, so a
`commit=session` mutation cannot become durable ahead of its event;
backup export is denied while the queue is non-empty. The queue is
**not** durable: dropping or discarding the session loses queued
events, and the corresponding in-memory changes are lost with it.
Only `commit=session` and `commit=none` events may be deferred.
`commit=external`, `commit=pending_persist`, and `commit=durable`
events are never queued: on contention the caller receives
`VaultBusy`, the external result (envelope, plaintext, signature,
credential) is withheld, and no event is recorded, so the log never
claims delivery of a result the caller did not receive. A
non-contention flush failure poisons the session (`audit_failed`).

### 7.9 `verify_audit` and `remove_audit_dir`

`verify_audit` (Unlocked/Sealed) is strictly read-only: it opens the
log with `open_read_only_with_keyring` under vault→audit locks (the
locks only exclude concurrent writers while reading), verifies every
segment and the authenticated tail anchor, and checks the vault
body's audit anchor is still present in the chain. It appends no
event, creates no segment or anchor, and performs no repair: anchor
lag or an interrupted epoch switch is reported as
`AuditRecoveryRequired`, and a missing log where an anchor/head is
expected is an anchor mismatch. Recovery writes happen only on the
repairing open paths (unlock, enable/configure, appends), never as a
side effect of verification.

`remove_audit_dir` (Unlocked only, denied under `audit_failed` or a
pending audit operation) first flushes deferred events, then holds
vault→audit locks through appending `audit_removed` while the sink
is still active **and** persisting the detached configuration
(`audit_dir = None`) in the vault body, so no cooperative append can
slip between the event and the detach and the removal is durable
before the call returns. The directory and its files are untouched.
If that persist fails, the old configuration is restored in memory
and the session is poisoned (`audit_failed`), because `audit_removed`
is durable while the vault still names the old sink.

### 7.10 Concurrency limits

Inter-process coordination is **cooperative and advisory**: stable
lock sidecars (`<vault>.lock`, `<audit_dir>/.audit.lock`, never
deleted or renamed by cooperative code; opened no-follow —
`O_NOFOLLOW` on Unix, `FILE_FLAG_OPEN_REPARSE_POINT` plus a reparse
attribute check on Windows — with the opened descriptor verified as
the regular file the path names, so a symlink/reparse sidecar,
including one substituted concurrently, is rejected fail-closed
rather than followed; on Windows the descriptor/path identity
check also fails closed when the volume serial number or file index
is unavailable on either side; platforms without a known no-follow
open fail closed)
are locked in vault→audit order with a bounded wait, and appends and
persists revalidate the vault generation fingerprint and the
committed audit epoch/head before writing, failing with
`ConcurrentModification`/`AuditEpochStale`/`VaultBusy` instead of
overwriting. This does not revoke or block an already-unlocked
session in another process (it keeps its in-memory KEK/body until its
next append/persist revalidation), does not bind processes that
ignore the sidecars or older/external writers, and does not cover
copies, backups, or snapshots of the vault or log. On network
filesystems (NFS/SMB) advisory locks, atomic rename, and `fsync` may
not have local semantics; no concurrency or durability guarantee is
claimed there.

---

## 8. Isolation between operations

### 8.1 Key isolation

A DEK is used for exactly one envelope and then zeroized. It is never
reused across envelopes. This limits the impact of any single DEK
compromise.

### 8.2 Session isolation

Each session has its own set of in-memory KEKs and DEKs. Closing a
session zeroizes them. Sessions do not share secret material.

### 8.3 Process isolation

When the NEXUS-Q server runs as a separate process (Fase 14), it:

- Runs as a dedicated user, not root.
- Uses its own memory space (no shared memory with clients unless via
  authenticated IPC).
- Drops privileges after opening its storage.
- Is subject to the OS's process isolation (which we do not control but
  document).

### 8.4 Secret wiping is best-effort

Session drop, lock, close, and compromise wipe the KEK, body records,
and audit keys in place, and secret-bearing records/keys are not
`Clone`. This is best-effort only: it does not claim total heap
zeroization. Copies made earlier (serializer buffers, caller-owned
plaintext/signatures/exports, backups, snapshots, swap, core dumps)
are not reached, and key destruction is durable only after a
successful lock persists the body (see also flash-storage limits in
`STORAGE.md` §12.2).

### 8.5 Cryptographic isolation

Different uses of the same master key derive distinct subkeys via HKDF
with distinct `info` strings (see `CRYPTOGRAPHY.md` §5.4). This prevents
cross-protocol attacks.

---

## 9. Comparison with formal models

NEXUS-Q is not formally verified, but it is designed with known models in
mind.

### 9.1 Bell–LaPadula (confidentiality)

In Bell–LaPadula terms:

- Subjects (callers) have a **clearance** (their identity's trust level).
- Objects (keys, data) have a **classification** (their sensitivity).
- "No read up": a caller cannot read data above their clearance.
- "No write down": a caller cannot write data below their clearance.

NEXUS-Q implements this via the policy engine: keys and data carry
sensitivity levels, callers carry identities, and the policy enforces
the lattice. We do not claim to be a full BLP system.

### 9.2 Biba (integrity)

In Biba terms:

- "No read down": a caller cannot read data from a lower integrity
  level (prevents contamination).
- "No write up": a caller cannot write data to a higher integrity level
  (prevents corruption).

NEXUS-Q implements integrity via:

- Signed data (integrity attributed to the signer).
- Audit chain (integrity of the record).
- AEAD tags (integrity of ciphertexts).

### 9.3 Clark–Wilson (commercial integrity)

Clark–Wilson defines integrity through **well-formed transactions** and
**separation of duties**. NEXUS-Q approximates this through:

- Typed API (well-formed transactions).
- Policy engine (separation of duties between key owner and key user).
- Audit log (accountability).

### 9.4 Non-claims

We do **not** claim:

- That NEXUS-Q is verified against any formal model.
- That the implementation is free of bugs.
- That the policies expressible in NEXUS-Q cover every access-control
  need.

We claim that the design is **informed by** these models, and that
deviations from them are documented.

---

## 10. Threat-model alignment

This document implements defenses for the following threats from
`THREAT_MODEL.md`:

- **T-01 (ciphertext tampering)**: fail-closed AEAD.
- **T-04 (forged signatures)**: verification with strict algorithm binding.
- **T-08 (key misuse)**: policy engine + purposes.
- **T-09 (audit log tampering)**: vault-derived HMAC-SHA256 authentication.
- **T-10 (silent downgrade)**: explicit algorithm binding, no negotiation.

Threats that the security model **cannot** mitigate in v1.0:

- **O-01 (compromised OS)**: out of scope, mitigated by hardware.
- **O-03 (cold boot)**: out of scope, mitigated by hardware.
- **O-11 (DoS)**: partially mitigated; full DoS defense out of scope.

---

### 10.1 STRIDE assessment and evidence matrix

The implementation-linked STRIDE assessment records actors, assets, trust boundaries, attack surfaces, abuse cases, controls, repository test/evidence references, and residual risks. It is maintained in [`STRIDE_THREAT_MODEL.md`](STRIDE_THREAT_MODEL.md). The assessment is a living design review, not an independent security audit or certification.

## 11. Open questions

- [ ] Concrete timeout values for sessions (per platform)
- [ ] Retention policy for audit logs (how much to keep, for how long)
- [ ] Whether to support external audit log shipping
- [ ] Formal verification of the policy engine (future work)
- [ ] Snapshot format for audit chain rotation

Resolved in Fase 4 (Vault), Fase 11 (Policy), Fase 18 (Observability).

---

## 12. References

- `docs/THREAT_MODEL.md` — adversaries and threats
- `docs/ARCHITECTURE.md` — module boundaries
- `docs/CRYPTOGRAPHY.md` — hash, KDF, AEAD used here
- `docs/KEY_MANAGEMENT.md` — key lifecycle events
- Bell, D. E., LaPadula, L. J. — "Secure Computer Systems" (1973)
- Biba, K. J. — "Integrity Considerations for Secure Computer Systems" (1977)
- Clark, D. D., Wilson, D. R. — "A Comparison of Commercial and Military
  Computer Security Policies" (1987)
- NIST SP 800-53 — Security and Privacy Controls
- NIST SP 800-92 — Guide to Computer Security Log Management

---

*End of document.*
