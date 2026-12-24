//! Vault object: the public entry point to a NEXUS-Q vault.
//!
//! A [`Vault`] represents a vault file on disk. It holds the path and
//! the parsed header, but never the key material. To use keys, the
//! caller must first [`Vault::unlock`] the vault with a password,
//! which produces a [`Session`] carrying the derived Key Encryption
//! Key (KEK) and the decrypted body in memory.
//!
//! See `docs/STORAGE.md` §4 and `docs/SECURITY_MODEL.md` §4.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use zeroize::{Zeroize, Zeroizing};

use crate::crypto::aead::{self, AeadError};
use crate::crypto::kdf::{self, KdfError};
use crate::crypto::random::{OsRandomSource, RandomError, RandomSource};

use super::algorithm::Algorithm;
use super::body::{
    AuditKeyEpoch, CURRENT_SCHEMA_VERSION, PendingAuditOperation, PendingAuditOperationKind,
    VaultBody, VaultMetadata,
};
use std::cell::{Cell, RefCell};

use super::envelope::{self, EnvelopeError};
use super::header::{
    FLAG_PENDING_AUDIT_OPERATION, HeaderError, KdfParams, MAGIC, SALT_LEN, VaultCipher, VaultHeader,
};
use super::key_id::{KeyId, KeyIdError};
use super::lifecycle::{DestructionConfirmation, LifecycleError, RevokeReason};
use super::metadata::{KeyMetadata, Origin};
use super::operation::{OperationControl, OperationError, OperationPhase, OperationProgress};
use super::purpose::Purpose;
use super::record::{KeyRecord, RecordValidationError, WrappedKeyMaterial};
use super::serde_helpers::{self, CborError};
use super::state::{StateTransitionError, VaultState};
use super::status::KeyStatus;
use super::timestamp::{Timestamp, TimestampError};
use super::wrapping::{self, WrappingError, wrap_with_cipher};
use crate::crypto::sign::{self, SignError, Signature};
use crate::identity::{
    Credential, CredentialError, Identity, IdentityId, IdentityMetadata, IdentityStatus,
};
use crate::policy::{PolicyContext, PolicyDecision, PolicyOperation, PolicySet};
use crate::storage::atomic::{replace_file, sync_parent_dir};
use crate::storage::file_lock::{
    FileLockGuard, LOCK_DEADLINE, audit_lock_path, lock_exclusive, lock_shared, vault_lock_path,
};
use crate::storage::{AuditEventSpec, AuditLog, AuditLogConfig, EventOutcome, EventType};

/// Number of bytes of the length prefix before the CBOR header.
const HEADER_LEN_PREFIX: usize = 4;

/// Length of the AEAD nonce for the body.
const BODY_NONCE_LEN: usize = aead::NONCE_LEN;

/// Length of the AEAD tag for the body.
const BODY_TAG_LEN: usize = aead::TAG_LEN;

/// Default label used when the caller does not provide one.
const DEFAULT_LABEL: &str = "";

/// Errors returned by vault operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VaultError {
    /// An I/O error occurred while reading or writing the vault file.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    /// The header was malformed or used an unsupported version.
    #[error("header error: {0}")]
    Header(#[from] HeaderError),

    /// The system clock is before the UNIX epoch.
    #[error("timestamp error: {0}")]
    Timestamp(#[from] TimestampError),

    /// CBOR (de)serialization failed.
    #[error("cbor error: {0}")]
    Cbor(#[from] CborError),

    /// AEAD encryption or decryption failed.
    #[error("aead error: {0}")]
    Aead(#[from] AeadError),

    /// Key derivation failed.
    #[error("kdf error: {0}")]
    Kdf(#[from] KdfError),

    /// Randomness generation failed.
    #[error("random error: {0}")]
    Random(#[from] RandomError),

    /// The supplied password is incorrect.
    #[error("wrong password")]
    WrongPassword,

    /// The vault file is malformed or truncated.
    #[error("vault file is corrupted: {0}")]
    Corrupt(&'static str),

    /// The vault file was not produced by this program.
    #[error("vault file has an invalid magic number")]
    BadMagic,

    /// The vault uses a version this build does not understand.
    #[error("unsupported vault version: {0}")]
    UnsupportedVersion(u8),

    /// A key with this id already exists in the vault.
    #[error("key id already exists: {0}")]
    DuplicateKeyId(KeyId),

    /// The purpose is not allowed for the chosen algorithm.
    #[error("purpose {purpose} is not allowed for algorithm {algorithm}")]
    PurposeNotAllowed {
        /// The algorithm requested.
        algorithm: Algorithm,
        /// The purpose requested.
        purpose: Purpose,
    },

    /// Wrapping or unwrapping key material failed.
    #[error("wrapping error: {0}")]
    Wrapping(#[from] WrappingError),

    /// A key record failed its internal consistency check.
    #[error("record validation failed: {0}")]
    RecordValidation(#[from] RecordValidationError),

    /// Key id generation or parsing failed.
    #[error("key id error: {0}")]
    KeyId(#[from] KeyIdError),

    /// The session's state does not allow the requested operation.
    #[error("operation not allowed in vault state {state}")]
    StateDenied {
        /// The state that refused the operation.
        state: VaultState,
        /// Operation that was refused.
        operation: &'static str,
    },

    /// The vault file is quarantined after compromise.
    #[error("vault is compromised and quarantined")]
    Compromised,

    /// Another cooperative process changed the vault generation.
    #[error("vault was modified concurrently")]
    ConcurrentModification,

    /// An inter-process lock could not be acquired before its deadline.
    #[error("vault is busy: {operation}")]
    VaultBusy {
        /// Operation waiting for the lock.
        operation: &'static str,
    },

    /// Session audit epoch is no longer the committed epoch.
    #[error("audit epoch is stale")]
    AuditEpochStale {
        /// Epoch held by this session.
        session_epoch: [u8; 16],
        /// Epoch committed in the vault/log.
        committed_epoch: [u8; 16],
    },

    /// A vault state transition was not allowed.
    #[error("invalid vault state transition: {0}")]
    StateTransition(#[from] StateTransitionError),

    /// A key lifecycle operation failed.
    #[error("lifecycle error: {0}")]
    Lifecycle(#[from] LifecycleError),

    /// An envelope operation failed.
    #[error("envelope error: {0}")]
    Envelope(#[from] EnvelopeError),

    /// An identity operation failed.
    #[error("identity error: {0}")]
    Identity(#[from] crate::identity::IdentityValidationError),

    /// No identity with this id exists in the vault.
    #[error("identity not found: {0}")]
    IdentityNotFound(IdentityId),

    /// An identity id was generated twice (astronomically unlikely).
    #[error("identity id already exists: {0}")]
    DuplicateIdentityId(IdentityId),

    /// A signature operation failed.
    #[error("signature error: {0}")]
    Signature(#[from] SignError),

    /// A post-quantum key generation or signing operation failed.
    #[error("post-quantum signature error: {0}")]
    PqSignature(#[from] crate::crypto::pq_sign::PqSignError),

    /// A key encapsulation key generation or operation failed.
    #[error("KEM error: {0}")]
    Kem(#[from] crate::crypto::kem::KemError),

    /// The identity is not in a state that allows the operation.
    #[error("identity {id} is {status}; cannot be used for this operation")]
    IdentityNotUsable {
        /// The identity in question.
        id: IdentityId,
        /// Its current status.
        status: IdentityStatus,
    },

    /// A key needed by an identity operation is missing or has no
    /// public half.
    #[error("key {0} has no public half")]
    MissingPublicKey(KeyId),

    /// A credential operation failed.
    #[error("credential error: {0}")]
    Credential(#[from] CredentialError),

    /// The audit log could not be written. The operation is refused:
    /// a security-relevant action is never performed without being
    /// logged (see `docs/SECURITY_MODEL.md` §7.7).
    #[error("audit error: {0}")]
    Audit(#[from] crate::storage::DbError),

    /// An earlier audit write failed, so this session cannot persist its in-memory mutations.
    #[error("session cannot persist after an audit write failure")]
    AuditWriteFailed,

    /// The policy engine refused the operation.
    #[error("operation denied by policy")]
    PolicyDenied(PolicyDecision),
}

/// A vault file on disk.
///
/// Does not hold key material. Use [`Vault::unlock`] to derive the KEK
/// and obtain a [`Session`].
#[derive(Debug, Clone)]
pub struct Vault {
    path: PathBuf,
    header: VaultHeader,
    fingerprint: [u8; 32],
    quarantined: bool,
}

/// Non-secret key view returned by list/find in every state. Full record
/// detail is available only through [`Session::key_record`] while unlocked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySummary {
    /// Key identifier.
    pub key_id: KeyId,
    /// Algorithm.
    pub algorithm: Algorithm,
    /// Purpose.
    pub purpose: Purpose,
    /// Lifecycle status.
    pub status: KeyStatus,
    /// Version.
    pub version: u32,
    /// Expiry, if any.
    pub expires_at: Option<Timestamp>,
    /// Whether hardware-backed.
    pub hardware_backed: bool,
    /// Whether a public half exists (bytes are detail-only).
    pub has_public_key: bool,
}

impl From<&KeyRecord> for KeySummary {
    fn from(record: &KeyRecord) -> Self {
        Self {
            key_id: record.key_id().clone(),
            algorithm: record.algorithm(),
            purpose: record.purpose(),
            status: record.status(),
            version: record.metadata.version,
            expires_at: record.metadata.expires_at,
            hardware_backed: record.metadata.hardware_backed,
            has_public_key: record.public_key_bytes().is_some(),
        }
    }
}

/// Non-secret identity view returned by list/find in every state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentitySummary {
    /// Identity identifier.
    pub id: IdentityId,
    /// Status.
    pub status: IdentityStatus,
    /// Version.
    pub version: u32,
    /// Signing key reference.
    pub signing_key: KeyId,
    /// Credential signing key reference.
    pub credential_signing_key: Option<KeyId>,
    /// Encryption key reference.
    pub encryption_key: Option<KeyId>,
    /// Key-agreement key reference.
    pub key_agreement_key: Option<KeyId>,
}

impl From<&Identity> for IdentitySummary {
    fn from(identity: &Identity) -> Self {
        Self {
            id: identity.id.clone(),
            status: identity.metadata.status,
            version: identity.metadata.version,
            signing_key: identity.signing_key.clone(),
            credential_signing_key: identity.credential_signing_key.clone(),
            encryption_key: identity.encryption_key.clone(),
            key_agreement_key: identity.key_agreement_key.clone(),
        }
    }
}

/// Full key detail, unlocked only. Deliberately carries no wrapped
/// material (only its length), so it cannot be serialized or copied
/// to extract secret material the way the internal record could.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyDetail {
    /// Key metadata (sensitive fields included; unlocked only).
    pub metadata: KeyMetadata,
    /// Public half, if any.
    pub public_key_bytes: Option<Vec<u8>>,
    /// Length of the wrapped material, never the material itself.
    pub material_len: usize,
    /// Wrapped-material kind tag (`symmetric`/`asymmetric`/
    /// `hardware_handle`), never the material itself.
    pub material_kind: &'static str,
}

impl KeyDetail {
    /// Key identifier.
    #[must_use]
    pub fn key_id(&self) -> &KeyId {
        &self.metadata.key_id
    }
    /// Lifecycle status.
    #[must_use]
    pub fn status(&self) -> KeyStatus {
        self.metadata.status
    }
    /// Algorithm.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.metadata.algorithm
    }
    /// Purpose.
    #[must_use]
    pub fn purpose(&self) -> Purpose {
        self.metadata.purpose
    }
    /// Metadata reference.
    #[must_use]
    pub fn metadata(&self) -> &KeyMetadata {
        &self.metadata
    }
    /// Public half, if any.
    #[must_use]
    pub fn public_key_bytes(&self) -> Option<&[u8]> {
        self.public_key_bytes.as_deref()
    }
}

impl From<&KeyRecord> for KeyDetail {
    fn from(record: &KeyRecord) -> Self {
        Self {
            metadata: record.metadata().clone(),
            public_key_bytes: record.public_key_bytes().map(ToOwned::to_owned),
            material_len: record.material.len(),
            material_kind: record.material.kind(),
        }
    }
}

/// Commit semantics of an audit event, mirroring the `commit=` context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommitKind {
    /// Denied/failed attempt: no state change is claimed.
    None,
    /// Applied to the in-memory session only; durable only once a later
    /// vault persistence anchors it.
    Session,
    /// Result delivered outside the vault (signature, ciphertext,
    /// plaintext, exported file).
    External,
    PendingPersist,
    Durable,
}

impl CommitKind {
    /// Only session/none events may be deferred past `VaultBusy`: the
    /// mutation they describe stays in memory and cannot become durable
    /// until the queue flushes. An external success must never be
    /// deferred, because the caller receives an error and the result is
    /// withheld/destroyed, so a later flush would falsely claim delivery.
    const fn deferrable(self) -> bool {
        matches!(self, Self::Session | Self::None)
    }
}

/// Audit event whose append was deferred by lock contention
/// (`VaultBusy`). Only `commit=session`/`commit=none` events queue, in
/// order, flushed before any later event, before unsealing, and before
/// lock persistence, so a mutation can never become durable without its
/// event and no undelivered external result is ever claimed.
struct PendingEvent {
    subject: String,
    event_type: EventType,
    outcome: EventOutcome,
    context: Vec<u8>,
    kind: CommitKind,
}

/// Result of a vault cipher migration request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MigrationReport {
    /// Cipher before migration.
    pub from: VaultCipher,
    /// Cipher after migration.
    pub to: VaultCipher,
    /// Whether the file was rewritten (false only for a v2 no-op).
    pub changed: bool,
}

/// An unlocked vault session.
///
/// Holds the derived KEK and the decrypted body in memory. Dropping the
/// session zeroizes the KEK. Passing it back to [`Session::lock`] persists
/// any changes and returns ownership of the [`Vault`].
pub struct Session {
    vault: Vault,
    kek: Zeroizing<[u8; kdf::DERIVED_KEY_LEN]>,
    body: VaultBody,
    state: VaultState,
    /// Optional audit log. When present, every security-relevant
    /// operation appends an event. The `RefCell` allows logging from
    /// `&self` methods; a session is not shared across threads, so
    /// interior mutability is safe here.
    audit: RefCell<Option<AuditLog>>,
    /// Once an audit write fails, the in-memory mutation must never be persisted.
    audit_failed: Cell<bool>,
    expected_fingerprint: Cell<[u8; 32]>,
    expected_audit_head: RefCell<Option<Vec<u8>>>,
    quarantine_confirmed: Cell<bool>,
    wiped: Cell<bool>,
    pending_events: RefCell<Vec<PendingEvent>>,
}

/// A failed session lock that retains ownership of the still-unlocked session.
#[derive(thiserror::Error)]
#[error("failed to lock vault session: {source}")]
pub struct SessionLockError {
    session: Box<Session>,
    #[source]
    source: VaultError,
}

/// Manual `Debug`: the retained session is never printed, so no vault
/// body, wrapped material, or KEK can reach logs through this error.
/// `Display` likewise carries only the underlying error.
impl std::fmt::Debug for SessionLockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionLockError")
            .field("session", &"[REDACTED]")
            .field("source", &self.source)
            .finish()
    }
}

impl SessionLockError {
    /// Returns the session and the error that prevented it from being locked.
    ///
    /// The returned session remains unlocked. An audit-write failure still
    /// prevents further persistence of its in-memory state.
    pub fn into_parts(self) -> (Session, VaultError) {
        (*self.session, self.source)
    }

    /// Returns the error that prevented the session from being locked.
    pub fn error(&self) -> &VaultError {
        &self.source
    }
}

/// Failed destructive close retaining the session (compromised only).
#[derive(thiserror::Error)]
#[error("failed to close vault session: {source}")]
pub struct SessionCloseError {
    session: Box<Session>,
    #[source]
    source: VaultError,
}
impl std::fmt::Debug for SessionCloseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionCloseError")
            .field("session", &"[REDACTED]")
            .field("source", &self.source)
            .finish()
    }
}
impl SessionCloseError {
    /// Returns retained session and error.
    pub fn into_parts(self) -> (Session, VaultError) {
        (*self.session, self.source)
    }
    /// Returns the error.
    pub fn error(&self) -> &VaultError {
        &self.source
    }
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("vault", &self.vault)
            .field("kek", &"[REDACTED]")
            .field("body", &self.body)
            .field("state", &self.state)
            .field("audit", &"[REDACTED]")
            .finish()
    }
}

const TOMBSTONE_MAGIC: &[u8] = b"NQCOMP1\n";

fn fingerprint(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

fn is_tombstone(bytes: &[u8]) -> bool {
    bytes.starts_with(TOMBSTONE_MAGIC)
}

fn lock_deadline() -> std::time::Duration {
    #[cfg(test)]
    if let Some(deadline) = test_hooks::lock_deadline_override() {
        return deadline;
    }
    LOCK_DEADLINE
}
fn acquire_vault_lock(path: &Path, operation: &'static str) -> Result<FileLockGuard, VaultError> {
    lock_exclusive(&vault_lock_path(path), lock_deadline())?
        .ok_or(VaultError::VaultBusy { operation })
}
fn acquire_vault_shared(path: &Path, operation: &'static str) -> Result<FileLockGuard, VaultError> {
    lock_shared(&vault_lock_path(path), lock_deadline())?.ok_or(VaultError::VaultBusy { operation })
}
fn acquire_audit_lock(dir: &Path, operation: &'static str) -> Result<FileLockGuard, VaultError> {
    lock_exclusive(&audit_lock_path(dir), lock_deadline())?
        .ok_or(VaultError::VaultBusy { operation })
}

/// Writes bytes to a synced temp file beside `path`, returning its path.
fn write_temp_synced(path: &Path, bytes: &[u8]) -> Result<PathBuf, VaultError> {
    let (tmp, mut file) = create_unique_temp_file(path)?;
    if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(VaultError::Io(error));
    }
    drop(file);
    Ok(tmp)
}

/// Publication failure. `committed` is the new file fingerprint when
/// the rename already happened but directory sync failed: the new
/// generation is visible yet its durability is unconfirmed, which
/// callers must distinguish from "not committed".
struct PublishError {
    committed: Option<[u8; 32]>,
    source: VaultError,
}

impl From<VaultError> for PublishError {
    fn from(source: VaultError) -> Self {
        Self {
            committed: None,
            source,
        }
    }
}

/// Publishes a synced temp file over `path` and syncs the parent.
/// Caller must hold the vault lock and have revalidated generation.
fn publish_temp(tmp: &Path, path: &Path) -> Result<[u8; 32], PublishError> {
    let bytes = fs::read(tmp).map_err(VaultError::Io)?;
    let print = fingerprint(&bytes);
    if let Err(error) = replace_file(tmp, path) {
        let _ = fs::remove_file(tmp);
        return Err(VaultError::Io(error).into());
    }
    let _ = restrict_file_permissions(path);
    if let Err(error) = sync_parent_dir(path) {
        return Err(PublishError {
            committed: Some(print),
            source: VaultError::Io(error),
        });
    }
    Ok(print)
}

fn quarantine_locked(path: &Path) -> Result<[u8; 32], VaultError> {
    // Idempotent: an existing tombstone is already the durable state.
    if let Ok(bytes) = fs::read(path)
        && is_tombstone(&bytes)
    {
        // Confirm directory durability again before reporting Ok.
        let _ = sync_parent_dir(path).map_err(VaultError::Io)?;
        return Ok(fingerprint(&bytes));
    }
    let mut bytes = TOMBSTONE_MAGIC.to_vec();
    bytes.extend_from_slice(b"compromised\n");
    if let Ok(now) = Timestamp::now() {
        bytes.extend_from_slice(now.as_secs().to_string().as_bytes());
        bytes.push(b'\n');
    }
    let tmp = write_temp_synced(path, &bytes)?;
    // A sync failure after the tombstone rename is reported as an
    // error; retrying quarantine is idempotent and re-syncs.
    publish_temp(&tmp, path).map_err(|error| error.source)
}

/// Staging path beside `destination` for produce→audit→publish
/// file operations: the destination only appears after the audit
/// event is durable.
fn staged_temp_path(destination: &Path) -> Result<PathBuf, VaultError> {
    unique_temp_path(destination)
}

fn ensure_destination_absent(destination: &Path) -> Result<(), VaultError> {
    if destination.exists() {
        return Err(VaultError::Envelope(EnvelopeError::Io(
            std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "output file already exists",
            ),
        )));
    }
    Ok(())
}

/// Publishes a staged file create-only (hard link) and removes the
/// staging name.
fn publish_staged(staged: &Path, destination: &Path) -> Result<(), VaultError> {
    fs::hard_link(staged, destination)
        .map_err(|error| VaultError::Envelope(EnvelopeError::Io(error)))?;
    let _ = fs::remove_file(staged);
    let _ = sync_parent_dir(destination).map_err(VaultError::Io)?;
    Ok(())
}

impl Vault {
    /// Creates a new vault file at `path` and returns the in-memory
    /// [`Vault`] (locked).
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be written, if the password
    /// derivation fails, or if randomness is unavailable. If the file
    /// already exists, the operation fails with [`VaultError::Io`].
    pub fn create(
        path: impl AsRef<Path>,
        password: &[u8],
        label: Option<String>,
    ) -> Result<Self, VaultError> {
        let path = path.as_ref().to_path_buf();
        // KDF and body construction happen before taking the lock so
        // the exclusive section stays short.
        let rng = OsRandomSource::new();
        let mut salt = [0u8; SALT_LEN];
        rng.fill_bytes(&mut salt)?;
        let vault_id = generate_vault_id(&rng)?;
        let params = KdfParams::v1_default();
        let kek = derive_kek(password, &salt, &params)?;
        let header = VaultHeader::new(params, salt.to_vec(), kek.as_ref())?;
        let body = VaultBody::new(VaultMetadata {
            vault_id,
            created_at: Timestamp::now()?,
            created_by: DEFAULT_LABEL.to_string(),
            label,
            schema_version: CURRENT_SCHEMA_VERSION,
        });
        let _guard = acquire_vault_lock(&path, "create")?;
        if path.exists() {
            let bytes = fs::read(&path).unwrap_or_default();
            if is_tombstone(&bytes) {
                return Err(VaultError::Compromised);
            }
            return Err(VaultError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "vault file already exists",
            )));
        }
        let mut vault = Self {
            path,
            header,
            fingerprint: [0u8; 32],
            quarantined: false,
        };
        vault.fingerprint = vault
            .write_body_locked(&body, &kek, &vault.header.clone())
            .map_err(|error| error.source)?;
        Ok(vault)
    }

    /// Opens an existing vault. A quarantine tombstone is rejected
    /// before any password/KDF work.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, VaultError> {
        let path = path.as_ref().to_path_buf();
        let _guard = acquire_vault_shared(&path, "open")?;
        let bytes = fs::read(&path)?;
        if is_tombstone(&bytes) {
            return Err(VaultError::Compromised);
        }
        let (header, _rest) = parse_file(&bytes)?;
        Ok(Self {
            fingerprint: fingerprint(&bytes),
            path,
            header,
            quarantined: false,
        })
    }

    /// Unlocks the vault, completing audit recovery under vault→audit
    /// locks before delivering the session.
    pub fn unlock(&self, password: &[u8]) -> Result<Session, VaultError> {
        if self.quarantined {
            return Err(VaultError::Compromised);
        }
        let snapshot = {
            let _guard = acquire_vault_shared(&self.path, "unlock")?;
            fs::read(&self.path)?
        };
        if is_tombstone(&snapshot) {
            return Err(VaultError::Compromised);
        }
        let (header, _rest) = parse_file(&snapshot)?;
        let snapshot_fingerprint = fingerprint(&snapshot);
        let kek = derive_kek(password, &header.salt, &header.kdf)?;
        header
            .verify_kek(kek.as_ref())
            .map_err(|_| VaultError::WrongPassword)?;
        let mut body = Self::decrypt_body(&snapshot, &kek)?;
        if (header.flags & FLAG_PENDING_AUDIT_OPERATION != 0)
            != body.pending_audit_operation.is_some()
        {
            return Err(VaultError::Corrupt("pending audit flag/body mismatch"));
        }
        for identity in &mut body.identities {
            if identity.signing_key_history.is_empty() {
                identity
                    .signing_key_history
                    .push(identity.signing_key.clone());
            }
            if identity.credential_signing_key_history.is_empty() {
                if let Some(key_id) = &identity.credential_signing_key {
                    identity.credential_signing_key_history.push(key_id.clone());
                } else {
                    identity
                        .credential_signing_key_history
                        .push(identity.signing_key.clone());
                }
            }
        }
        let mut vault = self.clone();
        vault.header = header;
        vault.fingerprint = snapshot_fingerprint;
        let mut session = Session {
            vault,
            kek,
            body,
            state: VaultState::Unlocked,
            audit: RefCell::new(None),
            audit_failed: Cell::new(false),
            expected_fingerprint: Cell::new(snapshot_fingerprint),
            expected_audit_head: RefCell::new(None),
            quarantine_confirmed: Cell::new(false),
            wiped: Cell::new(false),
            pending_events: RefCell::new(Vec::new()),
        };
        // Revalidate generation and complete recovery in one section.
        let vault_guard = acquire_vault_lock(&session.vault.path, "unlock")?;
        let current = fs::read(&session.vault.path)?;
        if is_tombstone(&current) {
            session.wipe_secrets();
            return Err(VaultError::Compromised);
        }
        if fingerprint(&current) != snapshot_fingerprint {
            session.wipe_secrets();
            return Err(VaultError::ConcurrentModification);
        }
        if let Some(dir) = session.body.audit_dir.clone() {
            let resolved = resolve_audit_path(&session.vault.path, Path::new(&dir));
            let audit_guard = acquire_audit_lock(&resolved, "unlock")?;
            let log = open_audit_log(&resolved, &session.body, session.kek.as_ref())?;
            log.verify_all()?;
            if let Some(anchor) = session.body.audit_anchor.as_deref()
                && !log.contains_event_hash(anchor)
            {
                session.wipe_secrets();
                return Err(crate::storage::DbError::AuditAnchorMismatch.into());
            }
            *session.expected_audit_head.borrow_mut() =
                log.head_event_hash().map(ToOwned::to_owned);
            *session.audit.borrow_mut() = Some(log);
            session.recover_pending_audit_locked(&vault_guard, &audit_guard)?;
            session.append_locked(
                &vault_guard,
                Some(&audit_guard),
                "vault",
                EventType::VaultUnlocked,
                EventOutcome::Success,
                b"commit=session".to_vec(),
            )?;
            drop(audit_guard);
        } else if session.body.pending_audit_operation.is_some() {
            session.wipe_secrets();
            return Err(VaultError::Corrupt(
                "pending audit operation without audit log",
            ));
        }
        drop(vault_guard);
        Ok(session)
    }

    /// Returns the path of the vault file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the parsed header.
    #[must_use]
    pub fn header(&self) -> &VaultHeader {
        &self.header
    }

    /// Effective vault cipher (v1 means AES-256-GCM).
    #[must_use]
    pub fn cipher(&self) -> VaultCipher {
        self.header.cipher()
    }

    /// Returns the vault id, as stored in the (still encrypted) body.
    ///
    /// This is `None` for a freshly opened vault, because the id lives
    /// inside the encrypted body. Callers must unlock the vault to
    /// obtain it.
    ///
    /// Note: a future revision may hoist the vault id into the header
    /// as an unencrypted, authenticated field, so that vaults can be
    /// correlated without unlocking them.
    #[must_use]
    pub const fn vault_id_from_body_hint(&self) -> Option<&str> {
        None
    }

    // =========================================================================
    // Internal
    // =========================================================================

    fn decrypt_body(
        bytes: &[u8],
        kek: &[u8; kdf::DERIVED_KEY_LEN],
    ) -> Result<VaultBody, VaultError> {
        let (header, rest) = parse_file(bytes)?;
        if rest.len() < BODY_NONCE_LEN + BODY_TAG_LEN {
            return Err(VaultError::Corrupt("body is truncated"));
        }
        let (nonce, ciphertext) = rest.split_at(BODY_NONCE_LEN);
        let header_bytes = serde_helpers::to_vec(&header)?;
        let plaintext = Zeroizing::new(
            aead::decrypt(
                header.cipher().to_aead(),
                kek,
                nonce,
                &header_bytes,
                ciphertext,
            )
            .map_err(|_| VaultError::WrongPassword)?,
        );
        Ok(serde_helpers::from_slice(plaintext.as_ref())?)
    }

    fn encrypt_body_bytes(
        body: &VaultBody,
        kek: &[u8; kdf::DERIVED_KEY_LEN],
        header: &VaultHeader,
    ) -> Result<Vec<u8>, VaultError> {
        let mut header = header.clone();
        if body.pending_audit_operation.is_some() {
            header.flags |= FLAG_PENDING_AUDIT_OPERATION;
        } else {
            header.flags &= !FLAG_PENDING_AUDIT_OPERATION;
        }
        let rng = OsRandomSource::new();
        let mut nonce = [0u8; BODY_NONCE_LEN];
        rng.fill_bytes(&mut nonce)?;
        let body_bytes = serde_helpers::to_vec_zeroizing(body, 8192)?;
        let header_bytes = serde_helpers::to_vec(&header)?;
        let ciphertext = aead::encrypt(
            header.cipher().to_aead(),
            kek,
            &nonce,
            &header_bytes,
            &body_bytes,
        )?;
        let header_len = u32::try_from(header_bytes.len())
            .map_err(|_| VaultError::Corrupt("header too large"))?;
        let mut out = Vec::with_capacity(
            MAGIC.len() + HEADER_LEN_PREFIX + header_bytes.len() + nonce.len() + ciphertext.len(),
        );
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&header_len.to_be_bytes());
        out.extend_from_slice(&header_bytes);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Caller holds vault lock and has revalidated expected generation
    /// (or is creating a new file under that lock).
    fn write_body_locked(
        &self,
        body: &VaultBody,
        kek: &[u8; kdf::DERIVED_KEY_LEN],
        header: &VaultHeader,
    ) -> Result<[u8; 32], PublishError> {
        let bytes = Self::encrypt_body_bytes(body, kek, header)?;
        let tmp = write_temp_synced(&self.path, &bytes)?;
        publish_temp(&tmp, &self.path)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // Body/audit material first, KEK last. Best-effort only.
        self.wipe_secrets();
    }
}

impl Session {
    /// Returns the vault handle, denied once compromised so a
    /// compromised session cannot be used to reopen the vault.
    pub fn vault(&self) -> Result<&Vault, VaultError> {
        self.require_not_compromised("vault")?;
        Ok(&self.vault)
    }

    fn denied(&self, operation: &'static str) -> VaultError {
        VaultError::StateDenied {
            state: self.state,
            operation,
        }
    }
    fn require_not_compromised(&self, operation: &'static str) -> Result<(), VaultError> {
        if self.state == VaultState::Compromised {
            Err(self.denied(operation))
        } else {
            Ok(())
        }
    }
    fn require_unlocked(&self, operation: &'static str) -> Result<(), VaultError> {
        if self.state == VaultState::Unlocked {
            Ok(())
        } else {
            Err(self.denied(operation))
        }
    }

    /// Vault metadata, unlocked only (label/creator are sensitive).
    pub fn metadata(&self) -> Result<&VaultMetadata, VaultError> {
        self.require_unlocked("metadata")?;
        Ok(&self.body.metadata)
    }

    /// Audit epoch identifiers only, never key material.
    pub fn audit_epoch_info(&self) -> Result<(Option<[u8; 16]>, usize), VaultError> {
        self.require_not_compromised("audit_epoch_info")?;
        Ok((
            self.body.audit_current_epoch,
            self.body.audit_key_epochs.len(),
        ))
    }

    pub(crate) fn body_mut(&mut self) -> Result<&mut VaultBody, VaultError> {
        self.require_writes_allowed()?;
        Ok(&mut self.body)
    }

    /// Effective cipher, denied once compromised.
    pub fn cipher(&self) -> Result<VaultCipher, VaultError> {
        self.require_not_compromised("cipher")?;
        Ok(self.vault.cipher())
    }
    fn cipher_unchecked(&self) -> VaultCipher {
        self.vault.cipher()
    }

    pub(crate) fn clone_body_rewrapped(
        &self,
        to_kek: &[u8],
        to_cipher: VaultCipher,
    ) -> Result<VaultBody, VaultError> {
        self.require_backup_export()?;
        let mut body = self.body.deep_copy_for_replacement();
        Self::rewrap_body_keys(
            &mut body,
            self.kek.as_ref(),
            self.cipher_unchecked(),
            to_kek,
            to_cipher,
        )?;
        Ok(body)
    }

    pub(crate) fn log_backup_exported(&self) -> Result<(), VaultError> {
        self.log_event("backup", EventType::BackupExported)
    }
    pub(crate) fn require_backup_export(&self) -> Result<(), VaultError> {
        if !self.pending_events.borrow().is_empty() {
            return Err(VaultError::VaultBusy {
                operation: "backup_export",
            });
        }
        if self.body.pending_audit_operation.is_some() {
            return Err(VaultError::Corrupt(
                "pending audit operation must complete first",
            ));
        }
        if self.audit_failed.get() {
            return Err(VaultError::AuditWriteFailed);
        }
        self.require_unlocked("backup_export")
    }

    pub(crate) fn wipe_secrets(&mut self) {
        if self.wiped.replace(true) {
            return;
        }
        self.body.wipe();
        if let Some(log) = self.audit.get_mut().as_mut() {
            log.wipe_keys();
        }
        *self.audit.get_mut() = None;
        self.kek.zeroize();
    }

    pub(crate) fn rewrap_body_from(
        &self,
        body: &mut VaultBody,
        from_kek: &[u8],
        from_cipher: VaultCipher,
    ) -> Result<(), VaultError> {
        Self::rewrap_body_keys(
            body,
            from_kek,
            from_cipher,
            self.kek.as_ref(),
            self.cipher_unchecked(),
        )
    }

    fn rewrap_body_keys(
        body: &mut VaultBody,
        from_kek: &[u8],
        from_cipher: VaultCipher,
        to_kek: &[u8],
        to_cipher: VaultCipher,
    ) -> Result<(), VaultError> {
        for record in &mut body.keys {
            let is_hardware = matches!(&record.material, WrappedKeyMaterial::HardwareHandle(_));
            if is_hardware {
                continue;
            }
            // A destroyed key's material was zeroized and replaced
            // with an empty blob by `destroy_key`; there is nothing
            // left to rewrap. Without this skip, unwrapping the
            // empty blob fails as truncated and blocks cipher
            // migration and backup export/import for any vault that
            // has ever destroyed a key. A destroyed record with
            // non-empty material is not a state `destroy_key`
            // produces, so it still goes through unwrap and fails
            // closed if the blob does not authenticate.
            if record.status() == KeyStatus::Destroyed && record.material.is_empty() {
                continue;
            }
            let is_symmetric = matches!(&record.material, WrappedKeyMaterial::Symmetric(_));
            let material = wrapping::unwrap_with_cipher(
                from_cipher,
                record.material.bytes(),
                from_kek,
                record.key_id(),
            )?;
            let wrapped = wrap_with_cipher(to_cipher, &material, to_kek, record.key_id())?;
            record.material = if is_symmetric {
                WrappedKeyMaterial::Symmetric(wrapped)
            } else {
                WrappedKeyMaterial::Asymmetric(wrapped)
            };
        }
        Ok(())
    }

    /// Generates a new key of the given algorithm and purpose.
    ///
    /// The material is generated as 32 random bytes for the symmetric
    /// algorithms and as a real key pair for the asymmetric ones., wrapped under the vault's KEK,
    /// and stored in the body. The key starts in the `Generated`
    /// state; activation is a separate step performed by the caller.
    ///
    /// See `docs/KEY_MANAGEMENT.md` §6.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::PurposeNotAllowed`] if the purpose is not
    /// compatible with the algorithm, [`VaultError::DuplicateKeyId`]
    /// if the freshly generated id collides (astronomically unlikely),
    /// or another error if generation or wrapping fails.
    pub fn generate_key(
        &mut self,
        algorithm: Algorithm,
        purpose: Purpose,
    ) -> Result<KeyId, VaultError> {
        self.require_writes_allowed()?;
        self.check_policy(PolicyOperation::KeyCreate, "new-key", None, None)?;

        if !purpose.is_allowed_for(algorithm) {
            return Err(VaultError::PurposeNotAllowed { algorithm, purpose });
        }

        // Generate the key id and the material.
        let rng = OsRandomSource::new();
        let key_id = KeyId::generate(&rng, algorithm.as_str())?;
        if self.body.find_key(&key_id).is_some() {
            return Err(VaultError::DuplicateKeyId(key_id));
        }

        let (material, public_key_bytes) = generate_material(algorithm, &rng)?;

        // Wrap the material under the KEK, bound to the key id.
        let wrapped = wrap_with_cipher(
            self.cipher_unchecked(),
            &material,
            self.kek.as_ref(),
            &key_id,
        )?;

        // Pick the WrappedKeyMaterial variant based on the algorithm's
        // category. Symmetric algorithms use Symmetric; the rest use
        // Asymmetric. Hardware-backed keys are not produced here.
        let wrapped_variant = match algorithm.category() {
            super::algorithm::Category::Aead => WrappedKeyMaterial::Symmetric(wrapped),
            _ => WrappedKeyMaterial::Asymmetric(wrapped),
        };

        // Build the metadata record.
        let now = Timestamp::now()?;
        let metadata = KeyMetadata {
            key_id: key_id.clone(),
            algorithm,
            purpose,
            created_at: now,
            created_by: "session".to_string(),
            created_from: Origin::Generated,
            status: KeyStatus::Generated,
            version: 1,
            owner: None,
            rotation_due: None,
            expires_at: None,
            parent_key_id: None,
            hardware_backed: false,
            attestation: None,
        };

        let record = match public_key_bytes {
            Some(pk) => KeyRecord::with_public_key(metadata, wrapped_variant, pk),
            None => KeyRecord::new(metadata, wrapped_variant),
        };
        record.validate()?;

        self.body.keys.push(record);
        self.log_event(key_id.as_str(), EventType::KeyCreated)?;
        Ok(key_id)
    }

    /// Non-secret key summaries (Unlocked/Sealed).
    pub fn list_keys(&self) -> Result<Vec<KeySummary>, VaultError> {
        self.require_not_compromised("list_keys")?;
        Ok(self.body.keys.iter().map(KeySummary::from).collect())
    }
    /// Non-secret key summary; `Ok(None)` means absent.
    pub fn find_key(&self, key_id: &KeyId) -> Result<Option<KeySummary>, VaultError> {
        self.require_not_compromised("find_key")?;
        Ok(self.body.find_key(key_id).map(KeySummary::from))
    }
    /// Full key detail, unlocked only. Carries metadata and the
    /// public half, never wrapped material.
    pub fn key_record(&self, key_id: &KeyId) -> Result<Option<KeyDetail>, VaultError> {
        self.require_unlocked("key_record")?;
        Ok(self.body.find_key(key_id).map(KeyDetail::from))
    }
    /// Full key details, unlocked only.
    pub fn key_records(&self) -> Result<Vec<KeyDetail>, VaultError> {
        self.require_unlocked("key_records")?;
        Ok(self.body.keys.iter().map(KeyDetail::from).collect())
    }

    /// Mutable key record, test-only: handing this out would let a
    /// caller replace material without an audit event.
    #[cfg(test)]
    pub(crate) fn find_key_mut(
        &mut self,
        key_id: &KeyId,
    ) -> Result<Option<&mut KeyRecord>, VaultError> {
        self.require_writes_allowed()?;
        Ok(self.body.find_key_mut(key_id))
    }

    /// Returns the number of keys in the vault.
    pub fn key_count(&self) -> Result<usize, VaultError> {
        self.require_not_compromised("key_count")?;
        Ok(self.body.key_count())
    }

    /// Returns the current state of the session.
    #[must_use]
    pub const fn state(&self) -> VaultState {
        self.state
    }

    /// Audit events, unlocked only. Re-read read-only under
    /// vault→audit locks so events appended by a concurrent session are
    /// included instead of serving a stale in-memory segment; reading
    /// never repairs or creates audit files.
    pub fn audit_events(&self) -> Result<Option<Vec<crate::storage::AuditEvent>>, VaultError> {
        self.require_unlocked("audit_events")?;
        match self.open_audit_read_only("audit_events")? {
            Some(log) => Ok(Some(log.current_events().to_vec())),
            None => {
                if self.body.audit_dir.is_some() {
                    // Configured but genuinely empty on disk.
                    if self.expected_audit_head.borrow().is_some()
                        || self.body.audit_anchor.is_some()
                    {
                        return Err(crate::storage::DbError::AuditAnchorMismatch.into());
                    }
                    Ok(Some(Vec::new()))
                } else {
                    Ok(None)
                }
            }
        }
    }

    /// Verifies the audit chain (Unlocked/Sealed, also with
    /// `audit_failed`) strictly read-only under vault→audit locks.
    /// Verification never repairs, creates, modifies, or truncates
    /// audit files: a log that bounded recovery would have to fix
    /// (anchor lag, interrupted epoch switch, missing segment/anchor)
    /// returns an explicit error instead. Recovery happens only on
    /// unlock / audit (re)configuration, never as a verify side effect.
    pub fn verify_audit(&self) -> Result<(), VaultError> {
        self.require_not_compromised("verify_audit")?;
        match self.open_audit_read_only("verify_audit")? {
            Some(log) => {
                log.verify_all_read_only().map_err(VaultError::Audit)?;
                if let Some(anchor) = self.body.audit_anchor.as_deref()
                    && !log.contains_event_hash(anchor)
                {
                    return Err(crate::storage::DbError::AuditAnchorMismatch.into());
                }
                Ok(())
            }
            None => {
                if self.body.audit_dir.is_some()
                    && (self.expected_audit_head.borrow().is_some()
                        || self.body.audit_anchor.is_some())
                {
                    return Err(crate::storage::DbError::AuditAnchorMismatch.into());
                }
                Ok(())
            }
        }
    }

    /// Opens the configured audit log strictly read-only under
    /// vault→audit locks (locks only exclude concurrent writers while
    /// reading; nothing is written). Generation is revalidated first.
    fn open_audit_read_only(
        &self,
        operation: &'static str,
    ) -> Result<Option<AuditLog>, VaultError> {
        let Some(dir) = self.body.audit_dir.clone() else {
            return Ok(None);
        };
        let resolved = resolve_audit_path(&self.vault.path, Path::new(&dir));
        let _vault_guard = acquire_vault_lock(&self.vault.path, operation)?;
        let _audit_guard = acquire_audit_lock(&resolved, operation)?;
        self.validate_generation_locked()?;
        open_audit_log_read_only(&resolved, &self.body, self.kek.as_ref())
    }

    /// Revalidates tombstone/generation. Caller holds the vault lock.
    fn validate_generation_locked(&self) -> Result<(), VaultError> {
        let bytes = fs::read(&self.vault.path)?;
        if is_tombstone(&bytes) {
            return Err(VaultError::Compromised);
        }
        if fingerprint(&bytes) != self.expected_fingerprint.get() {
            return Err(VaultError::ConcurrentModification);
        }
        Ok(())
    }

    /// Seals session. With audit_failed this restrictive transition is
    /// allowed without fabricating an audit event.
    pub fn seal(&mut self) -> Result<(), VaultError> {
        let next = self.state.transition_to(VaultState::Sealed)?;
        self.state = next;
        if self.audit_failed.get() {
            return Ok(());
        }
        self.log_event("vault", EventType::VaultSealed)
    }

    /// Unseals; denied with audit_failed or compromised. Deferred
    /// audit events (e.g. a VaultSealed append that hit lock
    /// contention) are flushed first, so unsealing never happens
    /// without the seal on record.
    pub fn unseal(&mut self) -> Result<(), VaultError> {
        if self.audit_failed.get() {
            return Err(VaultError::AuditWriteFailed);
        }
        self.flush_pending_events()?;
        self.state = self.state.transition_to(VaultState::Unlocked)?;
        Ok(())
    }

    /// Marks compromised: wipes secrets first, then durable quarantine
    /// under vault lock. Err leaves session compromised; lock retries.
    pub fn mark_compromised(&mut self) -> Result<(), VaultError> {
        if self.state != VaultState::Compromised {
            self.state = self.state.transition_to(VaultState::Compromised)?;
        }
        self.wipe_secrets();
        let _guard = acquire_vault_lock(&self.vault.path, "mark_compromised")?;
        let print = quarantine_locked(&self.vault.path)?;
        self.expected_fingerprint.set(print);
        self.vault.fingerprint = print;
        self.vault.quarantined = true;
        self.quarantine_confirmed.set(true);
        Ok(())
    }

    // =========================================================================
    // Identity operations
    // =========================================================================

    /// Creates a fresh identity with a brand new Ed25519 signing key.
    ///
    /// The signing key is generated inside the vault and immediately
    /// activated. The new identity references it and starts in the
    /// `Active` state.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::StateDenied`] if the session is sealed or
    /// compromised, or another error if key generation or identity
    /// registration fails.
    pub fn create_identity(&mut self, label: Option<String>) -> Result<IdentityId, VaultError> {
        self.require_writes_allowed()?;
        self.check_policy(PolicyOperation::IdentityCreate, "new-identity", None, None)?;

        // Identity signatures remain Ed25519 for API compatibility. Credentials
        // get a dedicated ML-DSA-65 key so the credential path is PQ-protected.
        let signing_key = self.generate_key(Algorithm::Ed25519, Purpose::Sign)?;
        self.activate_key(&signing_key)?;
        let credential_signing_key = self.generate_key(Algorithm::MlDsa65, Purpose::Sign)?;
        self.activate_key(&credential_signing_key)?;

        // Build the identity.
        let rng = OsRandomSource::new();
        let identity_id = IdentityId::generate(&rng)
            .map_err(|_| VaultError::Random(crate::crypto::random::RandomError::Unavailable))?;

        if self.body.find_identity(&identity_id).is_some() {
            return Err(VaultError::DuplicateIdentityId(identity_id));
        }

        let now = Timestamp::now()?;
        let metadata = IdentityMetadata {
            created_at: now,
            created_by: "session".to_string(),
            label,
            status: IdentityStatus::Active,
            version: 1,
            revoked_at: None,
            revocation_reason: None,
        };

        let identity = Identity {
            id: identity_id.clone(),
            signing_key: signing_key.clone(),
            signing_key_history: vec![signing_key],
            credential_signing_key: Some(credential_signing_key.clone()),
            credential_signing_key_history: vec![credential_signing_key],
            encryption_key: None,
            key_agreement_key: None,
            metadata,
        };
        identity.validate()?;

        self.body.identities.push(identity);
        self.log_event(identity_id.as_str(), EventType::IdentityCreated)?;
        Ok(identity_id)
    }

    /// Non-secret identity summaries (Unlocked/Sealed).
    pub fn list_identities(&self) -> Result<Vec<IdentitySummary>, VaultError> {
        self.require_not_compromised("list_identities")?;
        Ok(self
            .body
            .identities
            .iter()
            .map(IdentitySummary::from)
            .collect())
    }
    /// Non-secret identity summary.
    pub fn find_identity(&self, id: &IdentityId) -> Result<Option<IdentitySummary>, VaultError> {
        self.require_not_compromised("find_identity")?;
        Ok(self.body.find_identity(id).map(IdentitySummary::from))
    }
    /// Full identity detail, unlocked only.
    pub fn identity_record(&self, id: &IdentityId) -> Result<Option<&Identity>, VaultError> {
        self.require_unlocked("identity_record")?;
        Ok(self.body.find_identity(id))
    }
    /// Full identity records, unlocked only.
    pub fn identity_records(&self) -> Result<Vec<&Identity>, VaultError> {
        self.require_unlocked("identity_records")?;
        Ok(self.body.identities.iter().collect())
    }

    /// Mutable identity reference, test-only for the same reason as
    /// `find_key_mut`.
    #[cfg(test)]
    pub(crate) fn find_identity_mut(
        &mut self,
        id: &IdentityId,
    ) -> Result<Option<&mut Identity>, VaultError> {
        self.require_writes_allowed()?;
        Ok(self.body.find_identity_mut(id))
    }

    /// Returns the number of identities in the vault.
    pub fn identity_count(&self) -> Result<usize, VaultError> {
        self.require_not_compromised("identity_count")?;
        Ok(self.body.identity_count())
    }

    /// Signs `message` on behalf of the identity.
    ///
    /// The signing key is unwrapped from the vault with the KEK,
    /// used, and dropped (zeroized) before returning.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::IdentityNotFound`] if the identity does
    /// not exist, [`VaultError::IdentityNotUsable`] if it is not
    /// Active, [`VaultError::Lifecycle`] if the signing key is not
    /// Active, or another error if unwrapping or signing fails.
    pub fn identity_sign(&self, id: &IdentityId, message: &[u8]) -> Result<Signature, VaultError> {
        self.require_writes_allowed()?;
        self.check_policy(PolicyOperation::IdentitySign, id.as_str(), None, Some(id))?;

        let identity = self
            .body
            .find_identity(id)
            .ok_or_else(|| VaultError::IdentityNotFound(id.clone()))?;

        if identity.metadata.status != IdentityStatus::Active {
            return Err(VaultError::IdentityNotUsable {
                id: id.clone(),
                status: identity.metadata.status,
            });
        }

        let record = self
            .body
            .find_key(&identity.signing_key)
            .ok_or_else(|| LifecycleError::KeyNotFound(identity.signing_key.clone()))?;

        if record.algorithm() != Algorithm::Ed25519 {
            return Err(VaultError::Envelope(EnvelopeError::WrongCategory {
                key_id: identity.signing_key.clone(),
                algorithm: record.algorithm(),
            }));
        }
        if record.status() != KeyStatus::Active {
            return Err(VaultError::IdentityNotUsable {
                id: id.clone(),
                status: identity.metadata.status,
            });
        }

        // Unwrap the seed, reconstruct the signing key, sign.
        let seed_bytes = super::wrapping::unwrap_with_cipher(
            self.cipher_unchecked(),
            record.material.bytes(),
            self.kek.as_ref(),
            &identity.signing_key,
        )?;
        let signing_key = sign::SigningKey::from_bytes(&seed_bytes)?;
        let signature = signing_key.sign(message);
        self.log_event(id.as_str(), EventType::IdentitySigned)?;
        Ok(signature)
    }

    /// Verifies a signature produced by [`Session::identity_sign`].
    ///
    /// Does **not** require the KEK: the identity's public key is
    /// stored in cleartext on the key record.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::IdentityNotFound`] if the identity does
    /// not exist, [`VaultError::MissingPublicKey`] if the signing key
    /// record has no public half, or [`VaultError::Signature`] if the
    /// signature does not match.
    pub fn identity_verify(
        &self,
        id: &IdentityId,
        message: &[u8],
        signature: &Signature,
    ) -> Result<(), VaultError> {
        self.require_not_compromised("identity_verify")?;
        let identity = self
            .body
            .find_identity(id)
            .ok_or_else(|| VaultError::IdentityNotFound(id.clone()))?;

        let record = self
            .body
            .find_key(&identity.signing_key)
            .ok_or_else(|| LifecycleError::KeyNotFound(identity.signing_key.clone()))?;

        let pk_bytes = record
            .public_key_bytes()
            .ok_or_else(|| VaultError::MissingPublicKey(identity.signing_key.clone()))?;

        let verifying_key = sign::VerifyingKey::from_bytes(pk_bytes)?;
        verifying_key.verify(message, signature)?;
        Ok(())
    }

    /// Rotates the signing key of an identity.
    ///
    /// Generates a new Ed25519 key, activates it, retires the previous
    /// one, and bumps the identity's version. The identity keeps its
    /// [`IdentityId`]; only the signing key changes.
    ///
    /// During the rotation the identity transitions through
    /// `Rotating` but ends in `Active` in the same call. The
    /// intermediate state exists in the enum for future use (for
    /// example, to schedule re-signing of long-lived artifacts), but
    /// the current implementation does not expose it to callers.
    ///
    /// Returns the new signing key's [`KeyId`].
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::IdentityNotFound`] if the identity does
    /// not exist, [`VaultError::IdentityNotUsable`] if it is not
    /// `Active`, or another error if key generation or retirement
    /// fails.
    pub fn rotate_identity_key(&mut self, id: &IdentityId) -> Result<KeyId, VaultError> {
        self.require_writes_allowed()?;
        self.check_policy(
            PolicyOperation::IdentityRotateKey,
            id.as_str(),
            None,
            Some(id),
        )?;

        // Snapshot what we need before mutating.
        let (old_signing_key, current_version) = {
            let identity = self
                .body
                .find_identity(id)
                .ok_or_else(|| VaultError::IdentityNotFound(id.clone()))?;

            if identity.metadata.status != IdentityStatus::Active {
                return Err(VaultError::IdentityNotUsable {
                    id: id.clone(),
                    status: identity.metadata.status,
                });
            }
            (identity.signing_key.clone(), identity.metadata.version)
        };

        // Generate the replacement signing key and activate it.
        let new_signing_key = self.generate_key(Algorithm::Ed25519, Purpose::Sign)?;
        self.activate_key(&new_signing_key)?;
        let old_credential_key = self
            .body
            .find_identity(id)
            .and_then(|identity| identity.credential_signing_key.clone());
        let new_credential_key = self.generate_key(Algorithm::MlDsa65, Purpose::Sign)?;
        self.activate_key(&new_credential_key)?;

        // Retire the old key: Active -> Rotating -> Retired.
        {
            let old_record = self
                .body
                .find_key_mut(&old_signing_key)
                .ok_or_else(|| LifecycleError::KeyNotFound(old_signing_key.clone()))?;
            let rotating = old_record
                .metadata
                .status
                .transition_to(KeyStatus::Rotating)
                .map_err(LifecycleError::from)?;
            let retired = rotating
                .transition_to(KeyStatus::Retired)
                .map_err(LifecycleError::from)?;
            old_record.metadata.status = retired;
        }

        if let Some(old_credential_key) = old_credential_key.as_ref()
            && old_credential_key != &old_signing_key
        {
            let record = self
                .body
                .find_key_mut(old_credential_key)
                .ok_or_else(|| LifecycleError::KeyNotFound(old_credential_key.clone()))?;
            let rotating = record
                .metadata
                .status
                .transition_to(KeyStatus::Rotating)
                .map_err(LifecycleError::from)?;
            record.metadata.status = rotating
                .transition_to(KeyStatus::Retired)
                .map_err(LifecycleError::from)?;
        }

        // Update the identity: swap the signing key, bump the version.
        {
            let identity = self
                .body
                .find_identity_mut(id)
                .ok_or_else(|| VaultError::IdentityNotFound(id.clone()))?;
            identity.signing_key = new_signing_key.clone();
            identity.signing_key_history.push(new_signing_key.clone());
            if let Some(old_key) = old_credential_key.clone() {
                if !identity.credential_signing_key_history.contains(&old_key) {
                    identity.credential_signing_key_history.push(old_key);
                }
            } else if !identity
                .credential_signing_key_history
                .contains(&old_signing_key)
            {
                // Preserve legacy Ed25519 credentials when migrating this identity.
                identity
                    .credential_signing_key_history
                    .push(old_signing_key.clone());
            }
            identity.credential_signing_key = Some(new_credential_key.clone());
            identity
                .credential_signing_key_history
                .push(new_credential_key);
            identity.metadata.version = current_version + 1;
        }

        self.log_event(id.as_str(), EventType::IdentityKeyRotated)?;
        Ok(new_signing_key)
    }

    /// Revokes an identity.
    ///
    /// Revocation is terminal: the identity cannot return to `Active`.
    /// Past signatures remain verifiable because the signing key's
    /// public half stays in the vault; new signatures are refused.
    ///
    /// The signing key itself is **not** revoked here. Its status is
    /// independent of the identity's, and the identity check already
    /// blocks new operations. Callers who also want to revoke the key
    /// should call [`Session::revoke_key`] explicitly.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::IdentityNotFound`] if the identity does
    /// not exist, [`VaultError::IdentityNotUsable`] if it is already
    /// revoked, or [`VaultError::StateDenied`] if the session is sealed
    /// or compromised.
    pub fn revoke_identity(
        &mut self,
        id: &IdentityId,
        reason: RevokeReason,
    ) -> Result<(), VaultError> {
        self.require_writes_allowed()?;
        self.check_policy(PolicyOperation::IdentityRevoke, id.as_str(), None, Some(id))?;

        let now = Timestamp::now()?;

        let identity = self
            .body
            .find_identity_mut(id)
            .ok_or_else(|| VaultError::IdentityNotFound(id.clone()))?;

        if identity.metadata.status == IdentityStatus::Revoked {
            return Err(VaultError::IdentityNotUsable {
                id: id.clone(),
                status: IdentityStatus::Revoked,
            });
        }

        let new_status = identity
            .metadata
            .status
            .transition_to(IdentityStatus::Revoked)
            .map_err(|_| VaultError::IdentityNotUsable {
                id: id.clone(),
                status: identity.metadata.status,
            })?;

        identity.metadata.status = new_status;
        identity.metadata.revoked_at = Some(now);
        identity.metadata.revocation_reason = Some(reason);
        self.log_event(id.as_str(), EventType::IdentityRevoked)?;
        Ok(())
    }

    // =========================================================================
    // Credential operations
    // =========================================================================

    /// Issues a credential signed by `issuer` about `subject`.
    ///
    /// Returns a self-contained CBOR-encoded blob. The credential is
    /// **not** stored in the vault; the caller decides where to keep
    /// it. Any holder of the issuer's public signing key can verify it.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::IdentityNotFound`] if the issuer does not
    /// exist, [`VaultError::IdentityNotUsable`] if the issuer is not
    /// `Active`, or another error if the signing key cannot be used.
    pub fn issue_credential(
        &self,
        issuer: &IdentityId,
        subject: IdentityId,
        claims: Vec<u8>,
        expires_at: Option<Timestamp>,
    ) -> Result<Vec<u8>, VaultError> {
        // Signing requires write access, because it unwraps key material.
        self.require_writes_allowed()?;
        self.check_policy(
            PolicyOperation::CredentialIssue,
            issuer.as_str(),
            None,
            Some(issuer),
        )?;

        let identity = self
            .body
            .find_identity(issuer)
            .ok_or_else(|| VaultError::IdentityNotFound(issuer.clone()))?;

        if identity.metadata.status != IdentityStatus::Active {
            return Err(VaultError::IdentityNotUsable {
                id: issuer.clone(),
                status: identity.metadata.status,
            });
        }

        let credential_key_id = identity
            .credential_signing_key
            .as_ref()
            .unwrap_or(&identity.signing_key);
        let record = self
            .body
            .find_key(credential_key_id)
            .ok_or_else(|| LifecycleError::KeyNotFound(credential_key_id.clone()))?;

        if record.status() != KeyStatus::Active {
            return Err(VaultError::IdentityNotUsable {
                id: issuer.clone(),
                status: identity.metadata.status,
            });
        }

        // Unwrap the seed, rebuild the signing key, issue.
        let seed_bytes = super::wrapping::unwrap_with_cipher(
            self.cipher_unchecked(),
            record.material.bytes(),
            self.kek.as_ref(),
            credential_key_id,
        )?;

        let now = Timestamp::now()?;
        let credential_bytes = match record.algorithm() {
            Algorithm::MlDsa65 => Credential::issue_ml_dsa65(
                seed_bytes.as_ref(),
                issuer.clone(),
                credential_key_id.clone(),
                subject,
                claims,
                now,
                expires_at,
            )?,
            Algorithm::Ed25519 => {
                let signing_key = sign::SigningKey::from_bytes(&seed_bytes)?;
                Credential::issue(
                    &signing_key,
                    issuer.clone(),
                    credential_key_id.clone(),
                    subject,
                    claims,
                    now,
                    expires_at,
                )?
            }
            _ => return Err(VaultError::Credential(CredentialError::AlgorithmMismatch)),
        };
        self.log_event(issuer.as_str(), EventType::CredentialIssued)?;
        Ok(credential_bytes)
    }

    /// Revokes one credential without revoking the issuer key.
    ///
    /// The credential is identified by SHA3-256 over its canonical encoding.
    /// The revocation is persisted with the vault and enforced by credential verification.
    pub fn revoke_credential(&mut self, bytes: &[u8]) -> Result<(), VaultError> {
        self.require_writes_allowed()?;
        let credential: Credential = crate::vault::from_slice(bytes)?;
        self.check_policy(
            PolicyOperation::CredentialRevoke,
            credential.issuer.as_str(),
            None,
            Some(&credential.issuer),
        )?;
        let id = credential.revocation_id()?;
        if !self
            .body
            .revoked_credentials
            .iter()
            .any(|existing| existing.as_slice() == id.as_slice())
        {
            self.body.revoked_credentials.push(id.to_vec());
        }
        self.log_event(credential.issuer.as_str(), EventType::CredentialRevoked)?;
        Ok(())
    }

    /// Verifies a credential using the issuer's public signing key.
    ///
    /// Enforces credential expiry and resolves the exact historical issuer signing key.
    ///
    /// Credentials remain verifiable after issuer key rotation while their
    /// signing key remains in the issuer signing-key history.
    /// # Errors
    ///
    /// Returns [`VaultError::Credential`] if the bytes are malformed or
    /// the signature does not verify, or
    /// [`VaultError::IdentityNotFound`] if the issuer is not in the
    /// vault.
    pub fn verify_credential(&self, bytes: &[u8]) -> Result<Credential, VaultError> {
        self.require_not_compromised("verify_credential")?;
        // Parse once to learn who the issuer is.
        let credential: Credential = crate::vault::from_slice(bytes)?;

        // Public verification is allowed while Sealed and with
        // audit_failed; in those states it must not append (a write
        // to the log) nor fail because the log is unavailable.
        let audit_verification = self.state == VaultState::Unlocked && !self.audit_failed.get();
        self.check_policy_audited(
            PolicyOperation::CredentialVerify,
            credential.issuer.as_str(),
            None,
            Some(&credential.issuer),
            audit_verification,
        )?;

        let identity = self
            .body
            .find_identity(&credential.issuer)
            .ok_or_else(|| VaultError::IdentityNotFound(credential.issuer.clone()))?;

        if identity.metadata.status != IdentityStatus::Active {
            return Err(VaultError::IdentityNotUsable {
                id: credential.issuer.clone(),
                status: identity.metadata.status,
            });
        }
        if credential.is_expired_at(Timestamp::now()?) {
            return Err(VaultError::Credential(CredentialError::Expired));
        }
        let revocation_id = credential.revocation_id()?;
        if self
            .body
            .revoked_credentials
            .iter()
            .any(|existing| existing.as_slice() == revocation_id.as_slice())
        {
            return Err(VaultError::Credential(CredentialError::Revoked));
        }
        let in_history = identity
            .credential_signing_key_history
            .iter()
            .any(|key_id| key_id == &credential.issuer_key_id);
        if !in_history {
            return Err(VaultError::Credential(CredentialError::Signature(
                SignError::VerificationFailed,
            )));
        }

        let record = self
            .body
            .find_key(&credential.issuer_key_id)
            .ok_or_else(|| LifecycleError::KeyNotFound(credential.issuer_key_id.clone()))?;
        if record.status() == KeyStatus::Revoked || record.status() == KeyStatus::Destroyed {
            return Err(VaultError::Credential(CredentialError::Signature(
                SignError::VerificationFailed,
            )));
        }

        let pk_bytes = record
            .public_key_bytes()
            .ok_or_else(|| VaultError::MissingPublicKey(credential.issuer_key_id.clone()))?;
        let verified = Credential::verify_with_public_key(bytes, pk_bytes)?;
        if audit_verification {
            self.log_event(verified.issuer.as_str(), EventType::CredentialVerified)?;
        }
        Ok(verified)
    }

    // =========================================================================
    // Envelope operations
    // =========================================================================

    /// Encrypts `plaintext` with the vault key `key_id`, producing a
    /// CBOR-encoded envelope.
    ///
    /// The key must be `Active` and of an AEAD category.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::StateDenied`] if the session is sealed or
    /// compromised, or [`VaultError::Envelope`] for envelope-level
    /// failures (unknown key, wrong category, non-active key).
    pub fn encrypt(
        &self,
        key_id: &KeyId,
        plaintext: &[u8],
        metadata: Vec<u8>,
    ) -> Result<Vec<u8>, VaultError> {
        self.require_writes_allowed()?;
        let current_status = self
            .body
            .find_key(key_id)
            .map(KeyRecord::status)
            .ok_or_else(|| LifecycleError::KeyNotFound(key_id.clone()))?;
        self.check_policy(
            PolicyOperation::EnvelopeSeal,
            key_id.as_str(),
            Some((key_id, current_status)),
            None,
        )?;

        let record = self
            .body
            .find_key(key_id)
            .ok_or_else(|| LifecycleError::KeyNotFound(key_id.clone()))?;

        let bytes = envelope::build_envelope_with_vault_cipher(
            self.cipher_unchecked(),
            self.kek.as_ref(),
            record,
            plaintext,
            metadata,
        )?;
        self.log_event(key_id.as_str(), EventType::EnvelopeSealed)?;
        Ok(bytes)
    }

    /// Decrypts a CBOR-encoded envelope produced by [`Session::encrypt`].
    ///
    /// The KeyId embedded in the envelope is resolved against the
    /// session's vault.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::StateDenied`] if the session is sealed or
    /// compromised, or [`VaultError::Envelope`] for envelope-level
    /// failures (unknown key, tampered data, wrong mode).
    pub fn decrypt(&self, envelope_bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        self.require_writes_allowed()?;
        self.check_policy(PolicyOperation::EnvelopeOpen, "envelope", None, None)?;

        let lookup = |id: &KeyId| self.body.find_key(id);
        let plaintext = envelope::open_envelope_with_vault_cipher(
            self.cipher_unchecked(),
            self.kek.as_ref(),
            envelope_bytes,
            lookup,
        )?;
        self.log_event("envelope", EventType::EnvelopeOpened)?;
        Ok(plaintext)
    }

    /// Encrypts a file under the vault key `key_id`.
    ///
    /// The encrypted output is written next to `input` with a `.nqx`
    /// extension. Returns the path of the encrypted file.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::StateDenied`] if the session is sealed or
    /// compromised, or [`VaultError::Envelope`] for envelope-level
    /// failures.
    pub fn encrypt_file(
        &self,
        input: impl AsRef<std::path::Path>,
        key_id: &KeyId,
        metadata: Vec<u8>,
    ) -> Result<std::path::PathBuf, VaultError> {
        self.require_writes_allowed()?;
        let current_status = self
            .body
            .find_key(key_id)
            .map(KeyRecord::status)
            .ok_or_else(|| LifecycleError::KeyNotFound(key_id.clone()))?;
        self.check_policy(
            PolicyOperation::EnvelopeSeal,
            key_id.as_str(),
            Some((key_id, current_status)),
            None,
        )?;

        let record = self
            .body
            .find_key(key_id)
            .ok_or_else(|| LifecycleError::KeyNotFound(key_id.clone()))?;

        // Produce to staging, audit, then publish: no delivered
        // output without its event, and no event for undelivered
        // output beyond a hard-link race after the absence check.
        let destination = super::file_ops::encrypted_path_for(input.as_ref());
        ensure_destination_absent(&destination)?;
        let staged = staged_temp_path(&destination)?;
        if let Err(error) = super::file_ops::encrypt_file_with_key_and_cipher_to(
            input,
            &staged,
            self.cipher_unchecked(),
            self.kek.as_ref(),
            record,
            metadata,
        ) {
            let _ = fs::remove_file(&staged);
            return Err(error.into());
        }
        if let Err(error) = self.log_event(key_id.as_str(), EventType::EnvelopeSealed) {
            let _ = fs::remove_file(&staged);
            return Err(error);
        }
        publish_staged(&staged, &destination)?;
        Ok(destination)
    }

    /// Decrypts an envelope file previously produced by
    /// [`Session::encrypt_file`], writing the plaintext to `output`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::StateDenied`] if the session is sealed or
    /// compromised, or [`VaultError::Envelope`] for envelope-level
    /// failures.
    pub fn decrypt_file(
        &self,
        input: impl AsRef<std::path::Path>,
        output: impl AsRef<std::path::Path>,
    ) -> Result<(), VaultError> {
        self.require_writes_allowed()?;
        self.check_policy(PolicyOperation::EnvelopeOpen, "envelope-file", None, None)?;

        let destination = output.as_ref().to_path_buf();
        ensure_destination_absent(&destination)?;
        let staged = staged_temp_path(&destination)?;
        let lookup = |id: &KeyId| self.body.find_key(id);
        if let Err(error) = super::file_ops::decrypt_file_with_key_and_cipher(
            input,
            &staged,
            self.cipher_unchecked(),
            self.kek.as_ref(),
            lookup,
        ) {
            let _ = fs::remove_file(&staged);
            return Err(error.into());
        }
        if let Err(error) = self.log_event("envelope-file", EventType::EnvelopeOpened) {
            let _ = fs::remove_file(&staged);
            return Err(error);
        }
        publish_staged(&staged, &destination)
    }

    /// Encrypt a file with cooperative cancellation and backend progress events.
    /// Progress is phase-based; byte counts are emitted only for completed I/O
    /// stages because the current envelope format is processed in memory.
    pub fn encrypt_file_controlled(
        &self,
        input: impl AsRef<std::path::Path>,
        key_id: &KeyId,
        metadata: Vec<u8>,
        control: &OperationControl,
        progress: &mut dyn FnMut(OperationProgress),
    ) -> Result<std::path::PathBuf, OperationError<VaultError>> {
        control
            .check_cancelled()
            .map_err(OperationError::Cancelled)?;
        self.require_writes_allowed()?;
        let current_status = self
            .body
            .find_key(key_id)
            .map(KeyRecord::status)
            .ok_or_else(|| VaultError::from(LifecycleError::KeyNotFound(key_id.clone())))?;
        self.check_policy(
            PolicyOperation::EnvelopeSeal,
            key_id.as_str(),
            Some((key_id, current_status)),
            None,
        )?;
        let record = self
            .body
            .find_key(key_id)
            .ok_or_else(|| VaultError::from(LifecycleError::KeyNotFound(key_id.clone())))?;
        progress(OperationProgress::phase(OperationPhase::Preparing));
        let destination = super::file_ops::encrypted_path_for(input.as_ref());
        ensure_destination_absent(&destination)?;
        let staged = staged_temp_path(&destination)?;
        let produced = super::file_ops::encrypt_file_with_key_and_cipher_controlled_to(
            input,
            &staged,
            self.cipher_unchecked(),
            self.kek.as_ref(),
            record,
            metadata,
            control,
            progress,
        )
        .map_err(|error| match error {
            OperationError::Cancelled(cancelled) => OperationError::Cancelled(cancelled),
            OperationError::Failed(error) => OperationError::Failed(VaultError::Envelope(error)),
        });
        if let Err(error) = produced {
            let _ = fs::remove_file(&staged);
            return Err(error);
        }
        if let Err(error) = control.check_cancelled() {
            let _ = fs::remove_file(&staged);
            return Err(OperationError::Cancelled(error));
        }
        if let Err(error) = self.log_event(key_id.as_str(), EventType::EnvelopeSealed) {
            let _ = fs::remove_file(&staged);
            return Err(error.into());
        }
        publish_staged(&staged, &destination)?;
        progress(OperationProgress::phase(OperationPhase::Completed));
        Ok(destination)
    }

    /// Decrypt a file with cooperative cancellation and backend progress events.
    pub fn decrypt_file_controlled(
        &self,
        input: impl AsRef<std::path::Path>,
        output: impl AsRef<std::path::Path>,
        control: &OperationControl,
        progress: &mut dyn FnMut(OperationProgress),
    ) -> Result<(), OperationError<VaultError>> {
        control
            .check_cancelled()
            .map_err(OperationError::Cancelled)?;
        self.require_writes_allowed()?;
        self.check_policy(PolicyOperation::EnvelopeOpen, "envelope-file", None, None)?;
        progress(OperationProgress::phase(OperationPhase::Preparing));
        let destination = output.as_ref().to_path_buf();
        ensure_destination_absent(&destination)?;
        let staged = staged_temp_path(&destination)?;
        let lookup = |id: &KeyId| self.body.find_key(id);
        let produced = super::file_ops::decrypt_file_with_key_and_cipher_controlled(
            input,
            &staged,
            self.cipher_unchecked(),
            self.kek.as_ref(),
            lookup,
            control,
            progress,
        )
        .map_err(|error| match error {
            OperationError::Cancelled(cancelled) => OperationError::Cancelled(cancelled),
            OperationError::Failed(error) => OperationError::Failed(VaultError::Envelope(error)),
        });
        if let Err(error) = produced {
            let _ = fs::remove_file(&staged);
            return Err(error);
        }
        if let Err(error) = control.check_cancelled() {
            let _ = fs::remove_file(&staged);
            return Err(OperationError::Cancelled(error));
        }
        if let Err(error) = self.log_event("envelope-file", EventType::EnvelopeOpened) {
            let _ = fs::remove_file(&staged);
            return Err(error.into());
        }
        publish_staged(&staged, &destination)?;
        progress(OperationProgress::phase(OperationPhase::Completed));
        Ok(())
    }

    // =========================================================================
    // Key lifecycle operations
    // =========================================================================

    /// Moves a key from `Generated` to `Active`.
    ///
    /// The key becomes usable for new work.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Lifecycle`] with
    /// [`LifecycleError::KeyNotFound`] if the key does not exist, or
    /// [`LifecycleError::WrongStatus`] if it is not in `Generated`.
    pub fn activate_key(&mut self, key_id: &KeyId) -> Result<(), VaultError> {
        self.require_writes_allowed()?;
        let current_status = self
            .body
            .find_key(key_id)
            .map(KeyRecord::status)
            .ok_or_else(|| LifecycleError::KeyNotFound(key_id.clone()))?;
        self.check_policy(
            PolicyOperation::KeyActivate,
            key_id.as_str(),
            Some((key_id, current_status)),
            None,
        )?;

        let record = self
            .body
            .find_key_mut(key_id)
            .ok_or_else(|| LifecycleError::KeyNotFound(key_id.clone()))?;

        let new_status = record
            .metadata
            .status
            .transition_to(KeyStatus::Active)
            .map_err(LifecycleError::from)?;
        record.metadata.status = new_status;
        self.log_event(key_id.as_str(), EventType::KeyActivated)?;
        Ok(())
    }

    /// Rotates an `Active` key, producing a fresh key with the same
    /// algorithm and purpose, and retires the original.
    ///
    /// The new key carries `parent_key_id = Some(old)` and
    /// `version = old.version + 1`. It starts in `Generated`; the
    /// caller typically activates it explicitly.
    ///
    /// The original moves to `Retired`. It can still decrypt and verify
    /// data protected while it was active, but cannot produce new
    /// signatures or ciphertexts.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Lifecycle`] with
    /// [`LifecycleError::KeyNotFound`] if the key does not exist, or
    /// [`LifecycleError::WrongStatus`] if it is not `Active`.
    pub fn rotate_key(&mut self, key_id: &KeyId) -> Result<KeyId, VaultError> {
        self.require_writes_allowed()?;

        // Read the pieces we need before mutating anything.
        let (algorithm, purpose, old_version, current_status) = {
            let record = self
                .body
                .find_key(key_id)
                .ok_or_else(|| LifecycleError::KeyNotFound(key_id.clone()))?;
            if record.status() != KeyStatus::Active {
                return Err(LifecycleError::WrongStatus {
                    key_id: key_id.clone(),
                    status: record.status(),
                    required: "Active",
                }
                .into());
            }
            (
                record.algorithm(),
                record.purpose(),
                record.metadata.version,
                record.status(),
            )
        };

        self.check_policy(
            PolicyOperation::KeyRotate,
            key_id.as_str(),
            Some((key_id, current_status)),
            None,
        )?;

        // Generate the replacement.
        let new_id = self.generate_key(algorithm, purpose)?;

        // Fix up the new record: parent, version.
        {
            let new_record = self
                .body
                .find_key_mut(&new_id)
                .ok_or_else(|| LifecycleError::KeyNotFound(new_id.clone()))?;
            new_record.metadata.parent_key_id = Some(key_id.clone());
            new_record.metadata.version = old_version + 1;
        }

        // Retire the original, going through Rotating.
        //
        // The state machine allows Active -> Rotating -> Retired but
        // not Active -> Retired directly, because the intermediate
        // state is where a grace period would live once envelopes with
        // real deadlines exist. For now we pass through it and
        // immediately complete the rotation.
        {
            let old_record = self
                .body
                .find_key_mut(key_id)
                .ok_or_else(|| LifecycleError::KeyNotFound(key_id.clone()))?;
            let rotating = old_record
                .metadata
                .status
                .transition_to(KeyStatus::Rotating)
                .map_err(LifecycleError::from)?;
            let retired = rotating
                .transition_to(KeyStatus::Retired)
                .map_err(LifecycleError::from)?;
            old_record.metadata.status = retired;
        }

        self.log_event(new_id.as_str(), EventType::KeyRotated)?;
        Ok(new_id)
    }

    /// Revokes a key.
    ///
    /// The key material remains in the vault so that data protected
    /// while it was active can still be recovered, but the key is no
    /// longer trusted for new operations.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Lifecycle`] with
    /// [`LifecycleError::KeyNotFound`] if the key does not exist,
    /// [`LifecycleError::Terminal`] if the key is already `Destroyed`,
    /// or [`LifecycleError::Transition`] if the current status does not
    /// permit revocation.
    pub fn revoke_key(&mut self, key_id: &KeyId, _reason: RevokeReason) -> Result<(), VaultError> {
        self.require_writes_allowed()?;
        let current_status = self
            .body
            .find_key(key_id)
            .map(KeyRecord::status)
            .ok_or_else(|| LifecycleError::KeyNotFound(key_id.clone()))?;
        self.check_policy(
            PolicyOperation::KeyRevoke,
            key_id.as_str(),
            Some((key_id, current_status)),
            None,
        )?;

        let record = self
            .body
            .find_key_mut(key_id)
            .ok_or_else(|| LifecycleError::KeyNotFound(key_id.clone()))?;

        if record.status() == KeyStatus::Destroyed {
            return Err(LifecycleError::Terminal {
                key_id: key_id.clone(),
                status: record.status(),
            }
            .into());
        }

        let new_status = record
            .metadata
            .status
            .transition_to(KeyStatus::Revoked)
            .map_err(LifecycleError::from)?;
        record.metadata.status = new_status;
        self.log_event(key_id.as_str(), EventType::KeyRevoked)?;
        Ok(())
    }

    /// Destroys a key.
    ///
    /// The wrapped key material is zeroized in place (best effort,
    /// including spare capacity) before its buffer is released, and
    /// the record moves to `Destroyed`. This is **irreversible**:
    /// data protected by this key becomes permanently unreadable
    /// once the destruction is persisted.
    ///
    /// # Persistence semantics
    ///
    /// Destruction is **in memory only** until the session is locked
    /// successfully ([`Session::lock`]/[`Session::lock_recoverable`]
    /// persists the body). Dropping the session without locking
    /// leaves the vault file unchanged, with the material still in
    /// it. Prior copies — clones, serialized bodies, backups, and
    /// snapshots — are not touched and keep their material; this
    /// operation makes no claim about them, and zeroization is not
    /// a guarantee of physical erasure.
    ///
    /// If the audit append after the wipe fails, an error is
    /// returned but the in-memory destruction is **not** rolled
    /// back; persistence of the session is then blocked, so the
    /// file may retain the material.
    ///
    /// The caller must pass [`DestructionConfirmation::Explicit`] to
    /// acknowledge the irreversibility.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Lifecycle`] with
    /// [`LifecycleError::KeyNotFound`] if the key does not exist, or
    /// [`LifecycleError::Terminal`] if it is already destroyed.
    /// Checks run before any mutation, so those errors leave every
    /// record's material untouched.
    pub fn destroy_key(
        &mut self,
        key_id: &KeyId,
        _confirmation: DestructionConfirmation,
    ) -> Result<(), VaultError> {
        self.require_writes_allowed()?;
        let current_status = self
            .body
            .find_key(key_id)
            .map(KeyRecord::status)
            .ok_or_else(|| LifecycleError::KeyNotFound(key_id.clone()))?;
        self.check_policy(
            PolicyOperation::KeyDestroy,
            key_id.as_str(),
            Some((key_id, current_status)),
            None,
        )?;

        let record = self
            .body
            .find_key_mut(key_id)
            .ok_or_else(|| LifecycleError::KeyNotFound(key_id.clone()))?;

        if record.status() == KeyStatus::Destroyed {
            return Err(LifecycleError::Terminal {
                key_id: key_id.clone(),
                status: KeyStatus::Destroyed,
            }
            .into());
        }

        // Zeroize the wrapped bytes (and spare capacity) before
        // releasing the buffer, then replace the material with an
        // empty variant of the same shape. Best effort only: prior
        // clones, serialized copies, backups, and snapshots are not
        // reached, and the destruction is durable only after a
        // successful lock persists the body.
        record.material.zeroize_and_clear();
        let empty = match &record.material {
            super::record::WrappedKeyMaterial::Symmetric(_) => {
                super::record::WrappedKeyMaterial::Symmetric(Vec::new())
            }
            super::record::WrappedKeyMaterial::Asymmetric(_) => {
                super::record::WrappedKeyMaterial::Asymmetric(Vec::new())
            }
            super::record::WrappedKeyMaterial::HardwareHandle(_) => {
                super::record::WrappedKeyMaterial::HardwareHandle(Vec::new())
            }
        };
        record.material = empty;

        record.metadata.status = KeyStatus::Destroyed;
        self.log_event(key_id.as_str(), EventType::KeyDestroyed)?;
        Ok(())
    }

    /// Internal helper: rejects operations when writes are not allowed.
    fn require_writes_allowed(&self) -> Result<(), VaultError> {
        if self.audit_failed.get() {
            return Err(VaultError::AuditWriteFailed);
        }
        if self.state.allows_writes() {
            Ok(())
        } else {
            Err(self.denied("write"))
        }
    }

    // =========================================================================
    // Policies
    // =========================================================================

    /// Returns the vault's policy set, if any.
    ///
    /// `None` means the policy engine is not active: every operation
    /// is allowed.
    pub fn policies(&self) -> Result<Option<&PolicySet>, VaultError> {
        self.require_not_compromised("policies")?;
        Ok(self.body.policies.as_ref())
    }

    /// Activates a policy set for the current session.
    ///
    /// Once set, every auditable operation is evaluated against the
    /// set before proceeding. An attached policy set is fail-closed:
    /// an operation with no matching rule is refused. With no policy
    /// set attached, the session is intentionally permissive.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::StateDenied`] if the session is sealed
    /// or compromised.
    pub fn set_policies(&mut self, policies: PolicySet) -> Result<(), VaultError> {
        self.require_writes_allowed()?;
        self.body.policies = Some(policies);
        self.log_event("vault", EventType::PolicyChanged)?;
        Ok(())
    }

    /// Deactivates the policy engine for the current session.
    ///
    /// Policy administration is an authenticated session operation;
    /// callers cannot bypass it through the crate-internal `Session::body_mut`, which is
    /// crate-internal. After this call, every operation is allowed again,
    /// matching the behavior of a vault with no policies configured.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::StateDenied`] if the session is sealed
    /// or compromised.
    pub fn clear_policies(&mut self) -> Result<(), VaultError> {
        self.require_writes_allowed()?;
        self.body.policies = None;
        self.log_event("vault", EventType::PolicyChanged)?;
        Ok(())
    }

    /// Configures an audit log directory for the vault.
    ///
    /// The directory must already exist. On success the field is
    /// stored in the vault body and, from the next unlock onward, the
    /// log is opened automatically and every auditable operation
    /// appends an event. The current session also opens it
    /// immediately.
    ///
    /// A relative path is resolved against the directory containing
    /// the vault file, so the vault and its log can be moved together.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::StateDenied`] if the session is sealed
    /// or compromised, [`VaultError::Audit`] if the directory does not
    /// exist or the log cannot be opened, or another vault error if
    /// the change cannot be persisted.
    pub fn set_audit_dir(&mut self, audit_dir: &Path) -> Result<(), VaultError> {
        self.require_writes_allowed()?;
        if self.body.pending_audit_operation.is_some() {
            return Err(VaultError::Corrupt(
                "pending audit operation must complete first",
            ));
        }
        // Deferred events belong to the previous sink and must land
        // there, in order, before the configuration switches.
        self.flush_pending_events()?;

        // Opening the log can write (anchor repair, epoch-transition
        // completion), so it happens under vault→audit locks after
        // generation revalidation, never unlocked.
        let resolved = resolve_audit_path(&self.vault.path, audit_dir);
        if !resolved.is_dir() {
            return Err(crate::storage::DbError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "audit directory does not exist",
            ))
            .into());
        }
        let vault_guard = acquire_vault_lock(&self.vault.path, "set_audit_dir")?;
        let audit_guard = acquire_audit_lock(&resolved, "set_audit_dir")?;
        self.validate_generation_locked()?;
        let log = open_audit_log(&resolved, &self.body, self.kek.as_ref())?;

        self.body.audit_anchor = log.head_event_hash().map(ToOwned::to_owned);
        *self.expected_audit_head.borrow_mut() = log.head_event_hash().map(ToOwned::to_owned);
        *self.audit.borrow_mut() = Some(log);
        self.body.audit_dir = Some(audit_dir.to_string_lossy().into_owned());
        let appended = self.append_locked(
            &vault_guard,
            Some(&audit_guard),
            "vault",
            EventType::AuditConfigured,
            EventOutcome::Success,
            Self::commit_context(&EventType::AuditConfigured, EventOutcome::Success, &[]),
        );
        if let Err(error) = appended {
            self.audit_failed.set(true);
            return Err(error);
        }
        Ok(())
    }

    /// Removes the audit log configuration from the vault.
    ///
    /// Records `AuditRemoved`, then persists the detached configuration
    /// while still holding the vault→audit locks, so no cooperative
    /// session can append with the old configuration afterwards. The
    /// current session stops writing to the log. The directory itself
    /// and its files are untouched.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::StateDenied`] if the session is sealed
    /// or compromised.
    pub fn remove_audit_dir(&mut self) -> Result<(), VaultError> {
        self.require_writes_allowed()?;
        if self.body.pending_audit_operation.is_some() {
            return Err(VaultError::Corrupt(
                "pending audit operation must complete first",
            ));
        }
        let Some(dir) = self.body.audit_dir.clone() else {
            *self.audit.borrow_mut() = None;
            return Ok(());
        };
        // Deferred session events belong to the old configuration and
        // must land before AuditRemoved, preserving order.
        self.flush_pending_events()?;
        let resolved = resolve_audit_path(&self.vault.path, Path::new(&dir));
        // Hold vault→audit locks through append AND persistence of the
        // detached configuration. Releasing earlier would let a
        // cooperative session with the old configuration append after
        // AuditRemoved; persisting under the locks changes the vault
        // generation, so such a session then fails generation
        // revalidation instead of appending.
        let vault_guard = acquire_vault_lock(&self.vault.path, "remove_audit_dir")?;
        let audit_guard = acquire_audit_lock(&resolved, "remove_audit_dir")?;
        if self.audit.borrow().is_none() {
            // Configured on disk but not open in this session: open it
            // (recovery-capable, under both locks) so AuditRemoved is
            // really recorded, never silently skipped.
            self.validate_generation_locked()?;
            let log = open_audit_log(&resolved, &self.body, self.kek.as_ref())?;
            *self.expected_audit_head.borrow_mut() = log.head_event_hash().map(ToOwned::to_owned);
            *self.audit.borrow_mut() = Some(log);
        }
        let appended = self.append_locked(
            &vault_guard,
            Some(&audit_guard),
            "vault",
            EventType::AuditRemoved,
            EventOutcome::Success,
            Self::commit_context(&EventType::AuditRemoved, EventOutcome::Success, &[]),
        );
        if let Err(error) = appended {
            if !matches!(error, VaultError::VaultBusy { .. }) {
                self.audit_failed.set(true);
            }
            return Err(error);
        }
        if let Some(log) = self.audit.borrow().as_ref() {
            self.body.audit_anchor = log.head_event_hash().map(ToOwned::to_owned);
        }
        self.body.audit_dir = None;
        if let Err(error) = self.persist_body_locked(&vault_guard) {
            // Detach did not commit: restore the old configuration in
            // memory and poison the session, because AuditRemoved is
            // durable while the vault still names the old sink. Never
            // persist further state from this session.
            self.body.audit_dir = Some(dir);
            self.audit_failed.set(true);
            return Err(error);
        }
        #[cfg(test)]
        test_hooks::maybe_kill("remove_audit_after_persist");
        *self.audit.borrow_mut() = None;
        drop(audit_guard);
        drop(vault_guard);
        Ok(())
    }
    /// Returns the configured audit directory, if any.
    pub fn audit_dir(&self) -> Result<Option<&str>, VaultError> {
        self.require_not_compromised("audit_dir")?;
        Ok(self.body.audit_dir.as_deref())
    }

    // =========================================================================
    // Audit log
    // =========================================================================

    /// Enables audit logging to the given directory.
    ///
    /// The directory must exist. Opening the log does not itself
    /// append an event; the first event is written by the next
    /// auditable operation.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::StateDenied`] if the session is sealed
    /// or compromised, or [`VaultError::Audit`] if the log cannot be
    /// opened.
    pub fn enable_audit(
        &mut self,
        audit_dir: impl AsRef<std::path::Path>,
    ) -> Result<(), VaultError> {
        self.require_writes_allowed()?;
        if self.body.pending_audit_operation.is_some() {
            return Err(VaultError::Corrupt(
                "pending audit operation must complete first",
            ));
        }
        self.flush_pending_events()?;
        if !audit_dir.as_ref().is_dir() {
            return Err(crate::storage::DbError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "audit directory does not exist",
            ))
            .into());
        }
        // Opening can write recovery state; hold vault→audit locks.
        let _vault_guard = acquire_vault_lock(&self.vault.path, "enable_audit")?;
        let _audit_guard = acquire_audit_lock(audit_dir.as_ref(), "enable_audit")?;
        self.validate_generation_locked()?;
        let log = open_audit_log(audit_dir.as_ref(), &self.body, self.kek.as_ref())?;
        self.body.audit_anchor = log.head_event_hash().map(ToOwned::to_owned);
        *self.expected_audit_head.borrow_mut() = log.head_event_hash().map(ToOwned::to_owned);
        *self.audit.borrow_mut() = Some(log);
        self.body.audit_dir = Some(audit_dir.as_ref().to_string_lossy().into_owned());
        Ok(())
    }

    /// Rotates the audit authentication key without discarding historical keys.
    ///
    /// The new keyring is committed inside the encrypted vault body before the
    /// log switches epochs. On the next unlock, an interrupted transition can
    /// be completed from the durable current-epoch marker.
    pub fn rotate_audit_key(&mut self) -> Result<(), VaultError> {
        self.require_writes_allowed()?;
        // Rotation persists the body; deferred session events must be
        // durable first or that persistence would commit mutations
        // without their events (and strand them in the old epoch).
        self.flush_pending_events()?;
        let audit_dir = self
            .body
            .audit_dir
            .clone()
            .ok_or(VaultError::Corrupt("audit logging is not enabled"))?;
        let resolved = resolve_audit_path(&self.vault.path, Path::new(&audit_dir));
        let vault_guard = acquire_vault_lock(&self.vault.path, "rotate_audit_key")?;
        let _audit_guard = acquire_audit_lock(&resolved, "rotate_audit_key")?;
        self.validate_append_locked()?;
        if self.body.audit_key_epochs.is_empty() {
            let legacy = audit_key(self.kek.as_ref())?;
            self.body
                .audit_key_epochs
                .push(AuditKeyEpoch::new([0u8; 16], *legacy));
        }
        let rng = OsRandomSource::new();
        let mut epoch = [0u8; 16];
        let mut key = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut epoch)?;
        rng.fill_bytes(key.as_mut())?;
        if epoch == [0u8; 16] || self.body.audit_key_epochs.iter().any(|e| e.id() == &epoch) {
            return Err(VaultError::Corrupt("audit key epoch identifier collision"));
        }
        self.body
            .audit_key_epochs
            .push(AuditKeyEpoch::new(epoch, *key));
        self.body.audit_current_epoch = Some(epoch);
        // Commit point: keyring + current epoch durable in vault.
        if let Err(error) = self.persist_body_locked(&vault_guard) {
            // In-memory epoch diverged from the log; never persist
            // further from this session.
            self.audit_failed.set(true);
            return Err(error);
        }
        #[cfg(test)]
        test_hooks::maybe_kill("rotate_after_commit");
        let transition = (|| {
            let mut audit = self.audit.borrow_mut();
            let log = audit
                .as_mut()
                .ok_or(VaultError::Corrupt("audit logging is not enabled"))?;
            log.add_key_epoch(epoch, &key)?;
            log.rotate_to_epoch(epoch)?;
            self.body.audit_anchor = log.head_event_hash().map(ToOwned::to_owned);
            *self.expected_audit_head.borrow_mut() = log.head_event_hash().map(ToOwned::to_owned);
            Ok::<(), VaultError>(())
        })();
        if let Err(error) = transition {
            self.audit_failed.set(true);
            return Err(error);
        }
        if let Err(error) = self.persist_body_locked(&vault_guard) {
            self.audit_failed.set(true);
            return Err(error);
        }
        Ok(())
    }

    /// Returns `true` if the session has an audit log enabled.
    pub fn has_audit(&self) -> Result<bool, VaultError> {
        self.require_not_compromised("has_audit")?;
        Ok(self.audit.borrow().is_some())
    }

    /// Appends a success event to the audit log, if one is enabled.
    ///
    /// Returns `Ok(())` when no log is configured. Returns an error
    /// when a log is configured but the write fails, which causes the
    /// caller's operation to fail.
    fn commit_kind(event_type: &EventType, outcome: EventOutcome) -> CommitKind {
        if outcome != EventOutcome::Success {
            return CommitKind::None;
        }
        match event_type {
            EventType::IdentitySigned
            | EventType::CredentialIssued
            | EventType::CredentialVerified
            | EventType::EnvelopeSealed
            | EventType::EnvelopeOpened
            | EventType::KeyUsed
            | EventType::KeyExported
            | EventType::BackupExported
            | EventType::BackupImported => CommitKind::External,
            EventType::MigrationPerformed | EventType::SessionEnded => CommitKind::Durable,
            EventType::VaultLocked => CommitKind::PendingPersist,
            _ => CommitKind::Session,
        }
    }

    fn commit_context(event_type: &EventType, outcome: EventOutcome, extra: &[u8]) -> Vec<u8> {
        let base: &[u8] = match Self::commit_kind(event_type, outcome) {
            CommitKind::None => b"commit=none",
            CommitKind::Session => b"commit=session",
            CommitKind::External => b"commit=external",
            CommitKind::PendingPersist => b"commit=pending_persist",
            CommitKind::Durable => b"commit=durable",
        };
        let mut context = base.to_vec();
        if !extra.is_empty() {
            context.push(b';');
            context.extend_from_slice(extra);
        }
        context
    }

    fn session_epoch(&self) -> [u8; 16] {
        self.body.audit_current_epoch.unwrap_or([0u8; 16])
    }

    /// Validates committed generation/epoch and audit tail. Caller holds
    /// vault lock and, when audit exists, audit lock.
    fn validate_append_locked(&self) -> Result<(), VaultError> {
        let bytes = fs::read(&self.vault.path)?;
        if is_tombstone(&bytes) {
            return Err(VaultError::Compromised);
        }
        if fingerprint(&bytes) != self.expected_fingerprint.get() {
            // Classify only: decrypt committed body with session KEK to
            // read its epoch, then wipe it without adopting anything.
            let committed_epoch = Vault::decrypt_body(&bytes, &self.kek).ok().map(|mut body| {
                let epoch = body.audit_current_epoch.unwrap_or([0u8; 16]);
                body.wipe();
                epoch
            });
            return Err(match committed_epoch {
                Some(epoch) if epoch != self.session_epoch() => VaultError::AuditEpochStale {
                    session_epoch: self.session_epoch(),
                    committed_epoch: epoch,
                },
                _ => VaultError::ConcurrentModification,
            });
        }
        if let Some(dir) = self.body.audit_dir.as_deref() {
            let resolved = resolve_audit_path(&self.vault.path, Path::new(dir));
            let (mut keys, _) = audit_keyring(&self.body, self.kek.as_ref())?;
            let tail = crate::storage::audit_log::AuditLog::inspect_tail(&resolved, &keys);
            for (_, key) in &mut keys {
                key.zeroize();
            }
            match tail? {
                Some(tail) => {
                    if tail.epoch != self.session_epoch() {
                        return Err(VaultError::AuditEpochStale {
                            session_epoch: self.session_epoch(),
                            committed_epoch: tail.epoch,
                        });
                    }
                    if tail.head != *self.expected_audit_head.borrow() {
                        return Err(VaultError::ConcurrentModification);
                    }
                }
                None => {
                    // No segments on disk. Accept only a genuinely empty
                    // audit (nothing expected, nothing anchored); if a
                    // head/anchor exists, segments were deleted and
                    // appending would silently start a fresh chain.
                    if self.expected_audit_head.borrow().is_some()
                        || self.body.audit_anchor.is_some()
                    {
                        return Err(crate::storage::DbError::AuditAnchorMismatch.into());
                    }
                }
            }
        }
        Ok(())
    }

    fn append_locked(
        &self,
        _vault_guard: &FileLockGuard,
        _audit_guard: Option<&FileLockGuard>,
        subject: &str,
        event_type: EventType,
        outcome: EventOutcome,
        context: Vec<u8>,
    ) -> Result<(), VaultError> {
        if self.audit.borrow().is_none() {
            return Ok(());
        }
        self.validate_append_locked()?;
        let mut audit_ref = self.audit.borrow_mut();
        let log = audit_ref.as_mut().expect("checked");
        if log.is_poisoned()
            || log.current_epoch() != self.session_epoch()
            || log.tail_epoch() != self.session_epoch()
        {
            self.audit_failed.set(true);
            return Err(VaultError::AuditEpochStale {
                session_epoch: self.session_epoch(),
                committed_epoch: log.tail_epoch(),
            });
        }
        let spec = AuditEventSpec::new(event_type)
            .with_actor("session")
            .with_subject(subject)
            .with_outcome(outcome)
            .with_context(context);
        let now = Timestamp::now().map_err(|error| {
            self.audit_failed.set(true);
            VaultError::Timestamp(error)
        })?;
        match log.append(now, spec) {
            Ok(_) => {
                *self.expected_audit_head.borrow_mut() =
                    log.head_event_hash().map(ToOwned::to_owned);
                Ok(())
            }
            Err(error) => {
                self.audit_failed.set(true);
                Err(error.into())
            }
        }
    }

    fn log_event(&self, subject: &str, event_type: EventType) -> Result<(), VaultError> {
        self.log_event_with_outcome(subject, event_type, EventOutcome::Success)
    }

    fn log_event_with_outcome(
        &self,
        subject: &str,
        event_type: EventType,
        outcome: EventOutcome,
    ) -> Result<(), VaultError> {
        self.log_event_with_context(subject, event_type, outcome, Vec::new())
    }

    fn log_event_with_context(
        &self,
        subject: &str,
        event_type: EventType,
        outcome: EventOutcome,
        extra: Vec<u8>,
    ) -> Result<(), VaultError> {
        if self.audit.borrow().is_none() {
            return Ok(());
        }
        let kind = Self::commit_kind(&event_type, outcome);
        let context = Self::commit_context(&event_type, outcome, &extra);
        // Earlier deferred events go first, preserving order. If
        // contention persists, a deferrable (session/none) event queues
        // behind them instead of being lost: the caller's mutation stays
        // in memory and cannot become durable until the queue flushes at
        // lock. An external success is never queued: the caller gets the
        // error and withholds/destroys the result, so queueing would
        // later claim a delivery that never happened.
        if let Err(error) = self.flush_pending_events() {
            if matches!(error, VaultError::VaultBusy { .. }) && kind.deferrable() {
                self.pending_events.borrow_mut().push(PendingEvent {
                    subject: subject.to_string(),
                    event_type,
                    outcome,
                    context,
                    kind,
                });
            }
            return Err(error);
        }
        match self.try_append(subject, &event_type, outcome, &context) {
            Ok(()) => Ok(()),
            Err(error) => {
                if matches!(error, VaultError::VaultBusy { .. }) {
                    if kind.deferrable() {
                        self.pending_events.borrow_mut().push(PendingEvent {
                            subject: subject.to_string(),
                            event_type,
                            outcome,
                            context,
                            kind,
                        });
                    }
                    // External + VaultBusy: nothing queued, session not
                    // poisoned; the operation simply did not happen.
                } else {
                    self.audit_failed.set(true);
                }
                Err(error)
            }
        }
    }

    /// One append attempt under vault→audit locks.
    fn try_append(
        &self,
        subject: &str,
        event_type: &EventType,
        outcome: EventOutcome,
        context: &[u8],
    ) -> Result<(), VaultError> {
        let vault_guard = acquire_vault_lock(&self.vault.path, "audit_append")?;
        let audit_dir = self
            .body
            .audit_dir
            .clone()
            .ok_or(VaultError::Corrupt("audit log without audit_dir"))?;
        let resolved = resolve_audit_path(&self.vault.path, Path::new(&audit_dir));
        let audit_guard =
            acquire_audit_lock(&resolved, "audit_append").map_err(|error| match error {
                VaultError::Io(io) => VaultError::Audit(crate::storage::DbError::Io(io)),
                other => other,
            })?;
        self.append_locked(
            &vault_guard,
            Some(&audit_guard),
            subject,
            event_type.clone(),
            outcome,
            context.to_vec(),
        )
    }

    /// Flushes events deferred by lock contention, in order.
    /// `VaultBusy` leaves the queue intact for a later retry; any
    /// other failure poisons the session (`audit_failed`).
    fn flush_pending_events(&self) -> Result<(), VaultError> {
        loop {
            let front = {
                let queue = self.pending_events.borrow();
                queue.first().map(|event| {
                    (
                        event.subject.clone(),
                        event.event_type.clone(),
                        event.outcome,
                        event.context.clone(),
                    )
                })
            };
            let Some((subject, event_type, outcome, context)) = front else {
                return Ok(());
            };
            debug_assert!(
                self.pending_events
                    .borrow()
                    .first()
                    .is_some_and(|event| event.kind.deferrable()),
                "only session/none events may be deferred"
            );
            match self.try_append(&subject, &event_type, outcome, &context) {
                Ok(()) => {
                    self.pending_events.borrow_mut().remove(0);
                }
                Err(error) => {
                    if !matches!(error, VaultError::VaultBusy { .. }) {
                        self.audit_failed.set(true);
                    }
                    return Err(error);
                }
            }
        }
    }

    /// Completes pending audit operation. Caller holds both locks and
    /// audit log is open/verified.
    fn recover_pending_audit_locked(
        &mut self,
        vault_guard: &FileLockGuard,
        audit_guard: &FileLockGuard,
    ) -> Result<(), VaultError> {
        let Some(pending) = self.body.pending_audit_operation.clone() else {
            return Ok(());
        };
        let needle = format!("pending_op:{}", hex::encode(pending.op_id));
        let exists = {
            let audit = self.audit.borrow();
            let log = audit
                .as_ref()
                .ok_or(VaultError::Corrupt("pending audit without log"))?;
            log.contains_context(needle.as_bytes())?
        };
        if !exists {
            let extra = format!(
                "pending_op:{};from={};to={};initiated_at={}",
                hex::encode(pending.op_id),
                pending.from_cipher,
                pending.to_cipher,
                pending.initiated_at.as_secs()
            );
            self.append_locked(
                vault_guard,
                Some(audit_guard),
                "vault",
                EventType::MigrationPerformed,
                EventOutcome::Success,
                Self::commit_context(
                    &EventType::MigrationPerformed,
                    EventOutcome::Success,
                    extra.as_bytes(),
                ),
            )?;
        }
        self.body.pending_audit_operation = None;
        if let Some(log) = self.audit.borrow().as_ref() {
            self.body.audit_anchor = log.head_event_hash().map(ToOwned::to_owned);
        }
        self.persist_body_locked(vault_guard)?;
        Ok(())
    }

    /// Persists current body. Caller holds vault lock; generation is
    /// revalidated before rename.
    fn persist_body_locked(&mut self, _vault_guard: &FileLockGuard) -> Result<(), VaultError> {
        let current = fs::read(&self.vault.path)?;
        if is_tombstone(&current) {
            return Err(VaultError::Compromised);
        }
        if fingerprint(&current) != self.expected_fingerprint.get() {
            return Err(VaultError::ConcurrentModification);
        }
        let header = self.vault.header.clone();
        match self.vault.write_body_locked(&self.body, &self.kek, &header) {
            Ok(print) => {
                self.expected_fingerprint.set(print);
                self.vault.fingerprint = print;
                Ok(())
            }
            Err(error) => {
                if let Some(print) = error.committed {
                    // Rename committed, directory sync unconfirmed:
                    // adopt the new generation so the session is not
                    // stranded on a stale fingerprint, and poison
                    // further persistence (close_discard / reopen;
                    // the durable anchor already covers the events).
                    self.expected_fingerprint.set(print);
                    self.vault.fingerprint = print;
                    self.audit_failed.set(true);
                }
                Err(error.source)
            }
        }
    }

    /// Checks the vault's policy engine for the given operation.
    ///
    /// When the vault has no policies, this is a no-op. When it does,
    /// the engine is consulted with a context built from the given
    /// arguments. An operation that is not permitted returns
    /// [`VaultError::PolicyDenied`] and, if an audit log is enabled,
    /// records a `KeyAccessDenied` event with the `Denied` outcome.
    ///
    /// `subject` is used for the audit record; it should be the key or
    /// identity the operation is about, or a fixed string for
    /// operations without one.
    fn check_policy(
        &self,
        operation: PolicyOperation,
        subject: &str,
        key: Option<(&KeyId, KeyStatus)>,
        identity: Option<&IdentityId>,
    ) -> Result<(), VaultError> {
        self.check_policy_audited(operation, subject, key, identity, true)
    }

    fn check_policy_audited(
        &self,
        operation: PolicyOperation,
        subject: &str,
        key: Option<(&KeyId, KeyStatus)>,
        identity: Option<&IdentityId>,
        audit_denial: bool,
    ) -> Result<(), VaultError> {
        let Some(policies) = self.body.policies.as_ref() else {
            return Ok(());
        };

        let now = Timestamp::now()?;
        let mut context = PolicyContext::new(operation, now);
        if let Some((key_id, status)) = key {
            context = context.with_key(key_id.clone(), status);
        }
        if let Some(identity_id) = identity {
            context = context.with_identity(identity_id.clone());
        }

        let decision = policies
            .evaluate(&context)
            .map_err(|_| VaultError::PolicyDenied(PolicyDecision::NoDecision))?;

        if decision.permits() {
            return Ok(());
        }

        // Deny or no decision: record (unless this is a public
        // verification in a state that must not write) and refuse.
        if audit_denial {
            self.log_event_with_outcome(subject, EventType::KeyAccessDenied, EventOutcome::Denied)?;
        }
        Err(VaultError::PolicyDenied(decision))
    }

    /// Migrates vault storage encryption to `target` without changing the
    /// password, KDF parameters, key algorithms, or any stored metadata.
    ///
    /// Every non-hardware wrapped key is unwrapped with the source cipher
    /// and re-wrapped with the target cipher (fresh nonces); destroyed
    /// keys, whose material is already gone, are carried over as-is.
    /// The complete
    /// body is re-encrypted, and the v2 header explicitly records the target.
    /// The new file is published through the existing atomic replace; on any
    /// failure before publication the original file and session are intact.
    /// Requesting the current cipher on a v2 vault is a no-op; on a v1 vault
    /// it upgrades the header to explicit v2 AES-256-GCM.
    pub fn migrate_cipher(&mut self, target: VaultCipher) -> Result<MigrationReport, VaultError> {
        self.require_writes_allowed()?;
        // Migration persists the body atomically; deferred session
        // events must land first, in order.
        self.flush_pending_events()?;
        if self.body.pending_audit_operation.is_some() {
            return Err(VaultError::Corrupt(
                "pending audit operation must complete first",
            ));
        }
        let from = self.cipher_unchecked();
        if from == target && self.vault.header.version == super::header::FORMAT_VERSION {
            return Ok(MigrationReport {
                from,
                to: target,
                changed: false,
            });
        }
        let mut body = self.body.deep_copy_for_replacement();
        Self::rewrap_body_keys(
            &mut body,
            self.kek.as_ref(),
            from,
            self.kek.as_ref(),
            target,
        )?;
        let mut header = self.vault.header.clone();
        header.version = super::header::FORMAT_VERSION;
        header.cipher = Some(target);
        let has_audit = self.audit.borrow().is_some();
        let pending = if has_audit {
            let rng = OsRandomSource::new();
            let mut op_id = [0u8; 16];
            rng.fill_bytes(&mut op_id)?;
            Some(PendingAuditOperation {
                op_id,
                kind: PendingAuditOperationKind::MigrationPerformed,
                from_cipher: from.as_str().to_string(),
                to_cipher: target.as_str().to_string(),
                initiated_at: Timestamp::now()?,
            })
        } else {
            None
        };
        body.pending_audit_operation = pending.clone();
        let vault_guard = acquire_vault_lock(&self.vault.path, "migrate_cipher")?;
        let audit_guard = if let Some(dir) = self.body.audit_dir.clone() {
            Some(acquire_audit_lock(
                &resolve_audit_path(&self.vault.path, Path::new(&dir)),
                "migrate_cipher",
            )?)
        } else {
            None
        };
        if has_audit {
            self.validate_append_locked()?;
        } else {
            let current = fs::read(&self.vault.path)?;
            if is_tombstone(&current) {
                return Err(VaultError::Compromised);
            }
            if fingerprint(&current) != self.expected_fingerprint.get() {
                return Err(VaultError::ConcurrentModification);
            }
        }
        // Single atomic commit of migrated body + pending intention.
        let print = match self.vault.write_body_locked(&body, &self.kek, &header) {
            Ok(print) => print,
            Err(error) => {
                if let Some(print) = error.committed {
                    // Migration + pending intention are visible on
                    // disk; adopt them in memory, poison the session,
                    // and let reopening recover the pending event.
                    self.expected_fingerprint.set(print);
                    self.vault.fingerprint = print;
                    self.vault.header = header;
                    self.body = body;
                    self.audit_failed.set(true);
                }
                return Err(error.source);
            }
        };
        self.expected_fingerprint.set(print);
        self.vault.fingerprint = print;
        self.vault.header = header;
        self.body = body;
        #[cfg(test)]
        test_hooks::maybe_kill("migrate_after_commit");
        if let (Some(pending), Some(audit_guard)) = (pending, audit_guard.as_ref()) {
            let extra = format!(
                "pending_op:{};from={};to={};initiated_at={}",
                hex::encode(pending.op_id),
                pending.from_cipher,
                pending.to_cipher,
                pending.initiated_at.as_secs()
            );
            let appended = self.append_locked(
                &vault_guard,
                Some(audit_guard),
                "vault",
                EventType::MigrationPerformed,
                EventOutcome::Success,
                Self::commit_context(
                    &EventType::MigrationPerformed,
                    EventOutcome::Success,
                    extra.as_bytes(),
                ),
            );
            if let Err(error) = appended {
                self.audit_failed.set(true);
                return Err(error);
            }
            self.body.pending_audit_operation = None;
            if let Some(log) = self.audit.borrow().as_ref() {
                self.body.audit_anchor = log.head_event_hash().map(ToOwned::to_owned);
            }
            if let Err(error) = self.persist_body_locked(&vault_guard) {
                // Restore pending in memory to match durable body.
                self.body.pending_audit_operation = Some(pending);
                self.audit_failed.set(true);
                return Err(error);
            }
        }
        Ok(MigrationReport {
            from,
            to: target,
            changed: true,
        })
    }

    /// Locks the session: persists the current body and returns the
    /// [`Vault`].
    ///
    /// # Errors
    ///
    /// Returns an error if the body cannot be re-encrypted or the file
    /// cannot be written.
    pub fn lock(self) -> Result<Vault, VaultError> {
        self.lock_recoverable()
            .map_err(|failure| failure.into_parts().1)
    }

    /// Locks, preserving session on persistence failure. In Compromised,
    /// retries quarantine and returns a quarantined Vault handle (never
    /// a healthy/unlockable vault) only after tombstone durability.
    pub fn lock_recoverable(mut self) -> Result<Vault, SessionLockError> {
        if self.state == VaultState::Compromised {
            return match self.mark_compromised() {
                Ok(()) => Ok(self.vault.clone()),
                Err(source) => Err(SessionLockError {
                    session: Box::new(self),
                    source,
                }),
            };
        }
        match self.persist_lock() {
            Ok(()) => {
                let vault = self.vault.clone();
                self.wipe_secrets();
                Ok(vault)
            }
            Err(source) => Err(SessionLockError {
                session: Box::new(self),
                source,
            }),
        }
    }

    /// Destructive close without persistence or audit append. Available
    /// with audit_failed. Compromised without confirmed quarantine
    /// returns the session so quarantine can be retried.
    pub fn close_discard(mut self) -> Result<Vault, SessionCloseError> {
        if self.state == VaultState::Compromised && !self.quarantine_confirmed.get() {
            return Err(SessionCloseError {
                session: Box::new(self),
                source: VaultError::Compromised,
            });
        }
        let vault = self.vault.clone();
        self.wipe_secrets();
        Ok(vault)
    }

    fn persist_lock(&mut self) -> Result<(), VaultError> {
        if self.audit_failed.get() {
            return Err(VaultError::AuditWriteFailed);
        }
        self.require_not_compromised("lock")?;
        // Deferred mutation events must be durable before VaultLocked
        // and before the body that contains those mutations.
        self.flush_pending_events()?;
        let vault_guard = acquire_vault_lock(&self.vault.path, "lock")?;
        let audit_guard = if let Some(dir) = self.body.audit_dir.clone() {
            Some(acquire_audit_lock(
                &resolve_audit_path(&self.vault.path, Path::new(&dir)),
                "lock",
            )?)
        } else {
            None
        };
        let has_audit = self.audit.borrow().is_some();
        if has_audit {
            self.validate_append_locked()?;
            self.append_locked(
                &vault_guard,
                audit_guard.as_ref(),
                "vault",
                EventType::VaultLocked,
                EventOutcome::Success,
                Self::commit_context(&EventType::VaultLocked, EventOutcome::Success, &[]),
            )?;
            if let Some(log) = self.audit.borrow().as_ref() {
                self.body.audit_anchor = log.head_event_hash().map(ToOwned::to_owned);
            }
        }
        #[cfg(test)]
        test_hooks::maybe_kill("lock_after_vault_locked");
        match self.persist_body_locked(&vault_guard) {
            Ok(()) => {
                #[cfg(test)]
                test_hooks::maybe_kill("lock_after_persist");
                if has_audit {
                    // Informational post-commit marker: failure never
                    // invalidates the durable lock or returns a session.
                    #[cfg(test)]
                    if test_hooks::fail_session_ended() {
                        // Arm the simulated sync failure inside the
                        // segment save performed by this append.
                        crate::storage::audit_segment::test_hooks::fail_next_save_sync();
                    }
                    let _ = self.append_locked(
                        &vault_guard,
                        audit_guard.as_ref(),
                        "session",
                        EventType::SessionEnded,
                        EventOutcome::Success,
                        Self::commit_context(&EventType::SessionEnded, EventOutcome::Success, &[]),
                    );
                }
                Ok(())
            }
            Err(error) => {
                if has_audit {
                    let class = match &error {
                        VaultError::ConcurrentModification => "concurrent_modification",
                        VaultError::Compromised => "compromised",
                        VaultError::VaultBusy { .. } => "vault_busy",
                        _ => "io",
                    };
                    let extra = format!("persist_failed={class};uncommitted_session_events=true");
                    let _ = self.append_locked(
                        &vault_guard,
                        audit_guard.as_ref(),
                        "session",
                        EventType::SessionEnded,
                        EventOutcome::Failure,
                        Self::commit_context(
                            &EventType::SessionEnded,
                            EventOutcome::Failure,
                            extra.as_bytes(),
                        ),
                    );
                }
                Err(error)
            }
        }
    }
}

// =============================================================================
// File layout
// =============================================================================
//
// [MAGIC: 4 bytes]
// [header_cbor_len: u32 BE]
// [header_cbor: N bytes]
// [body_nonce: 12 bytes]
// [body_ciphertext_and_tag: M bytes]

fn parse_file(bytes: &[u8]) -> Result<(VaultHeader, &[u8]), VaultError> {
    if bytes.len() < MAGIC.len() + HEADER_LEN_PREFIX {
        return Err(VaultError::Corrupt("file too small"));
    }
    let (magic, rest) = bytes.split_at(MAGIC.len());
    if magic != MAGIC {
        return Err(VaultError::BadMagic);
    }

    let (len_bytes, rest) = rest.split_at(HEADER_LEN_PREFIX);
    let mut encoded_len = [0u8; HEADER_LEN_PREFIX];
    encoded_len.copy_from_slice(len_bytes);
    let header_len = u32::from_be_bytes(encoded_len) as usize;

    if rest.len() < header_len {
        return Err(VaultError::Corrupt("header length exceeds file size"));
    }
    let (header_bytes, rest) = rest.split_at(header_len);

    let header: VaultHeader = serde_helpers::from_slice(header_bytes)?;
    if !header.is_supported() {
        return Err(VaultError::UnsupportedVersion(header.version));
    }

    Ok((header, rest))
}

/// Builds a unique temp path next to `path`.
///
/// Format: `<name>.tmp.<8 hex chars>`. The suffix comes from the OS
/// CSPRNG so two writers cannot collide.
fn create_unique_temp_file(path: &Path) -> Result<(PathBuf, fs::File), VaultError> {
    for _ in 0..16 {
        let tmp = unique_temp_path(path)?;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&tmp) {
            Ok(file) => return Ok((tmp, file)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(VaultError::Io(err)),
        }
    }
    Err(VaultError::Io(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not allocate unique vault temp file",
    )))
}

fn unique_temp_path(path: &Path) -> Result<PathBuf, VaultError> {
    let rng = OsRandomSource::new();
    let mut suffix = [0u8; 4];
    rng.fill_bytes(&mut suffix)?;

    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(
        ".tmp.{:02x}{:02x}{:02x}{:02x}",
        suffix[0], suffix[1], suffix[2], suffix[3]
    ));

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    Ok(parent.join(name))
}

fn derive_kek(
    password: &[u8],
    salt: &[u8],
    params: &KdfParams,
) -> Result<Zeroizing<[u8; kdf::DERIVED_KEY_LEN]>, VaultError> {
    if !params.is_supported() {
        return Err(VaultError::Kdf(KdfError::InvalidParams));
    }
    kdf::argon2id_with_params(
        password,
        salt,
        params.memory_kib,
        params.iterations,
        params.parallelism,
    )
    .map_err(VaultError::Kdf)
}

fn generate_vault_id<S: RandomSource>(source: &S) -> Result<String, VaultError> {
    let mut buf = [0u8; 16];
    source.fill_bytes(&mut buf)?;
    let mut out = String::with_capacity(4 + 32);
    out.push_str("nqv_");
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in buf {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

// =============================================================================
// Key material generation
// =============================================================================
//
// Real, algorithm-specific key material. For Ed25519 we draw a signing
// key and keep its 32-byte seed. For ML-KEM we draw a hybrid key pair
// and keep the secret half. For the AEAD algorithms we draw 32 random
// bytes. Everything is returned in a Zeroizing buffer so the caller
// does not have to remember to wipe it.

/// Secret material plus, optionally, its public half.
type GeneratedMaterial = (Zeroizing<Vec<u8>>, Option<Vec<u8>>);

fn generate_material<S: RandomSource>(
    algorithm: Algorithm,
    source: &S,
) -> Result<GeneratedMaterial, VaultError> {
    let result = match algorithm {
        Algorithm::Ed25519 => {
            let pair = crate::crypto::sign::generate();
            let secret = Zeroizing::new(pair.signing.to_bytes().to_vec());
            let public = pair.verifying.to_bytes().to_vec();
            (secret, Some(public))
        }
        Algorithm::MlKem512 => {
            let (secret, public) = crate::crypto::kem::ml_kem_512::try_generate()?;
            (secret, Some(public))
        }
        Algorithm::MlKem768 => {
            let pair = crate::crypto::kem::hybrid::try_generate()?;
            let secret = pair.secret_key_bytes();
            let public = pair.public_key_bytes();
            (secret, Some(public))
        }
        Algorithm::MlKem1024 => {
            let pair = crate::crypto::kem_1024::try_generate()?;
            let secret = pair.secret_key_bytes();
            let public = pair.public_key_bytes();
            (secret, Some(public))
        }
        Algorithm::MlDsa44 => {
            let pair = crate::crypto::pq_sign::MlDsa44KeyPair::try_generate()?;
            (pair.secret_key(), Some(pair.public_key()))
        }
        Algorithm::MlDsa65 => {
            let pair = crate::crypto::pq_sign::MlDsa65KeyPair::try_generate()?;
            (pair.secret_key(), Some(pair.public_key()))
        }
        Algorithm::MlDsa87 => {
            let pair = crate::crypto::pq_sign::MlDsa87KeyPair::try_generate()?;
            (pair.secret_key(), Some(pair.public_key()))
        }
        Algorithm::SlhDsaShake128f => {
            let pair = crate::crypto::pq_sign::SlhDsaShake128fKeyPair::try_generate()?;
            (pair.secret_key(), Some(pair.public_key()))
        }
        Algorithm::Aes256Gcm | Algorithm::ChaCha20Poly1305 => {
            let mut buf = Zeroizing::new(vec![0u8; 32]);
            source.fill_bytes(buf.as_mut())?;
            (buf, None)
        }
    };
    Ok(result)
}

/// Resolves an audit path against the directory of the vault file.
///
/// Relative paths are joined to the vault's parent; absolute paths
/// are returned unchanged. A vault with no parent (a bare filename)
/// resolves relative to the current working directory, matching how
/// the vault file itself is opened.
fn audit_key(kek: &[u8]) -> Result<Zeroizing<[u8; 32]>, KdfError> {
    kdf::hkdf_sha256(kek, None, b"nexusq-audit-log-v2")
}

fn open_audit_log(dir: &Path, body: &VaultBody, kek: &[u8]) -> Result<AuditLog, VaultError> {
    let (mut keys, current_epoch) = audit_keyring(body, kek)?;
    let result = AuditLog::open_with_keyring(dir, AuditLogConfig::default(), &keys, &current_epoch);
    for (_, key) in &mut keys {
        key.zeroize();
    }
    Ok(result?)
}

/// Strictly read-only variant: no creation, no anchor repair, no epoch
/// switch completion. Recovery-needed states are explicit errors.
fn open_audit_log_read_only(
    dir: &Path,
    body: &VaultBody,
    kek: &[u8],
) -> Result<Option<AuditLog>, VaultError> {
    let (mut keys, current_epoch) = audit_keyring(body, kek)?;
    let result = AuditLog::open_read_only_with_keyring(dir, &keys, &current_epoch);
    for (_, key) in &mut keys {
        key.zeroize();
    }
    Ok(result?)
}

type AuditKeyring = Vec<([u8; 16], [u8; 32])>;

fn audit_keyring(body: &VaultBody, kek: &[u8]) -> Result<(AuditKeyring, [u8; 16]), VaultError> {
    if body.audit_key_epochs.is_empty() {
        if body.audit_current_epoch.is_some() {
            return Err(VaultError::Corrupt("audit current epoch has no keyring"));
        }
        let legacy = audit_key(kek)?;
        return Ok((vec![([0u8; 16], *legacy)], [0u8; 16]));
    }
    let mut keys: Vec<([u8; 16], [u8; 32])> = Vec::with_capacity(body.audit_key_epochs.len());
    for epoch in &body.audit_key_epochs {
        let Some(material) = epoch.key() else {
            for (_, key) in &mut keys {
                key.zeroize();
            }
            return Err(VaultError::Corrupt("invalid audit key length"));
        };
        let key = Zeroizing::new(material);
        if keys.iter().any(|(id, _)| id == epoch.id()) {
            for (_, key) in &mut keys {
                key.zeroize();
            }
            return Err(VaultError::Corrupt("duplicate audit key epoch"));
        }
        keys.push((*epoch.id(), *key));
    }
    let Some(current) = body.audit_current_epoch else {
        for (_, key) in &mut keys {
            key.zeroize();
        }
        return Err(VaultError::Corrupt("audit keyring has no current epoch"));
    };
    if !keys.iter().any(|(id, _)| id == &current) {
        for (_, key) in &mut keys {
            key.zeroize();
        }
        return Err(VaultError::Corrupt("current audit key epoch is missing"));
    }
    Ok((keys, current))
}

fn resolve_audit_path(vault_path: &Path, audit_dir: &Path) -> PathBuf {
    if audit_dir.is_absolute() {
        return audit_dir.to_path_buf();
    }
    let parent = vault_path.parent().unwrap_or_else(|| Path::new("."));
    parent.join(audit_dir)
}

#[cfg(unix)]
fn restrict_file_permissions(path: &Path) -> Result<(), VaultError> {
    use std::os::unix::fs::PermissionsExt;
    let mut permissions = fs::metadata(path)?.permissions();
    permissions.set_mode(0o600);
    fs::set_permissions(path, permissions)?;
    Ok(())
}

#[cfg(not(unix))]
fn restrict_file_permissions(_path: &Path) -> Result<(), VaultError> {
    Ok(())
}

#[cfg(test)]
pub(crate) mod test_hooks {
    use std::cell::Cell;
    thread_local! {
        static FAIL_SESSION_ENDED: Cell<bool> = const { Cell::new(false) };
    }
    pub(crate) fn set_fail_session_ended(value: bool) {
        FAIL_SESSION_ENDED.with(|flag| flag.set(value));
    }
    pub(crate) fn fail_session_ended() -> bool {
        FAIL_SESSION_ENDED.with(|flag| flag.replace(false))
    }
    thread_local! {
        static LOCK_DEADLINE_OVERRIDE: Cell<Option<std::time::Duration>> =
            const { Cell::new(None) };
    }
    pub(crate) fn set_lock_deadline_override(value: Option<std::time::Duration>) {
        LOCK_DEADLINE_OVERRIDE.with(|flag| flag.set(value));
    }
    pub(crate) fn lock_deadline_override() -> Option<std::time::Duration> {
        LOCK_DEADLINE_OVERRIDE.with(|flag| flag.get())
    }
    /// Multiprocess test rendezvous: when NEXUSQ_TEST_KILL_AT matches,
    /// signal readiness then park until the parent kills this process.
    pub(crate) fn maybe_kill(point: &str) {
        if std::env::var("NEXUSQ_TEST_KILL_AT").ok().as_deref() == Some(point) {
            if let Ok(ready) = std::env::var("NEXUSQ_TEST_READY") {
                let _ = std::fs::write(ready, point);
            }
            loop {
                std::thread::sleep(std::time::Duration::from_secs(60));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn temp_path(dir: &TempDir, name: &str) -> PathBuf {
        dir.path().join(name)
    }

    #[test]
    fn create_then_open_roundtrip() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");

        let vault = Vault::create(&path, b"correct horse", Some("test".to_string())).unwrap();
        assert!(path.exists());
        assert_eq!(vault.path(), path.as_path());

        let opened = Vault::open(&path).unwrap();
        assert_eq!(opened.header().magic, MAGIC);
    }

    #[test]
    fn create_refuses_existing_file() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"a", None).unwrap();
        let err = Vault::create(&path, b"b", None).unwrap_err();
        assert!(matches!(err, VaultError::Io(_)));
    }

    #[test]
    fn unlock_with_correct_password_succeeds() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");

        Vault::create(&path, b"correct horse", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let session = vault.unlock(b"correct horse").unwrap();
        assert_eq!(session.body.key_count(), 0);
    }

    #[test]
    fn unlock_with_wrong_password_fails() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");

        Vault::create(&path, b"correct horse", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let err = vault.unlock(b"wrong").unwrap_err();
        assert!(matches!(err, VaultError::WrongPassword));
    }

    #[test]
    fn lock_after_modifications_persists_them() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");

        Vault::create(&path, b"pw", None).unwrap();

        // Unlock, modify, lock.
        {
            let vault = Vault::open(&path).unwrap();
            let mut session = vault.unlock(b"pw").unwrap();
            session.body_mut().unwrap().metadata.label = Some("renamed".to_string());
            session.lock().unwrap();
        }

        // Reopen and verify.
        let vault = Vault::open(&path).unwrap();
        let session = vault.unlock(b"pw").unwrap();
        assert_eq!(
            session.metadata().unwrap().label.as_deref(),
            Some("renamed")
        );
    }

    #[test]
    fn open_rejects_file_with_wrong_magic() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "bad.nqv");
        fs::write(&path, b"XXXX\x00\x00\x00\x00").unwrap();
        let err = Vault::open(&path).unwrap_err();
        assert!(matches!(err, VaultError::BadMagic));
    }

    #[test]
    fn open_rejects_truncated_file() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "trunc.nqv");
        fs::write(&path, b"NQ").unwrap();
        let err = Vault::open(&path).unwrap_err();
        assert!(matches!(err, VaultError::Corrupt(_)));
    }

    #[test]
    fn tampering_with_header_breaks_body_decryption() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");

        Vault::create(&path, b"pw", None).unwrap();

        // Flip a byte somewhere in the header region.
        let mut bytes = fs::read(&path).unwrap();
        let header_start = MAGIC.len() + HEADER_LEN_PREFIX;
        bytes[header_start] ^= 0x01;
        fs::write(&path, &bytes).unwrap();

        // Now the header is corrupted. Opening may or may not succeed
        // (CBOR is strict), but unlocking must fail: either the header
        // no longer parses, or the AAD no longer matches.
        match Vault::open(&path) {
            Ok(vault) => {
                let err = vault.unlock(b"pw").unwrap_err();
                assert!(matches!(
                    err,
                    VaultError::WrongPassword | VaultError::Cbor(_)
                ));
            }
            Err(_) => {
                // Rejected at open time: acceptable.
            }
        }
    }

    #[test]
    fn vault_id_has_expected_prefix() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let session = vault.unlock(b"pw").unwrap();
        assert!(session.metadata().unwrap().vault_id.starts_with("nqv_"));
        assert_eq!(session.metadata().unwrap().vault_id.len(), 4 + 32);
    }

    #[test]
    fn generate_key_stores_a_wrapped_record() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = session
            .generate_key(Algorithm::Ed25519, Purpose::Sign)
            .unwrap();
        assert_eq!(session.key_count().unwrap(), 1);

        let record = session.key_record(&id).unwrap().unwrap();
        assert_eq!(record.algorithm(), Algorithm::Ed25519);
        assert_eq!(record.purpose(), Purpose::Sign);
        assert_eq!(record.status(), KeyStatus::Generated);
        // Wrapped material is longer than the 32-byte plaintext because
        // it carries a nonce (12) and a tag (16).
        assert_eq!(record.material_len, 12 + 32 + 16);
    }

    #[test]
    fn generate_key_rejects_incompatible_purpose() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        // Ed25519 cannot be used for encryption.
        let err = session
            .generate_key(Algorithm::Ed25519, Purpose::Encrypt)
            .unwrap_err();
        assert!(matches!(err, VaultError::PurposeNotAllowed { .. }));
        assert_eq!(session.key_count().unwrap(), 0);
    }

    #[test]
    fn generated_keys_persist_across_lock_and_unlock() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();

        let id = {
            let vault = Vault::open(&path).unwrap();
            let mut session = vault.unlock(b"pw").unwrap();
            let id = session
                .generate_key(Algorithm::Aes256Gcm, Purpose::Wrap)
                .unwrap();
            session.lock().unwrap();
            id
        };

        let vault = Vault::open(&path).unwrap();
        let session = vault.unlock(b"pw").unwrap();
        assert_eq!(session.key_count().unwrap(), 1);
        assert!(session.key_record(&id).unwrap().is_some());
    }

    #[test]
    fn generated_keys_have_distinct_ids() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let a = session
            .generate_key(Algorithm::Ed25519, Purpose::Sign)
            .unwrap();
        let b = session
            .generate_key(Algorithm::Ed25519, Purpose::Sign)
            .unwrap();
        assert_ne!(a, b);
        assert_eq!(session.key_count().unwrap(), 2);
    }

    #[test]
    fn list_keys_iterates_every_record() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        session
            .generate_key(Algorithm::Ed25519, Purpose::Sign)
            .unwrap();
        session
            .generate_key(Algorithm::MlKem768, Purpose::KeyAgreement)
            .unwrap();

        let ids: Vec<_> = session
            .key_records()
            .unwrap()
            .into_iter()
            .map(|r| r.key_id().clone())
            .collect();
        assert_eq!(ids.len(), 2);
    }

    #[test]
    fn session_starts_unlocked() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let session = vault.unlock(b"pw").unwrap();
        assert_eq!(session.state(), VaultState::Unlocked);
    }

    #[test]
    fn sealed_session_refuses_writes_but_allows_reads() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        session.seal().unwrap();
        assert_eq!(session.state(), VaultState::Sealed);

        // Reads still work.
        assert_eq!(session.key_count().unwrap(), 0);

        // Writes are refused.
        let err = session
            .generate_key(Algorithm::Ed25519, Purpose::Sign)
            .unwrap_err();
        assert!(matches!(err, VaultError::StateDenied { .. }));
    }

    #[test]
    fn unseal_restores_write_access() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        session.seal().unwrap();
        session.unseal().unwrap();
        assert_eq!(session.state(), VaultState::Unlocked);

        session
            .generate_key(Algorithm::Ed25519, Purpose::Sign)
            .unwrap();
        assert_eq!(session.key_count().unwrap(), 1);
    }

    #[test]
    fn compromised_session_refuses_everything() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        session.mark_compromised().unwrap();
        assert_eq!(session.state(), VaultState::Compromised);

        // Writes refused.
        assert!(matches!(
            session.generate_key(Algorithm::Ed25519, Purpose::Sign),
            Err(VaultError::StateDenied { .. })
        ));

        // Sealing refused (state transition invalid).
        assert!(matches!(
            session.seal(),
            Err(VaultError::StateTransition(_))
        ));

        // Unsealing refused.
        assert!(matches!(
            session.unseal(),
            Err(VaultError::StateTransition(_))
        ));
    }

    #[test]
    fn find_key_mut_requires_write_access() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = session
            .generate_key(Algorithm::Ed25519, Purpose::Sign)
            .unwrap();

        session.seal().unwrap();
        let err = session.find_key_mut(&id).unwrap_err();
        assert!(matches!(err, VaultError::StateDenied { .. }));

        session.unseal().unwrap();
        let record = session.find_key_mut(&id).unwrap().unwrap();
        record.metadata.status = KeyStatus::Active;
        assert_eq!(
            session.key_record(&id).unwrap().unwrap().status(),
            KeyStatus::Active
        );
    }

    #[test]
    fn no_temp_files_remain_after_success() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();

        // The directory should contain exactly the vault file.
        let entries: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            entries
                .iter()
                .all(|e| e == "test.nqv" || e == "test.nqv.lock")
        );
    }

    #[test]
    fn temp_path_is_unique_per_call() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "x.nqv");
        let a = unique_temp_path(&path).unwrap();
        let b = unique_temp_path(&path).unwrap();
        assert_ne!(a, b);
        // Both live in the same parent.
        assert_eq!(a.parent(), path.parent());
        assert_eq!(b.parent(), path.parent());
    }

    #[test]
    fn temp_path_keeps_original_extension_visible() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "vault.nqv");
        let tmp = unique_temp_path(&path).unwrap();
        let name = tmp.file_name().unwrap().to_string_lossy();
        assert!(name.starts_with("vault.nqv.tmp."));
    }

    // =========================================================================
    // Lifecycle tests
    // =========================================================================

    fn make_active(session: &mut Session) -> KeyId {
        let id = session
            .generate_key(Algorithm::Ed25519, Purpose::Sign)
            .unwrap();
        session.activate_key(&id).unwrap();
        id
    }

    #[test]
    fn activate_key_moves_generated_to_active() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = session
            .generate_key(Algorithm::Ed25519, Purpose::Sign)
            .unwrap();
        assert_eq!(
            session.key_record(&id).unwrap().unwrap().status(),
            KeyStatus::Generated
        );

        session.activate_key(&id).unwrap();
        assert_eq!(
            session.key_record(&id).unwrap().unwrap().status(),
            KeyStatus::Active
        );
    }

    #[test]
    fn activate_key_rejects_unknown_id() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let rng = OsRandomSource::new();
        let bogus = KeyId::generate(&rng, "ed25519").unwrap();
        let err = session.activate_key(&bogus).unwrap_err();
        assert!(matches!(err, VaultError::Lifecycle(_)));
    }

    #[test]
    fn activate_key_rejects_already_active() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = make_active(&mut session);
        let err = session.activate_key(&id).unwrap_err();
        assert!(matches!(err, VaultError::Lifecycle(_)));
    }

    #[test]
    fn rotate_key_creates_replacement_and_retires_original() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let old = make_active(&mut session);
        let old_version = session.key_record(&old).unwrap().unwrap().metadata.version;

        let new = session.rotate_key(&old).unwrap();
        assert_ne!(old, new);
        assert_eq!(session.key_count().unwrap(), 2);

        // Original retired.
        let old_rec = session.key_record(&old).unwrap().unwrap();
        assert_eq!(old_rec.status(), KeyStatus::Retired);

        // Replacement carries parent and bumped version.
        let new_rec = session.key_record(&new).unwrap().unwrap();
        assert_eq!(new_rec.metadata.parent_key_id.as_ref(), Some(&old));
        assert_eq!(new_rec.metadata.version, old_version + 1);
        assert_eq!(new_rec.algorithm(), Algorithm::Ed25519);
        assert_eq!(new_rec.purpose(), Purpose::Sign);
    }

    #[test]
    fn rotate_key_rejects_non_active() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = session
            .generate_key(Algorithm::Ed25519, Purpose::Sign)
            .unwrap();
        // Still in Generated, not Active.
        let err = session.rotate_key(&id).unwrap_err();
        assert!(matches!(err, VaultError::Lifecycle(_)));
    }

    #[test]
    fn revoke_key_moves_active_to_revoked() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = make_active(&mut session);
        session.revoke_key(&id, RevokeReason::Compromised).unwrap();
        assert_eq!(
            session.key_record(&id).unwrap().unwrap().status(),
            KeyStatus::Revoked
        );
    }

    #[test]
    fn revoke_key_rejects_destroyed() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = make_active(&mut session);
        session
            .destroy_key(&id, DestructionConfirmation::Explicit)
            .unwrap();
        let err = session
            .revoke_key(&id, RevokeReason::Compromised)
            .unwrap_err();
        assert!(matches!(err, VaultError::Lifecycle(_)));
    }

    #[test]
    fn destroy_key_clears_material_and_marks_destroyed() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = make_active(&mut session);
        let material_len_before = session.key_record(&id).unwrap().unwrap().material_len;
        assert!(material_len_before > 0);

        session
            .destroy_key(&id, DestructionConfirmation::Explicit)
            .unwrap();

        let record = session.key_record(&id).unwrap().unwrap();
        assert_eq!(record.status(), KeyStatus::Destroyed);
        assert_eq!(record.material_len, 0);
        assert!(record.material_len == 0);
    }

    #[test]
    fn destroy_key_is_irreversible() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = make_active(&mut session);
        session
            .destroy_key(&id, DestructionConfirmation::Explicit)
            .unwrap();

        // Destroying again fails.
        let err = session
            .destroy_key(&id, DestructionConfirmation::Explicit)
            .unwrap_err();
        assert!(matches!(err, VaultError::Lifecycle(_)));

        // Cannot activate either.
        let err = session.activate_key(&id).unwrap_err();
        assert!(matches!(err, VaultError::Lifecycle(_)));
    }

    #[test]
    fn destroy_key_error_paths_leave_material_untouched() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();
        let id = make_active(&mut session);
        let len_before = session.key_record(&id).unwrap().unwrap().material_len;
        assert!(len_before > 0);

        let missing: KeyId = "nqk_ed25519_00000000000000000000000000000000"
            .parse()
            .unwrap();
        assert!(
            session
                .destroy_key(&missing, DestructionConfirmation::Explicit)
                .is_err()
        );
        assert_eq!(
            session.key_record(&id).unwrap().unwrap().material_len,
            len_before
        );
        assert_eq!(
            session.key_record(&id).unwrap().unwrap().status(),
            KeyStatus::Active
        );
    }

    #[test]
    fn destroy_key_is_in_memory_until_lock_persists_it() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let id = {
            let vault = Vault::open(&path).unwrap();
            let mut session = vault.unlock(b"pw").unwrap();
            let id = make_active(&mut session);
            session.lock().unwrap();
            id
        };

        // Destroy, then drop without locking: the file is unchanged.
        {
            let vault = Vault::open(&path).unwrap();
            let mut session = vault.unlock(b"pw").unwrap();
            session
                .destroy_key(&id, DestructionConfirmation::Explicit)
                .unwrap();
            assert!(session.key_record(&id).unwrap().unwrap().material_len == 0);
            drop(session);
        }
        {
            let vault = Vault::open(&path).unwrap();
            let session = vault.unlock(b"pw").unwrap();
            let record = session.key_record(&id).unwrap().unwrap();
            assert_eq!(record.status(), KeyStatus::Active);
            assert!(record.material_len != 0);
        }

        // Destroy and lock: destruction is now durable.
        {
            let vault = Vault::open(&path).unwrap();
            let mut session = vault.unlock(b"pw").unwrap();
            session
                .destroy_key(&id, DestructionConfirmation::Explicit)
                .unwrap();
            session.lock().unwrap();
        }
        let vault = Vault::open(&path).unwrap();
        let session = vault.unlock(b"pw").unwrap();
        let record = session.key_record(&id).unwrap().unwrap();
        assert_eq!(record.status(), KeyStatus::Destroyed);
        assert!(record.material_len == 0);
    }

    #[test]
    fn session_and_lock_error_debug_redact_wrapped_material() {
        // Canary wrapped byte 0xA5 (165); a derived Debug chain would
        // print it. Sequence check avoids false positives from the
        // random header salt/verifier numbers in the vault debug.
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();
        let id = make_active(&mut session);
        session.body.find_key_mut(&id).unwrap().material =
            WrappedKeyMaterial::Asymmetric(vec![0xA5; 64]);

        for rendered in [format!("{session:?}"), format!("{session:#?}")] {
            assert!(
                !rendered.contains("165, 165, 165"),
                "canary leaked: {rendered}"
            );
            assert!(rendered.contains("[REDACTED]"), "{rendered}");
        }

        let err = SessionLockError {
            session: Box::new(session),
            source: VaultError::AuditWriteFailed,
        };
        for rendered in [format!("{err:?}"), format!("{err:#?}"), format!("{err}")] {
            assert!(
                !rendered.contains("165, 165, 165"),
                "canary leaked: {rendered}"
            );
        }
        assert!(format!("{err:?}").contains("[REDACTED]"));
    }

    #[test]
    fn lifecycle_operations_respect_vault_state() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = make_active(&mut session);
        session.seal().unwrap();

        // All mutations denied in sealed state.
        assert!(matches!(
            session.activate_key(&id),
            Err(VaultError::StateDenied { .. })
        ));
        assert!(matches!(
            session.rotate_key(&id),
            Err(VaultError::StateDenied { .. })
        ));
        assert!(matches!(
            session.revoke_key(&id, RevokeReason::Compromised),
            Err(VaultError::StateDenied { .. })
        ));
        assert!(matches!(
            session.destroy_key(&id, DestructionConfirmation::Explicit),
            Err(VaultError::StateDenied { .. })
        ));
    }

    #[test]
    fn lifecycle_changes_persist_across_lock_and_unlock() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();

        let (active_id, destroyed_id) = {
            let vault = Vault::open(&path).unwrap();
            let mut session = vault.unlock(b"pw").unwrap();

            let a = make_active(&mut session);
            let d = session
                .generate_key(Algorithm::Ed25519, Purpose::Sign)
                .unwrap();
            session
                .destroy_key(&d, DestructionConfirmation::Explicit)
                .unwrap();

            session.lock().unwrap();
            (a, d)
        };

        let vault = Vault::open(&path).unwrap();
        let session = vault.unlock(b"pw").unwrap();
        assert_eq!(
            session.key_record(&active_id).unwrap().unwrap().status(),
            KeyStatus::Active
        );
        assert_eq!(
            session.key_record(&destroyed_id).unwrap().unwrap().status(),
            KeyStatus::Destroyed
        );
    }

    // =========================================================================
    // Envelope integration tests
    // =========================================================================

    fn make_active_aead_key(session: &mut Session) -> KeyId {
        let id = session
            .generate_key(Algorithm::Aes256Gcm, Purpose::Encrypt)
            .unwrap();
        session.activate_key(&id).unwrap();
        id
    }

    #[test]
    fn session_encrypt_decrypt_roundtrip() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = make_active_aead_key(&mut session);
        let plaintext = b"the secret message";
        let env_bytes = session
            .encrypt(&id, plaintext, b"note.txt".to_vec())
            .unwrap();

        let recovered = session.decrypt(&env_bytes).unwrap();
        assert_eq!(recovered.as_slice(), plaintext);
    }

    #[test]
    fn session_encrypt_rejects_inactive_key() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = session
            .generate_key(Algorithm::Aes256Gcm, Purpose::Encrypt)
            .unwrap();
        // Not activated.
        let err = session.encrypt(&id, b"data", Vec::new()).unwrap_err();
        assert!(matches!(err, VaultError::Envelope(_)));
    }

    #[test]
    fn session_encrypt_rejects_unknown_key() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let session = vault.unlock(b"pw").unwrap();

        let rng = OsRandomSource::new();
        let bogus = KeyId::generate(&rng, "aes256gcm").unwrap();
        let err = session.encrypt(&bogus, b"data", Vec::new()).unwrap_err();
        assert!(matches!(err, VaultError::Lifecycle(_)));
    }

    #[test]
    fn session_decrypt_rejects_tampered_envelope() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = make_active_aead_key(&mut session);
        let mut env_bytes = session.encrypt(&id, b"payload", Vec::new()).unwrap();
        let last = env_bytes.len() - 1;
        env_bytes[last] ^= 0x01;

        let err = session.decrypt(&env_bytes).unwrap_err();
        assert!(matches!(err, VaultError::Envelope(_)));
    }

    #[test]
    fn session_envelope_operations_denied_when_sealed() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = make_active_aead_key(&mut session);
        let env_bytes = session.encrypt(&id, b"payload", Vec::new()).unwrap();

        session.seal().unwrap();

        // Encrypt and decrypt are both denied in the sealed state.
        assert!(matches!(
            session.encrypt(&id, b"more", Vec::new()),
            Err(VaultError::StateDenied { .. })
        ));
        assert!(matches!(
            session.decrypt(&env_bytes),
            Err(VaultError::StateDenied { .. })
        ));
    }

    #[test]
    fn session_envelope_operations_denied_when_compromised() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = make_active_aead_key(&mut session);
        session.mark_compromised().unwrap();

        assert!(matches!(
            session.encrypt(&id, b"data", Vec::new()),
            Err(VaultError::StateDenied { .. })
        ));
    }

    #[test]
    fn session_file_roundtrip() {
        use std::fs;

        let dir = TempDir::new().unwrap();
        let vault_path = temp_path(&dir, "test.nqv");
        Vault::create(&vault_path, b"pw", None).unwrap();
        let vault = Vault::open(&vault_path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = make_active_aead_key(&mut session);

        let input = dir.path().join("letter.txt");
        let output = dir.path().join("letter-recovered.txt");
        fs::write(&input, b"dear friend, ...").unwrap();

        let encrypted_path = session
            .encrypt_file(&input, &id, b"letter.txt".to_vec())
            .unwrap();
        assert!(encrypted_path.exists());

        session.decrypt_file(&encrypted_path, &output).unwrap();
        assert_eq!(fs::read(&output).unwrap(), b"dear friend, ...");
    }

    #[test]
    fn session_envelope_survives_lock_and_unlock() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();

        let (id, env_bytes) = {
            let vault = Vault::open(&path).unwrap();
            let mut session = vault.unlock(b"pw").unwrap();
            let id = make_active_aead_key(&mut session);
            let bytes = session.encrypt(&id, b"persistent", Vec::new()).unwrap();
            session.lock().unwrap();
            (id, bytes)
        };

        // Reopen and decrypt.
        let vault = Vault::open(&path).unwrap();
        let session = vault.unlock(b"pw").unwrap();
        let _ = id;
        let recovered = session.decrypt(&env_bytes).unwrap();
        assert_eq!(recovered.as_slice(), b"persistent");
    }

    // =========================================================================
    // Identity integration tests
    // =========================================================================

    #[test]
    fn create_identity_stores_identity_and_signing_key() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = session.create_identity(Some("alice".to_string())).unwrap();
        assert_eq!(session.identity_count().unwrap(), 1);
        assert_eq!(session.key_count().unwrap(), 2);

        let identity = session.identity_record(&id).unwrap().unwrap();
        assert_eq!(identity.metadata.label.as_deref(), Some("alice"));
        assert_eq!(identity.metadata.status, IdentityStatus::Active);
        assert_eq!(identity.metadata.version, 1);

        // The signing key exists, is Active, and is Ed25519/Sign.
        let key = session.key_record(&identity.signing_key).unwrap().unwrap();
        assert_eq!(key.algorithm(), Algorithm::Ed25519);
        assert_eq!(key.purpose(), Purpose::Sign);
        assert_eq!(key.status(), KeyStatus::Active);
    }

    #[test]
    fn create_identity_without_label() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = session.create_identity(None).unwrap();
        let identity = session.identity_record(&id).unwrap().unwrap();
        assert!(identity.metadata.label.is_none());
    }

    #[test]
    fn identities_have_distinct_ids() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let a = session.create_identity(None).unwrap();
        let b = session.create_identity(None).unwrap();
        assert_ne!(a, b);
        assert_eq!(session.identity_count().unwrap(), 2);
        assert_eq!(session.key_count().unwrap(), 4);
    }

    #[test]
    fn list_identities_returns_all() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        session.create_identity(None).unwrap();
        session.create_identity(None).unwrap();
        session.create_identity(None).unwrap();

        let ids: Vec<_> = session
            .identity_records()
            .unwrap()
            .into_iter()
            .map(|i| i.id.clone())
            .collect();
        assert_eq!(ids.len(), 3);
    }

    #[test]
    fn create_identity_requires_write_access() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        session.seal().unwrap();
        let err = session.create_identity(None).unwrap_err();
        assert!(matches!(err, VaultError::StateDenied { .. }));
    }

    #[test]
    fn identities_persist_across_lock_and_unlock() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();

        let id = {
            let vault = Vault::open(&path).unwrap();
            let mut session = vault.unlock(b"pw").unwrap();
            let id = session
                .create_identity(Some("persistent".to_string()))
                .unwrap();
            session.lock().unwrap();
            id
        };

        let vault = Vault::open(&path).unwrap();
        let session = vault.unlock(b"pw").unwrap();
        assert_eq!(session.identity_count().unwrap(), 1);
        let identity = session.identity_record(&id).unwrap().unwrap();
        assert_eq!(identity.metadata.label.as_deref(), Some("persistent"));
    }

    #[test]
    fn find_identity_mut_requires_write_access() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = session.create_identity(None).unwrap();
        session.seal().unwrap();

        let err = session.find_identity_mut(&id).unwrap_err();
        assert!(matches!(err, VaultError::StateDenied { .. }));

        session.unseal().unwrap();
        let identity = session.find_identity_mut(&id).unwrap().unwrap();
        identity.metadata.label = Some("updated".to_string());
        assert_eq!(
            session
                .identity_record(&id)
                .unwrap()
                .unwrap()
                .metadata
                .label
                .as_deref(),
            Some("updated")
        );
    }

    // =========================================================================
    // Identity signing tests
    // =========================================================================

    #[test]
    fn identity_sign_and_verify_roundtrip() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = session.create_identity(None).unwrap();
        let message = b"the document to sign";
        let sig = session.identity_sign(&id, message).unwrap();
        session.identity_verify(&id, message, &sig).unwrap();
    }

    #[test]
    fn identity_verify_rejects_wrong_message() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = session.create_identity(None).unwrap();
        let sig = session.identity_sign(&id, b"original").unwrap();
        let err = session.identity_verify(&id, b"tampered", &sig).unwrap_err();
        assert!(matches!(err, VaultError::Signature(_)));
    }

    #[test]
    fn identity_verify_rejects_tampered_signature() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = session.create_identity(None).unwrap();
        let msg = b"message";
        let sig = session.identity_sign(&id, msg).unwrap();
        let mut sig_bytes = sig.to_bytes().to_vec();
        sig_bytes[0] ^= 0x01;
        let bad_sig = Signature::from_bytes(&sig_bytes).unwrap();

        let err = session.identity_verify(&id, msg, &bad_sig).unwrap_err();
        assert!(matches!(err, VaultError::Signature(_)));
    }

    #[test]
    fn identity_verify_rejects_signature_from_other_identity() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let alice = session.create_identity(Some("alice".to_string())).unwrap();
        let bob = session.create_identity(Some("bob".to_string())).unwrap();

        let msg = b"signed by alice";
        let sig = session.identity_sign(&alice, msg).unwrap();

        // Verifying with Bob's identity should fail.
        let err = session.identity_verify(&bob, msg, &sig).unwrap_err();
        assert!(matches!(err, VaultError::Signature(_)));
    }

    #[test]
    fn identity_sign_rejects_unknown_identity() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let session = vault.unlock(b"pw").unwrap();

        let rng = OsRandomSource::new();
        let bogus = IdentityId::generate(&rng).unwrap();
        let err = session.identity_sign(&bogus, b"data").unwrap_err();
        assert!(matches!(err, VaultError::IdentityNotFound(_)));
    }

    #[test]
    fn identity_sign_rejects_revoked_identity() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = session.create_identity(None).unwrap();

        // Manually flip to Revoked (revocation API lands in NQ-006-06).
        {
            let identity = session.find_identity_mut(&id).unwrap().unwrap();
            identity.metadata.status = IdentityStatus::Revoked;
            identity.metadata.revoked_at = Some(Timestamp::from_secs(1_800_000_000));
        }

        let err = session.identity_sign(&id, b"data").unwrap_err();
        assert!(matches!(err, VaultError::IdentityNotUsable { .. }));
    }

    #[test]
    fn identity_verify_works_on_revoked_identity_for_past_signatures() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = session.create_identity(None).unwrap();
        let msg = b"signed before revocation";
        let sig = session.identity_sign(&id, msg).unwrap();

        // Revoke the identity.
        {
            let identity = session.find_identity_mut(&id).unwrap().unwrap();
            identity.metadata.status = IdentityStatus::Revoked;
            identity.metadata.revoked_at = Some(Timestamp::from_secs(1_800_000_000));
            identity.metadata.revocation_reason =
                Some(crate::vault::lifecycle::RevokeReason::Compromised);
        }

        // Verification still works: the public key is available.
        session.identity_verify(&id, msg, &sig).unwrap();
    }

    #[test]
    fn identity_signatures_survive_lock_and_unlock() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();

        let (id, msg, sig) = {
            let vault = Vault::open(&path).unwrap();
            let mut session = vault.unlock(b"pw").unwrap();
            let id = session.create_identity(None).unwrap();
            let msg = b"persistent message".to_vec();
            let sig = session.identity_sign(&id, &msg).unwrap();
            session.lock().unwrap();
            (id, msg, sig)
        };

        let vault = Vault::open(&path).unwrap();
        let session = vault.unlock(b"pw").unwrap();
        session.identity_verify(&id, &msg, &sig).unwrap();
    }

    #[test]
    fn signing_key_record_has_public_half() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = session.create_identity(None).unwrap();
        let identity = session.identity_record(&id).unwrap().unwrap();
        let record = session.key_record(&identity.signing_key).unwrap().unwrap();
        let pk = record
            .public_key_bytes()
            .expect("Ed25519 has a public half");
        assert_eq!(pk.len(), 32);
    }

    #[test]
    fn symmetric_keys_have_no_public_half() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let key_id = session
            .generate_key(Algorithm::Aes256Gcm, Purpose::Encrypt)
            .unwrap();
        let record = session.key_record(&key_id).unwrap().unwrap();
        assert!(record.public_key_bytes().is_none());
    }

    // =========================================================================
    // Identity rotation tests
    // =========================================================================

    #[test]
    fn rotate_identity_swaps_signing_key_and_bumps_version() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = session.create_identity(None).unwrap();
        let old_key = session
            .identity_record(&id)
            .unwrap()
            .unwrap()
            .signing_key
            .clone();
        let old_version = session
            .identity_record(&id)
            .unwrap()
            .unwrap()
            .metadata
            .version;

        let new_key = session.rotate_identity_key(&id).unwrap();

        assert_ne!(old_key, new_key);
        let identity = session.identity_record(&id).unwrap().unwrap();
        assert_eq!(identity.signing_key, new_key);
        assert_eq!(identity.metadata.version, old_version + 1);
        assert_eq!(identity.metadata.status, IdentityStatus::Active);

        // Old key retired, new key active.
        assert_eq!(
            session.key_record(&old_key).unwrap().unwrap().status(),
            KeyStatus::Retired
        );
        assert_eq!(
            session.key_record(&new_key).unwrap().unwrap().status(),
            KeyStatus::Active
        );
    }

    #[test]
    fn rotate_identity_keeps_identity_id() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = session.create_identity(None).unwrap();
        session.rotate_identity_key(&id).unwrap();

        // The identity is still discoverable under the same id.
        assert!(session.identity_record(&id).unwrap().is_some());
        assert_eq!(session.identity_count().unwrap(), 1);
    }

    #[test]
    fn new_signing_key_signs_and_verifies_after_rotation() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = session.create_identity(None).unwrap();
        session.rotate_identity_key(&id).unwrap();

        let msg = b"signed after rotation";
        let sig = session.identity_sign(&id, msg).unwrap();
        session.identity_verify(&id, msg, &sig).unwrap();
    }

    #[test]
    fn old_signatures_verify_after_rotation() {
        // A signature made with the old key must still verify
        // afterwards, because the public half of the retired key is
        // still in the vault. We assert this by capturing the old
        // public key before rotating, then checking it still verifies
        // the old signature.
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = session.create_identity(None).unwrap();
        let msg = b"signed before rotation";
        let old_sig = session.identity_sign(&id, msg).unwrap();

        // Capture the old key id and its public half for later.
        let old_signing_key = session
            .identity_record(&id)
            .unwrap()
            .unwrap()
            .signing_key
            .clone();
        let old_pk = session
            .key_record(&old_signing_key)
            .unwrap()
            .unwrap()
            .public_key_bytes()
            .unwrap()
            .to_vec();

        session.rotate_identity_key(&id).unwrap();

        // The old key is Retired but its public half survives.
        let record = session.key_record(&old_signing_key).unwrap().unwrap();
        assert_eq!(record.status(), KeyStatus::Retired);
        assert_eq!(record.public_key_bytes().unwrap(), old_pk.as_slice());

        // The old signature verifies against the old public key.
        let vk = sign::VerifyingKey::from_bytes(&old_pk).unwrap();
        vk.verify(msg, &old_sig).unwrap();
    }

    #[test]
    fn rotate_rejects_unknown_identity() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let rng = OsRandomSource::new();
        let bogus = IdentityId::generate(&rng).unwrap();
        let err = session.rotate_identity_key(&bogus).unwrap_err();
        assert!(matches!(err, VaultError::IdentityNotFound(_)));
    }

    #[test]
    fn rotate_rejects_revoked_identity() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = session.create_identity(None).unwrap();
        {
            let identity = session.find_identity_mut(&id).unwrap().unwrap();
            identity.metadata.status = IdentityStatus::Revoked;
            identity.metadata.revoked_at = Some(Timestamp::from_secs(1_800_000_000));
        }

        let err = session.rotate_identity_key(&id).unwrap_err();
        assert!(matches!(err, VaultError::IdentityNotUsable { .. }));
    }

    #[test]
    fn rotate_requires_write_access() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = session.create_identity(None).unwrap();
        session.seal().unwrap();

        let err = session.rotate_identity_key(&id).unwrap_err();
        assert!(matches!(err, VaultError::StateDenied { .. }));
    }

    #[test]
    fn multiple_rotations_increment_version_monotonically() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = session.create_identity(None).unwrap();
        assert_eq!(
            session
                .identity_record(&id)
                .unwrap()
                .unwrap()
                .metadata
                .version,
            1
        );

        session.rotate_identity_key(&id).unwrap();
        assert_eq!(
            session
                .identity_record(&id)
                .unwrap()
                .unwrap()
                .metadata
                .version,
            2
        );

        session.rotate_identity_key(&id).unwrap();
        assert_eq!(
            session
                .identity_record(&id)
                .unwrap()
                .unwrap()
                .metadata
                .version,
            3
        );

        // Every rotation adds replacement identity and credential keys;
        // historical keys remain for credential verification.
        assert_eq!(session.key_count().unwrap(), 6);
        assert_eq!(session.identity_count().unwrap(), 1);
    }

    // =========================================================================
    // Identity revocation tests
    // =========================================================================

    #[test]
    fn revoke_identity_sets_status_and_metadata() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = session.create_identity(None).unwrap();
        session
            .revoke_identity(&id, RevokeReason::Compromised)
            .unwrap();

        let identity = session.identity_record(&id).unwrap().unwrap();
        assert_eq!(identity.metadata.status, IdentityStatus::Revoked);
        assert!(identity.metadata.revoked_at.is_some());
        assert!(matches!(
            identity.metadata.revocation_reason,
            Some(RevokeReason::Compromised)
        ));
        assert!(identity.is_revoked());
        assert!(!identity.is_active());
    }

    #[test]
    fn revoke_identity_blocks_future_signatures() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = session.create_identity(None).unwrap();
        session
            .revoke_identity(&id, RevokeReason::OwnerLeft)
            .unwrap();

        let err = session.identity_sign(&id, b"data").unwrap_err();
        assert!(matches!(err, VaultError::IdentityNotUsable { .. }));
    }

    #[test]
    fn revoke_identity_keeps_past_signatures_verifiable() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = session.create_identity(None).unwrap();
        let msg = b"signed before revocation";
        let sig = session.identity_sign(&id, msg).unwrap();

        session
            .revoke_identity(&id, RevokeReason::Superseded)
            .unwrap();

        // Verification still succeeds.
        session.identity_verify(&id, msg, &sig).unwrap();
    }

    #[test]
    fn revoke_identity_is_idempotent_error() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = session.create_identity(None).unwrap();
        session
            .revoke_identity(&id, RevokeReason::Compromised)
            .unwrap();

        let err = session
            .revoke_identity(&id, RevokeReason::Compromised)
            .unwrap_err();
        assert!(matches!(err, VaultError::IdentityNotUsable { .. }));
    }

    #[test]
    fn revoke_rejects_unknown_identity() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let rng = OsRandomSource::new();
        let bogus = IdentityId::generate(&rng).unwrap();
        let err = session
            .revoke_identity(&bogus, RevokeReason::Compromised)
            .unwrap_err();
        assert!(matches!(err, VaultError::IdentityNotFound(_)));
    }

    #[test]
    fn revoked_identity_cannot_be_rotated() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = session.create_identity(None).unwrap();
        session
            .revoke_identity(&id, RevokeReason::Compromised)
            .unwrap();

        let err = session.rotate_identity_key(&id).unwrap_err();
        assert!(matches!(err, VaultError::IdentityNotUsable { .. }));
    }

    #[test]
    fn revoke_identity_requires_write_access() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = session.create_identity(None).unwrap();
        session.seal().unwrap();

        let err = session
            .revoke_identity(&id, RevokeReason::Compromised)
            .unwrap_err();
        assert!(matches!(err, VaultError::StateDenied { .. }));
    }

    #[test]
    fn revoke_identity_persists_across_lock_and_unlock() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();

        let id = {
            let vault = Vault::open(&path).unwrap();
            let mut session = vault.unlock(b"pw").unwrap();
            let id = session.create_identity(None).unwrap();
            session
                .revoke_identity(&id, RevokeReason::OwnerLeft)
                .unwrap();
            session.lock().unwrap();
            id
        };

        let vault = Vault::open(&path).unwrap();
        let session = vault.unlock(b"pw").unwrap();
        let identity = session.identity_record(&id).unwrap().unwrap();
        assert!(identity.is_revoked());
        assert!(matches!(
            identity.metadata.revocation_reason,
            Some(RevokeReason::OwnerLeft)
        ));
    }

    #[test]
    fn revoke_identity_does_not_touch_signing_key() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let id = session.create_identity(None).unwrap();
        let signing_key = session
            .identity_record(&id)
            .unwrap()
            .unwrap()
            .signing_key
            .clone();

        session
            .revoke_identity(&id, RevokeReason::Compromised)
            .unwrap();

        // The signing key status is unchanged.
        assert_eq!(
            session.key_record(&signing_key).unwrap().unwrap().status(),
            KeyStatus::Active
        );
    }

    // =========================================================================
    // Credential tests
    // =========================================================================

    #[test]
    fn issue_and_verify_credential_roundtrip() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let alice = session.create_identity(Some("alice".to_string())).unwrap();
        let bob = session.create_identity(Some("bob".to_string())).unwrap();

        let claims = b"role=admin".to_vec();
        let expires = Some(Timestamp::from_secs(9_999_999_999));
        let cred_bytes = session
            .issue_credential(&alice, bob.clone(), claims.clone(), expires)
            .unwrap();

        let cred = session.verify_credential(&cred_bytes).unwrap();
        assert_eq!(cred.issuer, alice);
        assert_eq!(cred.subject, bob);
        assert_eq!(cred.claims(), claims.as_slice());
        assert_eq!(cred.expires_at, expires);
    }

    #[test]
    fn credential_without_expiry_verifies() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let issuer = session.create_identity(None).unwrap();
        let subject = session.create_identity(None).unwrap();

        let cred_bytes = session
            .issue_credential(&issuer, subject, b"permanent".to_vec(), None)
            .unwrap();
        let cred = session.verify_credential(&cred_bytes).unwrap();
        assert!(cred.expires_at.is_none());
    }

    #[test]
    fn revoked_envelope_key_cannot_decrypt() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let key_id = session
            .generate_key(Algorithm::Aes256Gcm, Purpose::Encrypt)
            .unwrap();
        session.activate_key(&key_id).unwrap();

        let envelope = session.encrypt(&key_id, b"secret", Vec::new()).unwrap();
        session
            .revoke_key(&key_id, RevokeReason::Compromised)
            .unwrap();

        let err = session.decrypt(&envelope).unwrap_err();
        assert!(matches!(
            err,
            VaultError::Envelope(EnvelopeError::KeyNotUsable { .. })
        ));
    }

    #[test]
    fn revoke_credential_rejects_only_the_selected_credential() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let issuer = session.create_identity(None).unwrap();
        let subject = session.create_identity(None).unwrap();

        let revoked = session
            .issue_credential(&issuer, subject.clone(), b"revoked".to_vec(), None)
            .unwrap();
        let live = session
            .issue_credential(&issuer, subject, b"live".to_vec(), None)
            .unwrap();

        session.revoke_credential(&revoked).unwrap();

        let err = session.verify_credential(&revoked).unwrap_err();
        assert!(matches!(
            err,
            VaultError::Credential(CredentialError::Revoked)
        ));
        assert!(session.verify_credential(&live).is_ok());

        let vault = session.lock().unwrap();
        let reopened = vault.unlock(b"pw").unwrap();
        let err = reopened.verify_credential(&revoked).unwrap_err();
        assert!(matches!(
            err,
            VaultError::Credential(CredentialError::Revoked)
        ));
        assert!(reopened.verify_credential(&live).is_ok());
    }

    #[test]
    fn verify_credential_rejects_tampered_claims() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let issuer = session.create_identity(None).unwrap();
        let subject = session.create_identity(None).unwrap();

        let cred_bytes = session
            .issue_credential(&issuer, subject, b"role=user".to_vec(), None)
            .unwrap();

        // Tamper the credential in transit.
        let mut cred: Credential = crate::vault::from_slice(&cred_bytes).unwrap();
        cred.claims = b"role=admin".to_vec();
        let tampered = crate::vault::to_vec(&cred).unwrap();

        let err = session.verify_credential(&tampered).unwrap_err();
        assert!(matches!(err, VaultError::Credential(_)));
    }

    #[test]
    fn issue_credential_rejects_unknown_issuer() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let subject = session.create_identity(None).unwrap();
        let rng = OsRandomSource::new();
        let bogus = IdentityId::generate(&rng).unwrap();

        let err = session
            .issue_credential(&bogus, subject, b"claims".to_vec(), None)
            .unwrap_err();
        assert!(matches!(err, VaultError::IdentityNotFound(_)));
    }

    #[test]
    fn issue_credential_rejects_revoked_issuer() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let issuer = session.create_identity(None).unwrap();
        let subject = session.create_identity(None).unwrap();

        session
            .revoke_identity(&issuer, RevokeReason::Compromised)
            .unwrap();

        let err = session
            .issue_credential(&issuer, subject, b"claims".to_vec(), None)
            .unwrap_err();
        assert!(matches!(err, VaultError::IdentityNotUsable { .. }));
    }

    #[test]
    fn verify_credential_rejects_unknown_issuer() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();

        // Issue a credential in one vault.
        let cred_bytes = {
            let vault = Vault::open(&path).unwrap();
            let mut session = vault.unlock(b"pw").unwrap();
            let issuer = session.create_identity(None).unwrap();
            let subject = session.create_identity(None).unwrap();
            session
                .issue_credential(&issuer, subject, b"claims".to_vec(), None)
                .unwrap()
        };

        // Wipe and recreate the vault: different identities, so the
        // credential's issuer is unknown.
        std::fs::remove_file(&path).unwrap();
        Vault::create(&path, b"pw", None).unwrap();

        let vault = Vault::open(&path).unwrap();
        let session = vault.unlock(b"pw").unwrap();
        let err = session.verify_credential(&cred_bytes).unwrap_err();
        assert!(matches!(err, VaultError::IdentityNotFound(_)));
    }

    #[test]
    fn verify_credential_succeeds_after_issuer_rotation() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let issuer = session.create_identity(None).unwrap();
        let subject = session.create_identity(None).unwrap();

        let cred_bytes = session
            .issue_credential(&issuer, subject, b"claims".to_vec(), None)
            .unwrap();

        // Rotate the issuer's signing key. The credential remains bound to
        // the historical key that actually signed it.
        let old_credential_key = session
            .identity_record(&issuer)
            .unwrap()
            .unwrap()
            .credential_signing_key
            .clone()
            .unwrap();
        let old_pk = session
            .key_record(&old_credential_key)
            .unwrap()
            .unwrap()
            .public_key_bytes()
            .unwrap()
            .to_vec();

        session.rotate_identity_key(&issuer).unwrap();

        // The credential still verifies against the old ML-DSA public key.
        let cred = Credential::verify_with_public_key(&cred_bytes, &old_pk).unwrap();
        assert_eq!(cred.issuer, issuer);
        assert_eq!(cred.issuer_key_id, old_credential_key);

        // Session verification resolves the historical issuer key and
        // therefore still succeeds after rotation.
        let verified = session.verify_credential(&cred_bytes).unwrap();
        assert_eq!(verified.issuer, issuer);
    }

    #[test]
    fn verify_credential_succeeds_after_issuer_revocation() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let issuer = session.create_identity(None).unwrap();
        let subject = session.create_identity(None).unwrap();

        let cred_bytes = session
            .issue_credential(&issuer, subject, b"claims".to_vec(), None)
            .unwrap();

        session
            .revoke_identity(&issuer, RevokeReason::Superseded)
            .unwrap();

        let err = session.verify_credential(&cred_bytes).unwrap_err();
        assert!(matches!(err, VaultError::IdentityNotUsable { .. }));
    }

    #[test]
    fn verify_credential_rejects_expired() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let issuer = session.create_identity(None).unwrap();
        let subject = session.create_identity(None).unwrap();
        let now = Timestamp::now().unwrap();
        let cred_bytes = session
            .issue_credential(&issuer, subject, b"claims".to_vec(), Some(now))
            .unwrap();

        let err = session.verify_credential(&cred_bytes).unwrap_err();
        assert!(matches!(
            err,
            VaultError::Credential(CredentialError::Expired)
        ));
    }

    #[test]
    fn verify_credential_rejects_revoked_credential_key() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let issuer = session.create_identity(None).unwrap();
        let subject = session.create_identity(None).unwrap();
        let credential_key = session
            .identity_record(&issuer)
            .unwrap()
            .unwrap()
            .credential_signing_key
            .clone()
            .unwrap();
        let cred_bytes = session
            .issue_credential(&issuer, subject, b"claims".to_vec(), None)
            .unwrap();

        session
            .revoke_key(&credential_key, RevokeReason::Compromised)
            .unwrap();
        let err = session.verify_credential(&cred_bytes).unwrap_err();
        assert!(matches!(
            err,
            VaultError::Credential(CredentialError::Signature(_))
        ));
    }

    #[test]
    fn issue_credential_requires_write_access() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let issuer = session.create_identity(None).unwrap();
        let subject = session.create_identity(None).unwrap();

        session.seal().unwrap();

        let err = session
            .issue_credential(&issuer, subject, b"claims".to_vec(), None)
            .unwrap_err();
        assert!(matches!(err, VaultError::StateDenied { .. }));
    }

    // =========================================================================
    // Audit integration tests
    // =========================================================================

    #[test]
    fn session_starts_without_audit() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let session = vault.unlock(b"pw").unwrap();
        assert!(!session.has_audit().unwrap());
    }

    #[test]
    fn enable_audit_attaches_a_log() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        let audit_dir = dir.path().join("audit");
        std::fs::create_dir(&audit_dir).unwrap();

        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        assert!(!session.has_audit().unwrap());
        session.enable_audit(&audit_dir).unwrap();
        assert!(session.has_audit().unwrap());
        assert!(audit_dir.join("audit-00001.nqa").exists());
    }

    #[test]
    fn enable_audit_rejects_missing_directory() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        let missing_audit_dir = dir.path().join("does-not-exist");

        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let err = session.enable_audit(&missing_audit_dir).unwrap_err();
        assert!(matches!(err, VaultError::Audit(_)));
    }

    #[test]
    fn enable_audit_requires_write_access() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        let audit_dir = dir.path().join("audit");
        std::fs::create_dir(&audit_dir).unwrap();

        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();
        session.seal().unwrap();

        let err = session.enable_audit(&audit_dir).unwrap_err();
        assert!(matches!(err, VaultError::StateDenied { .. }));
    }

    #[test]
    fn audited_operations_append_events() {
        let dir = TempDir::new().unwrap();
        let vault_path = temp_path(&dir, "v.nqv");
        let audit_dir = dir.path().join("audit");
        std::fs::create_dir(&audit_dir).unwrap();

        Vault::create(&vault_path, b"pw", None).unwrap();
        let vault = Vault::open(&vault_path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();
        session.enable_audit(&audit_dir).unwrap();

        // Three operations that should each append an event.
        let key_id = session
            .generate_key(Algorithm::Ed25519, Purpose::Sign)
            .unwrap();
        session.activate_key(&key_id).unwrap();
        session
            .revoke_key(&key_id, crate::vault::lifecycle::RevokeReason::Compromised)
            .unwrap();

        session.verify_audit().unwrap();
        assert_eq!(session.audit_events().unwrap().unwrap().len(), 3);
    }

    #[test]
    fn audit_key_rotation_preserves_history_across_lock_and_unlock() {
        let dir = TempDir::new().unwrap();
        let vault_path = temp_path(&dir, "v.nqv");
        let audit_dir = dir.path().join("audit");
        std::fs::create_dir(&audit_dir).unwrap();
        Vault::create(&vault_path, b"pw", None).unwrap();
        let vault = Vault::open(&vault_path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();
        session.enable_audit(&audit_dir).unwrap();
        let key_id = session
            .generate_key(Algorithm::Ed25519, Purpose::Sign)
            .unwrap();
        session.activate_key(&key_id).unwrap();
        let before = session
            .audit_events()
            .unwrap()
            .unwrap()
            .last()
            .unwrap()
            .hash
            .clone();

        session.rotate_audit_key().unwrap();
        session.verify_audit().unwrap();
        assert_eq!(session.body.audit_key_epochs.len(), 2);
        assert!(session.body.audit_current_epoch.is_some());
        let vault = session.lock().unwrap();

        let reopened = vault.unlock(b"pw").unwrap();
        reopened.verify_audit().unwrap();
        let events = reopened.audit_events().unwrap().unwrap();
        assert!(
            events
                .iter()
                .any(|event| event.event_type == EventType::KeyRotated)
        );
        assert_eq!(events.len(), 4); // rotation, lock, session end, and unlock
        let log = open_audit_log(&audit_dir, &reopened.body, reopened.kek.as_ref()).unwrap();
        assert!(log.contains_event_hash(&before));
    }

    #[test]
    fn identity_signed_is_audited() {
        let dir = TempDir::new().unwrap();
        let vault_path = temp_path(&dir, "v.nqv");
        let audit_dir = dir.path().join("audit");
        std::fs::create_dir(&audit_dir).unwrap();

        Vault::create(&vault_path, b"pw", None).unwrap();
        let vault = Vault::open(&vault_path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();
        session.enable_audit(&audit_dir).unwrap();

        let identity_id = session.create_identity(None).unwrap();
        session.identity_sign(&identity_id, b"message").unwrap();

        // create_identity plus its Ed25519 and ML-DSA-65 credential keys
        // produce five events; identity_sign adds the sixth.
        session.verify_audit().unwrap();
        assert_eq!(session.audit_events().unwrap().unwrap().len(), 6);
    }

    #[test]
    fn recoverable_lock_failure_preserves_the_unlocked_session() {
        let dir = TempDir::new().unwrap();
        let vault_path = temp_path(&dir, "v.nqv");
        Vault::create(&vault_path, b"pw", None).unwrap();
        let vault = Vault::open(&vault_path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        // Point persistence at an existing directory to force a real I/O error.
        session.vault.path = dir.path().to_path_buf();
        let failure = session.lock_recoverable().unwrap_err();
        let (mut session, error) = failure.into_parts();
        assert!(matches!(error, VaultError::Io(_)));

        // Restore the destination and prove the recovered session is usable.
        session.vault.path = vault_path.clone();
        let key_id = session
            .generate_key(Algorithm::Ed25519, Purpose::Sign)
            .unwrap();
        let vault = session.lock().unwrap();
        let reopened = vault.unlock(b"pw").unwrap();
        assert!(
            reopened
                .list_keys()
                .unwrap()
                .iter()
                .any(|record| record.key_id == key_id)
        );
    }

    #[test]
    fn audit_failure_fails_the_operation() {
        let dir = TempDir::new().unwrap();
        let vault_path = temp_path(&dir, "v.nqv");
        let audit_dir = dir.path().join("audit");
        std::fs::create_dir(&audit_dir).unwrap();

        Vault::create(&vault_path, b"pw", None).unwrap();
        let vault = Vault::open(&vault_path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();
        session.enable_audit(&audit_dir).unwrap();

        // Move the directory after the log is opened and put a regular file
        // at its former path. This makes segment persistence fail with ENOTDIR
        // for every user, including root (which can bypass chmod permissions).
        let displaced_audit_dir = dir.path().join("audit-displaced");
        std::fs::rename(&audit_dir, &displaced_audit_dir).unwrap();
        std::fs::write(&audit_dir, b"not a directory").unwrap();

        let err = session
            .generate_key(Algorithm::Ed25519, Purpose::Sign)
            .unwrap_err();
        assert!(matches!(err, VaultError::Audit(_)));

        // Restore the original audit directory before checking the poisoned
        // session and allowing TempDir to clean up its contents.
        std::fs::remove_file(&audit_dir).unwrap();
        std::fs::rename(&displaced_audit_dir, &audit_dir).unwrap();

        // The failed audit write permanently blocks persistence of the
        // in-memory mutation. The vault on disk must remain unchanged.
        assert!(session.lock().is_err());
    }

    // =========================================================================
    // Policy tests
    // =========================================================================

    #[test]
    fn new_vault_has_no_policies() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let session = vault.unlock(b"pw").unwrap();
        assert!(session.policies().unwrap().is_none());
    }

    #[test]
    fn set_policies_attaches_a_set() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let mut set = crate::policy::PolicySet::new();
        set.add(
            crate::policy::Policy::new("allow-all", crate::policy::PolicyEffect::Allow)
                .for_operations(vec![crate::policy::PolicyOperation::KeyCreate])
                .on(crate::policy::PolicyTarget::All),
        );
        session.set_policies(set).unwrap();

        assert!(session.policies().unwrap().is_some());
        assert_eq!(session.policies().unwrap().unwrap().len(), 1);
    }

    #[test]
    fn clear_policies_removes_the_set() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();

        let set = crate::policy::PolicySet::new();
        session.set_policies(set).unwrap();
        assert!(session.policies().unwrap().is_some());

        session.clear_policies().unwrap();
        assert!(session.policies().unwrap().is_none());
    }

    #[test]
    fn set_policies_requires_write_access() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();
        session.seal().unwrap();

        let set = crate::policy::PolicySet::new();
        let err = session.set_policies(set).unwrap_err();
        assert!(matches!(err, VaultError::StateDenied { .. }));
    }

    #[test]
    fn policies_persist_across_lock_and_unlock() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();

        {
            let vault = Vault::open(&path).unwrap();
            let mut session = vault.unlock(b"pw").unwrap();
            let mut set = crate::policy::PolicySet::new();
            set.add(
                crate::policy::Policy::new("allow-sign", crate::policy::PolicyEffect::Allow)
                    .for_operations(vec![crate::policy::PolicyOperation::Sign])
                    .on(crate::policy::PolicyTarget::All),
            );
            session.set_policies(set).unwrap();
            session.lock().unwrap();
        }

        let vault = Vault::open(&path).unwrap();
        let session = vault.unlock(b"pw").unwrap();
        assert_eq!(session.policies().unwrap().unwrap().len(), 1);
    }

    #[test]
    fn remove_audit_dir_is_itself_audited() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        let audit_dir = dir.path().join("audit");
        fs::create_dir(&audit_dir).unwrap();
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();
        session.enable_audit(&audit_dir).unwrap();
        session.remove_audit_dir().unwrap();
        assert!(!session.has_audit().unwrap());
        session.enable_audit(&audit_dir).unwrap();
        let events = session.audit_events().unwrap().unwrap();
        assert!(
            events
                .iter()
                .any(|event| event.event_type == EventType::AuditRemoved)
        );
    }

    #[test]
    fn set_policies_emits_policy_changed_event() {
        let dir = TempDir::new().unwrap();
        let vault_path = temp_path(&dir, "v.nqv");
        let audit_dir = dir.path().join("audit");
        std::fs::create_dir(&audit_dir).unwrap();

        Vault::create(&vault_path, b"pw", None).unwrap();
        let vault = Vault::open(&vault_path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();
        session.enable_audit(&audit_dir).unwrap();

        let set = crate::policy::PolicySet::new();
        session.set_policies(set).unwrap();

        session.verify_audit().unwrap();
        assert_eq!(session.audit_events().unwrap().unwrap().len(), 1);
    }

    #[test]
    fn multiple_writes_leave_only_the_vault_file() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();

        // Modify and re-lock a few times.
        for i in 0..3 {
            let vault = Vault::open(&path).unwrap();
            let mut session = vault.unlock(b"pw").unwrap();
            session.body_mut().unwrap().metadata.label = Some(format!("run-{i}"));
            session.lock().unwrap();
        }

        // Vault plus stable lock sidecar; no temp files.
        let count = fs::read_dir(dir.path()).unwrap().count();
        assert_eq!(count, 2);

        // And the latest label persisted.
        let vault = Vault::open(&path).unwrap();
        let session = vault.unlock(b"pw").unwrap();
        assert_eq!(session.metadata().unwrap().label.as_deref(), Some("run-2"));
    }
    #[test]
    fn new_parameter_sets_generate_with_canonical_lengths() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();
        for (algorithm, purpose, public_len, secret_len) in [
            (Algorithm::MlKem512, Purpose::KeyAgreement, 800, 64),
            (Algorithm::MlDsa44, Purpose::Sign, 1312, 32),
            (Algorithm::MlDsa87, Purpose::Sign, 2592, 32),
        ] {
            let id = session.generate_key(algorithm, purpose).unwrap();
            let record = session.key_record(&id).unwrap().unwrap();
            assert_eq!(record.public_key_bytes().unwrap().len(), public_len);
            assert_eq!(record.material_len, 12 + secret_len + 16);
        }
    }

    #[test]
    fn v1_vault_opens_and_migrates_both_directions_preserving_records() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        let audit_dir = dir.path().join("audit");
        fs::create_dir(&audit_dir).unwrap();
        Vault::create(&path, b"pw", Some("migration".into())).unwrap();
        let snapshot;
        let identity_id;
        {
            let vault = Vault::open(&path).unwrap();
            let mut session = vault.unlock(b"pw").unwrap();
            session.enable_audit(&audit_dir).unwrap();
            for (algorithm, purpose) in [
                (Algorithm::MlKem512, Purpose::KeyAgreement),
                (Algorithm::MlDsa44, Purpose::Sign),
                (Algorithm::Aes256Gcm, Purpose::Encrypt),
                (Algorithm::ChaCha20Poly1305, Purpose::Encrypt),
            ] {
                session.generate_key(algorithm, purpose).unwrap();
            }
            identity_id = session.create_identity(Some("alice".to_string())).unwrap();
            let mut set = crate::policy::PolicySet::new();
            set.add(
                crate::policy::Policy::new("allow-sign", crate::policy::PolicyEffect::Allow)
                    .for_operations(vec![crate::policy::PolicyOperation::Sign])
                    .on(crate::policy::PolicyTarget::All),
            );
            session.set_policies(set).unwrap();
            let rng = OsRandomSource::new();
            let hardware_id = KeyId::generate(&rng, "ed25519").unwrap();
            let mut hardware_metadata = session
                .key_records()
                .unwrap()
                .into_iter()
                .next()
                .unwrap()
                .metadata
                .clone();
            hardware_metadata.key_id = hardware_id;
            hardware_metadata.algorithm = Algorithm::Ed25519;
            hardware_metadata.purpose = Purpose::Sign;
            hardware_metadata.hardware_backed = true;
            session.body_mut().unwrap().keys.push(
                crate::vault::record::KeyRecord::with_public_key(
                    hardware_metadata,
                    crate::vault::record::WrappedKeyMaterial::HardwareHandle(b"handle-1".to_vec()),
                    vec![7_u8; 32],
                ),
            );
            // Downgrade the on-disk representation to genuine v1: AES body,
            // AES wrapping, no cipher field.
            session.vault.header.version = 1;
            session.vault.header.cipher = None;
            snapshot = session
                .body
                .keys
                .iter()
                .map(|r| {
                    (
                        r.key_id().clone(),
                        r.algorithm(),
                        r.status(),
                        r.public_key_bytes().map(<[u8]>::to_vec),
                        r.metadata.clone(),
                        (r.material.kind() == "hardware_handle")
                            .then(|| r.material.bytes().to_vec()),
                    )
                })
                .collect::<Vec<_>>();
            session.lock().unwrap();
        }
        let vault = Vault::open(&path).unwrap();
        assert_eq!(vault.header().version, 1);
        assert_eq!(vault.cipher(), VaultCipher::Aes256Gcm);
        assert!(vault.unlock(b"wrong").is_err());
        let mut session = vault.unlock(b"pw").unwrap();
        let report = session
            .migrate_cipher(VaultCipher::ChaCha20Poly1305)
            .unwrap();
        assert!(report.changed);
        assert_eq!(session.vault.header().version, 2);
        let events = session.audit_events().unwrap().unwrap();
        assert!(events.iter().any(|e| {
            e.event_type == EventType::MigrationPerformed
                && e.context.starts_with(b"commit=durable;pending_op:")
        }));
        session.lock().unwrap();

        let vault = Vault::open(&path).unwrap();
        assert_eq!(vault.cipher(), VaultCipher::ChaCha20Poly1305);
        let mut session = vault.unlock(b"pw").unwrap();
        let after = session
            .body
            .keys
            .iter()
            .map(|r| {
                (
                    r.key_id().clone(),
                    r.algorithm(),
                    r.status(),
                    r.public_key_bytes().map(<[u8]>::to_vec),
                    r.metadata.clone(),
                    (r.material.kind() == "hardware_handle").then(|| r.material.bytes().to_vec()),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(after, snapshot);
        assert!(session.identity_record(&identity_id).unwrap().is_some());
        assert_eq!(session.policies().unwrap().unwrap().len(), 1);
        assert_eq!(
            session.metadata().unwrap().label.as_deref(),
            Some("migration")
        );
        // Same-cipher v2 request is a no-op; reverse migration works.
        assert!(
            !session
                .migrate_cipher(VaultCipher::ChaCha20Poly1305)
                .unwrap()
                .changed
        );
        assert!(
            session
                .migrate_cipher(VaultCipher::Aes256Gcm)
                .unwrap()
                .changed
        );
        session.lock().unwrap();
        let vault = Vault::open(&path).unwrap();
        assert_eq!(vault.cipher(), VaultCipher::Aes256Gcm);
        assert!(vault.unlock(b"pw").is_ok());
    }

    #[test]
    fn failed_migration_leaves_original_file_intact() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();
        let id = session
            .generate_key(Algorithm::Ed25519, Purpose::Sign)
            .unwrap();
        session.lock().unwrap();
        let original = fs::read(&path).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();
        let record = session
            .body_mut()
            .unwrap()
            .keys
            .iter_mut()
            .find(|r| r.key_id() == &id)
            .unwrap();
        let mut corrupted = record.material.bytes().to_vec();
        corrupted[12] ^= 1;
        record.material = crate::vault::record::WrappedKeyMaterial::Asymmetric(corrupted);
        assert!(
            session
                .migrate_cipher(VaultCipher::ChaCha20Poly1305)
                .is_err()
        );
        assert_eq!(fs::read(&path).unwrap(), original);
        assert_eq!(session.cipher().unwrap(), VaultCipher::Aes256Gcm);
    }

    #[test]
    fn migrate_cipher_after_destroying_a_key() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();
        let destroyed_id = make_active(&mut session);
        let surviving_id = make_active(&mut session);
        session
            .destroy_key(&destroyed_id, DestructionConfirmation::Explicit)
            .unwrap();
        session.lock().unwrap();

        // The destroyed record (empty material) must not block
        // migration, and the surviving key must still be rewrapped.
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();
        let report = session
            .migrate_cipher(VaultCipher::ChaCha20Poly1305)
            .unwrap();
        assert!(report.changed);
        let destroyed = session.key_record(&destroyed_id).unwrap().unwrap();
        assert_eq!(destroyed.status(), KeyStatus::Destroyed);
        assert_eq!(destroyed.material_len, 0);
        let surviving = session.key_record(&surviving_id).unwrap().unwrap();
        assert_eq!(surviving.status(), KeyStatus::Active);
        assert!(surviving.material_len > 0);
        session.lock().unwrap();

        // Migrating back works too, and the vault still unlocks.
        let vault = Vault::open(&path).unwrap();
        assert_eq!(vault.cipher(), VaultCipher::ChaCha20Poly1305);
        let mut session = vault.unlock(b"pw").unwrap();
        assert!(
            session
                .migrate_cipher(VaultCipher::Aes256Gcm)
                .unwrap()
                .changed
        );
        session.lock().unwrap();
        let vault = Vault::open(&path).unwrap();
        assert_eq!(vault.cipher(), VaultCipher::Aes256Gcm);
        assert!(vault.unlock(b"pw").is_ok());
    }

    #[test]
    fn tampered_chacha_body_is_rejected() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();
        session
            .migrate_cipher(VaultCipher::ChaCha20Poly1305)
            .unwrap();
        session.lock().unwrap();
        let mut bytes = fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        fs::write(&path, bytes).unwrap();
        assert!(Vault::open(&path).unwrap().unlock(b"pw").is_err());
    }
    fn audit_vault(dir: &TempDir) -> (PathBuf, PathBuf) {
        let path = temp_path(dir, "test.nqv");
        let audit_dir = dir.path().join("audit");
        fs::create_dir(&audit_dir).unwrap();
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();
        session.enable_audit(&audit_dir).unwrap();
        session.lock().unwrap();
        (path, audit_dir)
    }

    #[test]
    fn sealed_matrix_summaries_and_denials() {
        let dir = TempDir::new().unwrap();
        let (path, _audit) = audit_vault(&dir);
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();
        let key_id = session
            .generate_key(Algorithm::Ed25519, Purpose::Sign)
            .unwrap();
        session.activate_key(&key_id).unwrap();
        let identity_id = session
            .create_identity(Some("secret-label".into()))
            .unwrap();
        session.seal().unwrap();

        assert_eq!(session.key_count().unwrap(), 3);
        assert_eq!(session.identity_count().unwrap(), 1);
        assert_eq!(session.list_keys().unwrap().len(), 3);
        assert!(session.find_key(&key_id).unwrap().is_some());
        assert!(session.find_identity(&identity_id).unwrap().is_some());
        assert!(session.policies().unwrap().is_none());
        session.verify_audit().unwrap();

        assert!(matches!(
            session.metadata(),
            Err(VaultError::StateDenied { .. })
        ));
        assert!(matches!(
            session.audit_events(),
            Err(VaultError::StateDenied { .. })
        ));
        assert!(matches!(
            session.key_record(&key_id),
            Err(VaultError::StateDenied { .. })
        ));
        assert!(matches!(
            session.identity_record(&identity_id),
            Err(VaultError::StateDenied { .. })
        ));
        assert!(matches!(
            session.encrypt(&key_id, b"plaintext", Vec::new()),
            Err(VaultError::StateDenied { .. })
        ));
        let backup = dir.path().join("sealed.nqb");
        assert!(crate::storage::backup::export(&session, &backup, b"backup").is_err());
        assert!(!backup.exists());

        session.unseal().unwrap();
        assert!(session.metadata().is_ok());
        assert!(session.audit_events().unwrap().is_some());
    }

    #[test]
    fn vault_busy_mutation_event_is_deferred_not_lost() {
        let dir = TempDir::new().unwrap();
        let audit_dir = dir.path().join("audit");
        fs::create_dir(&audit_dir).unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();
        session.enable_audit(&audit_dir).unwrap();

        // Hold the audit lock past the append deadline: the mutation
        // applies in memory, its event queues, and lock must flush
        // the queue before persisting the key.
        test_hooks::set_lock_deadline_override(Some(std::time::Duration::from_millis(100)));
        let held = lock_exclusive(
            &audit_lock_path(&audit_dir),
            std::time::Duration::from_secs(1),
        )
        .unwrap()
        .unwrap();
        let err = session
            .generate_key(Algorithm::Ed25519, Purpose::Sign)
            .unwrap_err();
        assert!(matches!(err, VaultError::VaultBusy { .. }));
        test_hooks::set_lock_deadline_override(None);
        drop(held);

        let vault = session.lock().unwrap();
        let session = vault.unlock(b"pw").unwrap();
        assert_eq!(session.key_count().unwrap(), 1);
        let events = session.audit_events().unwrap().unwrap();
        assert!(
            events
                .iter()
                .any(|event| event.event_type == EventType::KeyCreated),
            "deferred KeyCreated must be durable before the key is"
        );
        session.verify_audit().unwrap();
    }

    #[test]
    fn verify_credential_works_sealed_without_appending() {
        let dir = TempDir::new().unwrap();
        let audit_dir = dir.path().join("audit");
        fs::create_dir(&audit_dir).unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();
        session.enable_audit(&audit_dir).unwrap();
        let issuer = session.create_identity(None).unwrap();
        let subject = session.create_identity(None).unwrap();
        let credential = session
            .issue_credential(&issuer, subject, b"role=user".to_vec(), None)
            .unwrap();
        session.seal().unwrap();
        assert!(session.verify_credential(&credential).is_ok());
        session.unseal().unwrap();
        let events = session.audit_events().unwrap().unwrap();
        assert!(
            !events
                .iter()
                .any(|event| event.event_type == EventType::CredentialVerified),
            "sealed verification must not append"
        );
    }

    #[test]
    fn compromised_matrix_tombstone_and_create_refusal() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();
        let key_id = session
            .generate_key(Algorithm::Ed25519, Purpose::Sign)
            .unwrap();
        session.mark_compromised().unwrap();
        assert_eq!(session.state(), VaultState::Compromised);
        assert!(matches!(
            session.list_keys(),
            Err(VaultError::StateDenied { .. })
        ));
        assert!(matches!(
            session.find_key(&key_id),
            Err(VaultError::StateDenied { .. })
        ));
        assert!(matches!(
            session.key_count(),
            Err(VaultError::StateDenied { .. })
        ));
        assert!(matches!(
            session.metadata(),
            Err(VaultError::StateDenied { .. })
        ));
        assert!(matches!(
            session.cipher(),
            Err(VaultError::StateDenied { .. })
        ));
        assert!(matches!(
            session.vault(),
            Err(VaultError::StateDenied { .. })
        ));
        assert!(matches!(Vault::open(&path), Err(VaultError::Compromised)));
        assert!(matches!(
            Vault::create(&path, b"pw", None),
            Err(VaultError::Compromised)
        ));
        let quarantined = session.lock().unwrap();
        assert!(matches!(
            quarantined.unlock(b"pw"),
            Err(VaultError::Compromised)
        ));
    }

    #[test]
    fn close_discard_with_audit_failed_discards_unpersisted_body() {
        let dir = TempDir::new().unwrap();
        let (path, _audit) = audit_vault(&dir);
        let before = fs::read(&path).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();
        session
            .generate_key(Algorithm::Ed25519, Purpose::Sign)
            .unwrap();
        session.audit_failed.set(true);
        session.seal().unwrap();
        assert!(session.unseal().is_err());
        let vault = session.close_discard().unwrap();
        assert_eq!(fs::read(&path).unwrap(), before);
        let reopened = vault.unlock(b"pw").unwrap();
        assert_eq!(reopened.key_count().unwrap(), 0);
        reopened.verify_audit().unwrap();
    }

    #[test]
    fn session_ended_failure_after_persist_still_locks_and_reopens() {
        let dir = TempDir::new().unwrap();
        let (path, _audit) = audit_vault(&dir);
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();
        session
            .generate_key(Algorithm::Ed25519, Purpose::Sign)
            .unwrap();
        // Fault injection at the sync_all call site of the
        // SessionEnded segment save, after VaultLocked persisted: the
        // temp segment is fully written, then the sync step returns an
        // injected error instead of calling sync_all. This simulates
        // the error path of a sync failure; it is not a real
        // filesystem sync failure.
        test_hooks::set_fail_session_ended(true);
        let vault = session.lock().unwrap();
        // No orphan temp segment is left visible in the audit directory.
        let audit = dir.path().join("audit");
        assert!(
            fs::read_dir(&audit)
                .unwrap()
                .filter_map(Result::ok)
                .all(|entry| !entry.file_name().to_string_lossy().contains(".tmp-")),
            "failed append must clean its temp file"
        );
        let reopened = vault.unlock(b"pw").unwrap();
        assert_eq!(reopened.key_count().unwrap(), 1);
        // Chain verifies as-is: absence of SessionEnded needs no recovery
        // and VaultLocked was not duplicated by the failed append.
        reopened.verify_audit().unwrap();
        let events = reopened.audit_events().unwrap().unwrap();
        assert_eq!(
            events
                .iter()
                .filter(|event| event.event_type == EventType::VaultLocked)
                .count(),
            2,
            "one VaultLocked from setup lock, one from the failed-marker lock"
        );
        assert_eq!(
            events
                .iter()
                .filter(|event| event.event_type == EventType::SessionEnded)
                .count(),
            1,
            "only the setup lock produced SessionEnded"
        );
    }

    #[test]
    fn concurrent_generation_persist_aborts_without_lost_update() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let vault = Vault::open(&path).unwrap();
        let mut first = vault.unlock(b"pw").unwrap();
        let second_vault = Vault::open(&path).unwrap();
        let mut second = second_vault.unlock(b"pw").unwrap();
        first
            .generate_key(Algorithm::Ed25519, Purpose::Sign)
            .unwrap();
        first.lock().unwrap();
        second
            .generate_key(Algorithm::Ed25519, Purpose::Sign)
            .unwrap();
        let failure = second.lock_recoverable().unwrap_err();
        let (second, error) = failure.into_parts();
        assert!(matches!(error, VaultError::ConcurrentModification));
        second.close_discard().unwrap();
        let reopened = Vault::open(&path).unwrap().unlock(b"pw").unwrap();
        assert_eq!(reopened.key_count().unwrap(), 1);
    }

    #[test]
    fn stale_audit_epoch_append_aborts_and_session_can_close() {
        let dir = TempDir::new().unwrap();
        let (path, _audit) = audit_vault(&dir);
        let mut stale = Vault::open(&path).unwrap().unlock(b"pw").unwrap();
        let mut rotator = Vault::open(&path).unwrap().unlock(b"pw").unwrap();
        rotator.rotate_audit_key().unwrap();
        rotator.lock().unwrap();

        let error = stale
            .generate_key(Algorithm::Ed25519, Purpose::Sign)
            .unwrap_err();
        assert!(matches!(error, VaultError::AuditEpochStale { .. }));
        assert!(stale.audit_failed.get());
        stale.seal().unwrap();
        stale.close_discard().unwrap();

        let reopened = Vault::open(&path).unwrap().unlock(b"pw").unwrap();
        reopened.verify_audit().unwrap();
    }

    #[test]
    fn pending_migration_audit_recovery_is_idempotent() {
        let dir = TempDir::new().unwrap();
        let (path, _audit) = audit_vault(&dir);
        let vault = Vault::open(&path).unwrap();
        let mut session = vault.unlock(b"pw").unwrap();
        session.body.pending_audit_operation = Some(PendingAuditOperation {
            op_id: [7u8; 16],
            kind: PendingAuditOperationKind::MigrationPerformed,
            from_cipher: "aes256gcm".into(),
            to_cipher: "chacha20poly1305".into(),
            initiated_at: Timestamp::now().unwrap(),
        });
        let guard = acquire_vault_lock(&path, "test_pending").unwrap();
        session.persist_body_locked(&guard).unwrap();
        drop(guard);
        assert_eq!(
            Vault::open(&path).unwrap().header().flags,
            FLAG_PENDING_AUDIT_OPERATION
        );
        session.close_discard().unwrap();

        let reopened = Vault::open(&path).unwrap().unlock(b"pw").unwrap();
        assert_eq!(Vault::open(&path).unwrap().header().flags, 0);
        let events = reopened.audit_events().unwrap().unwrap();
        assert_eq!(
            events
                .iter()
                .filter(|event| event.event_type == EventType::MigrationPerformed)
                .count(),
            1
        );
        reopened.lock().unwrap();
        let again = Vault::open(&path).unwrap().unlock(b"pw").unwrap();
        let events = again.audit_events().unwrap().unwrap();
        assert_eq!(
            events
                .iter()
                .filter(|event| event.event_type == EventType::MigrationPerformed)
                .count(),
            1
        );
    }

    #[test]
    fn session_drop_wipes_body() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let session = Vault::open(&path).unwrap().unlock(b"pw").unwrap();
        let before = super::super::body::body_wipe_calls();
        drop(session);
        assert!(super::super::body::body_wipe_calls() > before);
    }

    #[test]
    fn vault_busy_external_events_are_never_deferred() {
        let dir = TempDir::new().unwrap();
        let (path, audit_dir) = audit_vault(&dir);
        let mut session = Vault::open(&path).unwrap().unlock(b"pw").unwrap();
        let identity = session.create_identity(None).unwrap();
        let key_id = make_active_aead_key(&mut session);
        let envelope = session.encrypt(&key_id, b"payload", Vec::new()).unwrap();
        let count = |session: &Session, kind: EventType| {
            session
                .audit_events()
                .unwrap()
                .unwrap()
                .iter()
                .filter(|event| event.event_type == kind)
                .count()
        };
        let before = (
            count(&session, EventType::IdentitySigned),
            count(&session, EventType::EnvelopeSealed),
            count(&session, EventType::EnvelopeOpened),
            count(&session, EventType::BackupExported),
        );

        test_hooks::set_lock_deadline_override(Some(std::time::Duration::from_millis(100)));
        let held = lock_exclusive(
            &audit_lock_path(&audit_dir),
            std::time::Duration::from_secs(1),
        )
        .unwrap()
        .unwrap();
        // Sign, encrypt, decrypt, export: every external result is
        // withheld under contention and none may queue a success event.
        assert!(matches!(
            session.identity_sign(&identity, b"message"),
            Err(VaultError::VaultBusy { .. })
        ));
        assert!(matches!(
            session.encrypt(&key_id, b"more", Vec::new()),
            Err(VaultError::VaultBusy { .. })
        ));
        assert!(matches!(
            session.decrypt(&envelope),
            Err(VaultError::VaultBusy { .. })
        ));
        let backup = dir.path().join("contended.nqb");
        assert!(crate::storage::backup::export(&session, &backup, b"backup").is_err());
        assert!(!backup.exists(), "contended export must not deliver a file");
        assert!(
            session.pending_events.borrow().is_empty(),
            "external events must never enter pending_events"
        );
        assert!(!session.audit_failed.get(), "VaultBusy must not poison");
        test_hooks::set_lock_deadline_override(None);
        drop(held);

        // Locking flushes the (empty) queue; no false external event may
        // appear for the withheld results.
        let vault = session.lock().unwrap();
        let reopened = vault.unlock(b"pw").unwrap();
        let after = (
            count(&reopened, EventType::IdentitySigned),
            count(&reopened, EventType::EnvelopeSealed),
            count(&reopened, EventType::EnvelopeOpened),
            count(&reopened, EventType::BackupExported),
        );
        assert_eq!(before, after);
        reopened.verify_audit().unwrap();
    }

    #[test]
    fn verify_audit_sealed_and_audit_failed_never_repairs() {
        let dir = TempDir::new().unwrap();
        let (path, audit_dir) = audit_vault(&dir);
        let mut session = Vault::open(&path).unwrap().unlock(b"pw").unwrap();
        session.seal().unwrap();
        // Manufacture a one-event anchor lag behind the sealed session:
        // append externally, then restore the previous anchor. Bounded
        // recovery would rewrite the anchor; verify must not.
        let old_anchor = fs::read(audit_dir.join("audit.anchor")).unwrap();
        {
            let mut log = open_audit_log(&audit_dir, &session.body, session.kek.as_ref()).unwrap();
            log.append(
                Timestamp::now().unwrap(),
                AuditEventSpec::new(EventType::KeyCreated).with_actor("test"),
            )
            .unwrap();
        }
        fs::write(audit_dir.join("audit.anchor"), &old_anchor).unwrap();
        let snapshot = |audit_dir: &Path| {
            let mut entries: Vec<(String, Vec<u8>)> = fs::read_dir(audit_dir)
                .unwrap()
                .filter_map(Result::ok)
                .map(|entry| {
                    (
                        entry.file_name().to_string_lossy().into_owned(),
                        fs::read(entry.path()).unwrap(),
                    )
                })
                .collect();
            entries.sort();
            entries
        };
        let before = snapshot(&audit_dir);
        let err = session.verify_audit().unwrap_err();
        assert!(
            matches!(
                err,
                VaultError::Audit(crate::storage::DbError::AuditRecoveryRequired)
            ),
            "sealed verify must report recovery-required, got {err:?}"
        );
        assert_eq!(snapshot(&audit_dir), before, "sealed verify wrote files");

        session.audit_failed.set(true);
        let err = session.verify_audit().unwrap_err();
        assert!(matches!(
            err,
            VaultError::Audit(crate::storage::DbError::AuditRecoveryRequired)
        ));
        assert_eq!(
            snapshot(&audit_dir),
            before,
            "audit_failed verify wrote files"
        );
        session.close_discard().unwrap();
    }

    #[test]
    fn append_after_all_segments_deleted_fails_closed() {
        let dir = TempDir::new().unwrap();
        let (path, audit_dir) = audit_vault(&dir);
        let mut session = Vault::open(&path).unwrap().unlock(b"pw").unwrap();
        session.rotate_audit_key().unwrap();
        session
            .generate_key(Algorithm::Ed25519, Purpose::Sign)
            .unwrap();
        let segments: Vec<PathBuf> = fs::read_dir(&audit_dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "nqa"))
            .collect();
        assert!(segments.len() >= 2, "expected multiple segments");
        for segment in &segments {
            fs::remove_file(segment).unwrap();
        }
        let err = session
            .generate_key(Algorithm::Ed25519, Purpose::Sign)
            .unwrap_err();
        assert!(
            matches!(
                err,
                VaultError::Audit(crate::storage::DbError::AuditAnchorMismatch)
            ),
            "deleted segments must fail closed, got {err:?}"
        );
        assert!(
            fs::read_dir(&audit_dir)
                .unwrap()
                .filter_map(Result::ok)
                .all(|entry| entry.path().extension().is_none_or(|ext| ext != "nqa")),
            "append must not recreate a fresh chain"
        );
        session.close_discard().unwrap();
        // Unlock also fails closed instead of rebuilding the log.
        assert!(Vault::open(&path).unwrap().unlock(b"pw").is_err());
    }

    #[test]
    fn multiprocess_remove_audit_dir_blocks_stale_appends() {
        let dir = TempDir::new().unwrap();
        let (path, audit_dir) = audit_vault(&dir);
        let mut stale = Vault::open(&path).unwrap().unlock(b"pw").unwrap();
        let ready = dir.path().join("ready-remove");
        let mut child = spawn_m1_child(
            "remove_audit",
            &path,
            &ready,
            Some("remove_audit_after_persist"),
        );
        wait_ready(&ready);
        // Child holds vault→audit locks after persisting the detach:
        // the stale session cannot append in the window.
        test_hooks::set_lock_deadline_override(Some(std::time::Duration::from_millis(100)));
        let err = stale
            .generate_key(Algorithm::Ed25519, Purpose::Sign)
            .unwrap_err();
        assert!(matches!(err, VaultError::VaultBusy { .. }));
        test_hooks::set_lock_deadline_override(None);
        child.kill().unwrap();
        child.wait().unwrap();
        // After the locks release, the persisted generation has moved:
        // flushing the deferred session event must abort, not append
        // with the old audit configuration after AuditRemoved.
        let err = stale.flush_pending_events().unwrap_err();
        assert!(matches!(err, VaultError::ConcurrentModification));
        stale.close_discard().unwrap();

        let mut reopened = Vault::open(&path).unwrap().unlock(b"pw").unwrap();
        assert!(reopened.audit_dir().unwrap().is_none());
        reopened.enable_audit(&audit_dir).unwrap();
        let events = reopened.audit_events().unwrap().unwrap();
        let removed_at = events
            .iter()
            .position(|event| event.event_type == EventType::AuditRemoved)
            .expect("AuditRemoved recorded");
        assert!(
            events[removed_at + 1..]
                .iter()
                .all(|event| event.event_type != EventType::KeyCreated),
            "no stale append may land after AuditRemoved"
        );
        reopened.verify_audit().unwrap();
    }

    #[test]
    fn m1m2m7_child_process_entry() {
        let Ok(role) = std::env::var("NEXUSQ_M1_CHILD_ROLE") else {
            return;
        };
        let path = PathBuf::from(std::env::var("NEXUSQ_M1_CHILD_VAULT").unwrap());
        match role.as_str() {
            "hold_lock" => {
                let _guard = acquire_vault_lock(&path, "child_hold").unwrap();
                fs::write(std::env::var("NEXUSQ_M1_CHILD_READY").unwrap(), "ready").unwrap();
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(60));
                }
            }
            "rotate" => {
                let mut session = Vault::open(&path).unwrap().unlock(b"pw").unwrap();
                session.rotate_audit_key().unwrap();
            }
            "migrate" => {
                let mut session = Vault::open(&path).unwrap().unlock(b"pw").unwrap();
                session
                    .migrate_cipher(VaultCipher::ChaCha20Poly1305)
                    .unwrap();
            }
            "remove_audit" => {
                let mut session = Vault::open(&path).unwrap().unlock(b"pw").unwrap();
                session.remove_audit_dir().unwrap();
            }
            other => panic!("unknown child role {other}"),
        }
    }

    fn spawn_m1_child(
        role: &str,
        path: &Path,
        ready: &Path,
        kill_at: Option<&str>,
    ) -> std::process::Child {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "vault::container::tests::m1m2m7_child_process_entry",
                "--nocapture",
            ])
            .env("NEXUSQ_M1_CHILD_ROLE", role)
            .env("NEXUSQ_M1_CHILD_VAULT", path)
            .env("NEXUSQ_M1_CHILD_READY", ready)
            .env("NEXUSQ_TEST_READY", ready)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        if let Some(point) = kill_at {
            command.env("NEXUSQ_TEST_KILL_AT", point);
        }
        command.spawn().unwrap()
    }

    fn wait_ready(ready: &Path) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !ready.exists() {
            assert!(std::time::Instant::now() < deadline, "child did not signal");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    #[test]
    fn multiprocess_killed_lock_holder_releases_sidecar() {
        let dir = TempDir::new().unwrap();
        let path = temp_path(&dir, "test.nqv");
        Vault::create(&path, b"pw", None).unwrap();
        let ready = dir.path().join("ready");
        let mut child = spawn_m1_child("hold_lock", &path, &ready, None);
        wait_ready(&ready);
        assert!(
            crate::storage::file_lock::lock_exclusive(
                &vault_lock_path(&path),
                std::time::Duration::from_millis(50)
            )
            .unwrap()
            .is_none()
        );
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(
            crate::storage::file_lock::lock_exclusive(
                &vault_lock_path(&path),
                std::time::Duration::from_secs(2)
            )
            .unwrap()
            .is_some()
        );
    }

    #[test]
    fn multiprocess_rotate_crash_then_stale_append_and_recovery() {
        let dir = TempDir::new().unwrap();
        let (path, _audit) = audit_vault(&dir);
        let mut stale = Vault::open(&path).unwrap().unlock(b"pw").unwrap();
        let ready = dir.path().join("ready-rotate");
        let mut child = spawn_m1_child("rotate", &path, &ready, Some("rotate_after_commit"));
        wait_ready(&ready);
        child.kill().unwrap();
        child.wait().unwrap();

        let error = stale
            .generate_key(Algorithm::Ed25519, Purpose::Sign)
            .unwrap_err();
        assert!(matches!(error, VaultError::AuditEpochStale { .. }));
        stale.close_discard().unwrap();

        let mut reopened = Vault::open(&path).unwrap().unlock(b"pw").unwrap();
        reopened.verify_audit().unwrap();
        reopened
            .generate_key(Algorithm::Ed25519, Purpose::Sign)
            .unwrap();
        reopened.lock().unwrap();
    }

    #[test]
    fn multiprocess_migrate_crash_recovers_pending_exactly_once() {
        let dir = TempDir::new().unwrap();
        let (path, _audit) = audit_vault(&dir);
        let ready = dir.path().join("ready-migrate");
        let mut child = spawn_m1_child("migrate", &path, &ready, Some("migrate_after_commit"));
        wait_ready(&ready);
        child.kill().unwrap();
        child.wait().unwrap();

        let reopened = Vault::open(&path).unwrap().unlock(b"pw").unwrap();
        assert_eq!(reopened.cipher().unwrap(), VaultCipher::ChaCha20Poly1305);
        let events = reopened.audit_events().unwrap().unwrap();
        assert_eq!(
            events
                .iter()
                .filter(|event| event.event_type == EventType::MigrationPerformed)
                .count(),
            1
        );
        reopened.verify_audit().unwrap();
    }
}
