//! Vault body.
//!
//! The vault body is the CBOR-serialized structure that lives *inside*
//! the AEAD envelope of the vault file. It is encrypted with the vault
//! Key Encryption Key (KEK), which is derived from the user's password.
//!
//! Two layers of versioning exist:
//!
//! - The **file format version** lives in the vault header (see
//!   `docs/STORAGE.md` §4.1). It describes how the file itself is laid
//!   out: magic, version byte, KDF parameters, AEAD parameters.
//! - The **body schema version** lives in [`VaultMetadata::schema_version`].
//!   It describes the shape of the decrypted content. Because CBOR is
//!   self-describing, this version is only bumped on incompatible
//!   changes; adding an optional field does not require a bump.
//!
//! See `docs/STORAGE.md` §4.4.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::{KeyRecord, Timestamp};
use crate::identity::Identity;
use crate::policy::PolicySet;

/// One retained audit authentication key. The key material is serialized only
/// inside the AEAD-encrypted vault body and is redacted from debug output.
///
/// Deliberately not `Clone`:
/// ```compile_fail
/// fn assert_clone<T: Clone>() {}
/// assert_clone::<nexusq_core::vault::body::AuditKeyEpoch>();
/// ```
#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditKeyEpoch {
    id: [u8; 16],
    /// Final storage is zeroizing, not only the deserialization buffer.
    #[serde(deserialize_with = "super::serde_helpers::deserialize_zeroizing_vec")]
    key: Zeroizing<Vec<u8>>,
}

impl AuditKeyEpoch {
    pub(crate) fn new(id: [u8; 16], mut key: [u8; 32]) -> Self {
        let material = key.to_vec();
        key.zeroize();
        Self {
            id,
            key: Zeroizing::new(material),
        }
    }

    pub(crate) fn id(&self) -> &[u8; 16] {
        &self.id
    }

    pub(crate) fn key(&self) -> Option<[u8; 32]> {
        self.key.as_slice().try_into().ok()
    }
}

impl std::fmt::Debug for AuditKeyEpoch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditKeyEpoch")
            .field("id", &hex::encode(self.id))
            .field("key", &"[REDACTED]")
            .finish()
    }
}

/// Kind of audit operation whose durable intention is stored in the body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PendingAuditOperationKind {
    /// A cipher migration committed before its audit event.
    #[serde(rename = "migration_performed")]
    MigrationPerformed,
}

/// Durable intention to append an audit event for a committed change.
///
/// This is an explicit extension of the serialized `VaultBody` schema.
/// It is omitted when `None`, so older bodies and golden encodings are
/// unchanged. While present, the vault header carries
/// `FLAG_PENDING_AUDIT_OPERATION`, causing older binaries to fail closed
/// instead of silently dropping this field on rewrite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingAuditOperation {
    /// Random operation identifier used for idempotent recovery.
    pub op_id: [u8; 16],
    /// Operation kind.
    pub kind: PendingAuditOperationKind,
    /// Source cipher identifier.
    pub from_cipher: String,
    /// Destination cipher identifier.
    pub to_cipher: String,
    /// When the committed operation was initiated.
    pub initiated_at: Timestamp,
}

/// Current body schema version.
///
/// Bump this only when an existing field changes meaning or is removed.
/// Adding new optional fields does not require a bump.
pub const CURRENT_SCHEMA_VERSION: u32 = 1;

/// Metadata about the vault itself.
///
/// This is distinct from [`crate::vault::KeyMetadata`], which describes
/// individual keys inside the vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMetadata {
    /// Unique identifier for this vault.
    ///
    /// Format: `nqv_<hex>`. Generated at vault creation and never
    /// changed. Useful for correlating audit logs, backups and
    /// replicas of the same vault.
    pub vault_id: String,

    /// When the vault was first created.
    pub created_at: Timestamp,

    /// Free-form identifier of who or what created the vault.
    ///
    /// Will become a typed `IdentityId` when identities land (Fase 6).
    pub created_by: String,

    /// Optional human-readable label for the vault.
    ///
    /// Example: "alice-laptop", "production-signing". Not interpreted
    /// by the core; the CLI and UIs may display it.
    pub label: Option<String>,

    /// Schema version of the body.
    ///
    /// See the module documentation for when to bump this.
    pub schema_version: u32,
}

/// The decrypted content of a vault file.
///
/// Secret-bearing and deliberately not `Clone`:
/// ```compile_fail
/// fn assert_clone<T: Clone>() {}
/// assert_clone::<nexusq_core::vault::VaultBody>();
/// ```
#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultBody {
    /// Metadata about the vault.
    pub(crate) metadata: VaultMetadata,

    /// All key records in the vault.
    ///
    /// Order is not significant; the vault looks up keys by
    /// [`crate::vault::KeyId`]. The vector is used for enumeration and
    /// serialization.
    pub(crate) keys: Vec<KeyRecord>,

    /// All identities in the vault.
    ///
    /// An identity references its keys by [`crate::vault::KeyId`]; it
    /// does not store key material itself. The field is optional on
    /// deserialization so vaults written before identities existed
    /// keep loading.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) identities: Vec<Identity>,

    /// Access control policies for this vault.
    ///
    /// `None` means "no policy engine is active": every operation is
    /// allowed, matching the behavior of vaults created before the
    /// policy engine existed. `Some(set)` activates evaluation, and
    /// the set's default-deny rule takes over.
    ///
    /// The field is optional on deserialization for the same reason
    /// as `identities`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) policies: Option<PolicySet>,

    /// Directory that holds this vault's audit log, if any.
    ///
    /// When set, unlocking the vault opens the log automatically and
    /// every auditable operation appends an event. When `None`, no
    /// log is written.
    ///
    /// A relative path is resolved against the directory containing
    /// the vault file, so a vault can be moved together with its
    /// audit log without editing the configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) audit_dir: Option<String>,
    /// HMAC-authenticated audit-event hash recorded at the last successful vault persistence.
    /// This encrypted vault-side anchor detects rollback or truncation before that state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) audit_anchor: Option<Vec<u8>>,
    /// SHA3-256 identifiers of individually revoked credentials.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) revoked_credentials: Vec<Vec<u8>>,
    /// Retained audit authentication epochs, encrypted at rest with the vault body.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) audit_key_epochs: Vec<AuditKeyEpoch>,
    /// Epoch used for newly appended audit events. Missing means legacy KEK-derived epoch 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) audit_current_epoch: Option<[u8; 16]>,
    /// Committed operation awaiting its audit event, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pending_audit_operation: Option<PendingAuditOperation>,
}

/// Manual `Debug`: key records and audit epochs redact their own
/// material; the audit anchor and revoked-credential hashes are
/// reported by length/count only. No wrapped or audit key bytes reach
/// logs through a body, session, or lock-error debug print.
impl std::fmt::Debug for VaultBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultBody")
            .field("metadata", &self.metadata)
            .field("keys", &self.keys)
            .field("identities", &self.identities)
            .field("policies", &self.policies)
            .field("audit_dir", &self.audit_dir)
            .field("audit_anchor", &self.audit_anchor.as_ref().map(|b| b.len()))
            .field("revoked_credentials", &self.revoked_credentials.len())
            .field("audit_key_epochs", &self.audit_key_epochs)
            .field("audit_current_epoch", &self.audit_current_epoch)
            .field("pending_audit_operation", &self.pending_audit_operation)
            .finish()
    }
}

impl VaultBody {
    /// Creates a new, empty body for a freshly created vault.
    #[must_use]
    pub fn new(metadata: VaultMetadata) -> Self {
        Self {
            metadata,
            keys: Vec::new(),
            identities: Vec::new(),
            policies: None,
            audit_dir: None,
            audit_anchor: None,
            revoked_credentials: Vec::new(),
            audit_key_epochs: Vec::new(),
            audit_current_epoch: None,
            pending_audit_operation: None,
        }
    }

    /// Returns the number of keys in the vault.
    #[must_use]
    pub fn key_count(&self) -> usize {
        self.keys.len()
    }

    /// Finds a key by its id.
    #[must_use]
    pub fn find_key(&self, key_id: &super::KeyId) -> Option<&KeyRecord> {
        self.keys.iter().find(|r| r.key_id() == key_id)
    }

    /// Finds a key by its id, mutably.
    pub fn find_key_mut(&mut self, key_id: &super::KeyId) -> Option<&mut KeyRecord> {
        self.keys.iter_mut().find(|r| r.key_id() == key_id)
    }

    /// Returns the number of identities in the vault.
    #[must_use]
    pub fn identity_count(&self) -> usize {
        self.identities.len()
    }

    /// Finds an identity by its id.
    #[must_use]
    pub fn find_identity(&self, id: &crate::identity::IdentityId) -> Option<&Identity> {
        self.identities.iter().find(|i| &i.id == id)
    }

    /// Finds an identity by its id, mutably.
    pub fn find_identity_mut(&mut self, id: &crate::identity::IdentityId) -> Option<&mut Identity> {
        self.identities.iter_mut().find(|i| &i.id == id)
    }
}

impl VaultBody {
    /// Best-effort wipe of sensitive in-memory material, in body-first
    /// order. Wrapped material and audit keys are overwritten; metadata
    /// strings and identifiers are cleared. Copies elsewhere in memory
    /// are not reached and no total heap zeroization is claimed.
    pub(crate) fn wipe(&mut self) {
        #[cfg(test)]
        BODY_WIPE_CALLS.with(|calls| calls.set(calls.get() + 1));
        for epoch in &mut self.audit_key_epochs {
            epoch.key.zeroize();
        }
        self.audit_key_epochs.clear();
        for record in &mut self.keys {
            record.wipe();
        }
        self.keys.clear();
        for identity in &mut self.identities {
            identity.wipe();
        }
        self.identities.clear();
        if let Some(anchor) = &mut self.audit_anchor {
            anchor.zeroize();
        }
        self.audit_anchor = None;
        for revoked in &mut self.revoked_credentials {
            revoked.zeroize();
        }
        self.revoked_credentials.clear();
        self.metadata.vault_id.zeroize();
        self.metadata.created_by.zeroize();
        if let Some(label) = &mut self.metadata.label {
            label.zeroize();
        }
        self.metadata.label = None;
        if let Some(dir) = &mut self.audit_dir {
            dir.zeroize();
        }
        self.audit_dir = None;
        self.policies = None;
        self.pending_audit_operation = None;
        self.audit_current_epoch = None;
    }

    /// Explicit deep copy for the two operations that must construct a
    /// complete replacement body before atomic publication (backup and
    /// cipher migration). This is deliberately not `Clone`: copying
    /// wrapped/audit material is visible at the call site.
    pub(crate) fn deep_copy_for_replacement(&self) -> Self {
        Self {
            metadata: self.metadata.clone(),
            keys: self
                .keys
                .iter()
                .map(KeyRecord::deep_copy_for_replacement)
                .collect(),
            identities: self
                .identities
                .iter()
                .map(Identity::deep_copy_for_replacement)
                .collect(),
            policies: self.policies.clone(),
            audit_dir: self.audit_dir.clone(),
            audit_anchor: self.audit_anchor.clone(),
            revoked_credentials: self.revoked_credentials.clone(),
            audit_key_epochs: self
                .audit_key_epochs
                .iter()
                .map(|epoch| AuditKeyEpoch {
                    id: epoch.id,
                    key: Zeroizing::new(epoch.key.to_vec()),
                })
                .collect(),
            audit_current_epoch: self.audit_current_epoch,
            pending_audit_operation: self.pending_audit_operation.clone(),
        }
    }
}

#[cfg(test)]
thread_local! {
    static BODY_WIPE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn body_wipe_calls() -> usize {
    BODY_WIPE_CALLS.with(|calls| calls.get())
}

impl Drop for VaultBody {
    fn drop(&mut self) {
        self.wipe();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::random::OsRandomSource;
    use crate::vault::{
        Algorithm, KeyId, KeyMetadata, KeyStatus, Origin, Purpose, WrappedKeyMaterial,
    };

    fn sample_metadata() -> VaultMetadata {
        VaultMetadata {
            vault_id: "nqv_aabbccddeeff00112233445566778899".to_string(),
            created_at: Timestamp::from_secs(1_700_000_000),
            created_by: "test".to_string(),
            label: Some("test-vault".to_string()),
            schema_version: CURRENT_SCHEMA_VERSION,
        }
    }

    fn sample_record() -> KeyRecord {
        let src = OsRandomSource::new();
        let key_id = KeyId::generate(&src, "ed25519").unwrap();
        KeyRecord::new(
            KeyMetadata {
                key_id,
                algorithm: Algorithm::Ed25519,
                purpose: Purpose::Sign,
                created_at: Timestamp::from_secs(1_700_000_000),
                created_by: "test".to_string(),
                created_from: Origin::Generated,
                status: KeyStatus::Active,
                version: 1,
                owner: None,
                rotation_due: None,
                expires_at: None,
                parent_key_id: None,
                hardware_backed: false,
                attestation: None,
            },
            WrappedKeyMaterial::Asymmetric(vec![0u8; 64]),
        )
    }

    #[test]
    fn new_body_is_empty() {
        let body = VaultBody::new(sample_metadata());
        assert_eq!(body.key_count(), 0);
        assert!(body.keys.is_empty());
    }

    #[test]
    fn find_key_returns_none_for_unknown_id() {
        let src = OsRandomSource::new();
        let body = VaultBody::new(sample_metadata());
        let other = KeyId::generate(&src, "ed25519").unwrap();
        assert!(body.find_key(&other).is_none());
    }

    #[test]
    fn find_key_returns_record_when_present() {
        let record = sample_record();
        let key_id = record.key_id().clone();
        let mut body = VaultBody::new(sample_metadata());
        body.keys.push(record);
        assert!(body.find_key(&key_id).is_some());
    }

    #[test]
    fn find_key_mut_allows_modification() {
        let record = sample_record();
        let key_id = record.key_id().clone();
        let mut body = VaultBody::new(sample_metadata());
        body.keys.push(record);

        let found = body.find_key_mut(&key_id).expect("present");
        found.metadata.status = KeyStatus::Retired;

        assert_eq!(body.find_key(&key_id).unwrap().status(), KeyStatus::Retired);
    }

    #[test]
    fn body_eq_and_pending_none_golden_shape() {
        let body = VaultBody::new(sample_metadata());
        let other = VaultBody::new(sample_metadata());
        assert_eq!(body, other);
        assert!(body.pending_audit_operation.is_none());
    }

    #[test]
    fn unknown_body_field_is_rejected() {
        #[derive(Serialize)]
        struct FutureBody {
            metadata: VaultMetadata,
            keys: Vec<KeyRecord>,
            future_field: u8,
        }
        let encoded = crate::vault::serde_helpers::to_vec(&FutureBody {
            metadata: sample_metadata(),
            keys: Vec::new(),
            future_field: 1,
        })
        .unwrap();
        assert!(crate::vault::serde_helpers::from_slice::<VaultBody>(&encoded).is_err());
    }

    #[test]
    fn legacy_body_without_optional_fields_remains_deserializable() {
        #[derive(Serialize)]
        struct LegacyVaultBody {
            metadata: VaultMetadata,
            keys: Vec<KeyRecord>,
        }

        // Before identities, policies and audit anchors were added, the body
        // contained only metadata and keys. Keep that serialized shape readable.
        let legacy = LegacyVaultBody {
            metadata: sample_metadata(),
            keys: Vec::new(),
        };
        let encoded = crate::vault::serde_helpers::to_vec(&legacy).unwrap();
        let decoded: VaultBody = crate::vault::serde_helpers::from_slice(&encoded).unwrap();

        assert!(decoded.identities.is_empty());
        assert!(decoded.policies.is_none());
        assert!(decoded.audit_dir.is_none());
        assert!(decoded.audit_anchor.is_none());
        assert!(decoded.revoked_credentials.is_empty());
        assert!(decoded.audit_key_epochs.is_empty());
        assert!(decoded.audit_current_epoch.is_none());
        assert_eq!(decoded.metadata.schema_version, CURRENT_SCHEMA_VERSION);
    }

    #[test]
    fn current_schema_version_is_one() {
        assert_eq!(CURRENT_SCHEMA_VERSION, 1);
    }

    #[test]
    fn body_debug_redacts_wrapped_and_audit_material() {
        // Canary bytes: wrapped 0xA5 (165), audit key 0xC3 (195),
        // audit anchor 0x5A (90). A derived Debug would print them.
        let mut record = sample_record();
        record.metadata.key_id = "nqk_ed25519_00000000000000000000000000000000"
            .parse()
            .unwrap();
        record.material = WrappedKeyMaterial::Asymmetric(vec![0xA5; 64]);
        let mut body = VaultBody::new(sample_metadata());
        body.keys.push(record);
        body.audit_anchor = Some(vec![0x5A; 32]);
        body.revoked_credentials = vec![vec![0x5A; 32]];
        body.audit_key_epochs = vec![AuditKeyEpoch::new([7; 16], [0xC3; 32])];
        for rendered in [format!("{body:?}"), format!("{body:#?}")] {
            for leaked in ["165, 165, 165", "195, 195, 195", "90, 90, 90"] {
                assert!(!rendered.contains(leaked), "canary leaked: {rendered}");
            }
            assert!(rendered.contains("[REDACTED]"), "{rendered}");
        }
    }
}
