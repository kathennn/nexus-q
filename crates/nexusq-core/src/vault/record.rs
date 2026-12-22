//! Key records.
//!
//! A [`KeyRecord`] is what actually lives in the vault: the metadata
//! describing a key, plus the key material itself, wrapped under the
//! vault's Key Encryption Key (KEK).
//!
//! The material is always stored wrapped. Nothing in this module ever
//! sees plaintext key bytes; the vault (later phase) is responsible for
//! unwrapping into a session before use and re-wrapping on write.
//!
//! See `docs/KEY_MANAGEMENT.md` §4 and `docs/STORAGE.md` §4.

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use super::{Algorithm, KeyId, KeyMetadata, KeyStatus, Origin, Purpose};

/// Errors returned when a [`KeyRecord`] fails validation.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RecordValidationError {
    /// The record's version was zero.
    #[error("key version must be at least 1")]
    VersionZero,

    /// The purpose is not allowed for the algorithm.
    #[error("purpose {purpose} is not allowed for algorithm {algorithm}")]
    PurposeNotAllowed {
        /// The algorithm on the record.
        algorithm: Algorithm,
        /// The purpose on the record.
        purpose: Purpose,
    },

    /// A hardware-backed record did not carry a hardware handle, or
    /// vice versa.
    #[error("hardware_backed flag does not match the wrapped material variant")]
    HardwareFlagMismatch,

    /// The wrapped material was empty.
    #[error("wrapped key material is empty")]
    EmptyMaterial,

    /// A derived key has no parent.
    #[error("derived key has no parent_key_id")]
    DerivedWithoutParent,

    /// `expires_at` is before `created_at`.
    #[error("expires_at is before created_at")]
    ExpiredBeforeCreation,

    /// `rotation_due` is before `created_at`.
    #[error("rotation_due is before created_at")]
    RotationBeforeCreation,
}

/// Key material wrapped under the vault's KEK.
///
/// The three variants describe *what kind* of material is stored, so
/// that the vault can apply the right size and shape checks without
/// having to know the algorithm in advance.
///
/// Deliberately not `Clone`:
/// ```compile_fail
/// fn assert_clone<T: Clone>() {}
/// assert_clone::<nexusq_core::vault::WrappedKeyMaterial>();
/// ```
#[derive(PartialEq, Eq, Serialize, Deserialize)]
pub enum WrappedKeyMaterial {
    /// Symmetric key material (AES, ChaCha20).
    ///
    /// Fixed length for the algorithms NEXUS-Q supports; the vault
    /// checks it against the algorithm's `secret_key_len`.
    Symmetric(#[serde(deserialize_with = "super::serde_helpers::deserialize_secret_vec")] Vec<u8>),

    /// Private key material for an asymmetric algorithm (Ed25519,
    /// ML-KEM, and later ML-DSA).
    Asymmetric(#[serde(deserialize_with = "super::serde_helpers::deserialize_secret_vec")] Vec<u8>),

    /// Reference to a key that lives in hardware (TPM, HSM, SE).
    ///
    /// The vault never sees the raw private key for these; it stores
    /// only an opaque handle that the hardware backend understands.
    HardwareHandle(
        #[serde(deserialize_with = "super::serde_helpers::deserialize_secret_vec")] Vec<u8>,
    ),
}

// Counts `wipe_before_release` invocations on the current thread so
// tests can verify the real `Drop` route runs the cleanup. Test
// builds only.
#[cfg(test)]
thread_local! {
    static DROP_WIPE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl WrappedKeyMaterial {
    /// Returns the wrapped bytes to crate-internal operations only.
    #[must_use]
    pub(crate) fn bytes(&self) -> &[u8] {
        match self {
            Self::Symmetric(b) | Self::Asymmetric(b) | Self::HardwareHandle(b) => b,
        }
    }

    /// Returns the length in bytes of the wrapped material.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes().len()
    }

    /// Returns `true` if the wrapped material is empty.
    ///
    /// Empty wrapped material is never valid in the vault; this
    /// helper exists for callers to assert.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes().is_empty()
    }

    /// Returns a short tag naming the variant, for diagnostics and
    /// audit records.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Symmetric(_) => "symmetric",
            Self::Asymmetric(_) => "asymmetric",
            Self::HardwareHandle(_) => "hardware_handle",
        }
    }

    /// Overwrites the wrapped bytes with zeros in place, keeping the
    /// length so callers (and tests) can observe the wipe before the
    /// buffer is released. Best effort only: copies left behind by
    /// earlier reallocations, clones, or serialization are not reached.
    #[cfg(test)]
    pub(crate) fn zeroize_in_place(&mut self) {
        let bytes = match self {
            Self::Symmetric(b) | Self::Asymmetric(b) | Self::HardwareHandle(b) => b,
        };
        for byte in bytes.iter_mut() {
            byte.zeroize();
        }
    }

    /// Zeroizes the wrapped bytes and the allocation's spare capacity,
    /// then clears the buffer, preserving the variant. Used by key
    /// destruction before the allocation is released. Best effort
    /// only: copies elsewhere in memory are not reached.
    pub(crate) fn zeroize_and_clear(&mut self) {
        let bytes = match self {
            Self::Symmetric(b) | Self::Asymmetric(b) | Self::HardwareHandle(b) => b,
        };
        wipe_entire_allocation(bytes);
        bytes.clear();
        debug_assert!(bytes.is_empty());
    }

    /// The exact cleanup route `Drop` runs before the allocation is
    /// released. Kept as a named method so tests can observe the
    /// wiped final buffer (initialized bytes and spare capacity)
    /// before release; after a real drop the memory can no longer be
    /// inspected soundly. Leaves the length at the full capacity,
    /// all zero; `Drop` clears it afterwards.
    fn wipe_before_release(&mut self) {
        // Test-only instrumentation: lets a test prove the real
        // `Drop` destructor invokes this cleanup, without inspecting
        // memory after the allocation is released. Compiled out of
        // non-test builds; no production behaviour changes.
        #[cfg(test)]
        DROP_WIPE_CALLS.with(|calls| calls.set(calls.get() + 1));
        let bytes = match self {
            Self::Symmetric(b) | Self::Asymmetric(b) | Self::HardwareHandle(b) => b,
        };
        wipe_entire_allocation(bytes);
    }
}

/// Explicitly overwrites every byte of `bytes`' allocation: first the
/// initialized material, then the spare capacity beyond its length.
///
/// This does not rely on `Vec::zeroize` reaching spare capacity.
/// Extending the length to the existing capacity
/// initializes the spare slots with zeros (without reallocating), and
/// the loop then zeroizes the whole allocation. The caller clears or
/// drops the buffer afterwards, releasing an already-wiped allocation.
/// Best effort only: copies elsewhere in memory are not reached, and
/// no total heap zeroization is guaranteed.
fn wipe_entire_allocation(bytes: &mut Vec<u8>) {
    let capacity = bytes.capacity();
    bytes.resize(capacity, 0);
    for byte in bytes.iter_mut() {
        byte.zeroize();
    }
}

/// Final-lifecycle zeroization: dropping any `WrappedKeyMaterial`
/// (including clones and values produced by deserialization)
/// explicitly overwrites the initialized wrapped bytes and the spare
/// capacity of its allocation (see `wipe_entire_allocation`) before
/// the allocation is released. The public variant payloads stay
/// `Vec<u8>` for API compatibility; this `Drop` impl is what protects
/// the final storage, not only the temporary buffer used while
/// deserializing. Best effort only: copies made by callers,
/// serializers, or other libraries are not reached, and no total
/// heap zeroization is guaranteed.
impl Drop for WrappedKeyMaterial {
    fn drop(&mut self) {
        self.wipe_before_release();
        let bytes = match self {
            Self::Symmetric(b) | Self::Asymmetric(b) | Self::HardwareHandle(b) => b,
        };
        bytes.clear();
    }
}

/// Wrapped material is secret-classified: `Debug` never prints the
/// bytes, only the variant kind and length. Future Python `repr` must
/// not delegate to this `Debug` either; it needs its own redaction.
impl std::fmt::Debug for WrappedKeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WrappedKeyMaterial")
            .field("kind", &self.kind())
            .field("len", &self.len())
            .field("material", &"[REDACTED]")
            .finish()
    }
}

/// A key in the vault: metadata plus wrapped material.
///
/// Deliberately not `Clone`:
/// ```compile_fail
/// fn assert_clone<T: Clone>() {}
/// assert_clone::<nexusq_core::vault::KeyRecord>();
/// ```
#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRecord {
    /// Everything the vault knows about the key, except the material.
    pub(crate) metadata: KeyMetadata,

    /// The key material, wrapped under the vault's KEK.
    pub(crate) material: WrappedKeyMaterial,

    /// The public half of the key, if the algorithm has one.
    ///
    /// Stored in cleartext on purpose: it is public information, and
    /// keeping it here means verifying a signature does not require
    /// unwrapping anything or holding the KEK.
    ///
    /// `None` for symmetric algorithms, which have no public half.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) public_key_bytes: Option<Vec<u8>>,
}

/// Manual `Debug`: metadata is shown, wrapped material is redacted by
/// [`WrappedKeyMaterial`]'s own `Debug`, and public-key bytes are
/// reported by length only so no byte material reaches logs.
impl std::fmt::Debug for KeyRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyRecord")
            .field("metadata", &self.metadata)
            .field("material", &self.material)
            .field(
                "public_key_bytes",
                &self.public_key_bytes.as_ref().map(|b| b.len()),
            )
            .finish()
    }
}

impl KeyRecord {
    /// Creates a new record without a public key.
    ///
    /// Use [`KeyRecord::with_public_key`] for asymmetric algorithms.
    #[must_use]
    pub fn new(metadata: KeyMetadata, material: WrappedKeyMaterial) -> Self {
        Self {
            metadata,
            material,
            public_key_bytes: None,
        }
    }

    /// Creates a new record with a public key attached.
    #[must_use]
    pub fn with_public_key(
        metadata: KeyMetadata,
        material: WrappedKeyMaterial,
        public_key_bytes: Vec<u8>,
    ) -> Self {
        Self {
            metadata,
            material,
            public_key_bytes: Some(public_key_bytes),
        }
    }

    /// Returns the public key bytes, if present.
    #[must_use]
    pub fn public_key_bytes(&self) -> Option<&[u8]> {
        self.public_key_bytes.as_deref()
    }

    /// Returns non-secret key metadata.
    #[must_use]
    pub fn metadata(&self) -> &KeyMetadata {
        &self.metadata
    }

    pub(crate) fn wipe(&mut self) {
        self.material.zeroize_and_clear();
        if let Some(public) = &mut self.public_key_bytes {
            public.zeroize();
        }
        self.public_key_bytes = None;
        self.metadata.created_by.zeroize();
        if let Some(owner) = &mut self.metadata.owner {
            owner.zeroize();
        }
        self.metadata.owner = None;
        self.metadata.attestation = None;
    }

    pub(crate) fn deep_copy_for_replacement(&self) -> Self {
        let material = match &self.material {
            WrappedKeyMaterial::Symmetric(bytes) => WrappedKeyMaterial::Symmetric(bytes.clone()),
            WrappedKeyMaterial::Asymmetric(bytes) => WrappedKeyMaterial::Asymmetric(bytes.clone()),
            WrappedKeyMaterial::HardwareHandle(bytes) => {
                WrappedKeyMaterial::HardwareHandle(bytes.clone())
            }
        };
        Self {
            metadata: self.metadata.clone(),
            material,
            public_key_bytes: self.public_key_bytes.clone(),
        }
    }

    /// Returns the key's id.
    #[must_use]
    pub fn key_id(&self) -> &KeyId {
        &self.metadata.key_id
    }

    /// Returns the key's algorithm.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.metadata.algorithm
    }

    /// Returns the key's purpose.
    #[must_use]
    pub fn purpose(&self) -> Purpose {
        self.metadata.purpose
    }

    /// Returns the key's current status.
    #[must_use]
    pub fn status(&self) -> KeyStatus {
        self.metadata.status
    }

    /// Returns `true` if the key can currently produce new signatures
    /// or new ciphertexts.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.metadata.is_active()
    }

    /// Checks the internal invariants of the record.
    ///
    /// This does not validate cryptographic correctness (that is the
    /// job of the crypto module) or authorization (that is the policy
    /// engine). It only checks that the metadata and the wrapped
    /// material are mutually consistent.
    ///
    /// # Errors
    ///
    /// Returns [`RecordValidationError`] describing the first invariant
    /// that was violated.
    pub fn validate(&self) -> Result<(), RecordValidationError> {
        let md = &self.metadata;

        if md.version == 0 {
            return Err(RecordValidationError::VersionZero);
        }

        if !md.purpose.is_allowed_for(md.algorithm) {
            return Err(RecordValidationError::PurposeNotAllowed {
                algorithm: md.algorithm,
                purpose: md.purpose,
            });
        }

        let is_hw_handle = matches!(self.material, WrappedKeyMaterial::HardwareHandle(_));
        if md.hardware_backed != is_hw_handle {
            return Err(RecordValidationError::HardwareFlagMismatch);
        }

        if self.material.is_empty() {
            return Err(RecordValidationError::EmptyMaterial);
        }

        if md.created_from == Origin::Derived && md.parent_key_id.is_none() {
            return Err(RecordValidationError::DerivedWithoutParent);
        }

        if let Some(exp) = md.expires_at
            && exp < md.created_at
        {
            return Err(RecordValidationError::ExpiredBeforeCreation);
        }

        if let Some(rot) = md.rotation_due
            && rot < md.created_at
        {
            return Err(RecordValidationError::RotationBeforeCreation);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::random::OsRandomSource;
    use crate::vault::{Origin, Timestamp};

    fn sample_metadata() -> KeyMetadata {
        let src = OsRandomSource::new();
        let key_id = KeyId::generate(&src, "ed25519").unwrap();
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
        }
    }

    #[test]
    fn record_exposes_metadata_fields() {
        let md = sample_metadata();
        let expected_id = md.key_id.clone();
        let record = KeyRecord::new(md, WrappedKeyMaterial::Asymmetric(vec![0u8; 64]));

        assert_eq!(record.key_id(), &expected_id);
        assert_eq!(record.algorithm(), Algorithm::Ed25519);
        assert_eq!(record.purpose(), Purpose::Sign);
        assert_eq!(record.status(), KeyStatus::Active);
        assert!(record.is_active());
    }

    #[test]
    fn wrapped_material_reports_kind() {
        let m = WrappedKeyMaterial::Symmetric(vec![0u8; 32]);
        assert_eq!(m.kind(), "symmetric");
        let m = WrappedKeyMaterial::Asymmetric(vec![0u8; 64]);
        assert_eq!(m.kind(), "asymmetric");
        let m = WrappedKeyMaterial::HardwareHandle(vec![1, 2, 3]);
        assert_eq!(m.kind(), "hardware_handle");
    }

    #[test]
    fn wrapped_material_bytes_and_length() {
        let m = WrappedKeyMaterial::Symmetric(vec![1, 2, 3, 4]);
        assert_eq!(m.len(), 4);
        assert_eq!(m.bytes(), &[1, 2, 3, 4]);
        assert!(!m.is_empty());
    }

    #[test]
    fn wrapped_material_empty_check() {
        let m = WrappedKeyMaterial::Asymmetric(Vec::new());
        assert!(m.is_empty());
        assert_eq!(m.len(), 0);
    }

    #[test]
    fn new_record_has_no_public_key() {
        let md = sample_metadata();
        let record = KeyRecord::new(md, WrappedKeyMaterial::Asymmetric(vec![0u8; 64]));
        assert!(record.public_key_bytes().is_none());
    }

    #[test]
    fn with_public_key_attaches_bytes() {
        let md = sample_metadata();
        let pk = vec![0x42u8; 32];
        let record = KeyRecord::with_public_key(
            md,
            WrappedKeyMaterial::Asymmetric(vec![0u8; 64]),
            pk.clone(),
        );
        assert_eq!(record.public_key_bytes(), Some(pk.as_slice()));
    }

    #[test]
    fn record_is_cloneable() {
        let md = sample_metadata();
        let record = KeyRecord::new(md, WrappedKeyMaterial::Asymmetric(vec![0u8; 64]));
        let cloned = record.deep_copy_for_replacement();
        assert_eq!(cloned.key_id(), record.key_id());
        assert_eq!(cloned.material, record.material);
    }

    #[test]
    fn record_inactive_when_metadata_status_disallows_work() {
        let mut md = sample_metadata();
        md.status = KeyStatus::Retired;
        let record = KeyRecord::new(md, WrappedKeyMaterial::Asymmetric(vec![0u8; 64]));
        assert!(!record.is_active());
    }

    #[test]
    fn validate_accepts_a_well_formed_record() {
        let md = sample_metadata();
        let record = KeyRecord::new(md, WrappedKeyMaterial::Asymmetric(vec![0u8; 64]));
        assert!(record.validate().is_ok());
    }

    #[test]
    fn validate_rejects_version_zero() {
        let mut md = sample_metadata();
        md.version = 0;
        let record = KeyRecord::new(md, WrappedKeyMaterial::Asymmetric(vec![0u8; 64]));
        assert!(matches!(
            record.validate(),
            Err(RecordValidationError::VersionZero)
        ));
    }

    #[test]
    fn validate_rejects_mismatched_purpose() {
        let mut md = sample_metadata();
        md.purpose = Purpose::Encrypt; // Ed25519 only allows Sign
        let record = KeyRecord::new(md, WrappedKeyMaterial::Asymmetric(vec![0u8; 64]));
        assert!(matches!(
            record.validate(),
            Err(RecordValidationError::PurposeNotAllowed { .. })
        ));
    }

    #[test]
    fn validate_rejects_hardware_flag_mismatch() {
        // hardware_backed = false but material is a HardwareHandle.
        let md = sample_metadata();
        let record = KeyRecord::new(md, WrappedKeyMaterial::HardwareHandle(vec![1, 2, 3]));
        assert!(matches!(
            record.validate(),
            Err(RecordValidationError::HardwareFlagMismatch)
        ));
    }

    #[test]
    fn validate_accepts_a_hardware_backed_record() {
        let mut md = sample_metadata();
        md.hardware_backed = true;
        let record = KeyRecord::new(md, WrappedKeyMaterial::HardwareHandle(vec![1, 2, 3]));
        assert!(record.validate().is_ok());
    }

    #[test]
    fn validate_rejects_empty_material() {
        let md = sample_metadata();
        let record = KeyRecord::new(md, WrappedKeyMaterial::Asymmetric(Vec::new()));
        assert!(matches!(
            record.validate(),
            Err(RecordValidationError::EmptyMaterial)
        ));
    }

    #[test]
    fn validate_rejects_derived_key_without_parent() {
        let mut md = sample_metadata();
        md.created_from = Origin::Derived;
        let record = KeyRecord::new(md, WrappedKeyMaterial::Asymmetric(vec![0u8; 64]));
        assert!(matches!(
            record.validate(),
            Err(RecordValidationError::DerivedWithoutParent)
        ));
    }

    #[test]
    fn validate_rejects_expiration_before_creation() {
        let mut md = sample_metadata();
        md.expires_at = Some(Timestamp::from_secs(1_000));
        let record = KeyRecord::new(md, WrappedKeyMaterial::Asymmetric(vec![0u8; 64]));
        assert!(matches!(
            record.validate(),
            Err(RecordValidationError::ExpiredBeforeCreation)
        ));
    }

    #[test]
    fn validate_rejects_rotation_before_creation() {
        let mut md = sample_metadata();
        md.rotation_due = Some(Timestamp::from_secs(1_000));
        let record = KeyRecord::new(md, WrappedKeyMaterial::Asymmetric(vec![0u8; 64]));
        assert!(matches!(
            record.validate(),
            Err(RecordValidationError::RotationBeforeCreation)
        ));
    }

    // Canary byte 0xA5 = 165 decimal; a derived Debug would print it.
    const CANARY: u8 = 0xA5;

    #[test]
    fn wrapped_material_debug_redacts_bytes_all_variants() {
        for material in [
            WrappedKeyMaterial::Symmetric(vec![CANARY; 32]),
            WrappedKeyMaterial::Asymmetric(vec![CANARY; 64]),
            WrappedKeyMaterial::HardwareHandle(vec![CANARY; 16]),
        ] {
            for rendered in [format!("{material:?}"), format!("{material:#?}")] {
                assert!(
                    !rendered.contains("165, 165, 165"),
                    "canary leaked: {rendered}"
                );
                assert!(rendered.contains("[REDACTED]"), "{rendered}");
                assert!(rendered.contains(material.kind()), "{rendered}");
            }
        }
    }

    #[test]
    fn key_record_debug_redacts_material_public_key_and_attestation() {
        let mut md = sample_metadata();
        // Fixed id so the canary substring checks cannot false-positive
        // on random hex.
        md.key_id = "nqk_ed25519_00000000000000000000000000000000"
            .parse()
            .unwrap();
        md.attestation = Some(vec![0xC3; 24]); // 195 decimal
        let record = KeyRecord::with_public_key(
            md,
            WrappedKeyMaterial::Asymmetric(vec![CANARY; 64]),
            vec![0x5A; 32], // 90 decimal
        );
        for rendered in [format!("{record:?}"), format!("{record:#?}")] {
            for leaked in ["165, 165, 165", "195, 195, 195", "90, 90, 90"] {
                assert!(!rendered.contains(leaked), "canary leaked: {rendered}");
            }
            assert!(rendered.contains("[REDACTED]"), "{rendered}");
        }
    }

    #[test]
    fn zeroize_in_place_overwrites_bytes_before_release() {
        let mut material = WrappedKeyMaterial::Asymmetric(vec![CANARY; 64]);
        material.zeroize_in_place();
        // Length is retained so the wipe itself is observable.
        assert_eq!(material.len(), 64);
        assert!(material.bytes().iter().all(|b| *b == 0));
    }

    #[test]
    fn wipe_entire_allocation_covers_initialized_bytes_and_spare_capacity() {
        // Helper-level evidence only: this exercises
        // `wipe_entire_allocation` directly, not the `Drop` route
        // (see `real_drop_invokes_wipe_before_release` for that).
        // Fill both the initialized material
        // and the spare capacity with the canary, as remnants of an
        // earlier, longer secret would leave them.
        let mut bytes = Vec::with_capacity(128);
        bytes.extend_from_slice(&[CANARY; 32]);
        for slot in bytes.spare_capacity_mut() {
            slot.write(CANARY);
        }
        let capacity = bytes.capacity();
        assert!(capacity >= 128);
        assert_eq!(bytes.len(), 32);

        wipe_entire_allocation(&mut bytes);

        // The wipe extended over the whole allocation: former spare
        // capacity is now observable and zero, not merely cleared.
        assert_eq!(bytes.len(), capacity);
        assert!(bytes.iter().all(|b| *b == 0));
    }

    #[test]
    fn real_drop_invokes_wipe_before_release() {
        // Verifies the real destructor route: dropping an actual
        // `WrappedKeyMaterial` (with canary in both the initialized
        // material and the spare capacity) must invoke
        // `wipe_before_release` exactly once. The allocation is never
        // inspected after release, which would be unsound; instead
        // test-only instrumentation counts the cleanup invocation.
        // Combined with
        // `wipe_entire_allocation_covers_initialized_bytes_and_spare_capacity`,
        // which proves that cleanup zeroes initialized bytes and
        // spare capacity, this shows the final buffer is wiped by
        // `Drop` before it is freed.
        let mut bytes = Vec::with_capacity(128);
        bytes.extend_from_slice(&[CANARY; 32]);
        for slot in bytes.spare_capacity_mut() {
            slot.write(CANARY);
        }
        assert!(bytes.capacity() >= 128);
        let material = WrappedKeyMaterial::Symmetric(bytes);
        assert_eq!(material.len(), 32);

        let before = DROP_WIPE_CALLS.with(|calls| calls.get());
        drop(material);
        let after = DROP_WIPE_CALLS.with(|calls| calls.get());

        assert_eq!(after, before + 1);
    }

    #[test]
    fn zeroize_and_clear_empties_and_preserves_variant() {
        for mut material in [
            WrappedKeyMaterial::Symmetric(vec![CANARY; 32]),
            WrappedKeyMaterial::Asymmetric(vec![CANARY; 64]),
            WrappedKeyMaterial::HardwareHandle(vec![CANARY; 16]),
        ] {
            let kind = material.kind();
            material.zeroize_and_clear();
            assert!(material.is_empty());
            assert_eq!(material.kind(), kind);
        }
    }
}
