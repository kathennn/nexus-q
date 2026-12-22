//! CBOR roundtrip helpers and tests.
//!
//! The vault body is serialized with CBOR (see `docs/adr/0002`). This
//! module provides two small wrappers around `ciborium` that we use
//! everywhere, so that error handling stays consistent and so that
//! serialization failures are visible in one place.
//!
//! It also contains roundtrip tests for every vault type. If a type
//! loses its `Serialize` or `Deserialize` implementation, these tests
//! fail before anything reaches the storage layer.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;

use serde::Serialize;
use serde::de::{DeserializeOwned, Deserializer, SeqAccess, Visitor};
use zeroize::{Zeroize, Zeroizing};

/// Errors returned by the CBOR helpers.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CborError {
    /// Serialization failed.
    #[error("failed to serialize value")]
    Serialize,

    /// Deserialization failed.
    #[error("failed to deserialize value")]
    Deserialize,
}

/// Cap on trusting an untrusted size hint for an initial allocation.
/// Larger values grow incrementally as bytes actually arrive.
const MAX_INITIAL_RESERVE: usize = 64 * 1024;

fn wipe_vec(buf: &mut Vec<u8>) {
    for byte in buf.iter_mut() {
        byte.zeroize();
    }
    for slot in buf.spare_capacity_mut() {
        slot.write(0);
    }
}

/// Writer whose growth never uses `Vec` reallocation for secret bytes.
///
/// Growth order is exact: reserve a new buffer first, copy the current
/// contents, zeroize the old buffer (length and spare capacity), and only
/// then release it. If reservation fails, the original buffer is left
/// intact; it is still zeroized when this writer is dropped. This is
/// best-effort zeroization: copies made inside serializers or other
/// libraries are outside this writer's control.
pub struct ZeroizingWriter {
    buf: Vec<u8>,
    #[cfg(test)]
    last_wiped_old: Vec<u8>,
}

impl ZeroizingWriter {
    pub fn with_capacity(capacity: usize) -> Self {
        // A hint must never panic or force a huge allocation: cap the
        // initial reservation and fall back to empty on failure; growth
        // in `ensure` is checked and fallible.
        let mut buf = Vec::new();
        let _ = buf.try_reserve_exact(capacity.min(MAX_INITIAL_RESERVE));
        Self {
            buf,
            #[cfg(test)]
            last_wiped_old: Vec::new(),
        }
    }
    fn ensure(&mut self, additional: usize) -> io::Result<()> {
        let needed = self
            .buf
            .len()
            .checked_add(additional)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "size overflow"))?;
        if needed <= self.buf.capacity() {
            return Ok(());
        }
        let new_capacity = needed.max(self.buf.capacity().saturating_mul(2)).max(64);
        let mut new_buf = Vec::new();
        new_buf
            .try_reserve_exact(new_capacity)
            .map_err(|_| io::Error::new(io::ErrorKind::OutOfMemory, "reserve failed"))?;
        new_buf.extend_from_slice(&self.buf);
        let mut old = std::mem::replace(&mut self.buf, new_buf);
        wipe_vec(&mut old);
        #[cfg(test)]
        {
            self.last_wiped_old = old.clone();
        }
        drop(old);
        Ok(())
    }
    pub fn into_zeroizing(mut self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(std::mem::take(&mut self.buf))
    }
}
impl Write for ZeroizingWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.ensure(data.len())?;
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl Drop for ZeroizingWriter {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

/// Serializes into zeroizing memory. `capacity_hint` should be an upper
/// estimate when known; growth remains safe (see [`ZeroizingWriter`]).
/// Bytes are identical to [`to_vec`]: same serializer, same value.
pub fn to_vec_zeroizing<T: Serialize>(
    value: &T,
    capacity_hint: usize,
) -> Result<Zeroizing<Vec<u8>>, CborError> {
    let mut writer = ZeroizingWriter::with_capacity(capacity_hint);
    ciborium::into_writer(value, &mut writer).map_err(|_| CborError::Serialize)?;
    Ok(writer.into_zeroizing())
}

/// Reads a sensitive file directly into a pre-sized zeroizing buffer,
/// instead of `fs::read` into an ordinary `Vec` that is wrapped afterwards
/// (whose growth reallocations would not be wiped). Rejects files that
/// grow or shrink while reading, and files over `max_len` when set.
/// Best-effort: the OS and filesystem may retain their own copies.
pub fn read_sensitive_file(path: &Path, max_len: Option<u64>) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    if max_len.is_some_and(|max| len > max) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "sensitive file too large",
        ));
    }
    let capacity = usize::try_from(len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "file too large"))?;
    let mut buf = Vec::new();
    buf.try_reserve_exact(capacity)
        .map_err(|_| io::Error::new(io::ErrorKind::OutOfMemory, "reserve failed"))?;
    buf.resize(capacity, 0);
    let mut out = Zeroizing::new(buf);
    file.read_exact(&mut out)?;
    // The probe byte can hold sensitive file content when the file
    // grew during the read, so it lives in zeroizing storage and is
    // explicitly wiped before every return below, including the
    // read-error path (`Zeroizing` drop is only a backstop).
    let mut extra = Zeroizing::new([0u8; 1]);
    let probe = file.read(&mut *extra);
    for byte in extra.iter_mut() {
        byte.zeroize();
    }
    match probe {
        Ok(0) => Ok(out),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file grew while reading",
        )),
        Err(err) => Err(err),
    }
}

/// Next capacity when growing a secret buffer to hold at least
/// `needed` bytes: checked arithmetic, controlled error on overflow.
fn next_capacity(current: usize, needed: usize) -> Result<usize, ()> {
    let doubled = current.checked_mul(2).ok_or(())?;
    Ok(doubled.max(needed).max(64))
}

/// Fallible initial reservation for an untrusted size hint: never
/// allocates more than [`MAX_INITIAL_RESERVE`] up front, however large
/// the hint claims to be, and reports failure instead of panicking.
fn reserve_hinted(hint: usize) -> Result<Vec<u8>, ()> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(hint.min(MAX_INITIAL_RESERVE))
        .map_err(|_| ())?;
    Ok(buf)
}

/// Deserializes a CBOR sequence of bytes (the existing `Vec<u8>` wire
/// format; bytes, fields and semantics are unchanged) into zeroizing
/// final storage. The initial allocation is fallible and capped (an
/// untrusted `size_hint` cannot force a huge allocation), growth uses
/// checked arithmetic and wipes the old buffer before releasing it,
/// and partial parses drop through `Zeroizing`. Limitation:
/// ciborium/serde may still make internal temporary copies; this
/// helper cannot wipe copies inside those libraries. Best effort only.
pub fn deserialize_zeroizing_vec<'de, D>(deserializer: D) -> Result<Zeroizing<Vec<u8>>, D::Error>
where
    D: Deserializer<'de>,
{
    struct V;
    impl<'de> Visitor<'de> for V {
        type Value = Zeroizing<Vec<u8>>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a sequence of bytes")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Zeroizing<Vec<u8>>, A::Error> {
            let hint = seq.size_hint().unwrap_or(0);
            let buf =
                reserve_hinted(hint).map_err(|_| serde::de::Error::custom("reserve failed"))?;
            let mut out = Zeroizing::new(buf);
            while let Some(byte) = seq.next_element::<u8>()? {
                if out.len() == out.capacity() {
                    let needed = out
                        .len()
                        .checked_add(1)
                        .ok_or_else(|| serde::de::Error::custom("size overflow"))?;
                    let new_capacity = next_capacity(out.capacity(), needed)
                        .map_err(|_| serde::de::Error::custom("size overflow"))?;
                    let mut new_buf = Vec::new();
                    new_buf
                        .try_reserve_exact(new_capacity)
                        .map_err(|_| serde::de::Error::custom("reserve failed"))?;
                    new_buf.extend_from_slice(&out);
                    let mut old = std::mem::replace(&mut *out, new_buf);
                    wipe_vec(&mut old);
                }
                out.push(byte);
            }
            Ok(out)
        }
    }
    deserializer.deserialize_seq(V)
}

/// Like [`deserialize_zeroizing_vec`], but returns the allocation as a
/// plain `Vec<u8>` (moved, not copied) for fields whose public type is
/// `Vec<u8>` for API compatibility. Callers must store it in a type
/// whose `Drop` zeroizes it (e.g. `WrappedKeyMaterial`); otherwise the
/// final storage is not protected.
pub fn deserialize_secret_vec<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
where
    D: Deserializer<'de>,
{
    let mut out = deserialize_zeroizing_vec(deserializer)?;
    Ok(std::mem::take(&mut *out))
}

/// Serializes `value` to CBOR bytes.
///
/// # Errors
///
/// Returns [`CborError::Serialize`] if the value cannot be encoded.
pub fn to_vec<T: Serialize>(value: &T) -> Result<Vec<u8>, CborError> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).map_err(|_| CborError::Serialize)?;
    Ok(out)
}

/// Deserializes a value from CBOR bytes.
///
/// # Errors
///
/// Returns [`CborError::Deserialize`] if the input is not valid CBOR
/// or does not match the expected type.
pub fn from_slice<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, CborError> {
    ciborium::from_reader(bytes).map_err(|_| CborError::Deserialize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::random::OsRandomSource;
    use crate::vault::{Algorithm, KeyId, KeyMetadata, KeyStatus, Origin, Purpose, Timestamp};

    fn roundtrip<T>(value: &T)
    where
        T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
    {
        let bytes = to_vec(value).expect("serialize");
        let back: T = from_slice(&bytes).expect("deserialize");
        assert_eq!(*value, back);
    }

    #[test]
    fn algorithm_roundtrip() {
        for &alg in Algorithm::all() {
            roundtrip(&alg);
        }
    }

    #[test]
    fn purpose_roundtrip() {
        for &p in Purpose::all() {
            roundtrip(&p);
        }
    }

    #[test]
    fn key_status_roundtrip() {
        for &s in &[
            KeyStatus::Generated,
            KeyStatus::Active,
            KeyStatus::Rotating,
            KeyStatus::Retired,
            KeyStatus::Revoked,
            KeyStatus::Destroyed,
        ] {
            roundtrip(&s);
        }
    }

    #[test]
    fn origin_roundtrip() {
        roundtrip(&Origin::Generated);
        roundtrip(&Origin::Imported);
        roundtrip(&Origin::Derived);
    }

    #[test]
    fn timestamp_roundtrip() {
        roundtrip(&Timestamp::from_secs(1_700_000_000));
    }

    #[test]
    fn key_id_roundtrip() {
        let src = OsRandomSource::new();
        let id = KeyId::generate(&src, "ed25519").unwrap();
        roundtrip(&id);
    }

    #[test]
    fn key_metadata_roundtrip() {
        let src = OsRandomSource::new();
        let key_id = KeyId::generate(&src, "ed25519").unwrap();
        let md = KeyMetadata {
            key_id,
            algorithm: Algorithm::Ed25519,
            purpose: Purpose::Sign,
            created_at: Timestamp::from_secs(1_700_000_000),
            created_by: "test".to_string(),
            created_from: Origin::Generated,
            status: KeyStatus::Active,
            version: 1,
            owner: Some("alice".to_string()),
            rotation_due: Some(Timestamp::from_secs(1_800_000_000)),
            expires_at: Some(Timestamp::from_secs(1_900_000_000)),
            parent_key_id: None,
            hardware_backed: false,
            attestation: None,
        };
        roundtrip(&md);
    }

    #[test]
    fn from_slice_rejects_garbage() {
        let garbage = [0xff, 0xfe, 0xfd, 0xfc];
        let res: Result<Algorithm, _> = from_slice(&garbage);
        assert!(res.is_err());
    }

    #[test]
    fn zeroizing_writer_growth_wipes_old_buffer() {
        let mut w = ZeroizingWriter::with_capacity(4);
        w.write_all(&[0xA5; 4]).unwrap();
        w.write_all(&[0xA5; 64]).unwrap();
        assert_eq!(w.buf.len(), 68);
        assert!(w.buf.iter().all(|b| *b == 0xA5));
        // Evidence about our own buffer: the released old allocation was
        // wiped before being freed, not merely replaced.
        assert_eq!(w.last_wiped_old.len(), 4);
        assert!(w.last_wiped_old.iter().all(|b| *b == 0));
    }

    #[test]
    fn to_vec_zeroizing_matches_to_vec_golden() {
        let value = vec!["alpha".to_string(), "beta".to_string()];
        assert_eq!(
            to_vec_zeroizing(&value, 0).unwrap().as_slice(),
            to_vec(&value).unwrap().as_slice()
        );
        assert_eq!(
            to_vec_zeroizing(&value, 4096).unwrap().as_slice(),
            to_vec(&value).unwrap().as_slice()
        );
    }

    #[test]
    fn read_sensitive_file_roundtrip_and_cap() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("secret.bin");
        std::fs::write(&path, [0x5Au8; 128]).unwrap();
        assert_eq!(
            read_sensitive_file(&path, None).unwrap().as_slice(),
            &[0x5Au8; 128]
        );
        assert!(read_sensitive_file(&path, Some(64)).is_err());
    }

    #[derive(serde::Serialize, serde::Deserialize, PartialEq, Debug)]
    struct SecretBytes {
        #[serde(deserialize_with = "deserialize_secret_vec")]
        material: Vec<u8>,
    }

    #[test]
    fn zeroizing_deserialize_preserves_wire_bytes() {
        let value = SecretBytes {
            material: vec![0xA5; 300],
        };
        let bytes = to_vec(&value).unwrap();
        // Same bytes as a plain Vec<u8> field would produce.
        #[derive(serde::Serialize)]
        struct Plain {
            material: Vec<u8>,
        }
        assert_eq!(
            bytes,
            to_vec(&Plain {
                material: vec![0xA5; 300]
            })
            .unwrap()
        );
        let back: SecretBytes = from_slice(&bytes).unwrap();
        assert_eq!(back, value);
    }

    #[test]
    fn capacity_growth_is_checked_and_hint_is_capped() {
        assert_eq!(next_capacity(0, 1), Ok(64));
        assert_eq!(next_capacity(64, 65), Ok(128));
        assert!(next_capacity(usize::MAX / 2 + 1, 1).is_err());
        // A hostile hint cannot force a huge initial allocation.
        let buf = reserve_hinted(usize::MAX).unwrap();
        assert!(buf.capacity() <= MAX_INITIAL_RESERVE);
    }

    #[test]
    fn zeroizing_deserialize_partial_parse_errors() {
        let value = SecretBytes {
            material: vec![0xA5; 300],
        };
        let bytes = to_vec(&value).unwrap();
        let truncated = &bytes[..bytes.len() / 2];
        let res: Result<SecretBytes, _> = from_slice(truncated);
        assert!(res.is_err());
    }
}
