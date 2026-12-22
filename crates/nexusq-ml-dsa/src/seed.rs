//! ML-DSA seed newtype (issue #83, finding M4).
//!
//! The seed is the full signing (private) key in its preferred
//! serialized form, so it is secret material. It used to be a plain
//! `B32` array alias: `Debug` printed every byte, and `Clone`/`Copy`
//! duplicated it silently with no wiping on drop. This newtype redacts
//! `Debug`, is neither `Clone` nor `Copy`, and wipes itself on drop
//! (best-effort; moves still copy bytes, so this never guarantees
//! physical erasure of every copy).
//!
//! Byte access is explicit: [`Seed::from_bytes`] to construct and
//! [`Seed::expose_bytes`] to read. Note the RustCrypto trait surface is
//! unchanged for interoperability: `KeyExport::to_bytes()` on a signing
//! key still returns the plain `Array<u8, U32>` — that call is a
//! deliberate export of raw secret material and its result does not
//! wipe itself; wrap it in `Zeroizing` immediately.

use core::fmt;
use ctutils::{Choice, CtEqSlice};
use hybrid_array::{Array, sizes::U32};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// ML-DSA seed: 32 bytes from which the signing key is derived,
/// consistently across all security levels. This is secret key
/// material; treat it with care.
///
/// `Debug` output is redacted and never contains seed bytes. The type
/// is deliberately not `Clone`, `Copy`, `PartialEq`, or `Deref`:
/// duplicating or comparing secret material must be an explicit
/// decision in caller code (for example
/// `Seed::from_bytes(*seed.expose_bytes())`).
///
/// ```compile_fail
/// fn assert_clone<T: Clone>() {}
/// assert_clone::<ml_dsa::Seed>();
/// ```
/// ```compile_fail
/// let seed = ml_dsa::Seed::from_bytes([0u8; 32]);
/// let _bytes: &[u8] = &seed;
/// ```
/// ```compile_fail
/// let seed = ml_dsa::Seed::from_bytes([0u8; 32]);
/// let _same = seed == seed;
/// ```
/// The legacy expanded-key type is crate-private and not nameable:
///
/// ```compile_fail
/// let _expanded: ml_dsa::ExpandedSigningKeyBytes<ml_dsa::MlDsa65>;
/// ```
pub struct Seed([u8; 32]);

impl Seed {
    /// Construct a seed from its 32 raw bytes, consuming the array.
    ///
    /// Any other copy of those bytes the caller holds remains the
    /// caller's responsibility to wipe.
    #[inline]
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Explicitly expose the raw seed bytes.
    ///
    /// This is an export of secret key material: anyone holding these
    /// bytes can reconstruct the signing key. The returned reference
    /// borrows from `self`, so no copy is made; if you copy the bytes
    /// out, wiping that copy is your responsibility.
    #[inline]
    #[must_use]
    pub fn expose_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub(crate) fn from_array(array: Array<u8, U32>) -> Self {
        Self(array.into())
    }

    pub(crate) fn to_array(&self) -> Array<u8, U32> {
        Array::from(self.0)
    }

    /// Explicit internal duplicate for `SigningKey` storage: the public
    /// type stays non-`Clone`, so every copy is visible in this crate.
    pub(crate) fn duplicate_for_storage(&self) -> Self {
        Self(self.0)
    }

    /// Constant-time equality for internal key comparison only; not
    /// part of the public API (no public seed comparison, M4).
    pub(crate) fn ct_eq(&self, other: &Self) -> Choice {
        u8::ct_eq_slice(&self.0, &other.0)
    }
}

impl fmt::Debug for Seed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Seed([REDACTED])")
    }
}

impl Zeroize for Seed {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for Seed {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Seed {}

#[cfg(test)]
mod test {
    extern crate alloc;

    use super::*;
    use alloc::format;

    #[test]
    fn debug_output_is_redacted() {
        let seed = Seed::from_bytes([0xA5; 32]);
        assert_eq!(format!("{seed:?}"), "Seed([REDACTED])");
        assert_eq!(format!("{seed:#?}"), "Seed([REDACTED])");
        let nested = format!("{:?}", (Some(&seed),));
        assert_eq!(nested, "(Some(Seed([REDACTED])),)");
        assert!(!nested.contains("165"), "Debug leaked bytes: {nested}");
    }

    #[test]
    fn expose_bytes_round_trips() {
        let mut bytes = [0u8; 32];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::try_from(i).unwrap();
        }
        let seed = Seed::from_bytes(bytes);
        assert_eq!(seed.expose_bytes(), &bytes);
    }

    #[test]
    fn seed_zeroizes_on_drop_type_level() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<Seed>();
    }
}
