//! ML-KEM seed newtype (issue #83, finding M4).
//!
//! The seed is the full decapsulation (private) key in its preferred
//! serialized form, so it is secret material. It used to be a plain
//! `Array<u8, U64>` alias: `Debug` printed every byte, and `Clone`/`Copy`
//! duplicated it silently with no wiping on drop. This newtype redacts
//! `Debug`, is neither `Clone` nor `Copy`, and wipes itself on drop
//! (best-effort; moves still copy bytes, so this never guarantees
//! physical erasure of every copy).
//!
//! Byte access is explicit: [`Seed::from_bytes`] to construct and
//! [`Seed::expose_bytes`] to read. Note the RustCrypto trait surface is
//! unchanged for interoperability: `KeyExport::to_bytes()` on a
//! decapsulation key still returns the plain `Array<u8, U64>` — that call
//! is a deliberate export of raw secret material and its result does not
//! wipe itself; wrap it in `Zeroizing` immediately.

use array::{Array, sizes::U64};
use core::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// ML-KEM seed: 64 bytes (`d || z`) from which the decapsulation key is
/// derived, consistently across all security levels. This is secret key
/// material; treat it with care.
///
/// `Debug` output is redacted and never contains seed bytes. The type is
/// deliberately not `Clone`, `Copy`, `PartialEq`, or `Deref`: duplicating
/// or comparing secret material must be an explicit decision in caller
/// code (for example `Seed::from_bytes(*seed.expose_bytes())`).
///
/// ```compile_fail
/// fn assert_clone<T: Clone>() {}
/// assert_clone::<ml_kem::Seed>();
/// ```
/// ```compile_fail
/// let seed = ml_kem::Seed::from_bytes([0u8; 64]);
/// let _bytes: &[u8] = &seed;
/// ```
/// ```compile_fail
/// let seed = ml_kem::Seed::from_bytes([0u8; 64]);
/// let _same = seed == seed;
/// ```
/// The legacy expanded-key type is crate-private and not nameable:
///
/// ```compile_fail
/// let _expanded: ml_kem::ExpandedDecapsulationKey<ml_kem::MlKem768>;
/// ```
pub struct Seed([u8; 64]);

impl Seed {
    /// Construct a seed from its 64 raw bytes, consuming the array.
    ///
    /// Any other copy of those bytes the caller holds remains the
    /// caller's responsibility to wipe.
    #[inline]
    #[must_use]
    pub fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    /// Explicitly expose the raw seed bytes.
    ///
    /// This is an export of secret key material: anyone holding these
    /// bytes can reconstruct the decapsulation key. The returned
    /// reference borrows from `self`, so no copy is made; if you copy
    /// the bytes out, wiping that copy is your responsibility.
    #[inline]
    #[must_use]
    pub fn expose_bytes(&self) -> &[u8; 64] {
        &self.0
    }

    /// Build directly from the `d`/`z` halves without an intermediate
    /// concatenated array copy (#83, M4).
    pub(crate) fn from_halves(d: &[u8], z: &[u8]) -> Self {
        let mut bytes = [0u8; 64];
        bytes[..32].copy_from_slice(d);
        bytes[32..].copy_from_slice(z);
        Self(bytes)
    }

    pub(crate) fn from_array(array: Array<u8, U64>) -> Self {
        Self(array.into())
    }

    pub(crate) fn to_array(&self) -> Array<u8, U64> {
        Array::from(self.0)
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

    fn canary_seed() -> Seed {
        let mut bytes = [0u8; 64];
        bytes[..32].fill(0xA5);
        bytes[32..].fill(0x5A);
        Seed::from_bytes(bytes)
    }

    #[test]
    fn debug_output_is_redacted() {
        let seed = canary_seed();
        assert_eq!(format!("{seed:?}"), "Seed([REDACTED])");
        assert_eq!(format!("{seed:#?}"), "Seed([REDACTED])");
        let nested = format!("{:?}", (Some(&seed),));
        assert_eq!(nested, "(Some(Seed([REDACTED])),)");
        for forbidden in ["165", "90", "Array"] {
            assert!(
                !nested.contains(forbidden),
                "Debug output leaked {forbidden}: {nested}"
            );
        }
    }

    #[test]
    fn expose_bytes_round_trips() {
        let mut bytes = [0u8; 64];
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
