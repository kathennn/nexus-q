use crate::{
    B32, EncapsulationKey, Seed, SharedKey,
    crypto::{G, J},
    param::{ExpandedDecapsulationKey, KemParams},
    pke::{DecryptionKey, EncryptionKey},
    wipe,
};
use array::{
    Array,
    sizes::{U32, U64},
};
use core::fmt;
use kem::{
    Ciphertext, Decapsulate, Decapsulator, Generate, InvalidKey, Kem, KeyExport, KeyInit,
    KeySizeUser,
};
use module_lattice::{
    MaybeBox,
    ctutils::{CtEq, CtSelect},
};
use rand_core::{TryCryptoRng, TryRng};

use zeroize::Zeroize;
#[cfg(feature = "zeroize")]
use zeroize::ZeroizeOnDrop;

/// RAII guard for the temporary owned copy of `z` (the implicit-rejection
/// secret) made while constructing a [`DecapsulationKey`] from expanded
/// bytes (issue #83, finding M5).
///
/// `P::split_dk` only borrows `z` from the caller's expanded encoding, so
/// construction needs an owned copy for the key itself. Holding that copy
/// in this guard wipes the temporary on drop — on the normal return and on
/// every early return (e.g. failed public-key validation in
/// `from_expanded`) — instead of leaving it in a plain stack slot. The copy
/// that becomes part of the `DecapsulationKey` is separate and untouched.
/// Wiping is best-effort and only promised with the `zeroize` feature (see
/// [`wipe`]); it never guarantees physical erasure.
struct TemporaryZ(B32);

impl TemporaryZ {
    fn new(z: &B32) -> Self {
        Self(z.clone())
    }

    /// The persistent copy stored in the constructed key.
    fn boxed_copy(&self) -> MaybeBox<B32> {
        MaybeBox::new(self.0.clone())
    }

    fn wipe_now(&mut self) {
        wipe(&mut self.0);
    }
}

impl Drop for TemporaryZ {
    fn drop(&mut self) {
        self.wipe_now();
    }
}

/// A `DecapsulationKey` provides the ability to generate a new key pair, and decapsulate an
/// encapsulated shared key.
///
/// `Debug` output is redacted and never contains key material: formatting a
/// `DecapsulationKey` with `{:?}` or `{:#?}` (directly, nested in another type, or in a
/// log/error message) prints only `DecapsulationKey { .. }`.
///
/// Deliberately not `Clone`: cloning would duplicate secret key material.
/// Move or borrow the key instead.
/// ```compile_fail
/// fn assert_clone<T: Clone>() {}
/// assert_clone::<ml_kem::DecapsulationKey<ml_kem::MlKem768>>();
/// ```
pub struct DecapsulationKey<P>
where
    P: KemParams,
{
    /// Decryption key.
    dk_pke: MaybeBox<DecryptionKey<P>>,

    /// Associated encapsulation key.
    ek: EncapsulationKey<P>,

    /// Seed this key was initialized from.
    d: Option<MaybeBox<B32>>,

    /// Random string used during the implicit rejection process.
    z: MaybeBox<B32>,
}

// Manual `Debug` that never formats secret material (`dk_pke`, `d`, `z`), mirroring
// `nexusq-ml-dsa`'s `SigningKey`. The derived impl printed the full seed and the
// secret vector coefficients; see issue #302.
impl<P> fmt::Debug for DecapsulationKey<P>
where
    P: KemParams,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecapsulationKey").finish_non_exhaustive()
    }
}

impl<P> DecapsulationKey<P>
where
    P: KemParams,
{
    /// Create a [`DecapsulationKey`] instance from a 64-byte random seed value.
    #[inline]
    #[must_use]
    pub fn from_seed(seed: Seed) -> Self {
        // Copy `d`/`z` directly from the seed halves into the `B32`
        // buffers that become key material in `generate_deterministic`:
        // no intermediate plain `[u8; 32]` (or full-seed) array copy is
        // created that would need wiping separately (#83, M4). The seed
        // itself wipes on drop at the end of this function. Wiping is
        // best-effort and never guarantees physical erasure of copies
        // made by moves, register spills, or callees.
        let bytes = seed.expose_bytes();
        let mut d = B32::default();
        d.copy_from_slice(&bytes[..32]);
        let mut z = B32::default();
        z.copy_from_slice(&bytes[32..]);
        Self::generate_deterministic(d, z)
    }

    /// Initialize a [`DecapsulationKey`] from the serialized expanded key
    /// form, with full validation.
    ///
    /// Not public or stable API: the expanded form is a legacy
    /// serialization and its public export was removed (issue #83,
    /// finding M4). This doc-hidden bridge exists only for the trusted
    /// native backend and for known-answer tests that import expanded
    /// vectors; it is not private in the language sense, carries no
    /// semver stability, and must not be treated as a supported import
    /// path. It speaks in byte slices so the crate-private expanded
    /// type is never nameable by callers. Prefer
    /// [`DecapsulationKey::from_seed`]. The caller's slice is secret
    /// material and remains the caller's responsibility to wipe; the
    /// owned copy made here is wiped best-effort before returning.
    ///
    /// # Errors
    /// - Returns [`InvalidKey`] if the length is wrong or the expanded
    ///   key failed validation
    #[doc(hidden)]
    pub fn from_expanded_bytes_for_trusted_backend(enc: &[u8]) -> Result<Self, InvalidKey> {
        let mut owned = ExpandedDecapsulationKey::<P>::try_from(enc).map_err(|_| InvalidKey)?;
        let result = Self::from_expanded_array(&owned);
        owned.as_mut_slice().zeroize();
        result
    }

    fn from_expanded_array(enc: &ExpandedDecapsulationKey<P>) -> Result<Self, InvalidKey> {
        let (dk_pke, ek_pke, h, z) = P::split_dk(enc);
        // Guard first: early returns below must wipe the temporary `z` copy.
        let z = TemporaryZ::new(z);
        let dk_pke = MaybeBox::new(DecryptionKey::from_bytes(dk_pke));
        let ek_pke = EncryptionKey::from_bytes(ek_pke)?;

        let ek = EncapsulationKey::from_encryption_key(ek_pke);
        if ek.h() != *h {
            return Err(InvalidKey);
        }

        Ok(Self {
            dk_pke,
            ek,
            d: None,
            z: z.boxed_copy(),
        })
    }

    /// Construct a decapsulation key from expanded bytes emitted by a trusted ML-KEM
    /// key-generation backend.
    ///
    /// This skips redundant public-key modulus/hash validation because the bytes are assumed
    /// to be the direct output of the trusted generator. Never use with external key material.
    /// Not public or stable API (see
    /// [`DecapsulationKey::from_expanded_bytes_for_trusted_backend`]).
    ///
    /// # Panics
    /// If `enc` does not have the expanded-key length for `P`.
    #[doc(hidden)]
    pub fn from_generated_expanded_bytes(enc: &[u8]) -> Self {
        let mut owned = ExpandedDecapsulationKey::<P>::try_from(enc)
            .expect("trusted generated expanded key has the specified length");
        let key = Self::from_generated_expanded_array(&owned);
        owned.as_mut_slice().zeroize();
        key
    }

    fn from_generated_expanded_array(enc: &ExpandedDecapsulationKey<P>) -> Self {
        let (dk_pke, ek_pke, _h, z) = P::split_dk(enc);
        let z = TemporaryZ::new(z);
        let dk_pke = MaybeBox::new(DecryptionKey::from_bytes(dk_pke));
        let ek_pke = EncryptionKey::from_generated_bytes(ek_pke);
        let ek = EncapsulationKey::from_encryption_key(ek_pke);
        Self {
            dk_pke,
            ek,
            d: None,
            z: z.boxed_copy(),
        }
    }

    /// Construct both key objects from a trusted backend's expanded key in one decode pass.
    ///
    /// The embedded public-key hash is reused, avoiding a second public-key decode and hash.
    /// Only use with direct output from a successful trusted key-generation operation.
    /// Not public or stable API (see
    /// [`DecapsulationKey::from_expanded_bytes_for_trusted_backend`]).
    ///
    /// # Panics
    /// If `enc` does not have the expanded-key length for `P`.
    #[doc(hidden)]
    pub fn from_generated_expanded_bytes_with_public(enc: &[u8]) -> (Self, EncapsulationKey<P>) {
        let mut owned = ExpandedDecapsulationKey::<P>::try_from(enc)
            .expect("trusted generated expanded key has the specified length");
        let keys = Self::from_generated_expanded_array_with_public(&owned);
        owned.as_mut_slice().zeroize();
        keys
    }

    fn from_generated_expanded_array_with_public(
        enc: &ExpandedDecapsulationKey<P>,
    ) -> (Self, EncapsulationKey<P>) {
        let (dk_pke, ek_pke, h, z) = P::split_dk(enc);
        let z = TemporaryZ::new(z);
        let dk_pke = MaybeBox::new(DecryptionKey::from_bytes(dk_pke));
        let ek_pke = EncryptionKey::from_generated_bytes(ek_pke);
        let ek = EncapsulationKey::from_generated_parts(ek_pke, h);
        let public = ek.clone();
        (
            Self {
                dk_pke,
                ek,
                d: None,
                z: z.boxed_copy(),
            },
            public,
        )
    }

    /// Serialize the [`Seed`] value: 64-bytes which can be used to reconstruct the
    /// [`DecapsulationKey`].
    ///
    /// <div class="warning">
    /// <b>Warning!</B>
    ///
    /// This value is key material. Please treat it with care.
    /// </div>
    ///
    /// # Returns
    /// - `Some` if the [`DecapsulationKey`] was initialized using `from_seed` or `generate`.
    /// - `None` if the [`DecapsulationKey`] was initialized from the expanded form.
    #[inline]
    #[must_use]
    pub fn to_seed(&self) -> Option<Seed> {
        self.d
            .as_ref()
            .map(|d| Seed::from_halves(d.as_slice(), self.z.as_slice()))
    }

    /// Write the legacy expanded form into `out` for the trusted
    /// native backend bridge.
    ///
    /// Not public or stable API (see
    /// [`DecapsulationKey::from_expanded_bytes_for_trusted_backend`]).
    /// `out` receives plain secret material that does not wipe itself;
    /// pass a `Zeroizing` buffer. The internal expanded temporary is
    /// wiped best-effort after copying.
    ///
    /// # Panics
    /// If `out` does not have the expanded-key length for `P`.
    #[doc(hidden)]
    pub fn write_expanded_bytes_for_trusted_backend(&self, out: &mut [u8]) {
        let dk_pke = self.dk_pke.to_bytes();
        let ek = self.ek.to_bytes();
        let mut expanded = P::concat_dk(dk_pke, ek, self.ek.h(), *self.z);
        out.copy_from_slice(expanded.as_slice());
        expanded.as_mut_slice().zeroize();
    }

    /// Get the [`EncapsulationKey`] which corresponds to this [`DecapsulationKey`].
    #[must_use]
    pub fn encapsulation_key(&self) -> &EncapsulationKey<P> {
        &self.ek
    }

    #[inline]
    pub(crate) fn try_generate_from_rng<R>(rng: &mut R) -> Result<Self, <R as TryRng>::Error>
    where
        R: TryCryptoRng + ?Sized,
    {
        let d = B32::try_generate_from_rng(rng)?;
        let z = B32::try_generate_from_rng(rng)?;
        Ok(Self::generate_deterministic(d, z))
    }

    #[inline]
    #[must_use]
    #[allow(clippy::similar_names)] // allow dk_pke, ek_pke, following the spec
    pub(crate) fn generate_deterministic(d: B32, z: B32) -> Self {
        let (dk_pke, ek_pke) = DecryptionKey::generate(&d);
        let ek = EncapsulationKey::from_encryption_key(ek_pke);

        let dk_pke = MaybeBox::new(dk_pke);
        let d = Some(MaybeBox::new(d));
        let z = MaybeBox::new(z);

        Self { dk_pke, ek, d, z }
    }
}

// Handwritten to omit `d` in the comparisons, so keys initialized from seeds compare equally to
// keys initialized from the expanded form
impl<P> PartialEq for DecapsulationKey<P>
where
    P: KemParams,
{
    fn eq(&self, other: &Self) -> bool {
        // The encapsulation key is public metadata and may use ordinary equality.
        // Compare both secret components as Choices before converting the result to bool:
        // short-circuiting between secret fields would leak which component differs.
        self.ek == other.ek
            && bool::from(self.dk_pke.ct_eq(&other.dk_pke).and(self.z.ct_eq(&other.z)))
    }
}

#[cfg(feature = "zeroize")]
impl<P> Drop for DecapsulationKey<P>
where
    P: KemParams,
{
    fn drop(&mut self) {
        self.dk_pke.zeroize();
        if let Some(d) = self.d.as_mut() {
            d.zeroize();
        }
        self.z.zeroize();
    }
}

#[cfg(feature = "zeroize")]
impl<P> ZeroizeOnDrop for DecapsulationKey<P> where P: KemParams {}

impl<P> From<Seed> for DecapsulationKey<P>
where
    P: KemParams,
{
    fn from(seed: Seed) -> Self {
        Self::from_seed(seed)
    }
}

impl<P> Decapsulate for DecapsulationKey<P>
where
    P: Kem<EncapsulationKey = EncapsulationKey<P>, SharedKeySize = U32> + KemParams,
{
    fn decapsulate(&self, encapsulated_key: &Ciphertext<P>) -> SharedKey {
        // Every intermediate here is secret (`mp` is the decrypted message,
        // `Kp`/`Kbar` are the two candidate shared secrets, `rp` is the
        // re-encryption randomness). Wipe each local copy once consumed;
        // only the selected shared key leaves (#83, M5). Wiping is
        // unconditional, so it does not branch on the validity check.
        let mut mp = self.dk_pke.decrypt(encapsulated_key);
        let (mut Kp, mut rp) = G(&[&mp, &self.ek.h()]);
        let mut Kbar = J(&[self.z.as_slice(), encapsulated_key.as_ref()]);
        let cp = self.ek.ek_pke().encrypt(&mp, &rp);
        wipe(&mut mp);
        wipe(&mut rp);
        let selected = Kbar.ct_select(&Kp, cp.ct_eq(encapsulated_key));
        wipe(&mut Kp);
        wipe(&mut Kbar);
        selected
    }
}

impl<P> Decapsulator for DecapsulationKey<P>
where
    P: Kem<EncapsulationKey = EncapsulationKey<P>, SharedKeySize = U32> + KemParams,
{
    type Kem = P;

    fn encapsulation_key(&self) -> &EncapsulationKey<P> {
        &self.ek
    }
}

impl<P> Generate for DecapsulationKey<P>
where
    P: KemParams,
{
    fn try_generate_from_rng<R>(rng: &mut R) -> Result<Self, <R as TryRng>::Error>
    where
        R: TryCryptoRng + ?Sized,
    {
        Self::try_generate_from_rng(rng)
    }
}

impl<P> KeySizeUser for DecapsulationKey<P>
where
    P: KemParams,
{
    type KeySize = U64;
}

/// Initialize [`DecapsulationKey`] from a 64-byte uniformly random seed
/// value. The RustCrypto trait fixes the input as the plain
/// `Array<u8, U64>`; prefer [`DecapsulationKey::from_seed`] with the
/// redacted [`Seed`] newtype where the trait is not required.
impl<P> KeyInit for DecapsulationKey<P>
where
    P: KemParams,
{
    #[inline]
    fn new(seed: &Array<u8, U64>) -> Self {
        Self::from_seed(Seed::from_array(*seed))
    }
}

/// Serialize the 64-byte seed value used to initialize this
/// [`DecapsulationKey`].
///
/// <div class="warning">
/// <b>Warning!</b>
///
/// Calling `to_bytes()` exports raw secret material as a plain array
/// that does not wipe itself (the RustCrypto trait fixes this return
/// type). Wrap the result in `Zeroizing` immediately. Prefer
/// [`DecapsulationKey::to_seed`], which returns the redacted,
/// zeroizing [`Seed`] newtype.
/// </div>
///
/// # Panics
/// If this [`DecapsulationKey`] was initialized from the expanded form
/// and therefore has no seed.
impl<P> KeyExport for DecapsulationKey<P>
where
    P: KemParams,
{
    fn to_bytes(&self) -> Array<u8, U64> {
        self.to_seed()
            .expect("should be initialized from a seed")
            .to_array()
    }
}

#[cfg(test)]
mod debug_redaction_test {
    extern crate alloc;

    use super::*;
    use crate::{MlKem512, MlKem768, MlKem1024};
    use alloc::format;

    /// Canary seed: `d = [0xA5; 32]`, `z = [0x5A; 32]`. If derived `Debug` ever
    /// returns, the output contains the decimal byte sequences `165`/`90` and the
    /// field names, and these tests fail.
    fn canary_seed() -> Seed {
        let mut seed = [0u8; 64];
        seed[..32].fill(0xA5);
        seed[32..].fill(0x5A);
        Seed::from_bytes(seed)
    }

    fn assert_redacted<P>()
    where
        P: KemParams,
    {
        let dk = DecapsulationKey::<P>::from_seed(canary_seed());

        // Direct formatting, both `{:?}` and `{:#?}`.
        assert_eq!(format!("{dk:?}"), "DecapsulationKey { .. }");
        assert_eq!(format!("{dk:#?}"), "DecapsulationKey { .. }");

        // Nested in a tuple and in a wrapper type deriving `Debug` (the shape a
        // log line or error type would take).
        #[derive(Debug)]
        struct Wrapper<P: KemParams>(DecapsulationKey<P>);
        let wrapper = Wrapper(DecapsulationKey::<P>::from_seed(canary_seed()));
        let nested = format!("{:?}", (&wrapper,));
        assert_eq!(nested, "(Wrapper(DecapsulationKey { .. }),)");
        // Read the field directly as well: the nested value itself stays redacted.
        assert_eq!(format!("{:?}", wrapper.0), "DecapsulationKey { .. }");

        // Log/error-style message embedding the key.
        let message = format!("decapsulation failed for key {dk:?}");
        assert_eq!(
            message,
            "decapsulation failed for key DecapsulationKey { .. }"
        );

        // Belt and braces: no canary bytes or internal field names anywhere.
        for output in [&nested, &message] {
            for forbidden in ["165", "90", "Array", "MaybeBox", "dk_pke", "s_hat"] {
                assert!(
                    !output.contains(forbidden),
                    "Debug output leaked {forbidden}: {output}"
                );
            }
        }

        // Expanded form (`d` is `None`; `z` and `s_hat` must still not print).
        let dk_expanded = {
            use array::typenum::Unsigned as _;
            let mut expanded = alloc::vec![0u8; <P as KemParams>::DecapsulationKeySize::USIZE];
            dk.write_expanded_bytes_for_trusted_backend(&mut expanded);
            DecapsulationKey::<P>::from_generated_expanded_bytes(&expanded)
        };
        assert_eq!(format!("{dk_expanded:?}"), "DecapsulationKey { .. }");
        assert_eq!(format!("{dk_expanded:#?}"), "DecapsulationKey { .. }");

        // The seed itself is redacted too (#83, M4): `to_seed()` must not
        // reintroduce the plain-array `Debug` leak.
        let seed = dk.to_seed().unwrap();
        assert_eq!(format!("{seed:?}"), "Seed([REDACTED])");
        assert_eq!(format!("{seed:#?}"), "Seed([REDACTED])");
        assert_eq!(seed.expose_bytes()[..32], [0xA5; 32]);
        assert_eq!(seed.expose_bytes()[32..], [0x5A; 32]);

        // The trait export is deliberately plain and documented as such:
        // this canary fixes that known limit instead of hiding it.
        let exported = dk.to_bytes();
        assert_eq!(exported.as_slice(), seed.expose_bytes().as_slice());

        // The public encapsulation key is public material and keeps its
        // informative `Debug` output.
        let ek_debug = format!("{:?}", dk.encapsulation_key());
        assert!(ek_debug.contains("EncapsulationKey"));
        assert_ne!(ek_debug, "EncapsulationKey { .. }");
    }

    #[test]
    fn debug_output_is_redacted() {
        assert_redacted::<MlKem512>();
        assert_redacted::<MlKem768>();
        assert_redacted::<MlKem1024>();
    }

    // Canary (#83, M5): the temporary owned `z` copy used while building a
    // key from expanded bytes is wiped explicitly (and on drop, including
    // early returns), while the persistent copy stored in the key stays
    // intact. Drop itself cannot be observed without reading freed memory,
    // so the explicit wipe that `Drop` delegates to is asserted directly.
    #[cfg(feature = "zeroize")]
    #[test]
    fn temporary_z_wipe_leaves_persistent_copy_intact() {
        let canary: B32 = [0x5A; 32].into();
        let mut temporary = TemporaryZ::new(&canary);
        let persistent = temporary.boxed_copy();
        assert_eq!(*persistent, canary);

        temporary.wipe_now();
        assert!(temporary.0.iter().all(|byte| *byte == 0));
        assert_eq!(*persistent, canary);
    }
}
