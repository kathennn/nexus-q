use core::fmt;

use crate::algebra::{
    Ntt, NttInverse, NttMatrix, NttVector, Polynomial, Vector, matrix_sample_ntt, sample_poly_cbd,
    sample_poly_vec_cbd,
};
use crate::compress::Compress;
use crate::crypto::{G, PRF};
use crate::param::{EncodedDecryptionKey, EncodedEncryptionKey, PkeParams};
use crate::{B32, wipe};
use array::typenum::{U1, Unsigned};
use kem::{Ciphertext, InvalidKey};
use module_lattice::{
    Encode,
    ctutils::{Choice, CtEq},
};

#[cfg(feature = "zeroize")]
use zeroize::Zeroize;

/// A `DecryptionKey` provides the ability to generate a new key pair, and decrypt an
/// encrypted value.
///
/// `Debug` output is redacted and never contains the secret vector `s_hat`.
/// Deliberately not `Clone`: cloning would duplicate secret material.
pub(crate) struct DecryptionKey<P>
where
    P: PkeParams,
{
    s_hat: NttVector<P::K>,
}

// Manual `Debug` that never formats the secret vector; see issue #302.
impl<P> fmt::Debug for DecryptionKey<P>
where
    P: PkeParams,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptionKey").finish_non_exhaustive()
    }
}

impl<P> CtEq for DecryptionKey<P>
where
    P: PkeParams,
{
    fn ct_eq(&self, other: &Self) -> Choice {
        self.s_hat.ct_eq(&other.s_hat)
    }
}

impl<P> Eq for DecryptionKey<P> where P: PkeParams {}
impl<P> PartialEq for DecryptionKey<P>
where
    P: PkeParams,
{
    fn eq(&self, other: &Self) -> bool {
        // Compare decryption keys in constant-time
        self.ct_eq(other).into()
    }
}

#[cfg(feature = "zeroize")]
impl<P> Zeroize for DecryptionKey<P>
where
    P: PkeParams,
{
    fn zeroize(&mut self) {
        self.s_hat.zeroize();
    }
}

// Wipe on drop as well (issue #83, finding M5): a `DecryptionKey` discarded
// during partial construction (e.g. expanded-key parsing that later fails
// validation) must not leave `s_hat` in freed memory. Best-effort only;
// copies made by `Clone`/moves are separate allocations.
#[cfg(feature = "zeroize")]
impl<P> Drop for DecryptionKey<P>
where
    P: PkeParams,
{
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[cfg(feature = "zeroize")]
impl<P> zeroize::ZeroizeOnDrop for DecryptionKey<P> where P: PkeParams {}

impl<P> DecryptionKey<P>
where
    P: PkeParams,
{
    /// Generate a new random decryption key according to the `K-PKE.KeyGen` procedure.
    // Algorithm 12. K-PKE.KeyGen()
    pub(crate) fn generate(d: &B32) -> (Self, EncryptionKey<P>) {
        // Generate random seeds. `sigma` is secret: it deterministically
        // regenerates `s` and `e`, so wipe it and the sampled vectors once
        // their NTT forms exist (issue #83, finding M5).
        let k = P::K::U8;
        let (rho, mut sigma) = G(&[&d[..], &[k]]);

        // Sample pseudo-random matrix and vectors
        let A_hat: NttMatrix<P::K> = matrix_sample_ntt(&rho, false);
        let mut s: Vector<P::K> = sample_poly_vec_cbd::<P::Eta1, P::K>(&sigma, 0);
        let mut e: Vector<P::K> = sample_poly_vec_cbd::<P::Eta1, P::K>(&sigma, P::K::U8);
        wipe(&mut sigma);

        // NTT the vectors
        let s_hat = s.ntt();
        wipe(&mut s);
        let mut e_hat = e.ntt();
        wipe(&mut e);

        // Compute the public value; the `A_hat * s_hat` product is a secret
        // intermediate even though `t_hat` itself is public.
        let mut a_s_hat = &A_hat * &s_hat;
        let t_hat = &a_s_hat + &e_hat;
        wipe(&mut a_s_hat);
        wipe(&mut e_hat);

        // Assemble the keys
        let dk = DecryptionKey { s_hat };
        let ek = EncryptionKey { t_hat, rho };
        (dk, ek)
    }

    /// Decrypt ciphertext to obtain the encrypted value, according to the K-PKE.Decrypt procedure.
    // Algorithm 14. kK-PKE.Decrypt(dk_PKE, c)
    pub(crate) fn decrypt(&self, ciphertext: &Ciphertext<P>) -> B32 {
        let (c1, c2) = P::split_ct(ciphertext);

        let mut u: Vector<P::K> = Encode::<P::Du>::decode(c1);
        u.decompress::<P::Du>();

        let mut v: Polynomial = Encode::<P::Dv>::decode(c2);
        v.decompress::<P::Dv>();

        let u_hat = u.ntt();
        // `sTu` and `w` are secret intermediates: `w` encodes the decrypted
        // message. Wipe both once the message bytes exist (#83, M5).
        let mut sTu = (&self.s_hat * &u_hat).ntt_inverse();
        let mut w = &v - &sTu;
        wipe(&mut sTu);
        let message = Encode::<U1>::encode(w.compress::<U1>());
        wipe(&mut w);
        message
    }

    /// Represent this decryption key as a byte array `(s_hat)`
    pub(crate) fn to_bytes(&self) -> EncodedDecryptionKey<P> {
        P::encode_u12(&self.s_hat)
    }

    /// Parse an decryption key from a byte array `(s_hat)`
    pub(crate) fn from_bytes(enc: &EncodedDecryptionKey<P>) -> Self {
        let s_hat = P::decode_u12(enc);
        Self { s_hat }
    }
}

/// An `EncryptionKey` provides the ability to encrypt a value so that it can only be
/// decrypted by the holder of the corresponding decapsulation key.
#[derive(Clone, Default, Debug, Eq, PartialEq)]
pub(crate) struct EncryptionKey<P>
where
    P: PkeParams,
{
    t_hat: NttVector<P::K>,
    rho: B32,
}

impl<P> EncryptionKey<P>
where
    P: PkeParams,
{
    /// Encrypt the specified message for the holder of the corresponding decryption key, using the
    /// provided randomness, according the `K-PKE.Encrypt` procedure.
    pub(crate) fn encrypt(&self, message: &B32, randomness: &B32) -> Ciphertext<P> {
        // `r`, `e1`, `e2`, `mu` and every product derived from `r` are
        // secret intermediates (knowledge of `r` or the uncompressed `v`
        // recovers the message); wipe each once consumed (#83, M5).
        // `randomness` itself is borrowed and remains the caller's to wipe.
        let mut r = sample_poly_vec_cbd::<P::Eta1, P::K>(randomness, 0);
        let mut e1 = sample_poly_vec_cbd::<P::Eta2, P::K>(randomness, P::K::U8);

        let mut prf_output = PRF::<P::Eta2>(randomness, 2 * P::K::U8);
        let mut e2: Polynomial = sample_poly_cbd::<P::Eta2>(&prf_output);
        wipe(&mut prf_output);

        let A_hat_t: NttMatrix<P::K> = matrix_sample_ntt(&self.rho, true);
        let mut r_hat: NttVector<P::K> = r.ntt();
        wipe(&mut r);
        let mut ATr: Vector<P::K> = (&A_hat_t * &r_hat).ntt_inverse();
        let mut u = &ATr + &e1;
        wipe(&mut ATr);
        wipe(&mut e1);

        let mut mu: Polynomial = Encode::<U1>::decode(message);
        mu.decompress::<U1>();

        let mut tTr: Polynomial = (&self.t_hat * &r_hat).ntt_inverse();
        wipe(&mut r_hat);
        let mut tTr_e2 = &tTr + &e2;
        let mut v = &tTr_e2 + &mu;
        wipe(&mut tTr);
        wipe(&mut e2);
        wipe(&mut tTr_e2);
        wipe(&mut mu);

        let c1 = Encode::<P::Du>::encode(u.compress::<P::Du>());
        let c2 = Encode::<P::Dv>::encode(v.compress::<P::Dv>());
        wipe(&mut u);
        wipe(&mut v);
        P::concat_ct(c1, c2)
    }

    /// Represent this encryption key as a byte array `(t_hat || rho)`
    pub(crate) fn to_bytes(&self) -> EncodedEncryptionKey<P> {
        let t_hat = P::encode_u12(&self.t_hat);
        P::concat_ek(t_hat, self.rho.clone())
    }

    /// Decode an encapsulation key produced by a trusted ML-KEM key-generation backend.
    ///
    /// Unlike `from_bytes`, this skips the FIPS 203 modulus check. Callers must only use
    /// bytes returned by a successful, trusted key-generation operation; never use this
    /// method for externally supplied public keys.
    #[doc(hidden)]
    pub(crate) fn from_generated_bytes(enc: &EncodedEncryptionKey<P>) -> Self {
        let (t_hat, rho) = P::split_ek(enc);
        Self {
            t_hat: P::decode_u12(t_hat),
            rho: rho.clone(),
        }
    }

    /// Parse an encryption key from a byte array `(t_hat || rho)`.
    ///
    /// # Errors
    /// Returns [`InvalidKey`] in the event that the key fails the encapsulation key checks
    /// specified in FIPS 203 §7.2.
    pub(crate) fn from_bytes(enc: &EncodedEncryptionKey<P>) -> Result<Self, InvalidKey> {
        let (t_hat, rho) = P::split_ek(enc);
        let t_hat = P::decode_u12(t_hat);
        let ret = Self {
            t_hat,
            rho: rho.clone(),
        };

        // Check the candidate encapsulation key is valid using the method specified in FIPS 203
        // §7.2 ML-KEM Encapsulation:
        //
        // > Encapsulation key check. To check a candidate encapsulation key `ek`, perform the
        // > following:
        // >
        // > 1. (Type check) If `ek` is not an array of bytes of length 384𝑘+32 for the value of 𝑘
        // >    specified by the relevant parameter set, then input checking failed.
        // > 2. (Modulus check) Perform the computation:
        // >
        // >    test ← ByteEncode₁₂(ByteDecode₁₂(ek[0:384𝑘]))
        // >
        // >    (see Section 4.2.1). If `test ≠ ek[0∶384𝑘]`, then input checking failed. This
        // >    check ensures that the integers encoded in the public key are in the valid range
        // >    `[0,q-1]`.
        // >
        // > If both checks pass, then `ML-KEM.Encaps` can be run with input `ek`. It is important
        // > to note that this checking process does not guarantee that ek is a properly produced
        // > output of `ML-KEM.KeyGen`.
        // >
        // > `ML-KEM.Encaps` shall not be run with an encapsulation key that has not been checked as
        // > above.
        //
        // #1 is performed by the `EncodedEncryptionKey` type, and the following check vicariously
        // performs #2 by encoding the integer-mod-q array using our implementation of ByteEncode₁₂
        // and comparing the resulting serialization to see if it round-trips.
        if &ret.to_bytes() == enc {
            Ok(ret)
        } else {
            Err(InvalidKey)
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::{MlKem512, MlKem768, MlKem1024};
    use ::kem::Generate;
    use getrandom::{SysRng, rand_core::UnwrapErr};

    fn round_trip_test<P>()
    where
        P: PkeParams,
    {
        let mut rng = UnwrapErr(SysRng);
        let d = B32::generate_from_rng(&mut rng);
        let original = B32::default();
        let randomness = B32::default();

        let (dk, ek) = DecryptionKey::<P>::generate(&d);
        let encrypted = ek.encrypt(&original, &randomness);
        let decrypted = dk.decrypt(&encrypted);
        assert_eq!(original, decrypted);
    }

    #[test]
    fn round_trip() {
        round_trip_test::<MlKem512>();
        round_trip_test::<MlKem768>();
        round_trip_test::<MlKem1024>();
    }

    fn codec_test<P>()
    where
        P: PkeParams,
    {
        let mut rng = UnwrapErr(SysRng);
        let d = B32::generate_from_rng(&mut rng);
        let (dk_original, ek_original) = DecryptionKey::<P>::generate(&d);

        let dk_encoded = dk_original.to_bytes();
        let dk_decoded = DecryptionKey::from_bytes(&dk_encoded);
        assert_eq!(dk_original, dk_decoded);

        let ek_encoded = ek_original.to_bytes();
        let ek_decoded = EncryptionKey::from_bytes(&ek_encoded).unwrap();
        assert_eq!(ek_original, ek_decoded);
    }

    #[test]
    fn codec() {
        codec_test::<MlKem512>();
        codec_test::<MlKem768>();
        codec_test::<MlKem1024>();
    }

    #[test]
    fn reject_invalid_encryption_keys() {
        // Create an invalid key: all bytes set to 0xFF
        // When decoded as 12-bit coefficients, this produces values of 0xFFF = 4095 > 3329
        let invalid_key = [0xFF; 1184];
        assert!(EncryptionKey::<MlKem768>::from_bytes(&invalid_key.into()).is_err());
    }

    fn key_inequality_test<P>()
    where
        P: PkeParams,
    {
        let mut rng = UnwrapErr(SysRng);
        let d1 = B32::generate_from_rng(&mut rng);
        let d2 = B32::generate_from_rng(&mut rng);

        let (dk1, _) = DecryptionKey::<P>::generate(&d1);
        let (dk2, _) = DecryptionKey::<P>::generate(&d2);

        // Verify inequality (catches PartialEq mutation that returns true unconditionally)
        assert_ne!(dk1, dk2);
    }

    #[test]
    fn key_inequality() {
        key_inequality_test::<MlKem512>();
        key_inequality_test::<MlKem768>();
        key_inequality_test::<MlKem1024>();
    }

    // Canary (#83, M5): explicit zeroization observably wipes the secret
    // vector, and `DecryptionKey` is `ZeroizeOnDrop` so partial-construction
    // discards wipe too. Drop itself cannot be observed without reading
    // freed memory, so the trait bound is asserted at compile time.
    #[cfg(feature = "zeroize")]
    #[test]
    fn decryption_key_zeroize_wipes_secret_vector() {
        use zeroize::{Zeroize, ZeroizeOnDrop};

        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<DecryptionKey<MlKem512>>();
        assert_zeroize_on_drop::<DecryptionKey<MlKem768>>();
        assert_zeroize_on_drop::<DecryptionKey<MlKem1024>>();

        let d: B32 = [0xA5; 32].into();
        let (mut dk, _) = DecryptionKey::<MlKem768>::generate(&d);
        assert!(dk.to_bytes().iter().any(|byte| *byte != 0));
        dk.zeroize();
        assert!(dk.to_bytes().iter().all(|byte| *byte == 0));
    }

    #[test]
    fn decryption_key_debug_output_is_redacted() {
        extern crate alloc;
        use alloc::format;

        // Canary: known `d` seed; derived `Debug` would print every `s_hat`
        // coefficient. Exact-output equality fails if that ever returns.
        let d: B32 = [0xA5; 32].into();
        let (dk512, _) = DecryptionKey::<MlKem512>::generate(&d);
        let (dk768, _) = DecryptionKey::<MlKem768>::generate(&d);
        let (dk1024, _) = DecryptionKey::<MlKem1024>::generate(&d);
        assert_eq!(format!("{dk512:?}"), "DecryptionKey { .. }");
        assert_eq!(format!("{dk768:#?}"), "DecryptionKey { .. }");
        assert_eq!(format!("{dk1024:?}"), "DecryptionKey { .. }");
        assert!(!format!("{dk768:?}").contains("s_hat"));
    }
}
