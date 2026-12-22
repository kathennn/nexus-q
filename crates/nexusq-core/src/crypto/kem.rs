//! Key encapsulation mechanisms.
//!
//! Two constructions are exposed:
//!
//! - [`ml_kem_512`] — plain ML-KEM-512 (FIPS 203), RustCrypto even under
//!   the experimental native backend (which only integrates 768/1024).
//! - [`ml_kem_768`] — plain ML-KEM-768 (FIPS 203).
//! - [`hybrid`] — ML-KEM-768 combined with X25519 using the X-Wing construction. This is the
//!   default for NEXUS-Q, per `docs/CRYPTOGRAPHY.md` §4.5 and §5.3.
//!
//! The hybrid mode protects against both directions of failure: if ML-KEM
//! is broken, X25519 still holds; if X25519 is broken by a quantum
//! adversary, ML-KEM still holds.

use ml_kem::FromSeed as _;
#[cfg(not(feature = "native-backend"))]
use ml_kem::kem::Kem;
use ml_kem::kem::{Decapsulate as _, Encapsulate as _};
use ml_kem::{DecapsulationKey768, EncapsulationKey768, KeyExport, MlKem768};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Digest, Sha3_256, Shake256};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};
use zeroize::{Zeroize as _, Zeroizing};

/// Length in bytes of a shared secret produced by either KEM.
pub const SHARED_SECRET_LEN: usize = 32;

/// Wrap a plain trait-returned shared key in `Zeroizing` and wipe the
/// original array (issue #83, finding M4): `SharedKey` is a bare
/// `Array` fixed by the RustCrypto KEM traits, so copying it into
/// `Zeroizing` alone would leave the source bytes unwiped.
pub(super) fn zeroizing_shared_key(
    mut shared_key: ml_kem::SharedKey,
) -> Zeroizing<[u8; SHARED_SECRET_LEN]> {
    let wrapped = Zeroizing::new(
        <[u8; SHARED_SECRET_LEN]>::try_from(shared_key.as_slice()).expect("shared key is 32 bytes"),
    );
    shared_key.zeroize();
    wrapped
}

/// X-Wing domain-separation label used by the SHA3-256 combiner.
const XWING_LABEL: &[u8; 6] = &[0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

/// Errors returned by the KEM module.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KemError {
    /// Encapsulation failed.
    #[error("encapsulation failed")]
    Encapsulate,

    /// Decapsulation failed.
    #[error("decapsulation failed")]
    Decapsulate,

    /// The ciphertext length was wrong for the selected algorithm.
    #[error("invalid ciphertext length")]
    InvalidCiphertext,

    /// The public key length was wrong for the selected algorithm.
    #[error("invalid public key length")]
    InvalidPublicKey,

    /// The secret key length was wrong.
    #[error("invalid secret key length")]
    InvalidSecretKey,

    /// Hybrid shared-secret combination failed.
    #[error("hybrid key combination failed")]
    HybridCombine,

    /// The operating system CSPRNG could not provide required randomness.
    #[error("operating system RNG failed")]
    Randomness,

    /// Key generation failed in the selected cryptographic backend.
    #[error("KEM key generation failed")]
    KeyGenerationFailed,
}

/// Plain ML-KEM-512 (FIPS 203). This is **not** hybrid and has no X25519
/// component; prefer [`hybrid`] where hybrid protection is required.
pub mod ml_kem_512 {
    use super::*;

    /// Length in bytes of an ML-KEM-512 encapsulation key (public).
    pub const PUBLIC_KEY_LEN: usize = 800;
    /// Length in bytes of the canonical 64-byte decapsulation seed.
    pub const SECRET_KEY_LEN: usize = 64;
    /// Length in bytes of an ML-KEM-512 ciphertext.
    pub const CIPHERTEXT_LEN: usize = 768;

    /// Generates a fresh plain ML-KEM-512 key pair as
    /// `(secret seed, public key)`.
    pub fn try_generate() -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), KemError> {
        let mut seed = Zeroizing::new([0u8; SECRET_KEY_LEN]);
        getrandom::fill(seed.as_mut()).map_err(|_| KemError::Randomness)?;
        let public = public_key_from_secret_seed(seed.as_slice())?;
        Ok((Zeroizing::new(seed.to_vec()), public))
    }

    /// Reconstructs the public key from the canonical secret seed.
    pub fn public_key_from_secret_seed(seed: &[u8]) -> Result<Vec<u8>, KemError> {
        // Owned seed copy in `Zeroizing`, not a plain array (#83, M5).
        let seed = Zeroizing::new(
            <[u8; SECRET_KEY_LEN]>::try_from(seed).map_err(|_| KemError::InvalidSecretKey)?,
        );
        let secret =
            ml_kem::ml_kem_512::DecapsulationKey::from_seed(ml_kem::Seed::from_bytes(*seed));
        Ok(secret.encapsulation_key().to_bytes().to_vec())
    }

    /// Encapsulates a shared secret to a serialized public key.
    pub fn encapsulate(
        public_key: &[u8],
    ) -> Result<(Vec<u8>, Zeroizing<[u8; SHARED_SECRET_LEN]>), KemError> {
        let arr: [u8; PUBLIC_KEY_LEN] = public_key
            .try_into()
            .map_err(|_| KemError::InvalidPublicKey)?;
        let key_arr: ml_kem::Key<ml_kem::ml_kem_512::EncapsulationKey> = arr.into();
        let public = ml_kem::ml_kem_512::EncapsulationKey::new(&key_arr)
            .map_err(|_| KemError::InvalidPublicKey)?;
        let (ct, ss) = public.encapsulate();
        Ok((ct.as_slice().to_vec(), zeroizing_shared_key(ss)))
    }

    /// Decapsulates with the canonical secret seed.
    pub fn decapsulate(
        seed: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<[u8; SHARED_SECRET_LEN]>, KemError> {
        let seed = Zeroizing::new(
            <[u8; SECRET_KEY_LEN]>::try_from(seed).map_err(|_| KemError::InvalidSecretKey)?,
        );
        let arr: [u8; CIPHERTEXT_LEN] = ciphertext
            .try_into()
            .map_err(|_| KemError::InvalidCiphertext)?;
        let secret =
            ml_kem::ml_kem_512::DecapsulationKey::from_seed(ml_kem::Seed::from_bytes(*seed));
        let ct: ml_kem::ml_kem_512::Ciphertext = arr.into();
        Ok(zeroizing_shared_key(secret.decapsulate(&ct)))
    }
}

// =============================================================================
// Plain ML-KEM-768
// =============================================================================

/// Plain ML-KEM-768. Prefer [`hybrid`] for real use.
pub mod ml_kem_768 {
    use super::*;

    /// Length in bytes of an ML-KEM-768 encapsulation key (public).
    pub const PUBLIC_KEY_LEN: usize = 1184;

    /// Length in bytes of an ML-KEM-768 ciphertext.
    pub const CIPHERTEXT_LEN: usize = 1088;

    /// Generates a fresh ML-KEM-768 key pair.
    ///
    /// # Panics
    ///
    /// Panics if the OS RNG fails. Under the `native-backend` feature the FIPS
    /// native key generation may also fail (OS RNG failure); the infallible
    /// tuple API cannot propagate that error, so callers that must not panic
    /// should use [`try_generate`], which returns the native key-generation
    /// failure as a [`KemError::KeyGenerationFailed`] error.
    #[must_use]
    pub fn generate() -> (DecapsulationKey768, EncapsulationKey768) {
        try_generate().expect("ML-KEM-768 key generation failed; use try_generate to handle errors")
    }

    /// Generates a fresh ML-KEM-768 key pair, returning entropy/backend failures
    /// to the caller.
    ///
    /// # Errors
    ///
    /// Returns [`KemError::KeyGenerationFailed`] when the native backend key
    /// generation fails (OS RNG failure). The default branch keeps the
    /// existing `MlKem768::generate_keypair` behavior and returns `Ok`.
    pub fn try_generate() -> Result<(DecapsulationKey768, EncapsulationKey768), KemError> {
        #[cfg(feature = "native-backend")]
        {
            // Keep the public API's RustCrypto key types, but generate the FIPS
            // key material through the native backend. The expanded secret-key
            // encoding is the compatibility bridge between the two APIs.
            //
            // The expanded-key conversion is infallible in practice: the native
            // backend emits the exact FIPS expanded-key length for ML-KEM-768.
            let (native_secret, _native_public) = nexusq_native_backend::mlkem768::generate()
                .map_err(|_| KemError::KeyGenerationFailed)?;
            // The expanded encoding is full secret-key material: keep the
            // bridge copy in `Zeroizing` so it is wiped on drop instead of
            // being freed as a plain 2400-byte array (#83, A3).
            let expanded: Zeroizing<ml_kem::ExpandedDecapsulationKey<MlKem768>> = Zeroizing::new(
                native_secret
                    .as_bytes()
                    .as_slice()
                    .try_into()
                    .expect("native ML-KEM-768 expanded key has the specified length"),
            );
            // These bytes are generated by our trusted backend in this call, so avoid
            // repeating the external-input modulus/hash validation on generated material.
            let (secret, public) =
                DecapsulationKey768::from_generated_expanded_bytes_with_public(&expanded);
            Ok((secret, public))
        }
        #[cfg(not(feature = "native-backend"))]
        {
            Ok(MlKem768::generate_keypair())
        }
    }

    /// Serializes a public key to bytes.
    #[must_use]
    pub fn public_key_bytes(public: &EncapsulationKey768) -> Vec<u8> {
        public.to_bytes().to_vec()
    }

    /// Parses a public key from bytes.
    ///
    /// # Errors
    ///
    /// Returns [`KemError::InvalidPublicKey`] if the length is wrong or
    /// the key fails validation.
    pub fn public_key_from_bytes(bytes: &[u8]) -> Result<EncapsulationKey768, KemError> {
        if bytes.len() != PUBLIC_KEY_LEN {
            return Err(KemError::InvalidPublicKey);
        }
        let arr: [u8; PUBLIC_KEY_LEN] = bytes.try_into().map_err(|_| KemError::InvalidPublicKey)?;
        let key_arr: ml_kem::Key<EncapsulationKey768> = arr.into();
        EncapsulationKey768::new(&key_arr).map_err(|_| KemError::InvalidPublicKey)
    }

    /// Encapsulates a shared secret to `public`.
    ///
    /// Returns the ciphertext and the shared secret.
    pub fn encapsulate(
        public: &EncapsulationKey768,
    ) -> (Vec<u8>, Zeroizing<[u8; SHARED_SECRET_LEN]>) {
        #[cfg(feature = "native-backend")]
        {
            // Both expects are infallible in practice and the public tuple API
            // cannot return an error: `public` is a RustCrypto-validated
            // ML-KEM-768 key, so its 1184-byte encoding is always accepted by
            // the native backend, and native encapsulation fails only on RNG
            // failure (the same failure mode the RustCrypto default has).
            let encoded = public.to_bytes();
            let native_public = nexusq_native_backend::mlkem768::EncapsulationKey::from_bytes(
                encoded.as_slice(),
            )
            .expect("RustCrypto-produced ML-KEM-768 public key must be valid for native backend");
            let (ct, ss) = native_public
                .encapsulate()
                .expect("native ML-KEM-768 encapsulation failed");
            (ct.0.to_vec(), Zeroizing::new(*ss.as_bytes()))
        }
        #[cfg(not(feature = "native-backend"))]
        {
            let (ct, ss) = public.encapsulate();
            (ct.as_slice().to_vec(), zeroizing_shared_key(ss))
        }
    }

    /// Derandomized ML-KEM-768 encapsulation (FIPS 203 `ML-KEM.Encaps_internal`)
    /// with the 32-byte message `m` supplied by the caller.
    ///
    /// Internal building block for the X-Wing hybrid, which takes `m` from its
    /// encapsulation seed.
    ///
    /// # Security
    ///
    /// `m` MUST be secret, uniformly random and used for exactly one
    /// encapsulation. Anyone who learns `m` can recompute the shared secret
    /// from the public key, and reusing `m` with the same key repeats both the
    /// ciphertext and the shared secret.
    ///
    /// # Errors
    ///
    /// Returns [`KemError::Encapsulate`] if the native backend rejects the
    /// key or fails.
    pub(super) fn encapsulate_derand(
        public: &EncapsulationKey768,
        m: &[u8; 32],
    ) -> Result<(Vec<u8>, Zeroizing<[u8; SHARED_SECRET_LEN]>), KemError> {
        #[cfg(feature = "native-backend")]
        {
            let encoded = public.to_bytes();
            let native_public =
                nexusq_native_backend::mlkem768::EncapsulationKey::from_bytes(encoded.as_slice())
                    .map_err(|_| KemError::Encapsulate)?;
            let (ct, ss) = native_public
                .encapsulate_derand(m)
                .map_err(|_| KemError::Encapsulate)?;
            Ok((ct.0.to_vec(), Zeroizing::new(*ss.as_bytes())))
        }
        #[cfg(not(feature = "native-backend"))]
        {
            let (ct, ss) = public.encapsulate_deterministic(&(*m).into());
            Ok((ct.as_slice().to_vec(), zeroizing_shared_key(ss)))
        }
    }

    /// Decapsulates `ciphertext` with `secret`.
    ///
    /// # Errors
    ///
    /// Returns [`KemError::InvalidCiphertext`] if the length is wrong.
    pub fn decapsulate(
        secret: &DecapsulationKey768,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<[u8; SHARED_SECRET_LEN]>, KemError> {
        if ciphertext.len() != CIPHERTEXT_LEN {
            return Err(KemError::InvalidCiphertext);
        }
        let arr: [u8; CIPHERTEXT_LEN] = ciphertext
            .try_into()
            .map_err(|_| KemError::InvalidCiphertext)?;
        #[cfg(feature = "native-backend")]
        {
            // Use the already-expanded FIPS key material rather than re-running
            // KeyGen_internal on every decapsulation. The RustCrypto key owns a
            // valid expanded representation derived from the same seed.
            // Wrap the expanded encoding directly: previously the plain
            // 2400-byte array was copied into a second `Zeroizing` buffer
            // and the plain original was freed unwiped on every native
            // decapsulation (#83, A3).
            let encoded_secret = Zeroizing::new(secret.to_expanded_bytes_for_trusted_backend());
            let native_secret = nexusq_native_backend::mlkem768::DecapsulationKey::from_bytes(
                encoded_secret.as_slice(),
            )
            .map_err(|_| KemError::Decapsulate)?;
            let native_ct = nexusq_native_backend::mlkem768::Ciphertext(arr);
            let ss = native_secret
                .decapsulate(&native_ct)
                .map_err(|_| KemError::Decapsulate)?;
            Ok(Zeroizing::new(*ss.as_bytes()))
        }
        #[cfg(not(feature = "native-backend"))]
        {
            let ct: ml_kem::ml_kem_768::Ciphertext = arr.into();
            let ss = secret.decapsulate(&ct);
            Ok(zeroizing_shared_key(ss))
        }
    }
}

// =============================================================================
// Hybrid ML-KEM-768 + X25519
// =============================================================================

/// Hybrid ML-KEM-768 + X25519. Default construction for NEXUS-Q.
pub mod hybrid {
    use super::*;

    /// Length in bytes of the combined public key.
    pub const PUBLIC_KEY_LEN: usize = ml_kem_768::PUBLIC_KEY_LEN + 32;

    /// Length in bytes of the combined ciphertext.
    pub const CIPHERTEXT_LEN: usize = ml_kem_768::CIPHERTEXT_LEN + 32;

    /// Length in bytes of the serialized X-Wing decapsulation key.
    pub const SECRET_KEY_LEN: usize = 32;

    /// A hybrid key pair.
    pub struct KeyPair {
        pub ml_kem_public: EncapsulationKey768,
        pub ml_kem_secret: DecapsulationKey768,
        pub x25519_secret: StaticSecret,
        seed: Zeroizing<[u8; SECRET_KEY_LEN]>,
    }

    impl KeyPair {
        #[must_use]
        pub fn secret_key_bytes(&self) -> Zeroizing<Vec<u8>> {
            Zeroizing::new(self.seed.to_vec())
        }

        #[must_use]
        pub fn public_key_bytes(&self) -> Vec<u8> {
            let x_pub = X25519Public::from(&self.x25519_secret);
            let mut out = Vec::with_capacity(PUBLIC_KEY_LEN);
            out.extend_from_slice(&ml_kem_768::public_key_bytes(&self.ml_kem_public));
            out.extend_from_slice(x_pub.as_bytes());
            out
        }
    }

    fn expand_seed(seed: &[u8; SECRET_KEY_LEN]) -> KeyPair {
        let mut expanded = Zeroizing::new([0u8; 96]);
        let mut reader = Shake256::default().chain(seed).finalize_xof();
        reader.read(expanded.as_mut());

        let ml_seed: Zeroizing<[u8; 64]> =
            Zeroizing::new(expanded[..64].try_into().expect("64-byte slice"));
        let x_seed: Zeroizing<[u8; 32]> =
            Zeroizing::new(expanded[64..].try_into().expect("32-byte slice"));
        // Bind the plain trait seed array in `Zeroizing` instead of
        // passing a plain temporary that would be freed unwiped
        // (#83, M4/M5). `FromSeed` is the RustCrypto trait path and
        // takes the bare array; the inherent `Seed` newtype path is
        // used where a keypair is not needed.
        let ml_seed = Zeroizing::new(ml_kem::array::Array::from(*ml_seed));
        let (ml_kem_secret, ml_kem_public) = MlKem768::from_seed(&ml_seed);
        let x25519_secret = StaticSecret::from(*x_seed);

        KeyPair {
            ml_kem_public,
            ml_kem_secret,
            x25519_secret,
            seed: Zeroizing::new(*seed),
        }
    }

    pub fn from_secret_key_bytes(bytes: &[u8]) -> Result<KeyPair, KemError> {
        if bytes.len() != SECRET_KEY_LEN {
            return Err(KemError::InvalidSecretKey);
        }
        let seed = Zeroizing::new(
            <[u8; SECRET_KEY_LEN]>::try_from(bytes).map_err(|_| KemError::InvalidSecretKey)?,
        );
        Ok(expand_seed(&seed))
    }

    /// Generates a hybrid key pair using the operating system CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`KemError::Randomness`] if the operating system cannot provide
    /// the required random seed. Callers handling untrusted or production
    /// operations should prefer this fallible API over [`generate`].
    pub fn try_generate() -> Result<KeyPair, KemError> {
        try_generate_with_rng(|seed| getrandom::fill(seed).map_err(|_| KemError::Randomness))
    }

    /// Generates a hybrid key pair using the operating system CSPRNG.
    ///
    /// This compatibility wrapper panics if the OS RNG fails. New code should
    /// use [`try_generate`] and handle [`KemError::Randomness`] explicitly.
    ///
    /// # Panics
    ///
    /// Panics if the operating system cannot provide the required random seed.
    #[must_use]
    pub fn generate() -> KeyPair {
        try_generate().expect("X-Wing key generation failed; use try_generate to handle errors")
    }

    pub(super) fn try_generate_with_rng(
        fill: impl FnOnce(&mut [u8]) -> Result<(), KemError>,
    ) -> Result<KeyPair, KemError> {
        let mut seed = Zeroizing::new([0u8; SECRET_KEY_LEN]);
        fill(seed.as_mut())?;
        Ok(expand_seed(&seed))
    }

    /// Encapsulates a shared secret to a serialized hybrid public key.
    ///
    /// # Errors
    ///
    /// Returns [`KemError::InvalidPublicKey`] if the length is wrong, and
    /// [`KemError::Randomness`] if the operating system cannot provide the
    /// encapsulation seed.
    pub fn encapsulate(
        public_key: &[u8],
    ) -> Result<(Vec<u8>, Zeroizing<[u8; SHARED_SECRET_LEN]>), KemError> {
        encapsulate_with_rng(public_key, |eseed| {
            getrandom::fill(eseed).map_err(|_| KemError::Randomness)
        })
    }

    /// Length in bytes of the X-Wing encapsulation seed (`eseed`).
    const ENCAPSULATION_SEED_LEN: usize = 64;

    /// X-Wing `EncapsulateDerand` (draft-connolly-cfrg-xwing-kem-11, section 5.4)
    /// with the 64-byte encapsulation seed written by `fill`.
    ///
    /// `eseed[0..32]` is the ML-KEM-768 encapsulation randomness and
    /// `eseed[32..64]` is the X25519 ephemeral secret. Production code reaches
    /// this only through [`encapsulate`], which fills the seed from the OS
    /// CSPRNG; tests inject the official test-vector seeds.
    ///
    /// # Security
    ///
    /// `fill` MUST write fresh, uniformly random bytes and a seed MUST never
    /// be reused. A known `eseed` lets anyone recompute the shared secret, and
    /// a repeated one repeats the ciphertext and the shared secret. Fixed seeds
    /// are only acceptable in tests.
    pub(super) fn encapsulate_with_rng(
        public_key: &[u8],
        fill: impl FnOnce(&mut [u8]) -> Result<(), KemError>,
    ) -> Result<(Vec<u8>, Zeroizing<[u8; SHARED_SECRET_LEN]>), KemError> {
        if public_key.len() != PUBLIC_KEY_LEN {
            return Err(KemError::InvalidPublicKey);
        }
        let (ml_pk_bytes, x_pk_bytes) = public_key.split_at(ml_kem_768::PUBLIC_KEY_LEN);

        let ml_pk = ml_kem_768::public_key_from_bytes(ml_pk_bytes)?;

        let x_pk_arr: [u8; 32] = x_pk_bytes
            .try_into()
            .map_err(|_| KemError::InvalidPublicKey)?;
        let x_pk = X25519Public::from(x_pk_arr);

        let mut eseed = Zeroizing::new([0u8; ENCAPSULATION_SEED_LEN]);
        fill(eseed.as_mut())?;
        let ml_m: &[u8; 32] = eseed[..32].try_into().expect("32-byte slice");
        let x_ek: &[u8; 32] = eseed[32..].try_into().expect("32-byte slice");

        let (ml_ct, ml_ss) = ml_kem_768::encapsulate_derand(&ml_pk, ml_m)?;

        let eph = StaticSecret::from(*x_ek);
        let eph_pub = X25519Public::from(&eph);
        let x_ss = eph.diffie_hellman(&x_pk);

        let combined = combine_secrets(
            ml_ss.as_ref(),
            x_ss.as_bytes(),
            eph_pub.as_bytes(),
            x_pk_bytes,
        )?;

        let mut ct = Vec::with_capacity(CIPHERTEXT_LEN);
        ct.extend_from_slice(&ml_ct);
        ct.extend_from_slice(eph_pub.as_bytes());

        Ok((ct, combined))
    }

    /// Decapsulates a hybrid ciphertext with a hybrid key pair.
    ///
    /// # Errors
    ///
    /// Returns [`KemError::InvalidCiphertext`] if the length is wrong.
    pub fn decapsulate(
        pair: &KeyPair,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<[u8; SHARED_SECRET_LEN]>, KemError> {
        if ciphertext.len() != CIPHERTEXT_LEN {
            return Err(KemError::InvalidCiphertext);
        }
        let (ml_ct, x_pk_bytes) = ciphertext.split_at(ml_kem_768::CIPHERTEXT_LEN);

        let ml_ss = ml_kem_768::decapsulate(&pair.ml_kem_secret, ml_ct)?;

        let x_pk_arr: [u8; 32] = x_pk_bytes
            .try_into()
            .map_err(|_| KemError::InvalidCiphertext)?;
        let x_pk = X25519Public::from(x_pk_arr);
        let x_ss = pair.x25519_secret.diffie_hellman(&x_pk);

        combine_secrets(
            ml_ss.as_ref(),
            x_ss.as_bytes(),
            x_pk_bytes,
            &pair.public_key_bytes()[ml_kem_768::PUBLIC_KEY_LEN..],
        )
    }

    fn combine_secrets(
        ml_ss: &[u8],
        x_ss: &[u8],
        ct_x: &[u8],
        pk_x: &[u8],
    ) -> Result<Zeroizing<[u8; SHARED_SECRET_LEN]>, KemError> {
        let mut input = Zeroizing::new(Vec::with_capacity(
            ml_ss.len() + x_ss.len() + ct_x.len() + pk_x.len() + XWING_LABEL.len(),
        ));
        input.extend_from_slice(ml_ss);
        input.extend_from_slice(x_ss);
        input.extend_from_slice(ct_x);
        input.extend_from_slice(pk_x);
        input.extend_from_slice(XWING_LABEL);

        // The combiner digest is the shared secret itself; do not leave a
        // plain copy behind (#83, M5).
        let digest = Zeroizing::new(Sha3_256::digest(&input));
        let mut out = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
        out.copy_from_slice(&digest);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Official X-Wing test vectors: draft-connolly-cfrg-xwing-kem-11,
    /// Appendix C. Byte-for-byte copy of `spec/test-vectors.json` from the
    /// specification repository at commit 984c2f7; see
    /// `testdata/xwing/README.md` for provenance and the SHA-256.
    const XWING_DRAFT_11_VECTORS: &str =
        include_str!("../../testdata/xwing/draft-connolly-cfrg-xwing-kem-11.json");

    #[derive(serde::Deserialize)]
    struct XWingVectorHex {
        seed: String,
        sk: String,
        pk: String,
        eseed: String,
        ct: String,
        ss: String,
    }

    struct XWingVector {
        seed: Vec<u8>,
        sk: Vec<u8>,
        pk: Vec<u8>,
        eseed: Vec<u8>,
        ct: Vec<u8>,
        ss: Vec<u8>,
    }

    fn xwing_vectors() -> Vec<XWingVector> {
        let raw: Vec<XWingVectorHex> =
            serde_json::from_str(XWING_DRAFT_11_VECTORS).expect("valid X-Wing vector JSON");
        raw.into_iter()
            .map(|v| XWingVector {
                seed: hex::decode(v.seed).expect("hex seed"),
                sk: hex::decode(v.sk).expect("hex sk"),
                pk: hex::decode(v.pk).expect("hex pk"),
                eseed: hex::decode(v.eseed).expect("hex eseed"),
                ct: hex::decode(v.ct).expect("hex ct"),
                ss: hex::decode(v.ss).expect("hex ss"),
            })
            .collect()
    }

    #[test]
    fn xwing_official_vectors_are_present() {
        let vectors = xwing_vectors();
        assert_eq!(vectors.len(), 3, "draft-11 ships three vectors");
        for v in &vectors {
            assert_eq!(v.seed.len(), hybrid::SECRET_KEY_LEN);
            assert_eq!(v.sk.len(), hybrid::SECRET_KEY_LEN);
            assert_eq!(v.pk.len(), hybrid::PUBLIC_KEY_LEN);
            assert_eq!(v.eseed.len(), 64);
            assert_eq!(v.ct.len(), hybrid::CIPHERTEXT_LEN);
            assert_eq!(v.ss.len(), SHARED_SECRET_LEN);
        }
    }

    #[test]
    fn xwing_official_vectors_key_generation() {
        for (i, v) in xwing_vectors().iter().enumerate() {
            // GenerateKeyPairDerand(seed) through the production key generation path.
            let pair = hybrid::try_generate_with_rng(|buf| {
                buf.copy_from_slice(&v.seed);
                Ok(())
            })
            .unwrap();
            assert_eq!(*pair.secret_key_bytes(), v.sk, "vector {i}: sk");
            assert_eq!(pair.public_key_bytes(), v.pk, "vector {i}: pk");

            // Loading the serialized decapsulation key gives the same key pair.
            let loaded = hybrid::from_secret_key_bytes(&v.sk).unwrap();
            assert_eq!(loaded.public_key_bytes(), v.pk, "vector {i}: pk from sk");
        }
    }

    #[test]
    fn xwing_official_vectors_encapsulation() {
        for (i, v) in xwing_vectors().iter().enumerate() {
            // EncapsulateDerand(pk, eseed) through the production encapsulation path.
            let (ct, ss) = hybrid::encapsulate_with_rng(&v.pk, |buf| {
                assert_eq!(buf.len(), v.eseed.len());
                buf.copy_from_slice(&v.eseed);
                Ok(())
            })
            .unwrap();
            assert_eq!(ct, v.ct, "vector {i}: ct");
            assert_eq!(ss.as_slice(), v.ss.as_slice(), "vector {i}: ss");
        }
    }

    #[test]
    fn xwing_official_vectors_decapsulation() {
        for (i, v) in xwing_vectors().iter().enumerate() {
            let pair = hybrid::from_secret_key_bytes(&v.sk).unwrap();
            let ss = hybrid::decapsulate(&pair, &v.ct).unwrap();
            assert_eq!(ss.as_slice(), v.ss.as_slice(), "vector {i}: ss");
        }
    }

    #[test]
    fn hybrid_encapsulate_with_rng_propagates_randomness_error() {
        let pair = hybrid::generate();
        let result =
            hybrid::encapsulate_with_rng(&pair.public_key_bytes(), |_| Err(KemError::Randomness));
        assert!(matches!(result, Err(KemError::Randomness)));
    }

    #[test]
    fn ml_kem_768_roundtrip() {
        let (sk, pk) = ml_kem_768::generate();
        let (ct, ss1) = ml_kem_768::encapsulate(&pk);
        assert_eq!(ct.len(), ml_kem_768::CIPHERTEXT_LEN);
        let ss2 = ml_kem_768::decapsulate(&sk, &ct).unwrap();
        assert_eq!(ss1.as_ref(), ss2.as_ref());
    }

    #[cfg(feature = "native-backend")]
    #[test]
    fn native_ml_kem_768_interoperates_with_rustcrypto() {
        use ml_kem::kem::{Decapsulate as _, Encapsulate as _};

        let (secret, public) = ml_kem_768::generate();

        // RustCrypto encapsulates; the feature-enabled public API decapsulates natively.
        let (rust_ct, rust_ss) = public.encapsulate();
        let native_decapsulated = ml_kem_768::decapsulate(&secret, rust_ct.as_slice()).unwrap();
        assert_eq!(rust_ss.as_slice(), native_decapsulated.as_ref());

        // The public API encapsulates natively; RustCrypto decapsulates.
        let (native_ct, native_ss) = ml_kem_768::encapsulate(&public);
        let ct_array: [u8; ml_kem_768::CIPHERTEXT_LEN] = native_ct.as_slice().try_into().unwrap();
        let rust_ct: ml_kem::ml_kem_768::Ciphertext = ct_array.into();
        let rust_decapsulated = secret.decapsulate(&rust_ct);
        assert_eq!(native_ss.as_ref(), rust_decapsulated.as_slice());
    }

    // Canary (#83, A3): the expanded-key bridge storage type wipes
    // observably. The native bridge itself is compile-checked by the
    // native-backend CI jobs; drop-time wiping cannot be observed without
    // reading freed memory.
    #[test]
    fn expanded_bridge_storage_zeroizes() {
        use zeroize::Zeroize as _;

        let mut expanded768 = Zeroizing::new(
            ml_kem::ExpandedDecapsulationKey::<ml_kem::MlKem768>::from([0xA5; 2400]),
        );
        assert!(expanded768.iter().any(|byte| *byte != 0));
        expanded768.zeroize();
        assert!(expanded768.iter().all(|byte| *byte == 0));

        let mut expanded1024 = Zeroizing::new(
            ml_kem::ExpandedDecapsulationKey::<ml_kem::MlKem1024>::from([0x5A; 3168]),
        );
        assert!(expanded1024.iter().any(|byte| *byte != 0));
        expanded1024.zeroize();
        assert!(expanded1024.iter().all(|byte| *byte == 0));
    }

    #[test]
    fn ml_kem_768_rejects_short_ciphertext() {
        let (sk, _pk) = ml_kem_768::generate();
        assert!(matches!(
            ml_kem_768::decapsulate(&sk, &[0u8; 10]),
            Err(KemError::InvalidCiphertext)
        ));
    }

    #[test]
    fn ml_kem_768_public_key_serialization_roundtrip() {
        let (_sk, pk) = ml_kem_768::generate();
        let bytes = ml_kem_768::public_key_bytes(&pk);
        assert_eq!(bytes.len(), ml_kem_768::PUBLIC_KEY_LEN);
        let parsed = ml_kem_768::public_key_from_bytes(&bytes).unwrap();
        assert_eq!(parsed.to_bytes(), pk.to_bytes());
    }

    #[test]
    fn hybrid_try_generate_returns_randomness_error() {
        let result = hybrid::try_generate_with_rng(|_| Err(KemError::Randomness));
        assert!(matches!(result, Err(KemError::Randomness)));
    }

    #[test]
    fn hybrid_try_generate_creates_a_usable_key_pair() {
        let pair = hybrid::try_generate().expect("OS RNG should be available in tests");
        let public_key = pair.public_key_bytes();
        let (ciphertext, encapsulated_secret) = hybrid::encapsulate(&public_key).unwrap();
        let decapsulated_secret = hybrid::decapsulate(&pair, &ciphertext).unwrap();
        assert_eq!(encapsulated_secret.as_ref(), decapsulated_secret.as_ref());
    }

    #[test]
    fn hybrid_roundtrip() {
        let pair = hybrid::generate();
        let pk = pair.public_key_bytes();
        assert_eq!(pk.len(), hybrid::PUBLIC_KEY_LEN);

        let (ct, ss1) = hybrid::encapsulate(&pk).unwrap();
        assert_eq!(ct.len(), hybrid::CIPHERTEXT_LEN);

        let ss2 = hybrid::decapsulate(&pair, &ct).unwrap();
        assert_eq!(ss1.as_ref(), ss2.as_ref());
    }

    #[test]
    fn hybrid_rejects_short_public_key() {
        assert!(matches!(
            hybrid::encapsulate(&[0u8; 100]),
            Err(KemError::InvalidPublicKey)
        ));
    }

    #[test]
    fn hybrid_rejects_short_ciphertext() {
        let pair = hybrid::generate();
        assert!(matches!(
            hybrid::decapsulate(&pair, &[0u8; 100]),
            Err(KemError::InvalidCiphertext)
        ));
    }

    #[test]
    fn hybrid_secret_key_serialization_roundtrip() {
        let pair = hybrid::generate();
        let bytes = pair.secret_key_bytes();
        assert_eq!(bytes.len(), hybrid::SECRET_KEY_LEN);

        let restored = hybrid::from_secret_key_bytes(&bytes).unwrap();

        // Encapsulate to the original public key, decapsulate with the
        // restored secret, compare.
        let pk = pair.public_key_bytes();
        let (ct, ss1) = hybrid::encapsulate(&pk).unwrap();
        let ss2 = hybrid::decapsulate(&restored, &ct).unwrap();
        assert_eq!(ss1.as_ref(), ss2.as_ref());
    }

    #[test]
    fn hybrid_secret_key_rejects_wrong_length() {
        assert!(matches!(
            hybrid::from_secret_key_bytes(&[0u8; 10]),
            Err(KemError::InvalidSecretKey)
        ));
    }

    #[test]
    fn hybrid_binds_x25519_ciphertext_representation() {
        let pair = hybrid::generate();
        let pk = pair.public_key_bytes();
        let (ct, ss1) = hybrid::encapsulate(&pk).unwrap();

        // X25519 ignores the high bit of its u-coordinate. Flipping it would
        // preserve the X25519 shared secret in the old combiner. The transcript
        // binding must still change the final secret.
        let mut tampered = ct.clone();
        let x_offset = hybrid::CIPHERTEXT_LEN - 32;
        tampered[x_offset + 31] ^= 0x80;

        let ss2 = hybrid::decapsulate(&pair, &tampered).unwrap();
        assert_ne!(ss1.as_ref(), ss2.as_ref());
    }

    #[test]
    fn hybrid_binds_x25519_recipient_public_component() {
        let pair = hybrid::generate();
        let mut pk = pair.public_key_bytes();
        let x_offset = hybrid::PUBLIC_KEY_LEN - 32;
        pk[x_offset] ^= 0x01;

        let (ct, ss_tampered) = hybrid::encapsulate(&pk).unwrap();
        let ss_original = hybrid::decapsulate(&pair, &ct).unwrap();

        assert_ne!(ss_tampered.as_ref(), ss_original.as_ref());
    }

    #[test]
    fn hybrid_wrong_key_produces_different_secret() {
        let alice = hybrid::generate();
        let bob = hybrid::generate();
        let pk = alice.public_key_bytes();
        let (ct, ss1) = hybrid::encapsulate(&pk).unwrap();
        let ss2 = hybrid::decapsulate(&bob, &ct).unwrap();
        assert_ne!(ss1.as_ref(), ss2.as_ref());
    }
    #[test]
    fn ml_kem_512_plain_roundtrip_and_lengths() {
        let (secret, public) = ml_kem_512::try_generate().unwrap();
        assert_eq!(secret.len(), ml_kem_512::SECRET_KEY_LEN);
        assert_eq!(public.len(), ml_kem_512::PUBLIC_KEY_LEN);
        assert_eq!(
            ml_kem_512::public_key_from_secret_seed(&secret).unwrap(),
            public
        );
        let (ct, ss1) = ml_kem_512::encapsulate(&public).unwrap();
        assert_eq!(ct.len(), ml_kem_512::CIPHERTEXT_LEN);
        let ss2 = ml_kem_512::decapsulate(&secret, &ct).unwrap();
        assert_eq!(*ss1, *ss2);
    }
}
