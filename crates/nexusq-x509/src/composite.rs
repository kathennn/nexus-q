//! RFC 10073 composite ML-DSA-65 + Ed25519 X.509 support.
//!
//! Implements the `id-MLDSA65-Ed25519-SHA512` profile (OID
//! 1.3.6.1.5.5.7.6.48) of RFC 10073 (Proposed Standard): public key
//! and signature are the raw concatenation ML-DSA-65 || Ed25519 with
//! algorithm parameters absent; both components sign the message
//! representative `Prefix || Label || len(ctx) || ctx || SHA-512(M)`
//! (ML-DSA additionally receives the Label as its FIPS 204 context),
//! and verification succeeds only if *both* components verify.
//! Component keys must be freshly generated for this composite and
//! must not be reused standalone or in another composite (RFC 10073
//! Section 9.3). Only this one RFC 10073 profile is implemented; the
//! RSA/ECDSA/Ed448 combinations are not. Ecosystem support is still
//! narrow (see the crate README), which is why the module stays
//! behind the opt-in `composite` feature.

use der::{Document, Encode, asn1::BitString};
use ed25519_dalek::{
    Signature as Ed25519Signature, SigningKey as Ed25519SigningKey,
    VerifyingKey as Ed25519VerifyingKey,
};
use ml_dsa::{
    Generate, MlDsa65, Signature as MlDsaSignature, SigningKey as MlDsaSigningKey,
    VerifyingKey as MlDsaVerifyingKey,
};
use sha2::{Digest, Sha512};
use signature::{Keypair, Signer, Verifier};
use x509_cert::{
    Certificate,
    builder::{Error, profile::cabf},
    name::Name,
    serial_number::SerialNumber,
    spki::{
        AlgorithmIdentifierOwned, DynSignatureAlgorithmIdentifier, EncodePublicKey,
        ObjectIdentifier, SignatureBitStringEncoding, SubjectPublicKeyInfoOwned,
    },
    time::Validity,
};

use crate::{issue_certificate, validity_for};

/// RFC 10073 `id-MLDSA65-Ed25519-SHA512` OID.
pub const COMPOSITE_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.48");
const LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const ML_DSA_65_SIGNATURE_LEN: usize = 3309;
const ED25519_SIGNATURE_LEN: usize = 64;

fn message_representative(message: &[u8], context: &[u8]) -> Result<Vec<u8>, signature::Error> {
    if context.len() > 255 {
        return Err(signature::Error::new());
    }
    let digest = Sha512::digest(message);
    let mut representative =
        Vec::with_capacity(PREFIX.len() + LABEL.len() + 1 + context.len() + digest.len());
    representative.extend_from_slice(PREFIX);
    representative.extend_from_slice(LABEL);
    representative.push(context.len() as u8);
    representative.extend_from_slice(context);
    representative.extend_from_slice(&digest);
    Ok(representative)
}

/// Serialized composite public key length: ML-DSA-65 (1952) || Ed25519 (32).
pub const COMPOSITE_PUBLIC_KEY_LEN: usize = 1952 + 32;
/// Serialized composite signature length: ML-DSA-65 (3309) || Ed25519 (64).
pub const COMPOSITE_SIGNATURE_LEN: usize = ML_DSA_65_SIGNATURE_LEN + ED25519_SIGNATURE_LEN;

/// Freshly generated component keys for the RFC 10073 ML-DSA-65 + Ed25519 composite profile.
/// Component key material must not be reused as standalone keys or in another composite.
pub struct CompositeSigningKey {
    ml_dsa: MlDsaSigningKey<MlDsa65>,
    ed25519: Ed25519SigningKey,
}

/// Public component keys for the RFC 10073 ML-DSA-65 + Ed25519 composite profile.
#[derive(Clone)]
pub struct CompositeVerifyingKey {
    ml_dsa: MlDsaVerifyingKey<MlDsa65>,
    ed25519: Ed25519VerifyingKey,
}

/// Raw concatenation of the ML-DSA-65 signature followed by the Ed25519 signature.
#[derive(Clone, Debug)]
pub struct CompositeSignature(Vec<u8>);

impl CompositeSigningKey {
    /// Sign with an explicit application context (at most 255 bytes,
    /// RFC 10073 Section 3.2). The empty context is the X.509 default.
    pub fn sign_with_context(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<CompositeSignature, signature::Error> {
        let representative = message_representative(message, context)?;
        let ml_dsa_signature = self
            .ml_dsa
            .expanded_key()
            .sign_deterministic(&representative, LABEL)
            .map_err(|_| signature::Error::new())?;
        let ed25519_signature = self.ed25519.sign(&representative);
        let ml_dsa_bytes = ml_dsa_signature.encode();
        let mut bytes = Vec::from(&ml_dsa_bytes[..]);
        bytes.extend_from_slice(&ed25519_signature.to_bytes());
        Ok(CompositeSignature(bytes))
    }

    /// Generate fresh ML-DSA-65 and Ed25519 component keys.
    pub fn generate() -> Self {
        let ml_dsa = MlDsaSigningKey::<MlDsa65>::generate();
        let mut rng = rand::rng();
        let ed25519 = Ed25519SigningKey::generate(&mut rng);
        Self { ml_dsa, ed25519 }
    }
}

impl Keypair for CompositeSigningKey {
    type VerifyingKey = CompositeVerifyingKey;

    fn verifying_key(&self) -> Self::VerifyingKey {
        CompositeVerifyingKey {
            ml_dsa: self.ml_dsa.verifying_key(),
            ed25519: self.ed25519.verifying_key(),
        }
    }
}

impl DynSignatureAlgorithmIdentifier for CompositeSigningKey {
    fn signature_algorithm_identifier(&self) -> x509_cert::spki::Result<AlgorithmIdentifierOwned> {
        Ok(AlgorithmIdentifierOwned {
            oid: COMPOSITE_OID,
            parameters: None,
        })
    }
}

impl Signer<CompositeSignature> for CompositeSigningKey {
    fn try_sign(&self, message: &[u8]) -> Result<CompositeSignature, signature::Error> {
        self.sign_with_context(message, &[])
    }
}

impl SignatureBitStringEncoding for CompositeSignature {
    fn to_bitstring(&self) -> der::Result<BitString> {
        BitString::from_bytes(&self.0)
    }
}

impl CompositeVerifyingKey {
    /// Serialize as ML-DSA-65 public key || Ed25519 public key
    /// (RFC 10073 Section 4.1, no ASN.1 wrapping).
    pub fn to_bytes(&self) -> Vec<u8> {
        let ml_dsa_bytes = self.ml_dsa.encode();
        let mut bytes = Vec::from(&ml_dsa_bytes[..]);
        bytes.extend_from_slice(self.ed25519.as_bytes());
        bytes
    }

    /// Parse the serialized form, rejecting wrong lengths and
    /// invalid component keys.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, signature::Error> {
        if bytes.len() != COMPOSITE_PUBLIC_KEY_LEN {
            return Err(signature::Error::new());
        }
        let encoded = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(&bytes[..1952])
            .map_err(|_| signature::Error::new())?;
        let ml_dsa = MlDsaVerifyingKey::<MlDsa65>::decode(&encoded);
        let ed25519 = Ed25519VerifyingKey::from_bytes(
            bytes[1952..]
                .try_into()
                .map_err(|_| signature::Error::new())?,
        )
        .map_err(|_| signature::Error::new())?;
        Ok(Self { ml_dsa, ed25519 })
    }

    /// Verify with an explicit application context. Both component
    /// signatures must verify (RFC 10073 Section 3.3).
    pub fn verify_with_context(
        &self,
        message: &[u8],
        context: &[u8],
        signature: &CompositeSignature,
    ) -> Result<(), signature::Error> {
        if signature.0.len() != COMPOSITE_SIGNATURE_LEN {
            return Err(signature::Error::new());
        }
        let representative = message_representative(message, context)?;
        let ml_dsa_signature =
            MlDsaSignature::<MlDsa65>::try_from(&signature.0[..ML_DSA_65_SIGNATURE_LEN])
                .map_err(|_| signature::Error::new())?;
        if !self
            .ml_dsa
            .verify_with_context(&representative, LABEL, &ml_dsa_signature)
        {
            return Err(signature::Error::new());
        }
        let ed25519_signature =
            Ed25519Signature::from_slice(&signature.0[ML_DSA_65_SIGNATURE_LEN..])
                .map_err(|_| signature::Error::new())?;
        self.ed25519
            .verify(&representative, &ed25519_signature)
            .map_err(|_| signature::Error::new())
    }

    /// Extract the composite verifying key from a certificate's SPKI,
    /// requiring the RFC 10073 OID, absent parameters, and the exact
    /// serialized length. Anything else is rejected, never guessed.
    pub fn from_certificate(cert: &Certificate) -> Result<Self, signature::Error> {
        let spki = cert.tbs_certificate().subject_public_key_info();
        if spki.algorithm.oid != COMPOSITE_OID || spki.algorithm.parameters.is_some() {
            return Err(signature::Error::new());
        }
        Self::from_bytes(
            spki.subject_public_key
                .as_bytes()
                .ok_or_else(signature::Error::new)?,
        )
    }
}

/// Verify a certificate's composite signature over its TBSCertificate
/// with the issuer's composite verifying key. Also requires the
/// signature algorithm OID to match in both places and parameters to
/// be absent. This checks the signature only, not path validation.
pub fn verify_certificate_signature(
    cert: &Certificate,
    issuer_key: &CompositeVerifyingKey,
) -> Result<(), signature::Error> {
    if cert.signature_algorithm().oid != COMPOSITE_OID
        || cert.signature_algorithm().parameters.is_some()
        || cert.tbs_certificate().signature().oid != COMPOSITE_OID
        || cert.tbs_certificate().signature().parameters.is_some()
    {
        return Err(signature::Error::new());
    }
    use der::Encode as _;
    let tbs = cert
        .tbs_certificate()
        .to_der()
        .map_err(|_| signature::Error::new())?;
    let signature = CompositeSignature::from_bytes(
        cert.signature()
            .as_bytes()
            .ok_or_else(signature::Error::new)?,
    )?;
    issuer_key.verify_with_context(&tbs, &[], &signature)
}

impl EncodePublicKey for CompositeVerifyingKey {
    fn to_public_key_der(&self) -> x509_cert::spki::Result<Document> {
        let ml_dsa_bytes = self.ml_dsa.encode();
        let mut bytes = Vec::from(&ml_dsa_bytes[..]);
        bytes.extend_from_slice(self.ed25519.as_bytes());
        let spki = SubjectPublicKeyInfoOwned {
            algorithm: AlgorithmIdentifierOwned {
                oid: COMPOSITE_OID,
                parameters: None,
            },
            subject_public_key: BitString::from_bytes(&bytes)?,
        };
        Ok(Document::try_from(spki.to_der()?)?)
    }
}

impl Verifier<CompositeSignature> for CompositeVerifyingKey {
    fn verify(
        &self,
        message: &[u8],
        signature: &CompositeSignature,
    ) -> Result<(), signature::Error> {
        self.verify_with_context(message, &[], signature)
    }
}

impl CompositeSignature {
    /// Construct from a serialized composite signature, rejecting incorrect lengths.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, signature::Error> {
        if bytes.len() != ML_DSA_65_SIGNATURE_LEN + ED25519_SIGNATURE_LEN {
            return Err(signature::Error::new());
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Return the serialized signature bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Issue a self-signed root using RFC 10073 ML-DSA-65 + Ed25519 composite signatures.
pub fn issue_self_signed_composite_root(
    subject: Name,
    serial_number: SerialNumber,
    validity: Validity,
    signer: &CompositeSigningKey,
) -> Result<Certificate, Error> {
    let profile = cabf::Root::new(false, subject)?;
    let subject_public_key_info = SubjectPublicKeyInfoOwned::from_key(&signer.verifying_key())?;
    issue_certificate::<_, _, CompositeSignature>(
        profile,
        serial_number,
        validity,
        subject_public_key_info,
        signer,
    )
}

/// Convenience helper for a composite root valid for the requested duration.
pub fn issue_composite_root_for(
    subject: Name,
    serial_number: SerialNumber,
    duration: core::time::Duration,
    signer: &CompositeSigningKey,
) -> Result<Certificate, Error> {
    issue_self_signed_composite_root(subject, serial_number, validity_for(duration)?, signer)
}

#[cfg(test)]
mod tests {
    use super::{COMPOSITE_OID, CompositeSignature, CompositeSigningKey, issue_composite_root_for};
    use crate::certificate_to_pem;
    use core::{str::FromStr, time::Duration};
    use der::{Decode, Encode};
    use signature::{Keypair, Verifier};
    use x509_cert::{Certificate, certificate::Version, name::Name, serial_number::SerialNumber};

    #[test]
    fn issues_and_verifies_composite_root() {
        let signer = CompositeSigningKey::generate();
        let subject = Name::from_str("CN=NexusQ Composite Test Root,O=NexusQ,C=US").unwrap();
        let cert = issue_composite_root_for(
            subject,
            SerialNumber::from(90u32),
            Duration::from_secs(3600),
            &signer,
        )
        .unwrap();
        let der = cert.to_der().unwrap();
        let decoded = Certificate::from_der(&der).unwrap();
        assert_eq!(decoded, cert);
        assert_eq!(decoded.tbs_certificate().version(), Version::V3);
        assert_eq!(decoded.signature_algorithm().oid, COMPOSITE_OID);
        assert_eq!(decoded.tbs_certificate().signature().oid, COMPOSITE_OID);
        let tbs = decoded.tbs_certificate().to_der().unwrap();
        let sig = CompositeSignature::from_bytes(decoded.signature().as_bytes().unwrap()).unwrap();
        signer.verifying_key().verify(&tbs, &sig).unwrap();
        assert!(
            certificate_to_pem(&decoded)
                .unwrap()
                .starts_with("-----BEGIN CERTIFICATE-----")
        );
        // Strict extraction + signature verification from the cert.
        let extracted = super::CompositeVerifyingKey::from_certificate(&decoded).unwrap();
        assert_eq!(extracted.to_bytes(), signer.verifying_key().to_bytes());
        assert_eq!(extracted.to_bytes().len(), super::COMPOSITE_PUBLIC_KEY_LEN);
        super::verify_certificate_signature(&decoded, &extracted).unwrap();
        assert!(decoded.signature_algorithm().parameters.is_none());
    }

    #[test]
    fn both_components_must_verify_and_context_is_bound() {
        use signature::Signer as _;
        let signer = CompositeSigningKey::generate();
        let vk = signer.verifying_key();
        let sig = signer.sign_with_context(b"message", b"ctx").unwrap();
        assert_eq!(sig.as_bytes().len(), super::COMPOSITE_SIGNATURE_LEN);
        vk.verify_with_context(b"message", b"ctx", &sig).unwrap();
        // Wrong context, wrong message.
        assert!(vk.verify_with_context(b"message", b"", &sig).is_err());
        assert!(vk.verify_with_context(b"other", b"ctx", &sig).is_err());
        // Tamper each component independently: both must fail.
        for index in [0usize, super::COMPOSITE_SIGNATURE_LEN - 1] {
            let mut bytes = sig.as_bytes().to_vec();
            bytes[index] ^= 1;
            let tampered = CompositeSignature::from_bytes(&bytes).unwrap();
            assert!(
                vk.verify_with_context(b"message", b"ctx", &tampered)
                    .is_err()
            );
        }
        // Oversized context and truncated keys/signatures rejected.
        assert!(signer.sign_with_context(b"m", &[0u8; 256]).is_err());
        assert!(super::CompositeVerifyingKey::from_bytes(&vk.to_bytes()[..100]).is_err());
        assert!(CompositeSignature::from_bytes(&sig.as_bytes()[..100]).is_err());
        let _ = signer.try_sign(b"message").unwrap();
    }
    fn hex_field(fixture: &str, name: &str) -> Vec<u8> {
        let value = fixture
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{name}=")))
            .unwrap_or_else(|| panic!("missing fixture field {name}"));
        (0..value.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 10073 Appendix E official test vector for
    /// id-MLDSA65-Ed25519-SHA512: keys, message representative,
    /// signatures with empty and non-empty context, and the
    /// self-signed certificate must all match the published values.
    #[test]
    fn rfc10073_appendix_e_vector() {
        let fixture = include_str!("../tests/fixtures/rfc10073-mldsa65-ed25519.txt");
        let message = hex_field(fixture, "m");
        let context = hex_field(fixture, "ctx");
        let pk = hex_field(fixture, "pk");
        let x5c = hex_field(fixture, "x5c");
        let sk = hex_field(fixture, "sk");
        let sig = hex_field(fixture, "s");
        let sig_ctx = hex_field(fixture, "sWithContext");
        assert_eq!(message, b"The quick brown fox jumps over the lazy dog.");
        assert_eq!(pk.len(), super::COMPOSITE_PUBLIC_KEY_LEN);
        assert_eq!(sig.len(), super::COMPOSITE_SIGNATURE_LEN);

        // Message representative: Prefix || Label || len(ctx) || ctx
        // || SHA-512(M), with the RFC 10073 constants for this profile.
        use sha2::{Digest as _, Sha512};
        let mut expected = Vec::new();
        expected.extend_from_slice(b"CompositeAlgorithmSignatures2025");
        expected.extend_from_slice(b"COMPSIG-MLDSA65-Ed25519-SHA512");
        expected.push(0);
        expected.extend_from_slice(&Sha512::digest(&message));
        assert_eq!(
            super::message_representative(&message, &[]).unwrap(),
            expected
        );
        let mut expected_ctx = Vec::new();
        expected_ctx.extend_from_slice(b"CompositeAlgorithmSignatures2025");
        expected_ctx.extend_from_slice(b"COMPSIG-MLDSA65-Ed25519-SHA512");
        expected_ctx.push(context.len() as u8);
        expected_ctx.extend_from_slice(&context);
        expected_ctx.extend_from_slice(&Sha512::digest(&message));
        assert_eq!(
            super::message_representative(&message, &context).unwrap(),
            expected_ctx
        );

        // Published public key verifies both published signatures,
        // and each signature is bound to its context.
        let vk = super::CompositeVerifyingKey::from_bytes(&pk).unwrap();
        assert_eq!(vk.to_bytes(), pk);
        let sig = CompositeSignature::from_bytes(&sig).unwrap();
        let sig_ctx = CompositeSignature::from_bytes(&sig_ctx).unwrap();
        vk.verify_with_context(&message, &[], &sig).unwrap();
        vk.verify_with_context(&message, &context, &sig_ctx)
            .unwrap();
        assert!(vk.verify_with_context(&message, &context, &sig).is_err());
        assert!(vk.verify_with_context(&message, &[], &sig_ctx).is_err());

        // Published private key (ML-DSA seed || Ed25519 seed)
        // reconstructs the published public key and, signing being
        // deterministic for both components, both signatures exactly.
        assert_eq!(sk.len(), 64);
        let ml_seed = ml_dsa::Seed::from_bytes(sk[..32].try_into().unwrap());
        let signer = super::CompositeSigningKey {
            ml_dsa: ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&ml_seed),
            ed25519: ed25519_dalek::SigningKey::from_bytes(sk[32..].try_into().unwrap()),
        };
        assert_eq!(signer.verifying_key().to_bytes(), pk);
        assert_eq!(
            signer.sign_with_context(&message, &[]).unwrap().as_bytes(),
            sig.as_bytes()
        );
        assert_eq!(
            signer
                .sign_with_context(&message, &context)
                .unwrap()
                .as_bytes(),
            sig_ctx.as_bytes()
        );

        // Published self-signed certificate carries the same key and
        // its composite signature verifies.
        let cert = Certificate::from_der(&x5c).unwrap();
        assert_eq!(cert.signature_algorithm().oid, COMPOSITE_OID);
        let extracted = super::CompositeVerifyingKey::from_certificate(&cert).unwrap();
        assert_eq!(extracted.to_bytes(), pk);
        super::verify_certificate_signature(&cert, &extracted).unwrap();
    }
}
