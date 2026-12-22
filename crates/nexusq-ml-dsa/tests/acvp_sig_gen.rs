//! NIST ACVP known-answer tests for ML-DSA signature generation (FIPS 204).
//!
//! Vectors come from the pinned ACVP-Server projections described in
//! `tests/acvp/README.md`. By default the committed per-PR subset in
//! `tests/acvp/` is used; set `NEXUSQ_ACVP_DIR` to a directory containing the
//! full projections (same file names) to run the complete suite, as the
//! weekly `acvp-kat-weekly` workflow does.
//!
//! Scope (see `tests/acvp/README.md` for details):
//! - The harness builds the FIPS 204 context prefix M' itself and signs it
//!   through `ExpandedSigningKey::sign_internal`, covering deterministic
//!   (rnd = 0^32) and hedged (per-test rnd) groups.
//! - preHash groups are exercised with SHAKE-256 only; tests using any other
//!   hash algorithm are skipped, matching the in-tree implementation.
//! - sigGen externalMu groups are skipped: the mu-level signing entry point
//!   (`raw_sign_mu`) is `pub(crate)`.
//!
//! These KATs are correctness evidence for the tested parameter sets only;
//! they are not FIPS validation or certification.

#![allow(clippy::unwrap_used, reason = "tests")]

use ml_dsa::{B32, ExpandedSigningKey, MlDsa65, MlDsaParams};
use serde::Deserialize;
use shake::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use std::{fs, path::PathBuf};

const SUITE_FILE: &str = "ML-DSA-sigGen-FIPS204.json";

#[derive(Deserialize)]
struct TestFile {
    algorithm: String,
    mode: String,
    revision: String,
    #[serde(rename = "testGroups")]
    test_groups: Vec<TestGroup>,
}

#[derive(Deserialize)]
struct TestGroup {
    #[serde(rename = "tgId")]
    tg_id: u64,
    #[serde(rename = "parameterSet")]
    parameter_set: String,
    deterministic: bool,
    #[serde(rename = "signatureInterface")]
    signature_interface: String,
    #[serde(rename = "preHash")]
    pre_hash: String,
    #[serde(rename = "externalMu")]
    external_mu: bool,
    tests: Vec<TestCase>,
}

#[derive(Deserialize)]
struct TestCase {
    #[serde(rename = "tcId")]
    tc_id: u64,
    #[serde(default, with = "hex::serde")]
    message: Vec<u8>,
    #[serde(default, with = "hex::serde")]
    context: Vec<u8>,
    #[serde(default, with = "hex::serde")]
    rnd: Vec<u8>,
    #[serde(rename = "hashAlg")]
    hash_alg: Option<String>,
    #[serde(with = "hex::serde")]
    sk: Vec<u8>,
    #[serde(with = "hex::serde")]
    signature: Vec<u8>,
}

fn suite_path() -> PathBuf {
    let dir = std::env::var_os("NEXUSQ_ACVP_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/acvp"));
    dir.join(SUITE_FILE)
}

/// FIPS 204 hashml: SHAKE256(M, 64), the only pre-hash the in-tree fork implements.
fn shake256_64(input: &[u8]) -> [u8; 64] {
    let mut h = Shake256::default();
    h.update(input);
    let mut reader = h.finalize_xof();
    let mut out = [0u8; 64];
    reader.read(&mut out);
    out
}

/// DER-encoded OID of SHAKE-256 (2.16.840.1.101.3.4.2.12), as required in the
/// FIPS 204 HashML-DSA message representative.
const SHAKE256_OID: [u8; 11] = [
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0c,
];

/// Build the FIPS 204 M' for the external signature interface:
/// 0x00 || ctx_len || ctx || M (pure) or
/// 0x01 || ctx_len || ctx || OID(PH) || PH(M) (preHash, SHAKE-256 only).
fn external_message_prefix(domain: u8, context: &[u8], payload: &[u8]) -> Vec<u8> {
    assert!(
        context.len() <= 255,
        "ACVP context strings are at most 255 bytes"
    );
    let mut mp = Vec::with_capacity(2 + context.len() + payload.len());
    mp.push(domain);
    mp.push(context.len() as u8);
    mp.extend_from_slice(context);
    mp.extend_from_slice(payload);
    mp
}

/// FIPS 204 HashML-DSA message representative with the SHAKE-256 pre-hash.
fn prehash_message_prefix(context: &[u8], message: &[u8]) -> Vec<u8> {
    let mut ph = shake256_64(message).to_vec();
    let mut mp = Vec::with_capacity(SHAKE256_OID.len() + ph.len());
    mp.extend_from_slice(&SHAKE256_OID);
    mp.append(&mut ph);
    external_message_prefix(0x01, context, &mp)
}

fn verify_group<P: MlDsaParams>(group: &TestGroup, skipped_tests: &mut usize) {
    for tc in &group.tests {
        let at = format!("{} tgId {} tcId {}", SUITE_FILE, group.tg_id, tc.tc_id);

        // The context prefix is built exactly per the ACVP schema; signing
        // goes through ML-DSA.Sign_internal with rnd = 0^32 (deterministic)
        // or the per-test rnd (hedged).
        let mp = match (group.signature_interface.as_str(), group.pre_hash.as_str()) {
            ("external", "pure") => external_message_prefix(0x00, &tc.context, &tc.message),
            ("external", "preHash") => {
                let hash_alg = tc.hash_alg.as_deref().unwrap_or("none");
                if hash_alg != "SHAKE-256" {
                    // The in-tree fork implements the SHAKE-256 pre-hash only.
                    *skipped_tests += 1;
                    continue;
                }
                prehash_message_prefix(&tc.context, &tc.message)
            }
            ("internal", "none") => tc.message.clone(),
            (interface, pre_hash) => panic!(
                "{at}: unsupported signatureInterface {interface} / preHash {pre_hash} combination"
            ),
        };

        let rnd = if group.deterministic {
            B32::default()
        } else {
            B32::try_from(tc.rnd.as_slice())
                .unwrap_or_else(|_| panic!("{at}: hedged test is missing rnd"))
        };

        // ACVP provides the expanded signing key; the doc-hidden
        // trusted-backend bridge is the only import path for that form.
        let esk = {
            let sk_bytes = ml_dsa::ExpandedSigningKeyBytes::<P>::try_from(tc.sk.as_slice())
                .unwrap_or_else(|_| panic!("{at}: malformed sk length"));
            ExpandedSigningKey::<P>::from_expanded_for_trusted_backend(&sk_bytes)
        };

        let signature = esk.sign_internal(&[&mp], &rnd);
        assert_eq!(
            signature.encode().as_slice(),
            tc.signature.as_slice(),
            "{at}: signature mismatch"
        );
    }
}

#[test]
fn acvp_sig_gen() {
    let path = suite_path();
    let json = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let tv: TestFile = serde_json::from_str(&json)
        .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
    assert_eq!(
        tv.algorithm, "ML-DSA",
        "unexpected algorithm in {SUITE_FILE}"
    );
    assert_eq!(tv.mode, "sigGen", "unexpected mode in {SUITE_FILE}");
    assert_eq!(
        tv.revision, "FIPS204",
        "unexpected revision in {SUITE_FILE}"
    );

    let mut executed = 0usize;
    let mut skipped = 0usize;
    for group in &tv.test_groups {
        match group.parameter_set.as_str() {
            "ML-DSA-65" => {
                if group.external_mu {
                    // raw_sign_mu is pub(crate); see tests/acvp/README.md.
                    skipped += group.tests.len();
                    continue;
                }
                let before = skipped;
                verify_group::<MlDsa65>(group, &mut skipped);
                executed += group.tests.len() - (skipped - before);
            }
            // Out of engine scope (crates/nexusq-core vault algorithm set).
            "ML-DSA-44" | "ML-DSA-87" => skipped += group.tests.len(),
            other => panic!("unrecognized parameterSet {other} in tgId {}", group.tg_id),
        }
    }

    assert!(executed > 0, "no {SUITE_FILE} vectors were executed");
    println!("{SUITE_FILE}: {executed} sigGen KATs passed, {skipped} out-of-scope tests skipped");
}
