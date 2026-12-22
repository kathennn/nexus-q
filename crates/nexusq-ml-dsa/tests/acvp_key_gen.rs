//! NIST ACVP known-answer tests for ML-DSA key generation (FIPS 204).
//!
//! Vectors come from the pinned ACVP-Server projections described in
//! `tests/acvp/README.md`. By default the committed per-PR subset in
//! `tests/acvp/` is used; set `NEXUSQ_ACVP_DIR` to a directory containing the
//! full projections (same file names) to run the complete suite, as the
//! weekly `acvp-kat-weekly` workflow does.
//!
//! These KATs are correctness evidence for the tested parameter sets only;
//! they are not FIPS validation or certification.

#![allow(clippy::unwrap_used, reason = "tests")]

use ml_dsa::{ExpandedSigningKey, MlDsa65, MlDsaParams, Seed};
use serde::Deserialize;
use std::{fs, path::PathBuf};

const SUITE_FILE: &str = "ML-DSA-keyGen-FIPS204.json";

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
    tests: Vec<TestCase>,
}

#[derive(Deserialize)]
struct TestCase {
    #[serde(rename = "tcId")]
    tc_id: u64,
    #[serde(with = "hex::serde")]
    seed: Vec<u8>,
    #[serde(with = "hex::serde")]
    pk: Vec<u8>,
    #[serde(with = "hex::serde")]
    sk: Vec<u8>,
}

fn suite_path() -> PathBuf {
    let dir = std::env::var_os("NEXUSQ_ACVP_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/acvp"));
    dir.join(SUITE_FILE)
}

fn verify_group<P: MlDsaParams>(group: &TestGroup) {
    for tc in &group.tests {
        let at = format!("{} tgId {} tcId {}", SUITE_FILE, group.tg_id, tc.tc_id);
        let seed_bytes: [u8; 32] = tc
            .seed
            .as_slice()
            .try_into()
            .unwrap_or_else(|_| panic!("{at}: seed must be 32 bytes"));
        let seed = Seed::from_bytes(seed_bytes);
        let esk = ExpandedSigningKey::<P>::from_seed(&seed);

        assert_eq!(
            esk.verifying_key().encode().as_slice(),
            tc.pk.as_slice(),
            "{at}: verifying key mismatch"
        );

        // ACVP serializes sk in the expanded form; the comparison goes through
        // the doc-hidden trusted-backend expanded bridge. Key generation itself
        // is the seed-based FIPS 204 ML-DSA.KeyGen_internal path.
        let mut expanded = vec![0u8; tc.sk.len()];
        esk.write_expanded_for_trusted_backend(&mut expanded);
        assert_eq!(
            expanded.as_slice(),
            tc.sk.as_slice(),
            "{at}: expanded signing key mismatch"
        );
    }
}

#[test]
fn acvp_key_gen() {
    let path = suite_path();
    let json = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let tv: TestFile = serde_json::from_str(&json)
        .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
    assert_eq!(
        tv.algorithm, "ML-DSA",
        "unexpected algorithm in {SUITE_FILE}"
    );
    assert_eq!(tv.mode, "keyGen", "unexpected mode in {SUITE_FILE}");
    assert_eq!(
        tv.revision, "FIPS204",
        "unexpected revision in {SUITE_FILE}"
    );

    let mut executed = 0usize;
    let mut skipped = 0usize;
    for group in &tv.test_groups {
        match group.parameter_set.as_str() {
            "ML-DSA-65" => {
                verify_group::<MlDsa65>(group);
                executed += group.tests.len();
            }
            // Out of engine scope (crates/nexusq-core vault algorithm set).
            "ML-DSA-44" | "ML-DSA-87" => skipped += group.tests.len(),
            other => panic!("unrecognized parameterSet {other} in tgId {}", group.tg_id),
        }
    }

    assert!(executed > 0, "no {SUITE_FILE} vectors were executed");
    println!("{SUITE_FILE}: {executed} keyGen KATs passed, {skipped} out-of-scope tests skipped");
}
