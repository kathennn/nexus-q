//! NIST ACVP known-answer tests for ML-KEM key generation (FIPS 203).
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

use ml_kem::{DecapsulationKey768, DecapsulationKey1024, Seed, kem::KeyExport};
use serde::Deserialize;
use std::{fs, path::PathBuf};

const SUITE_FILE: &str = "ML-KEM-keyGen-FIPS203.json";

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
    d: Vec<u8>,
    #[serde(with = "hex::serde")]
    z: Vec<u8>,
    #[serde(with = "hex::serde")]
    ek: Vec<u8>,
    #[serde(with = "hex::serde")]
    dk: Vec<u8>,
}

fn suite_path() -> PathBuf {
    let dir = std::env::var_os("NEXUSQ_ACVP_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/acvp"));
    dir.join(SUITE_FILE)
}

/// Verify one keyGen group against a concrete decapsulation key type.
///
/// The ACVP `dk` is the expanded decapsulation key, so the comparison goes
/// through the doc-hidden trusted-backend expanded bridge; the seed-based
/// `from_seed` constructor remains the only key-generation path exercised.
macro_rules! verify_group {
    ($dk_ty:ty, $group:expr) => {{
        let group: &TestGroup = $group;
        for tc in &group.tests {
            let at = format!("{} tgId {} tcId {}", SUITE_FILE, group.tg_id, tc.tc_id);
            assert_eq!(tc.d.len(), 32, "{at}: d must be 32 bytes");
            assert_eq!(tc.z.len(), 32, "{at}: z must be 32 bytes");

            // FIPS 203 key generation seed: d || z.
            let mut seed_bytes = [0u8; 64];
            seed_bytes[..32].copy_from_slice(&tc.d);
            seed_bytes[32..].copy_from_slice(&tc.z);
            let dk = <$dk_ty>::from_seed(Seed::from_bytes(seed_bytes));

            assert_eq!(
                dk.encapsulation_key().to_bytes().as_slice(),
                tc.ek.as_slice(),
                "{at}: encapsulation key mismatch"
            );

            // ACVP serializes dk in the legacy expanded form; compare against
            // the expanded encoding of the seed-derived key.
            let mut expanded = vec![0u8; tc.dk.len()];
            dk.write_expanded_bytes_for_trusted_backend(&mut expanded);
            assert_eq!(
                expanded.as_slice(),
                tc.dk.as_slice(),
                "{at}: expanded decapsulation key mismatch"
            );
        }
    }};
}

#[test]
fn acvp_key_gen() {
    let path = suite_path();
    let json = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let tv: TestFile = serde_json::from_str(&json)
        .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
    assert_eq!(
        tv.algorithm, "ML-KEM",
        "unexpected algorithm in {SUITE_FILE}"
    );
    assert_eq!(tv.mode, "keyGen", "unexpected mode in {SUITE_FILE}");
    assert_eq!(
        tv.revision, "FIPS203",
        "unexpected revision in {SUITE_FILE}"
    );

    let mut executed = 0usize;
    let mut skipped = 0usize;
    for group in &tv.test_groups {
        match group.parameter_set.as_str() {
            "ML-KEM-768" => {
                verify_group!(DecapsulationKey768, group);
                executed += group.tests.len();
            }
            "ML-KEM-1024" => {
                verify_group!(DecapsulationKey1024, group);
                executed += group.tests.len();
            }
            // Out of engine scope (crates/nexusq-core vault algorithm set).
            "ML-KEM-512" => skipped += group.tests.len(),
            other => panic!("unrecognized parameterSet {other} in tgId {}", group.tg_id),
        }
    }

    assert!(executed > 0, "no {SUITE_FILE} vectors were executed");
    println!("{SUITE_FILE}: {executed} keyGen KATs passed, {skipped} out-of-scope tests skipped");
}
