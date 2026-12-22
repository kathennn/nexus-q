//! NIST ACVP known-answer tests for ML-KEM encapsulation/decapsulation
//! (FIPS 203), including the negative decapsulation cases and the
//! encapsulation/decapsulation key-check groups.
//!
//! Vectors come from the pinned ACVP-Server projections described in
//! `tests/acvp/README.md`. By default the committed per-PR subset in
//! `tests/acvp/` is used; set `NEXUSQ_ACVP_DIR` to a directory containing the
//! full projections (same file names) to run the complete suite, as the
//! weekly `acvp-kat-weekly` workflow does.
//!
//! Key material is always imported through the validating constructors
//! (`EncapsulationKey::new`, and the doc-hidden validated expanded-key
//! bridge for the expanded ACVP form);
//! the `from_generated_*` paths bypass FIPS 203 §7.2 validation and are never
//! used here.
//!
//! These KATs are correctness evidence for the tested parameter sets only;
//! they are not FIPS validation or certification.

#![allow(clippy::unwrap_used, reason = "tests")]

use ml_kem::{
    B32, Ciphertext, Decapsulate, DecapsulationKey768, DecapsulationKey1024, EncapsulationKey768,
    EncapsulationKey1024, ExpandedDecapsulationKey, Key, MlKem768, MlKem1024,
};
use serde::Deserialize;
use std::{fs, path::PathBuf};

const SUITE_FILE: &str = "ML-KEM-encapDecap-FIPS203.json";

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
    function: String,
    tests: Vec<TestCase>,
}

#[derive(Deserialize)]
struct TestCase {
    #[serde(rename = "tcId")]
    tc_id: u64,
    #[serde(rename = "testPassed")]
    test_passed: Option<bool>,
    reason: Option<String>,
    #[serde(with = "hex::serde")]
    ek: Vec<u8>,
    #[serde(with = "hex::serde")]
    dk: Vec<u8>,
    #[serde(default, with = "hex::serde")]
    c: Vec<u8>,
    #[serde(default, with = "hex::serde")]
    k: Vec<u8>,
    #[serde(default, with = "hex::serde")]
    m: Vec<u8>,
}

fn suite_path() -> PathBuf {
    let dir = std::env::var_os("NEXUSQ_ACVP_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/acvp"));
    dir.join(SUITE_FILE)
}

/// Verify one encapDecap group against concrete key/ciphertext types.
macro_rules! verify_group {
    ($kem:ty, $ek_ty:ty, $dk_ty:ty, $group:expr) => {{
        let group: &TestGroup = $group;
        for tc in &group.tests {
            let at = format!(
                "{} tgId {} tcId {} ({})",
                SUITE_FILE, group.tg_id, tc.tc_id, group.function
            );
            let test_passed = || {
                tc.test_passed
                    .unwrap_or_else(|| panic!("{at}: VAL group test is missing testPassed"))
            };
            let reason = || tc.reason.as_deref().unwrap_or("no reason given");

            match group.function.as_str() {
                "encapsulation" => {
                    let ek_bytes = Key::<$ek_ty>::try_from(tc.ek.as_slice())
                        .unwrap_or_else(|_| panic!("{at}: malformed ek length"));
                    let ek = <$ek_ty>::new(&ek_bytes).unwrap_or_else(|_| {
                        panic!("{at}: validating constructor rejected a valid ek")
                    });
                    let m = B32::try_from(tc.m.as_slice())
                        .unwrap_or_else(|_| panic!("{at}: malformed m length"));
                    let (c, k) = ek.encapsulate_deterministic(&m);
                    assert_eq!(c.as_slice(), tc.c.as_slice(), "{at}: ciphertext mismatch");
                    assert_eq!(k.as_slice(), tc.k.as_slice(), "{at}: shared key mismatch");
                }
                "decapsulation" => {
                    let dk_bytes = ExpandedDecapsulationKey::<$kem>::try_from(tc.dk.as_slice())
                        .unwrap_or_else(|_| panic!("{at}: malformed dk length"));
                    // Validating expanded-key import (FIPS 203 §7.2 checks the
                    // embedded H(ek)); must succeed for these well-formed keys.
                    let dk = <$dk_ty>::from_expanded_bytes_for_trusted_backend(&dk_bytes)
                        .unwrap_or_else(|_| panic!("{at}: validating import rejected a valid dk"));
                    let c = Ciphertext::<$kem>::try_from(tc.c.as_slice())
                        .unwrap_or_else(|_| panic!("{at}: malformed ciphertext length"));
                    let k = dk.decapsulate(&c);
                    // FIPS 203 decapsulation never fails: for a modified
                    // ciphertext (testPassed=false) the vector carries the
                    // implicit-rejection key, so the expected shared key must
                    // match in the valid and negative cases alike.
                    assert_eq!(
                        k.as_slice(),
                        tc.k.as_slice(),
                        "{at}: shared key mismatch (testPassed={}, {})",
                        test_passed(),
                        reason()
                    );
                }
                "encapsulationKeyCheck" => {
                    let ek_bytes = Key::<$ek_ty>::try_from(tc.ek.as_slice())
                        .unwrap_or_else(|_| panic!("{at}: malformed ek length"));
                    let result = <$ek_ty>::new(&ek_bytes);
                    assert_eq!(
                        result.is_ok(),
                        test_passed(),
                        "{at}: encapsulation key check outcome mismatch ({})",
                        reason()
                    );
                }
                "decapsulationKeyCheck" => {
                    let dk_bytes = ExpandedDecapsulationKey::<$kem>::try_from(tc.dk.as_slice())
                        .unwrap_or_else(|_| panic!("{at}: malformed dk length"));
                    let result = <$dk_ty>::from_expanded_bytes_for_trusted_backend(&dk_bytes);
                    assert_eq!(
                        result.is_ok(),
                        test_passed(),
                        "{at}: decapsulation key check outcome mismatch ({})",
                        reason()
                    );
                }
                other => panic!("{at}: unrecognized function {other}"),
            }
        }
    }};
}

#[test]
fn acvp_encap_decap() {
    let path = suite_path();
    let json = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let tv: TestFile = serde_json::from_str(&json)
        .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
    assert_eq!(
        tv.algorithm, "ML-KEM",
        "unexpected algorithm in {SUITE_FILE}"
    );
    assert_eq!(tv.mode, "encapDecap", "unexpected mode in {SUITE_FILE}");
    assert_eq!(
        tv.revision, "FIPS203",
        "unexpected revision in {SUITE_FILE}"
    );

    let mut executed = 0usize;
    let mut skipped = 0usize;
    for group in &tv.test_groups {
        match group.parameter_set.as_str() {
            "ML-KEM-768" => {
                verify_group!(MlKem768, EncapsulationKey768, DecapsulationKey768, group);
                executed += group.tests.len();
            }
            "ML-KEM-1024" => {
                verify_group!(MlKem1024, EncapsulationKey1024, DecapsulationKey1024, group);
                executed += group.tests.len();
            }
            // Out of engine scope (crates/nexusq-core vault algorithm set).
            "ML-KEM-512" => skipped += group.tests.len(),
            other => panic!("unrecognized parameterSet {other} in tgId {}", group.tg_id),
        }
    }

    assert!(executed > 0, "no {SUITE_FILE} vectors were executed");
    println!(
        "{SUITE_FILE}: {executed} encapDecap KATs passed, {skipped} out-of-scope tests skipped"
    );
}
