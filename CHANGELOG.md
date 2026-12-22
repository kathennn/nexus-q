# Changelog

## Unreleased

### Security

- Vault sessions now enforce the Unlocked/Sealed/Compromised state matrix:
  Sealed exposes only non-secret summaries and public verification;
  Compromised denies reads and operations with explicit errors and durably
  quarantines the vault file with an atomic tombstone. Backup export is
  Unlocked-only and blocked after an audit failure.
- Cooperative inter-process coordination uses stable advisory-lock sidecars
  for the vault and audit log (always vault → audit), generation
  fingerprints, committed audit-epoch/head revalidation, pending-migration
  audit recovery, and bounded authenticated anchor-lag recovery. Advisory
  locks do not revoke already-unlocked sessions in other processes and do
  not cover copies, backups, snapshots, old/external writers, or network
  filesystems.
- Secret-bearing vault records and ML-KEM/ML-DSA secret keys are no longer
  `Clone`; `Session::body()` was removed in favour of state-gated accessors.
  Session/vault-body cleanup is best-effort and does not claim total heap
  zeroization.
- Windows vault replacement remains atomic/write-through; it does not claim
  power-loss parity with Unix parent-directory fsync.
- ML-KEM/ML-DSA seeds are redacted, non-`Clone`/`Copy`, zeroizing
  newtypes (`Seed::from_bytes` / `seed.expose_bytes()`) instead of plain
  array aliases whose `Debug` printed the full seed; `zeroize` is now a
  mandatory dependency of both crates so this holds without default
  features. The RustCrypto `KeyInit`/`KeyExport` trait signatures keep
  the plain array type for interoperability and are documented as a
  deliberate raw export; `SharedKey` likewise remains a plain trait
  return, and core now wipes the original array after wrapping it.
  The legacy expanded-key encodings (`ExpandedKeyEncoding`,
  `from_expanded`/`to_expanded_bytes`, `to_expanded`, per-parameter
  expanded aliases, public `ExpandedSigningKeyBytes`) were removed
  from the public API; the expanded byte types are crate-private and
  not nameable by callers. A doc-hidden, slice-based bridge remains
  only for the trusted native backend and known-answer tests, with no
  semver stability and not presented as private or stable API.
  Controlled secret temporaries (expanded bridge copies, PKCS#8 seed
  DER) are wiped best-effort, and ML-KEM `from_seed` copies the seed
  halves directly into the buffers that become key material, with no
  intermediate plain-array copy left to wipe; the seed itself wipes on
  drop. This never guarantees physical erasure of copies made by
  moves, registers, or callees.

### Changed

- Breaking Rust API: state-gated reads return `Result`, list/find return
  summaries, key detail is a material-free `KeyDetail` (Unlocked-only),
  mutable record accessors were removed, and `Session::close_discard()`
  was added for destructive close without persistence. Audit appends
  deferred by lock contention queue in order and flush before later
  events, unsealing, or lock persistence. `pending_audit_operation` is
  an explicit optional CBOR schema extension protected from older
  binaries by a header flag while present; unknown fields are now
  rejected in the vault body and its nested key/identity/audit-epoch
  records.
- Added `fs4` (sync-only, Unix/Windows) for advisory file locks without
  raising the Rust 1.88 MSRV.
- Breaking Rust API (requires the next release to be a major version,
  e.g. 5.0.0): `ml_kem::Seed`/`ml_dsa::Seed` are no longer arrays, so
  `seed.as_slice()`, indexing, `seed.into()`, `Seed::default()`,
  `Seed::try_from(&[u8])`, seed equality, and seed `Clone`/`Copy` no
  longer compile. Migrate with `Seed::from_bytes([u8; N])` and
  `seed.expose_bytes()`; explicit copies are
  `Seed::from_bytes(*seed.expose_bytes())`. Code that named the
  `KeyExport::to_bytes()` return type as `Seed` must name
  `Array<u8, U64>` (ML-KEM) or `Array<u8, U32>` (ML-DSA); generic
  RustCrypto trait code is unaffected. Expanded-key users must migrate
  to seeds. Vectors, PKCS#8/DER, on-disk formats, ciphertexts,
  signatures, and public keys are unchanged.

## v4.2.0 — Hybrid TLS and classical-crypto inventory (2026-12-11)

Status: published GitHub release from annotated tag `v4.2.0` at commit
`84006bda4e86dce207863e0536aa37763c4333db`. This section describes the
changes accumulated since v4.1.2. crates.io publication of the 4.2.0
crates is a separate subsequent step. No production-readiness claim, no
FIPS validation, external audit pending.

### Added

- Native hybrid TLS 1.3 termination in `nexusq-server` (X25519MLKEM768,
  group 0x11ec), opt-in via `NEXUSQ_TLS_CERT_FILE`/`NEXUSQ_TLS_KEY_FILE`,
  TLS 1.3 only, with interop verification documented in
  `docs/testing/tls-interop-2026-12-10.md` (8/8 criteria, including an
  external packet capture).
- Classical-cryptography inventory and discovery: new `nexusq-inventory`
  crate and `nexusq inventory` CLI command. Disk scan of explicitly
  supplied paths and observational probing of explicitly supplied TLS
  endpoints, classified classical / hybrid / post-quantum / unknown with
  migration priorities, human report or versioned JSON, `--redact` for
  sharing. Private keys are classified by outer-structure metadata only,
  with bounded incremental decoding that never decodes the private
  component. See `docs/INVENTORY.md`. First crates.io publication of
  `nexusq-inventory` is planned with this release; `nexusq-x509` joins the
  routine publication list.
- Standalone AWS XKS v1 proxy (`nexusq-xks-proxy`, source-only) and a
  WebAssembly crypto proof of concept (`nexusq-wasm`, source-only).
- Versioned HMAC key rotation for the audit log; audit segment format v3
  with legacy v2 segments still readable.
- Cancellable vault operation controls in `nexusq-core`.
- `crypto::kem::hybrid::try_generate()` so X-Wing key generation reports OS
  CSPRNG failures as `KemError::Randomness` instead of forcing callers to
  handle a panic. The infallible `hybrid::generate()` remains as a
  documented compatibility wrapper; vault key-material creation migrated to
  the fallible API. Cryptographic parameters, key serialization, and the
  X-Wing construction are unchanged.

### Changed

- Rust is the sole actively maintained and routinely published ecosystem.
  Python, Go, Java, Kotlin, PHP, Ruby, TypeScript/Node.js, .NET, Swift and
  Dart bindings are in Maintenance Mode and are not published with this
  release; their existing registry versions remain available. The former
  multi-registry `publicar.sh` script is retired.
- Vault and backup KDF parameters are bounded and honored fail-closed:
  artifacts declaring parameters outside the accepted bounds are rejected
  rather than processed.
- `nexusq-native-backend` remains independently versioned at 0.1.0 and is
  not republished with this release; it stays experimental and opt-in.

### Security

- Constant-time comparison hardening, including ML-KEM decapsulation-key
  equality without short-circuiting between secret components.
- Plaintext file buffers zeroized after vault encryption; fail-closed
  behavior on invalid system clock in vault and HSM ceremony paths;
  traversal rejection in secure storage keys; revoked certificates cannot
  be restored via OCSP state; untrusted record counts bounded.
- Robustness fixes across ACME, HA, admin, storage, TSA and backup paths
  (torn-write recovery, journal/snapshot exclusivity, atomic file
  replacement on Windows, order/challenge state preservation).
- Supply-chain gates: strict cargo-audit and cargo-deny on every pull
  request, vulnerable/yanked dependency updates, scheduled continuous
  fuzzing, Miri coverage for the C ABI, Dylint crypto lints, cargo-vet and
  geiger inventory, implementation-linked STRIDE assessment.

### Compatibility

- No public API removals in the published Rust crates; no features removed;
  MSRV remains Rust 1.88 (edition 2024). The C ABI surface is unchanged;
  owned/borrowed string pointer contracts are now documented explicitly.
- Audit log downgrade is not supported: segments written in format v3 by
  v4.2.0 cannot be read by v4.1.2. Legacy v2 segments remain readable by
  v4.2.0.
- SEC1 EC private keys report as "ECDSA (curve not declared)" in the
  inventory: the SEC1 curve parameter sits after the private component
  and is not read under the no-private-material guarantee. PKCS#8 EC keys
  still report their curve.
- Registry availability is not proof of build provenance, feature parity,
  independent audit, certification or production readiness.

## v4.1.2 — Audit-Ready Release

- Align SDK manifests, runtime pins and package installation guidance with v4.1.2.
- Published GitHub release: [v4.1.2](https://github.com/lecodev-26/nexus-q/releases/tag/v4.1.2); tag-gated release workflow and the Rust 1.88 MSRV pipeline passed on the exact release commit.
- Release evidence includes provenance, a release manifest, SBOM and complete SHA-256 checksums; registry status and source-only Rust modules are tracked in [README installation](README.md#installation) and [release closeout](docs/V4_RELEASE.md).
- No production-readiness claim, no FIPS validation, external audit pending.

## v4.1.1 — historical published release (2026-10-22; provenance caveat)

- Integrates the local implementations for issues #64–#71: PQC X.509 issuer, OCSP/CRL, ACME/EST/CMPv2 enrollment, PKCS#11 and M-of-N ceremonies, RFC 3161 timestamping, tenant-scoped HA/recovery, RBAC/encrypted backups/audit logging, and the opt-in native ML-KEM/ML-DSA production path.
- Bumps the Rust workspace, Python extension, and versioned SDK manifests/runtime pins to 4.1.1. The Rust workspace resolves offline with the updated lockfile.
- Adds issue-specific implementation/verification notes under `docs/security/` and records the native-backend limitations: it remains opt-in, multi-hour fuzz soaks and the current-SHA hosted performance gate still require CI evidence, and an independent external audit remains open.
- Publication status: the GitHub release and multiple ecosystem packages are available. However, the `v4.1.1` Git tag was moved to current `main` without regenerating the existing release binaries, checksums, SBOM and provenance manifest. The manifest still identifies commit `5dd564d`; do not assume those release assets describe the current tag. See the current status and installation matrix in `README.md`.

## v4.1.0 — stable line release (2026-10-19)

- Version bump: the workspace and every published crate move from 2.0.0 to **4.1.0**, the stable release line of the V4 work.
- PR [#55](https://github.com/lecodev-26/nexus-q/pull/55) wires the native backend into `nexusq-core` behind an explicitly opt-in `native-backend` feature (ML-KEM-768/1024, hybrid encapsulation, ML-DSA-65). RustCrypto remains the default on every production call path; the CLI, the server and the SDKs never enable the feature.
- All PR review gates are green on the PR's final head commit: the production-path benchmark passed the unchanged 1.5× median-and-p95 gate (three replicas), the constant-time valgrind harness, cargo audit, upstream func/KAT/ACVP and the vendored-source identity checks pass, and cross-config compatibility (native ↔ RustCrypto) is covered by tests.
- Error-handling hardening on the native paths: signing, vault, ML-DSA and ML-KEM key-generation failures propagate as errors; the hybrid X25519 ephemeral path returns `KemError` instead of panicking, and low-order X25519 peer keys are rejected identically in every configuration (constant-time check).
- Added the tag-gated `v4.1.0` release workflow (full release gate: fmt/check/clippy/tests debug+release, SDK smoke, reproducible packaging, checksums, CycloneDX SBOM, provenance, cross-platform builds) and the release notes in `docs/V4_RELEASE.md`.
- **Honest caveats, unchanged:** the native backend remains experimental and opt-in; no FIPS 140-3 validation or PCT; the Phase 21 independent external audit remains open — this release is ready for that final audit; the two four-hour fuzz soaks must be executed and confirmed green on the exact merged SHA before the release tag is cut.
- Post-release additions to the 4.1.0 registry line: the `nexusq` metacrate on crates.io (one `cargo add nexusq` pulls in `nexusq-core`, `nexusq-kernels`, `nexusq-ml-kem`, `nexusq-ml-dsa`) and the multiplatform PyPI wheels for the existing 4.1.0 Python package (macOS x86_64/ARM64, Linux ARM64, Windows x86_64, built from the same 4.1.0 source via the matrix workflow restored from `19ff0da`). The sdist and the Linux x86_64 wheel are unchanged.
- Post-release SDK additions (4.1.0 line): new thin bindings over the C SDK for TypeScript/Node.js (koffi), Java (JNA), Kotlin (JNA), C#/.NET (P/Invoke), Swift (Swift Package Manager system-library target) and Dart (dart:ffi), each with a vault/version surface and a smoke test (Java, Dart and Swift additionally ship unit test suites), all verified locally against `libnexusq` and wired into the SDK CI matrix (`bindings/typescript`, `bindings/java`, `bindings/kotlin`, `bindings/dotnet`, `bindings/swift`, `bindings/dart`). At the initial release cut, registry publication was pending; the 4.1.0 TypeScript, Java, Kotlin, Swift and Dart packages were subsequently published. NuGet remains pending successful end-to-end OIDC verification. These 4.1.0 artifacts are a historical record separate from the later v4.1.1 release.


All notable changes are recorded here. The project remains under active engineering. Publication does not imply independent audit, certification, or a blanket production-readiness claim; see the release caveats above.

## v3.0.0 — engineering release (2026-10-09)

- Integrated the consolidated `nexusqv3` implementation into `main` via [PR #45](https://github.com/lecodev-26/nexus-q/pull/45).
- V3 Incremental CI and PQC Benchmark Arena passed on commit `1b03d682cdc63a2e80e1204241789e31014f44c6`.
- Improved Arena reproducibility, per-operation sampling and normalized evidence metadata; corrected profile/LTO diagnostics and the V2 release checksum asset glob.
- Preserved raw benchmark, security-diagnostic and environment artifacts with SHA-256 checksums.
- Recorded the V1/V3 latency observations and the project decision to retain zeroization/security hardening while accepting the measured performance tradeoff. Causal attribution to SHA3/SHAKE zeroization is not established.
- **Validation caveat:** post-merge `main` CI and its four-hour vault/envelope fuzz soaks are a separate gate and must be reviewed after completion. This engineering release is not an independent audit, certification, production-readiness claim, or registry publication.

## v2.0.0 — final engineering line

- Completed the V2-10 PQC Benchmark Arena performance gate.
- Completed the V2-11 reproducible release-candidate gate with SBOM, checksums, provenance and cross-platform/SDK validation.
- Completed the V2-12 final release gate at version `2.0.0`.
- Added final GitHub release automation with tag-gated publication and build-provenance attestation.
- PR #37 completed the V2 integration into `main`; post-merge `main` CI is the final validation checkpoint before the public GitHub release is created.
- Downstream registry publication, independent audit/certification and commercial-readiness claims remain separate operations.

## Unreleased — post-v2 integration

- Completed PR #37, integrating the frozen V2 engineering line into `main` after the required compatibility CI passed.
- The remaining release-control step is the post-merge `main` CI validation; no package-registry publication is implied.


### Security and due diligence
- Added the V2 security regression/fuzzing gate with 5-minute fuzz verification runs for the V2 and main security workflows.
- Added security follow-up documentation for hardware-provider limitations,
  hybrid-KEM terminology and audit-event completeness.
- Added a repository security policy with coordinated disclosure guidance,
  response targets and explicit certification/audit claim limitations.
- Added contributor/security-sensitive development guidance.

### Correctness and interoperability
- Added the V2 correctness/interoperability regression suite and vendored
  Wycheproof vector coverage for the patched ML-KEM dependency.

### Performance engineering
- Added reproducible V2 benchmark/profile evidence and retained measured
  ML-KEM, ML-DSA and repeated-verification optimizations only where evidence
  justified keeping them.
- Defined the V2 backend/primitive strategy and retained portable scalar
  fallback as the production portability baseline.

## v1.0 engineering baseline

The v1.0 engineering baseline is frozen as the reference point for V2 work.
It is not a claim that a stable public package release has been published.
See `docs/V1_BASELINE.md` and `docs/V2_BENCHMARK_BASELINE.md` for evidence.
### V2 performance closure record

- Added docs/V2_PERFORMANCE_RESULTS.md with final V1/V2 Arena measurements, exact ratios, methodology, and retained GitHub Actions artifacts.
- Recorded that V2 does not claim validated performance leadership over V1: corrected runs produced geometric means of 0.885 and 1.0647513576 V2/V1.
- Deferred unresolved performance investigation to V3 without weakening V2 security hardening or modifying cryptographic code to force a benchmark pass.
