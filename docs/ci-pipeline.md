# NEXUS-Q GitHub Actions architecture

This document describes the workflow configuration in .github/workflows/. Workflow triggers are authoritative: a workflow listed below does not run on every Pull Request unless its YAML explicitly configures that trigger.

## Automatic Fast CI

.github/workflows/ci.yml is named **NEXUS-Q Fast CI**. It runs on pushes to main, pull requests targeting main (opened, synchronized, reopened, or marked ready for review), and manual workflow_dispatch with an optional ref or commit SHA.

The workflow checks out recursive submodules and uses Rust 1.88.0 with rustfmt and Clippy. Its workspace job first enforces the repository-wide unsafe-code `// SAFETY:` source policy with `.github/scripts/check-unsafe-policy.py`, then runs:

1. `python3 .github/scripts/check-unsafe-policy.py`
2. `cargo fmt --all -- --check`
3. `cargo check --workspace --exclude nexusq-py --all-targets --locked`
4. `cargo clippy --workspace --exclude nexusq-py --all-targets --locked -- -D warnings`
5. `cargo test --workspace --exclude nexusq-py --locked`

A successful run is evidence that these configured steps passed for the exact checked-out revision. Coverage is a separate scheduled/manual workflow; it is not part of the per-PR Fast CI gate. Its thresholds are independently enforced whenever that workflow runs. It does not establish that every standalone crate, SDK, fuzz target, platform, release path, or manually dispatched workflow passed. It is not an independent security audit, certification, or production-readiness assessment.

## Specialized workflows and their triggers

These workflows are separate from Fast CI. The trigger column reflects the workflow YAML currently in this repository; inspect that YAML for exact inputs, matrices, and job-level conditions before dispatching or relying on a result.

| Workflow | Trigger | Purpose / boundary |
|---|---|---|
| cargo-audit.yml | Dependency-input/policy paths on PRs and pushes, weekly schedule, or manual dispatch | Pinned cargo-audit gate across all three committed lockfiles, with expiring exception metadata and a controlled vulnerable-dependency rejection check. |
| audit-ci.yml | Manual dispatch | Supplemental manually triggered cargo-audit and cargo-deny checks across the committed lockfiles. |
| cargo-deny.yml | Cargo manifests/lockfiles or deny policy on PRs and pushes, or manual dispatch | Enforces graph-aware advisory, license, crate-ban, duplicate-version, and source policies across the root workspace and separately locked native workspaces; includes a controlled policy-violation check. The cargo-audit.yml workflow additionally audits every committed lockfile directly. |
| supply-chain-audit.yml | Weekly schedule or manual dispatch (repository-wide inventory is intentionally not run on every PR) | cargo-vet trust policy plus a cargo-geiger JSON inventory across the root, native-backend, and Arena runner workspaces. |
| security-ci.yml | Manual dispatch | Repository security/data-contract checks, secret scanning, and related security validation. |
| dylint-crypto.yml | Changes to Dylint rules or crypto-sensitive crate paths, or manual dispatch | Pinned-nightly semantic crypto lints; intentionally avoids running for unrelated Rust changes. See [Dylint crypto rules](security/DYLINT_CRYPTO_RULES.md). |
| playground-wasm.yml | Relevant paths on PRs/pushes: lightweight validation only. Full generation: manual dispatch only | PR/push runs validate the committed package/manifest input digest without rebuilding (`--committed-only`), compile the bridge for `wasm32-unknown-unknown`, and dry-run the npm staging package. A manual `workflow_dispatch` runs the pinned A/B reproducible generation, native/browser/smoke tests, and bundle assembly; attestation is delegated to `playground-wasm-attest.yml` (see below); this workflow holds no attestation permissions on any ref. Generation/bundle/attestation jobs use `ubuntu-24.04` (major version pinned, runner-image updates not frozen) and full-SHA-pinned actions. The committed manifest predates `generation_parameters` (original input-only digest, no retroactive attribution); validation strictly checks the current generate job against its declared tools and expected pinned refs, and the next manual regeneration binds the effective parameters into the digest. Actions never commits regenerated artifacts; a maintainer downloads the rebuilt artifact and commits it with a regenerated `build-info.json`. |
| playground-wasm-attest.yml | `workflow_run` completion of playground-wasm.yml on `main` | Trusted attestation boundary: GitHub executes `workflow_run` workflows from the default-branch definition, so a producing branch cannot alter the conditions or obtain permissions. Sole holder of `id-token`/`attestations` write permissions; attests only after a successful manual dispatch on `main` in this repository, downloading the bundle from that exact run. Takes effect once on `main`. |
| xks-hsm-ci.yml | Changes to HSM/XKS crates, XKS docs, Cargo manifests/lockfile, or workflow | SoftHSM integration and AWS XKS v1 conformance checks. |
| docs-links.yml | Changes to README.md, CONTRIBUTING.md, SUPPORT.md, docs/user/**, the checker, or workflow | Dependency-free Python check that validates relative Markdown links in contributor and user docs (broken links exit 1 with file, line and missing target). |
| miri.yml | Relevant pull requests, weekly schedule, or manual dispatch | Pinned-nightly Miri run for Rust-side C ABI pointer/string tests; uploads its console output. See [Miri memory-safety checks](security/MIRI.md) for coverage and exclusions. |
| coverage.yml | Weekly schedule or manual dispatch | Measures root Rust workspace line coverage, uploads per-file HTML/LCOV reports, and enforces versioned global and critical-module thresholds. See [Rust workspace test coverage](security/COVERAGE.md) for scope and exclusions. |
| correctness-interoperability.yml | Manual dispatch | Additional correctness, interoperability, and official/vendored vector suites. |
| fuzz-nightly.yml | Weekly schedule or manual dispatch | Per-target 10-minute campaigns for all registered Rust fuzz targets; restores and updates target corpora and uploads corpus/crash artifacts for 90 days. See [Rust fuzzing guide](../fuzz/README.md). |
| fuzz-soak.yml | Manual dispatch | Longer sequential fuzz campaigns; not equivalent to compiling the fuzz harness. |
| native-backend-gate.yml | Manual dispatch | Native backend (default since #245) provenance, differential/constant-time checks, and performance gates. |
| native-backend-aa-control.yml | Manual dispatch | Informational A/A control for hosted-runner benchmark noise. |
| native-assembly-ci.yml | Manual dispatch | Specialized kernel/assembly, formatting, documentation, and unsafe-boundary checks. |
| sdk-ci.yml | Manual dispatch only | C/C++ and retained legacy-binding checks; excluded from routine PR validation. |
| sdk-runtime.yml | Manual dispatch or reusable workflow call | Default RustCrypto C ABI runtime artifacts; not automatically published. |
| native-runtime.yml | Manual dispatch or reusable workflow call | Portable-C native-provider runtime artifacts across targets; not automatically published. |
| pqc-arena.yml | Manual dispatch | PQC Arena registry, runner, schema, and benchmark evidence validation. |
| benchmarks.yml | Manual dispatch | Cross-platform core benchmark runs and reproducibility metadata. |
| hybrid-benchmark.yml | Manual dispatch | Production hybrid ML-KEM-768/X25519 benchmark evidence. |
| ai-audit-validation.yml | Push to main or PR, limited to security-audit/workflow paths | Lightweight validation for AI-assisted audit tooling; this is a separate automatic check when its path filters match. |
| ai-security-audit.yml | Manual dispatch | AI-assisted static security audit workflow, with selectable audit profile. |
| publish-packages.yml | Manual dispatch | Explicitly confirmed Rust crates.io publication from an already released annotated version tag. |
| publish-nuget.yml | Manual dispatch | Explicitly confirmed NuGet publication using GitHub Actions OIDC and validated RustCrypto runtime artifacts. |
| v4-release.yml | Manual dispatch | Release evidence build/dry-run; actual GitHub Release publication requires a separate explicit input and exact annotated version tag. |

The specialized manual workflows do not automatically run on every PR. Reusable workflows run only when called by another workflow. A workflow being present does not mean it has run for a given PR or commit.

## PR validation discipline

1. Open a focused PR against main and describe scope, motivation, security/correctness impact, compatibility, tests, and limitations.
2. Wait for required Actions checks to finish.
3. Confirm the successful run corresponds to the latest PR HEAD SHA, not an earlier push.
4. Inspect failed logs and fix the root cause; do not weaken checks.
5. Respond to review comments and push follow-up commits as needed.
6. A maintainer merges when ready. Contributors must not merge their own PR unless explicitly authorized.

Do not claim a manual security, fuzz, benchmark, SDK, or release workflow passed unless it was dispatched and its run and exact revision were checked.

## Publication and security boundaries

- No registry publication is triggered by an ordinary push, PR, or successful Fast CI run.
- Rust crate publishing defaults to a no-op unless the operator explicitly sets the confirmation input. Historical binding registries are excluded from routine publication.
- Package publication is restricted by configured release/tag and provenance checks; inspect the current workflow before preparing a release.
- NuGet uses OIDC; do not add a long-lived NuGet API key to repository secrets.
- The ordinary SDK runtime contains the default native provider since #245; `--no-default-features` builds are the RustCrypto fallback.
- A green CI or benchmark result is evidence only for the checks actually run. It is not proof of FIPS validation, production readiness, or a completed independent audit.

The workflows are intentionally separated so expensive jobs run only when requested and results remain attributable to the exact selected ref.
