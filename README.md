<div align="center">

<table align="center" border="0">
<tr>
<td><img src="assets/nexusqlogo.png" alt="NEXUS-Q logo" width="144"></td>
<td><strong>NEXUS-Q is an open-source post-quantum cryptographic engine written in Rust</strong></td>
</tr>
</table>

<img src="assets/nexus-q-banner-animado.svg" alt="NEXUS-Q animated post-quantum cryptographic security engine banner" width="100%">

[![Fast CI](https://github.com/lecodev-26/nexus-q/actions/workflows/ci.yml/badge.svg)](https://github.com/lecodev-26/nexus-q/actions/workflows/ci.yml)
[![Dependency audit (manual)](https://github.com/lecodev-26/nexus-q/actions/workflows/audit-ci.yml/badge.svg)](https://github.com/lecodev-26/nexus-q/actions/workflows/audit-ci.yml)
[![Architecture diagram](https://gitdiagram.com/diagram-badge.svg)](https://gitdiagram.com/lecodev-26/nexus-q?utm_source=readme&utm_medium=badge)

<a href="https://nexus-q.link"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/dark/b-site.svg"><img src="assets/light/b-site.svg" alt="Project website" width="96"></picture></a>&nbsp;<a href="https://github.com/lecodev-26/nexus-q/releases/latest"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/dark/b-rel.svg"><img src="assets/light/b-rel.svg" alt="Releases" width="104"></picture></a>&nbsp;<a href="docs/user/README.md"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/dark/b-docs.svg"><img src="assets/light/b-docs.svg" alt="Documentation" width="151"></picture></a>&nbsp;<a href="SECURITY.md"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/dark/b-sec.svg"><img src="assets/light/b-sec.svg" alt="Security policy" width="154"></picture></a>

**Protecting data, keys, and identities with standardized cryptography and an auditable security workflow.**<br>A plain-language tour of the project lives on the website: [nexus-q.link](https://nexus-q.link).

</div>

> **Current project status (checked 2026-12-11):** NEXUS-Q v4.2.0 is the current release. Audit-Ready Release. No production-readiness claim, no FIPS validation, external audit pending. Registry availability and release provenance are documented separately. Since #245 the native ML-KEM/ML-DSA backend is the default path in core, CLI and server (unreleased; v4.2.0 still defaults to RustCrypto), with a `--no-default-features` RustCrypto fallback.

> **v4.2.0 release status (2026-12-11):** **Audit-Ready Release. No production-readiness claim, no FIPS validation, external audit pending.** The release evidence and limitations are documented in `docs/V4_RELEASE.md`; registry availability is not proof of build provenance for every ecosystem package.

## When to use NEXUS-Q — and when not to yet

**Use NEXUS-Q when you want a self-hosted Rust toolkit to start a post-quantum migration without assembling five separate libraries:** inventory classical cryptography with [`nexusq inventory`](docs/INVENTORY.md), run hybrid TLS 1.3 (X25519MLKEM768) through the server/proxy paths, manage an encrypted vault and key lifecycle from the CLI or library, and try ML-KEM/ML-DSA in the [browser Playground](https://nexus-q.link/playground). It is a practical option to evaluate and pilot when you can perform your own security review and want your server, keys and data under your control.

**Do not choose it yet if you require a FIPS-validated cryptographic module, an independently audited product, or a formally verified primitive.** NEXUS-Q does not claim any of those today, and regulated production use requires your own review. For a validated module, evaluate AWS-LC / aws-lc-rs; for a formally verified primitive, evaluate libcrux. Hybrid TLS also needs precise wording: X25519MLKEM768 provides hybrid key establishment, while certificate authentication remains classical unless a documented dual-certificate mode is used and verified by the relying party.

Start with the [migration guide](docs/user/MIGRATION.md), [inventory documentation](docs/INVENTORY.md), [threat model](docs/THREAT_MODEL.md) and [security policy](SECURITY.md), then check the capability and maturity matrix below before integrating it.

## Quick navigation

| Start here | Explore deeper |
|---|---|
| [Packages & SDKs](#packages--sdks) · [Overview and design](#overview) · [Desktop applications](#desktop-applications) · [Cryptography](#cryptography) · [Quick start](#quick-start) | [Architecture](docs/ARCHITECTURE.md) · [Threat model](docs/THREAT_MODEL.md) · [Security model](docs/SECURITY_MODEL.md) |
| [Benchmarks and measured results](#benchmarks) · [Installation](#installation) | [Benchmark Arena and methodology](arena/README.md) · [Benchmark index](BENCHMARKS.md) · [Performance reports](docs/performance/) |
| [Project status and versions](#status) · [Security and assurance](#security-and-assurance) | [Roadmap](docs/ROADMAP.md) · [Release notes](docs/V4_RELEASE.md) · [Security policy](SECURITY.md) |
| [Documentation index](#documentation) · [Contributing](#contributing) · [Contributors](#contributors) · [License](#license) | [Website](https://nexus-q.link) · [Releases](https://github.com/lecodev-26/nexus-q/releases) · [Discussions](https://github.com/lecodev-26/nexus-q/discussions) |

### Project at a glance

| Item | Current project position |
|---|---|
| Language | Rust, edition 2024 |
| Current `main` toolchain | MSRV Rust 1.88 (standalone ML-KEM/ML-DSA 1.85); official builder Rust 1.100.1 — see [toolchain policy](docs/TOOLCHAIN_POLICY.md) |
| Cryptography | Standardized classical and post-quantum primitives; see [Cryptography](#cryptography) and [`docs/CRYPTOGRAPHY.md`](docs/CRYPTOGRAPHY.md) |
| Default implementation path | Native ML-KEM/ML-DSA backend (#245, unreleased); `--no-default-features` selects the RustCrypto fallback |
| Interfaces | Rust library, CLI and server; experimental WebAssembly package for the web; C ABI for native interoperability |
| License | MIT OR Apache-2.0 |
| Assurance boundary | Security CI, fuzz targets and documented threat model; no independent external audit or certification claimed |

## Packages & SDKs

NEXUS-Q is distributed through two public package ecosystems, plus a native interoperability layer. Each distribution has its own version line: do not infer one package's version or maturity from another.

| Distribution | Package | Version | Install | Maturity |
|---|---|---|---|---|
| **NEXUS-Q for Rust** | Library, CLI and server on [crates.io](https://crates.io/crates/nexusq) | `4.2.0` | `cargo install nexusq-cli --version 4.2.0` | Primary, actively maintained distribution |
| **NEXUS-Q for Web** | [`@nexusq/wasm`](https://www.npmjs.com/package/@nexusq/wasm) on npm | `0.1.0` | `npm install @nexusq/wasm` | Independent, experimental WebAssembly distribution |
| **Native interoperability** | C ABI (`nexusq-c`) and C++ wrapper (`nexusq-cpp`) in this repository | Workspace `4.2.0` | Build from source | Low-level interoperability; no prebuilt SDK runtime binaries in the v4.2.0 GitHub release |

### NEXUS-Q for Rust

The Rust distribution is the main product surface: the `nexusq` library metacrate, the `nexusq` CLI (`nexusq-cli`) and the authenticated HTTP server (`nexusq-server`), published on crates.io at version `4.2.0`. See [Installation](#installation) for the individual crates.

### NEXUS-Q for Web

[`@nexusq/wasm@0.1.0`](https://www.npmjs.com/package/@nexusq/wasm) is a new, independent npm distribution of the Rust core compiled to WebAssembly, with its own SemVer line. It is not one of the earlier language SDKs and does not inherit their packaging or versioning.

```bash
npm install @nexusq/wasm
```

It targets browsers and web bundlers and exposes Sealed v1 recipient encryption plus ML-DSA-65 and an educational pure ML-KEM-768 demonstration API. It is **experimental and not production-ready**: Sealed v1 does not authenticate the sender, there is no key persistence or private-key import/export, the ML-KEM demonstration API exposes the shared secret to JavaScript, Node.js is not a declared compatible runtime, and there is no independent external audit or FIPS validation. Read the [WASM package documentation](docs/playground/wasm-poc.md) before integrating it.

### Native interoperability

The C ABI and the thin C++ wrapper over it are retained for native integration. They expose only the operations implemented by the C API — not the full Rust surface — and are built from source; no prebuilt SDK runtime binaries are distributed with the v4.2.0 GitHub release, and no C ABI stability commitment is made. Earlier language SDKs remain in maintenance mode and are not part of the Rust or Web distributions above, with one exception: Python was reactivated on 2026-12-18 as an active product in development under its [governance and API contract](docs/python/README.md); its first complete release is targeted at 4.2.0 and has not shipped yet.

## Capability and maturity matrix

This is a quick orientation, not a substitute for the per-module documentation or release provenance. “Available” means the repository has an implemented path; it does not imply independent audit or certification.

| Status | Capability | Qualification |
|---|---|---|
| Available | Rust core, CLI, server, vault/storage workflows, policy checks and audit logging | Rust is the primary, actively maintained development and release ecosystem. |
| Experimental | `@nexusq/wasm` WebAssembly package for browsers and web bundlers | Independent npm distribution at `0.1.0`; Sealed v1 does not authenticate the sender, keys are ephemeral, Node.js is not declared compatible, and it is not production-ready. See [Packages & SDKs](#packages--sdks). |
| Available | Standardized cryptographic algorithms via the default RustCrypto path, including ML-KEM/ML-DSA capability in the project | Algorithm support at the library level does not mean every CLI command or SDK exposes every operation. |
| Available | Native ML-KEM/ML-DSA backend (`native-backend`, default since #245) | Default in core, CLI, server, C ABI and metacrate; RustCrypto fallback via `--no-default-features`; not independently audited. See [native backend notes](docs/performance/NATIVE_BACKEND_FEATURE.md). |
| Integration-specific | HSM module and hardware-provider abstractions | Do not infer that a particular HSM, TPM, Secure Element or enclave is supported or provides hardware isolation without checking the relevant adapter and deployment docs. |
| Planned / target-dependent | Hardware-backed isolation and platform-specific integrations | Treat roadmap entries as plans until an implementation, supported device matrix and CI evidence are linked. |

## Security model at a glance

| Question | Current documented position | Important limit |
|---|---|---|
| Which adversaries are considered? | Network attackers and local unprivileged attackers, with trust boundaries detailed in the [threat model](docs/THREAT_MODEL.md). | A compromised endpoint, privileged attacker or malicious build/release infrastructure can defeat assumptions; consult the full threat model. |
| What happens if vault files are stolen? | Vault data is encrypted at rest and key material is managed through the vault/key lifecycle. | Protection depends on password strength, correct deployment and the attacker not obtaining unlock secrets or process memory. |
| What if the device is already compromised? | Zeroization, policy checks and audit controls provide defense-in-depth. | They do not guarantee protection from an attacker controlling the running process, OS or privileged account. |
| What if a password is lost? | Follow the documented backup and recovery procedures for the configured vault. | Do not assume a password reset or recovery path can recover cryptographic secrets; keep verified backups and test recovery before production use. |
| Has an external audit or certification been completed? | No independent external audit or FIPS 140-3 / Common Criteria certification is claimed. | Automated tests, fuzzing, CI, benchmarks and package publication are not substitutes for independent review. |
| Are all dependency advisories resolved? | Dependency scanning is part of the security workflow. | `RUSTSEC-2023-0071` for `rsa` remains a documented exception in [audit configuration](.cargo/audit.toml) and [`deny.toml`](deny.toml); review current CI and advisory status. |

## Modules and interfaces

NEXUS-Q is a Rust-first project. Rust owns the cryptographic core, CLI, server and primary supported application interfaces, and remains the main actively maintained ecosystem. The experimental `@nexusq/wasm` package is a separate, independently versioned WebAssembly distribution of that core for the web; it does not make the earlier language SDKs actively maintained again. C/C++ and native assembly remain low-level interoperability or implementation components; they are not separate primary SDK products.

| Area | Main components | Purpose / boundary |
|---|---|---|
| Core and primitives | `nexusq-core`, `nexusq-kernels`, `nexusq-ml-kem`, `nexusq-ml-dsa` | Core security logic and algorithm-focused crates |
| Application interfaces | `nexusq`, `nexusq-cli`, `nexusq-server` | Aggregate Rust API, command-line interface, authenticated HTTP service |
| Web distribution | `@nexusq/wasm` (npm), `nexusq-wasm` (workspace crate) | Experimental browser/bundler bindings over the Rust core; independently versioned npm package, ephemeral keys, no sender authentication in Sealed v1 |
| Native interoperability | `nexusq-c`, `nexusq-cpp`, native assembly | C ABI and C++ wrapper for native integration; assembly is an implementation detail of explicitly selected native components |
| Optional services | `nexusq-admin`, `nexusq-enrollment`, `nexusq-ha`, `nexusq-hsm`, `nexusq-ocsp`, `nexusq-pki-cluster`, `nexusq-tsa`, `nexusq-x509` | Administration, enrollment, high availability, hardware integration and PKI-related modules; consult individual docs for operational scope |
| Performance evidence | `arena/`, `BENCHMARKS.md`, `docs/performance/` | Benchmark adapters, methodology, measured reports and historical engineering decisions |

The repository already includes visual assets for the architecture flow, project overview and benchmark comparisons. Benchmark visuals are based on the documented measurements; consult the accompanying tables and run-specific notes rather than treating a graphic as a standalone performance guarantee.

## Architecture at a glance

The [NEXUS-Q architecture diagram](https://gitdiagram.com/lecodev-26/nexus-q) provides a navigable, repository-derived map of the project's major components and their relationships. It is intended as an entry point for readers exploring the codebase; the maintained [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) remains the authoritative description of module boundaries, dependency rules and system design.

At a high level, the diagram groups the system into four complementary areas:

- **User interfaces:** the Rust command-line application and HTTP server provide the supported application entry points. The C ABI is retained for native interoperability.
- **Core security:** the vault lifecycle coordinates protected operations and key state. Policy evaluation governs whether operations are permitted; identity records, audit logging, hardware abstractions and encrypted-file operations provide supporting security capabilities.
- **Cryptographic primitives:** ML-KEM and ML-DSA supply post-quantum cryptographic functionality, with crypto kernels and backend integrations providing the implementation layer. The native backend is the default path for ML-KEM-768/1024 and ML-DSA-65; `--no-default-features` selects the RustCrypto fallback (required on wasm32).
- **PKI and supporting services:** certificate enrollment, X.509 support, OCSP, PKI clustering, administration, timestamping and external-key-provider integration extend the engine with infrastructure and operational workflows. Their availability and deployment requirements are component-specific.

The diagram is a high-level codebase map, not a deployment topology, a guarantee that every integration is enabled, or a security certification. In particular, optional backends and service integrations should be treated according to their individual maturity and configuration. For implementation details and the precise dependency rules, start with [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), then consult the [threat model](docs/THREAT_MODEL.md) and [security model](docs/SECURITY_MODEL.md).



<div align="center">

<picture><source media="(prefers-color-scheme: dark)" srcset="assets/dark/h-overview.svg"><img src="assets/light/h-overview.svg" alt="Overview" width="100%"></picture>

</div>


## Desktop applications

NEXUS-Q also powers independent desktop applications that bring its cryptographic capabilities to everyday workflows. Each application has its own repository, interface, release process and security documentation. They are separate products—not modules bundled into this engine repository.

<table>
<tr>
<td align="center" valign="top" width="50%">
<a href="https://github.com/lecodev-26/nexus-q-vault">
<img src="assets/apps/nexus-q-vault-logo.png" alt="NEXUS-Q Vault logo" width="180">
</a>
<h3><a href="https://github.com/lecodev-26/nexus-q-vault">NEXUS-Q Vault</a></h3>
<p>A local-first desktop vault for encrypting files and folders, managing vault data, and creating separately encrypted recovery backups. Its cryptographic operations are delegated to the NEXUS-Q Rust engine.</p>
<p><a href="https://github.com/lecodev-26/nexus-q-vault">Explore the repository</a></p>
</td>
<td align="center" valign="top" width="50%">
<a href="https://github.com/lecodev-26/nexus-q-sign">
<img src="assets/apps/nexus-q-sign-logo.png" alt="NEXUS-Q Sign logo" width="220">
</a>
<h3><a href="https://github.com/lecodev-26/nexus-q-sign">NEXUS-Q Sign</a></h3>
<p>A local-first desktop application for detached document signing and verification. It uses ML-DSA-65 through the NEXUS-Q cryptographic library and stores signatures in separate <code>.nqsig</code> files.</p>
<p><a href="https://github.com/lecodev-26/nexus-q-sign">Explore the repository</a></p>
</td>
</tr>
<tr>
<td align="center" valign="top" width="50%">
<a href="https://github.com/lecodev-26/nexus-q-password">
<img src="assets/apps/nexus-q-password-logo.png" alt="NEXUS-Q Password logo" width="180">
</a>
<h3><a href="https://github.com/lecodev-26/nexus-q-password">NEXUS-Q Password</a></h3>
<p>A local-first desktop password manager for generating strong passwords and managing credentials in a locally encrypted vault, protected with Argon2id and XChaCha20-Poly1305. No cloud account or network connection is required.</p>
<p><a href="https://github.com/lecodev-26/nexus-q-password">Explore the repository</a></p>
</td>
<td align="center" valign="top" width="50%">
<a href="https://github.com/lecodev-26/nexus-q-share">
<img src="assets/apps/nexus-q-share-logo.png" alt="NEXUS-Q Share logo" width="180">
</a>
<h3><a href="https://github.com/lecodev-26/nexus-q-share">NEXUS-Q Share</a></h3>
<p>A local-first desktop application for encrypting files into <code>.nqshare</code> containers with Argon2id and XChaCha20-Poly1305, and sending them directly over a trusted local network. No server stores your content in the clear.</p>
<p><a href="https://github.com/lecodev-26/nexus-q-share">Explore the repository</a></p>
</td>
</tr>
</table>

For installation instructions, platform availability, screenshots, security limitations and release status, visit each application's repository. Their documentation is maintained independently so that product-specific information stays accurate.


## Overview

NEXUS-Q is a post-quantum cryptographic security engine designed to protect:

| 🔒 Data | 🗝️ Keys | 🪪 Identities |
|---|---|---|
| Authenticated encryption of files and streams. | Full lifecycle management: generation, rotation, revocation, destruction. | Digital signatures and verifiable credentials. |

It is intended as a cryptographic/security engine for applications and servers. The repository also defines hardware-provider abstraction points for future TPM, HSM, Secure Element, enclave and RISC-V integrations; the default software backend does not itself provide hardware isolation.

<div align="center">

<picture><source media="(prefers-color-scheme: dark)" srcset="assets/dark/h-how.svg"><img src="assets/light/h-how.svg" alt="How it works" width="100%"></picture>

</div>

<div align="center">

<picture><source media="(prefers-color-scheme: dark)" srcset="assets/dark/flow.svg"><img src="assets/light/flow.svg" alt="Unlock the vault, manage keys, encrypt or sign, enforce policy, audit everything" width="100%"></picture>

</div>

Every operation goes through the same building blocks: a password unlocks an encrypted vault (format F-01, atomic writes), keys are managed through their full lifecycle, data is protected with envelope encryption (format F-02), a deny-by-default policy engine gates actions, and security-relevant events go to an HMAC-authenticated audit log with rollback anchoring.

<div align="center">

<picture><source media="(prefers-color-scheme: dark)" srcset="assets/dark/h-principles.svg"><img src="assets/light/h-principles.svg" alt="Design principles" width="100%"></picture>

</div>

1. **We do not invent cryptography.** Only standardized algorithms and maintained cryptographic libraries; dependency audit status is documented explicitly.
2. **Library-first.** The core is a Rust library; the CLI and server are supported application layers.
3. **Hardware-agnostic boundary.** Hardware-provider interfaces are separated from the software backend; concrete hardware isolation is only claimed when a provider is implemented and tested.
4. **Zeroization.** Secrets are wiped from memory when no longer needed.
5. **Auditability.** Auditable security state changes and cryptographic actions are recorded in a tamper-evident, HMAC-authenticated log.
6. **Security from the ground up.** Threat model and cryptographic rules before code.

<div align="center">

<picture><source media="(prefers-color-scheme: dark)" srcset="assets/dark/h-layout.svg"><img src="assets/light/h-layout.svg" alt="Repository layout" width="100%"></picture>

</div>

| Component | What it is |
|---|---|
| `crates/nexusq-core` | The library. All cryptography, vault, key management, identity, policy, storage and hardware abstraction live here. |
| `crates/nexusq-cli` | The `nexusq` binary. A thin wrapper over the library; no cryptography. |
| `crates/nexusq-server` | The `nexusq-server` binary and authenticated HTTP service. |
| `crates/nexusq-c` · `crates/nexusq-cpp` | The native C ABI and C++ interoperability wrapper. |
| `arena/` | The PQC Benchmark Arena: pinned external implementations and normalized JSONL output. |
| `fuzz/` · `artifact-archive/` | Fuzz targets and the archived V1/V2/V3 evidence with SHA-256 manifests. |
| `docs/` · `deploy/` · `examples/` | Documentation, release packaging and C examples. |

**Current `main` build requirements:** Rust 1.88 or newer (edition 2024, matching the current `Cargo.toml` MSRV) and Git. Published packages may have different source provenance and MSRV; check the specific package metadata when targeting an older toolchain. The C/C++ toolchain is required only when building the native interoperability layer.

**Target platforms:** Linux (x86_64, aarch64); Android / Termux (aarch64); RISC-V (`riscv64gc-unknown-linux-gnu`), build verified; macOS and Windows release builds are validated by the V2 CI/release gate.

<div align="center">

<picture><source media="(prefers-color-scheme: dark)" srcset="assets/dark/h-crypto.svg"><img src="assets/light/h-crypto.svg" alt="Cryptography" width="100%"></picture>

</div>

## Cryptography

| Family | Purpose | Implemented |
|---|---|---|
| Randomness | Entropy for keys, nonces and salts | OS CSPRNG, TRNG support with health checks and mixing |
| Hashing | Digests and commitments | SHA-2, SHA-3 |
| KDF | Passwords and key material to keys | Argon2id, HKDF |
| AEAD | Symmetric authenticated encryption | AES-256-GCM, ChaCha20-Poly1305 |
| KEM | Post-quantum key encapsulation | ML-KEM-768 and ML-KEM-1024, hybrid with X25519 |
| Signatures | Authenticity | Ed25519, ML-DSA-65, SLH-DSA-SHAKE-128f |

The reference document is [`docs/CRYPTOGRAPHY.md`](docs/CRYPTOGRAPHY.md). Planned algorithms must not be described as available until they are implemented and tested.

<div align="center">

<picture><source media="(prefers-color-scheme: dark)" srcset="assets/dark/h-status.svg"><img src="assets/light/h-status.svg" alt="Status" width="100%"></picture>

</div>

## Status

**Completed:**

- Foundation documents, threat model, cryptographic rules.
- Crypto core: ML-KEM-768 hybrid with X25519, AES-256-GCM, ChaCha20-Poly1305, Ed25519, SHA-2, SHA-3, Argon2id, HKDF.
- Key management with full lifecycle.
- Encrypted vault (format F-01) with atomic writes.
- Envelope encryption (format F-02).
- Identities with signing, verification, rotation, revocation and signed credentials.
- Hardware abstraction traits for software, TPM, HSM, Secure Element and RISC-V.
- TRNG support with health checks and mixing.
- Cross-compilation to RISC-V verified.
- Storage: HMAC-authenticated audit log with rollback anchoring, backup bundle, storage DB.
- Policy engine with deny-by-default.
- CLI covering vault, key, data, sign, identity, credential, audit and classical-cryptography inventory commands.

<div align="center">

<picture><source media="(prefers-color-scheme: dark)" srcset="assets/dark/h-bench.svg"><img src="assets/light/h-bench.svg" alt="Benchmarks" width="100%"></picture>

</div>

## Benchmarks

The benchmark tables below intentionally retain the recorded measurements, historical comparisons, and known caveats. They are real project benchmark results, not illustrative figures. Each dataset has its own context: local diagnostics, hosted-runner release gates, and historical Arena runs must not be compared as if they were one controlled experiment.

For reproducibility and fuller context, start with the [PQC Benchmark Arena documentation](arena/README.md), the [benchmark index](BENCHMARKS.md), the [V4 release notes](docs/V4_RELEASE.md), and the linked per-run CI artifacts/reports. Hardware, CPU governor, runner environment, sample count, warmups, comparator versions, and aggregation method matter. Latency ratios are operation-specific; there is no composite score here. Lower latency is better, and a benchmark pass is not an end-to-end application performance or security certification claim.

NEXUS-Q is **not presented as a universal performance leader**. In the 2026-10-21 local x86-64 benchmark, the opt-in native backend was compared with the best eligible per-operation comparator using a matched AWS-LC RNG. Six of nine operations beat the comparator on both median and p95; the other three are close to parity: ML-DSA-65 signing (1.063× median / 1.115× p95), ML-KEM-1024 key generation (1.021× / 1.020×), and ML-KEM-768 key generation (1.015× / 1.013×). This is local diagnostic evidence from an Intel Core i3-N305 with the CPU governor set to `powersave`, not a hosted-runner release benchmark or a universal performance claim. The project owner accepted this result as sufficient to complete Issue [#23](https://github.com/lecodev-26/nexus-q/issues/23), treating 1.00× as an ideal target rather than an absolute closure requirement; the remaining deltas are documented in [`docs/performance/ISSUE_23_FINAL_GATE_AUDIT_2026-10-21.md`](docs/performance/ISSUE_23_FINAL_GATE_AUDIT_2026-10-21.md). The default `nexusq-core` build and CLI use RustCrypto for production call paths; the native path is opt-in and experimental. Lower latency is better.

<div align="center">

<picture><source media="(prefers-color-scheme: dark)" srcset="assets/dark/bars.svg"><img src="assets/light/bars.svg" alt="NEXUS-Q v4.1.0 (opt-in native backend) versus AWS-LC on nine ML-KEM and ML-DSA operations" width="100%"></picture>

</div>

<sub>v4.1.0 stable line, 2026-10-19: official 1.5× median-and-p95 production-path gate (opt-in native backend vs AWS-LC) from the green release CI on the merged v4.1.0 code — three alternating rounds per implementation, pooled medians and nearest-rank p95, 3,000 samples per operation per implementation on an AMD EPYC 7763 CI runner. The full PQC Benchmark Arena run of the same release (241 normalized measurements, eight comparators plus the V1/V1+zeroize/V3 controls) is retained as CI artifacts. Reported without a composite score.</sub>

<div align="center">

<img src="assets/light/benchmark-comparison.svg" alt="Measured median latency ratio for nine NEXUS-Q native-backend operations versus AWS-LC in the v4.1.0 hosted CI run; values below 1.0 mean lower NEXUS-Q median latency for that run" width="100%">

</div>

| Operation | NEXUS-Q | AWS-LC | NEXUS-Q / AWS-LC |
|---|---:|---:|---:|
| ML-KEM-768 keygen | 12.90 µs | 12.33 µs | 1.05× |
| ML-KEM-768 encaps | 12.94 µs | 12.75 µs | 1.01× |
| ML-KEM-768 decaps | 15.38 µs | 15.43 µs | 1.00× |
| ML-KEM-1024 keygen | 18.34 µs | 17.85 µs | 1.03× |
| ML-KEM-1024 encaps | 18.66 µs | 18.56 µs | 1.01× |
| ML-KEM-1024 decaps | 22.01 µs | 22.19 µs | 0.99× |
| ML-DSA-65 keygen | 35.79 µs | 40.00 µs | 0.89× |
| ML-DSA-65 sign | 83.22 µs | 96.57 µs | 0.86× |
| ML-DSA-65 verify | 33.54 µs | 34.31 µs | 0.98× |

<details>
<summary><b>v1.0 Arena baseline (historical)</b></summary>

The v1 baseline was slower than the fastest mature implementations on the measured ML-KEM and ML-DSA operations; closing that gap was the primary engineering target of the V4 line.

<sub>Final v1.0 Arena run, 2026-10-05: 57 normalized measurements from eight implementations on the same x86_64 Linux CI environment, 20 iterations and 3 warmups. Reported without a composite score. Comparators: AWS-LC, Botan, CIRCL, liboqs, OpenSSL, PQ Code Package and RustCrypto KEMs. Raw measurements are retained as CI artifacts.</sub>

| Operation | NEXUS-Q v1 | Best measured comparator | NEXUS-Q v1 / best |
|---|---:|---:|---:|
| ML-KEM-768 keygen | 33.94 µs | AWS-LC, 11.44 µs | 2.97× |
| ML-KEM-768 encaps | 27.97 µs | AWS-LC, 12.11 µs | 2.31× |
| ML-KEM-768 decaps | 34.62 µs | AWS-LC, 15.07 µs | 2.30× |
| ML-KEM-1024 keygen | 53.89 µs | liboqs, 22.60 µs | 2.38× |
| ML-KEM-1024 encaps | 46.05 µs | liboqs, 22.71 µs | 2.03× |
| ML-KEM-1024 decaps | 52.14 µs | liboqs, 25.61 µs | 2.04× |
| ML-DSA-65 keygen | 168.69 µs | AWS-LC, 44.21 µs | 3.82× |
| ML-DSA-65 sign | 600.73 µs | AWS-LC, 134.75 µs | 4.46× |
| ML-DSA-65 verify | 101.20 µs | CIRCL, 22.92 µs | 4.42× |

</details>

<details>
<summary><b>V1 vs V2 (same-runner Arena comparison)</b></summary>

The final benchmark record does not claim a performance improvement over V1. Corrected Arena runs produced geometric means of 0.885 and 1.0647513576 V2/V1, so performance remains an unresolved investigation item rather than a validated regression or improvement. The latest same-runner comparison measured V2 at +0.22% to +52.37% latency versus V1 across the nine NEXUS-Q operations; ML-DSA-65 signing is the dominant outlier at +52.37%.

| Operation | V1 | V2 | V2/V1 | Difference |
| --- | ---: | ---: | ---: | ---: |
| ML-KEM-768 keygen | 49.819 us | 51.185 us | 1.0274 | +2.74% |
| ML-KEM-768 encaps | 45.081 us | 46.063 us | 1.0218 | +2.18% |
| ML-KEM-768 decaps | 54.537 us | 55.997 us | 1.0268 | +2.68% |
| ML-KEM-1024 keygen | 81.264 us | 82.191 us | 1.0114 | +1.14% |
| ML-KEM-1024 encaps | 72.041 us | 73.221 us | 1.0164 | +1.64% |
| ML-KEM-1024 decaps | 83.992 us | 84.859 us | 1.0103 | +1.03% |
| ML-DSA-65 keygen | 283.730 us | 284.344 us | 1.0022 | +0.22% |
| ML-DSA-65 sign | 620.367 us | 945.226 us | 1.5237 | **+52.37%** |
| ML-DSA-65 verify | 181.798 us | 181.479 us | 0.9982 | -0.18% |

These are same-runner reference measurements from the retained Arena JSONL artifacts. The previous corrected run measured 0.885 V2/V1, demonstrating substantial run-to-run variance; V3 therefore begins with profiling and benchmark-variance investigation rather than assuming a single-run regression. See [`docs/V2_PERFORMANCE_RESULTS.md`](docs/V2_PERFORMANCE_RESULTS.md). Performance investigation is intentionally deferred to V3; V2 is not being modified to manufacture a benchmark result.

</details>

<details>
<summary><b>V1 vs V3 (paired investigation)</b></summary>

The paired V1/V3 investigation found median increases of +2.70% to +6.33% across the six measured ML-KEM operations in the recorded hosted-runner experiment; conventional ML-DSA verification was +6.40%, key generation +6.82%, and signing median -0.76%. These are observations from one CI runner and ten paired rounds, not universal performance claims. See [`BENCHMARKS.md`](BENCHMARKS.md) and the [forensic report](arena/results/issue-41-v1-v3-latency-root-cause.md).

The ML-DSA-only zeroize control does not prove SHA3/SHAKE zeroization is the cause of the ML-KEM latency delta. Issue #41 was closed by explicit project decision: V1 prioritizes speed, while V3 retains security hardening and accepts the observed performance cost.

</details>

<details>
<summary><b>V4.1.0 stable line (Arena run and production-path gate)</b></summary>

The v4.1.0 stable line release was validated on `main` with the full PQC Benchmark Arena and the official 1.5× median-and-p95 production-path gate; both are green on the release code (a post-merge compile fix for the pinned Rust 1.85.1 release toolchain landed as [PR #57](https://github.com/lecodev-26/nexus-q/pull/57)).

**Arena run (2026-10-19, commit [`70152eb`](https://github.com/lecodev-26/nexus-q/commit/70152ebcf92c7edfa97c99c5f767a43ecce1aa00)):** 241 normalized measurements on the same `ubuntu-24.04` x86_64 CI environment, 20 iterations and 3 warmups per operation. Comparators: AWS-LC (`ec05f25`), Botan 3.13.0, OpenSSL 3.5.9, CIRCL 1.6.4, RustCrypto KEMs, liboqs 0.16.0 and PQ Code Package, plus the retained V1 / V1+zeroize / V3 controls. Raw JSONL measurements are retained as [CI artifacts of the Arena run](https://github.com/lecodev-26/nexus-q/actions/runs/39186079459); reported without a composite score.

**Production-path gate (native backend vs AWS-LC, three alternating rounds per implementation, pooled medians and nearest-rank p95, 3,000 samples per operation per implementation):** all nine operations passed the unchanged 1.5× median-and-p95 gate on the merged release code ([gate run](https://github.com/lecodev-26/nexus-q/actions/runs/39182674176)).

| Operation | NEXUS-Q median | NEXUS-Q p95 | AWS-LC median | Median ratio | p95 ratio | Gate |
|---|---:|---:|---:|---:|---:|---|
| ML-KEM-768 keygen | 12.90 µs | 13.38 µs | 12.33 µs | 1.046 | 1.041 | pass |
| ML-KEM-768 encaps | 12.94 µs | 13.00 µs | 12.75 µs | 1.015 | 1.013 | pass |
| ML-KEM-768 decaps | 15.38 µs | 15.44 µs | 15.43 µs | 0.997 | 0.994 | pass |
| ML-KEM-1024 keygen | 18.34 µs | 18.86 µs | 17.85 µs | 1.028 | 1.025 | pass |
| ML-KEM-1024 encaps | 18.66 µs | 18.76 µs | 18.56 µs | 1.005 | 0.985 | pass |
| ML-KEM-1024 decaps | 22.01 µs | 22.10 µs | 22.19 µs | 0.992 | 0.977 | pass |
| ML-DSA-65 keygen | 35.79 µs | 36.62 µs | 40.00 µs | 0.895 | 0.885 | pass |
| ML-DSA-65 sign | 83.22 µs | 235.40 µs | 96.57 µs | 0.862 | 0.846 | pass |
| ML-DSA-65 verify | 33.54 µs | 34.01 µs | 34.31 µs | 0.978 | 0.976 | pass |

These are single-runner CI measurements on an AMD EPYC 7763 hosted runner, not universal performance claims. Since #245 the native backend is the default production call path (unreleased); `--no-default-features` selects RustCrypto. See [`docs/performance/NATIVE_BACKEND_FEATURE.md`](docs/performance/NATIVE_BACKEND_FEATURE.md) and [`docs/V4_RELEASE.md`](docs/V4_RELEASE.md).

</details>

<div align="center">

<picture><source media="(prefers-color-scheme: dark)" srcset="assets/dark/h-versions.svg"><img src="assets/light/h-versions.svg" alt="Versions" width="100%"></picture>

</div>

| Line | Reference | Current meaning | Status |
|---|---|---|---|
| V4.2.0 | [Current published release](https://github.com/lecodev-26/nexus-q/releases/tag/v4.2.0) | Hybrid TLS 1.3 and classical-cryptography inventory. No production-readiness claim, no FIPS validation, external audit pending. | **Current release** |
| V4.1.2 | [Previous release](https://github.com/lecodev-26/nexus-q/releases/tag/v4.1.2) | Audit-Ready Release. | Historical |
| V4.1.1 (historical) | [`v4.1.1`](https://github.com/lecodev-26/nexus-q/releases/tag/v4.1.1) | Historical release; registry availability and provenance have known limitations | **Historical; independent external audit remains open** |
| V4.1 | [`v4.1.0`](https://github.com/lecodev-26/nexus-q/releases/tag/v4.1.0) · `main` | Previous stable line release: opt-in native-backend production-path wiring | Historical release; independent external audit remains pending (Phase 21) |
| V4 | [`v4-engineering-2026-10-16`](https://github.com/lecodev-26/nexus-q/tree/v4-engineering-2026-10-16) · `nexusqv4` | Experimental native backend and performance work | Engineering snapshot (pre-release) |
| V3 | [`v3-engineering-2026-10-09`](https://github.com/lecodev-26/nexus-q/releases/tag/v3-engineering-2026-10-09) · `nexusqv3` | Hardened implementation and benchmark evidence | Engineering release |
| V2 | [`v2.0.0`](https://github.com/lecodev-26/nexus-q/releases/tag/v2.0.0) · `nexusqv2` | Security/correctness engineering line | Frozen |
| V1 | [`v1.0.0`](https://github.com/lecodev-26/nexus-q/releases/tag/v1.0.0) | Original frozen baseline | Historical engineering baseline |

<details>
<summary><b>V3 engineering release and V4 snapshot</b></summary>

V3 consolidates the hardened implementation, reproducible PQC Benchmark Arena, dependency/profile diagnostics, corrected benchmark sampling and archived evidence. Its GitHub release is an engineering release, not a claim of independent audit, certification, or registry publication. V1/V2/V3 artifacts and checksums are indexed in [`artifact-archive/README.md`](artifact-archive/README.md).

V4 is now represented by the `v4-engineering-2026-10-16` engineering tag and is integrated into `main`. The native backend and its benchmark harness are present, and the official 1.5× median-and-p95 gate passed in the reviewed CI evidence. PR [#55](https://github.com/lecodev-26/nexus-q/pull/55) wires the backend into `nexusq-core` behind an explicitly opt-in `native-backend` feature; the default build still uses RustCrypto, the feature is not enabled by default anywhere, and the production-path benchmark passed the unchanged 1.5× median-and-p95 gate. It is not independently audited; the Phase 21 external audit is still open. Since #245 it is the default provider, superseding the opt-in state described for PR #55. The former Issue #48 tracking item is closed; its checklist is retained as historical engineering evidence under [`docs/performance/`](docs/performance/).

</details>

<details>
<summary><b>V2.0.0 and V1.0 status</b></summary>

The v2 engineering line is frozen on `nexusqv2` at version `2.0.0`. V2 preserves the v1 security model while adding the completed performance, correctness/interoperability, security/fuzzing, backend-strategy and release gates. The GitHub V2.0.0 engineering release is historical; registry publication is a separate distribution operation. See [`docs/V2_ROADMAP.md`](docs/V2_ROADMAP.md), [`docs/V2_RELEASE.md`](docs/V2_RELEASE.md) and [`docs/V2_BENCHMARK_BASELINE.md`](docs/V2_BENCHMARK_BASELINE.md).

The v1.0 engineering baseline is complete and intentionally frozen. The final CI/Arena evidence established a reproducible reference point for correctness, security gates, deployment, documentation and PQC performance. The v1 baseline is **not presented as a performance leader**, and no unsupported production-certification or independent-audit claim is made. External registry/package publication is intentionally deferred. See [`BENCHMARKS.md`](BENCHMARKS.md) and [`docs/ROADMAP.md`](docs/ROADMAP.md).

</details>

<div align="center">

<picture><source media="(prefers-color-scheme: dark)" srcset="assets/dark/h-quick.svg"><img src="assets/light/h-quick.svg" alt="Quick start" width="100%"></picture>

</div>

## Quick start

From the repository root, with Rust 1.88+ and the [source-build prerequisites](docs/user/INSTALLATION.md#from-source) installed:

```bash
# build the CLI and server
cargo build --locked --release -p nexusq-cli -p nexusq-server

# create and inspect a vault
./target/release/nexusq vault create ./example.nqv
./target/release/nexusq vault status ./example.nqv
./target/release/nexusq health

# generate a signing key (the CLI prompts for the vault password)
./target/release/nexusq key generate ./example.nqv --algorithm ed25519 --purpose sign

# encrypt and decrypt data
./target/release/nexusq data encrypt ./example.nqv --key-id <key-id> ./secret.txt
./target/release/nexusq data decrypt ./example.nqv ./secret.txt.nqx ./secret.out
```

For development, `cargo build` and `cargo test` work as usual, and the CLI binary is at `target/debug/nexusq`. To build for RISC-V see [`docs/CROSS_COMPILE.md`](docs/CROSS_COMPILE.md). The signing-key example above explicitly uses Ed25519 (classical, not post-quantum); see [`docs/user/CLI.md`](docs/user/CLI.md) for the CLI-supported algorithms and do not infer that every library-level ML-KEM/ML-DSA operation is exposed through the same CLI workflow. The commands are an orientation: create the input file first, enter the same vault password when prompted, and substitute the actual key ID printed by key generation for `<key-id>`.

**Release deployment (with the [full workspace prerequisites](docs/user/INSTALLATION.md#from-source)):**

```bash
cargo build --locked --workspace --release
./deploy/package-release.sh
```

The generated archive contains the CLI, server, non-secret configuration example, deployment documentation, and SHA-256 manifests. It does not contain production tokens, vaults, private keys, or logs. For server installation and operations see [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md), [`docs/DOCKER.md`](docs/DOCKER.md), and [`docs/SERVER.md`](docs/SERVER.md). The Docker guide covers local Compose today and the prepared manual GHCR workflow; the first official `ghcr.io/lecodev-26/nexusq-server` image is deferred to a future real release and explicit publication authorisation, so do not assume a published image exists yet.

## Installation

Install NEXUS-Q from the ecosystem that matches your application. The Rust crates, the npm WebAssembly package and the native interoperability layer are versioned independently.

### Rust / crates.io

NEXUS-Q `4.2.0` is the current published Rust release on crates.io. Registry availability is not proof of build provenance; see [`docs/V4_RELEASE.md`](docs/V4_RELEASE.md) for release evidence and limitations.

| Rust component | Install |
|---|---|
| Main library (all-in-one) | `cargo add nexusq@4.2.0` — [crates.io](https://crates.io/crates/nexusq) |
| Core library | `cargo add nexusq-core@4.2.0` — [crates.io](https://crates.io/crates/nexusq-core) |
| ML-KEM | `cargo add nexusq-ml-kem@4.2.0` — [crates.io](https://crates.io/crates/nexusq-ml-kem) |
| ML-DSA | `cargo add nexusq-ml-dsa@4.2.0` — [crates.io](https://crates.io/crates/nexusq-ml-dsa) |
| CLI | `cargo install nexusq-cli --version 4.2.0` — [crates.io](https://crates.io/crates/nexusq-cli) |
| Server | `cargo install nexusq-server --version 4.2.0` — [crates.io](https://crates.io/crates/nexusq-server) |

The `nexusq` metacrate groups the published Rust library crates (`nexusq-core`, `nexusq-kernels`, `nexusq-ml-kem`, `nexusq-ml-dsa`). The CLI and server are independently installable. Optional Rust modules and the experimental native backend have their own feature and publication boundaries; consult their crate documentation before enabling them.

### JavaScript / npm / WebAssembly

The independent WebAssembly package is published on npm as [`@nexusq/wasm@0.1.0`](https://www.npmjs.com/package/@nexusq/wasm):

```bash
npm install @nexusq/wasm
```

```js
import init, { WasmSealedRecipientKeyPair, sealed_seal } from "@nexusq/wasm";

await init();
```

This version line is independent of the Rust `4.2.0` release. The package targets browsers and web bundlers; Node.js is not declared as a compatible runtime. It is experimental and not production-ready: Sealed v1 does not authenticate the sender, recipient keys are ephemeral with no persistence or private-key import/export, and the educational ML-KEM-768 demonstration API exposes the shared secret to JavaScript. There is no independent external audit or FIPS validation. See the [WASM package documentation](docs/playground/wasm-poc.md) for integration, CSP/MIME requirements and the full security limitations.

### C / C++ / native interoperability

Build the C ABI (`nexusq-c`) and the C++ wrapper (`nexusq-cpp`) from this repository's source. No prebuilt SDK runtime binaries are distributed with the [v4.2.0 GitHub release](https://github.com/lecodev-26/nexus-q/releases/tag/v4.2.0), the exposed surface is limited to the operations implemented by the C API, and no C ABI stability commitment is made. See [`crates/nexusq-c`](crates/nexusq-c/README.md), [`crates/nexusq-cpp`](crates/nexusq-cpp/README.md) and the [SDK guide](docs/user/SDK.md).

<div align="center">

<picture><source media="(prefers-color-scheme: dark)" srcset="assets/dark/h-docs.svg"><img src="assets/light/h-docs.svg" alt="Documentation" width="100%"></picture>

</div>

## Documentation

User-facing documentation starts at [`docs/user/README.md`](docs/user/README.md), with a task-oriented [getting started guide](docs/user/GETTING_STARTED.md), [installation instructions](docs/user/INSTALLATION.md), [CLI guide](docs/user/CLI.md), [classical → hybrid → post-quantum migration guide](docs/user/MIGRATION.md), [SDK guide](docs/user/SDK.md), and [troubleshooting guide](docs/user/TROUBLESHOOTING.md). Technical and reference documentation lives in `docs/`:

| Document | Covers |
|---|---|
| [ARCHITECTURE](docs/ARCHITECTURE.md) | System design |
| [THREAT_MODEL](docs/THREAT_MODEL.md) | What we protect against |
| [CRYPTOGRAPHY](docs/CRYPTOGRAPHY.md) | Algorithms and rules |
| [MIGRATION](docs/user/MIGRATION.md) | Classical → hybrid → post-quantum migration routes, capability matrix, verification and rollback |
| [KEY_MANAGEMENT](docs/KEY_MANAGEMENT.md) | Key lifecycle |
| [SECURITY_MODEL](docs/SECURITY_MODEL.md) | Security guarantees |
| [STRIDE_THREAT_MODEL](docs/STRIDE_THREAT_MODEL.md) | STRIDE abuse cases, controls, evidence, and residual risks |
| [STORAGE](docs/STORAGE.md) | Persistent formats |
| [API](docs/API.md) | Public interfaces |
| [POLICY](docs/POLICY.md) | Access control engine |
| [SECURE_BOOT](docs/SECURE_BOOT.md) | Secure and measured boot |
| [CROSS_COMPILE](docs/CROSS_COMPILE.md) | Cross-compilation guide |
| [ROADMAP](docs/ROADMAP.md) | The phased plan |
| [adr/](docs/adr) | Architecture decision records |
| [ci-pipeline.md](docs/ci-pipeline.md) | CI phases, validation and workflow intent |
| [performance/](docs/performance/) | Benchmark methodology, native-backend notes and historical decisions |
| [security/](docs/security/) | Security design assessments and follow-up decisions |

<div align="center">

<a href="arena/README.md"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/dark/b-arena.svg"><img src="assets/light/b-arena.svg" alt="Benchmark Arena" width="171"></picture></a>

</div>

<div align="center">

<picture><source media="(prefers-color-scheme: dark)" srcset="assets/dark/h-assurance.svg"><img src="assets/light/h-assurance.svg" alt="Security and assurance" width="100%"></picture>

</div>

## Security and assurance

V1–V4 are engineering version lines/snapshots, not proof of production readiness. A GitHub release does not imply an independent security audit, certification, FIPS validation, or production readiness; the same applies to registry publication, which is a distribution channel and not a validation claim. The V4 native backend is wired into `nexusq-core` behind the `native-backend` feature, which is a default feature of core, CLI and server since #245 (RustCrypto fallback via `--no-default-features`). The performance gate result applies to the benchmarked backend and must not be read as an end-to-end application performance claim. Check [current `main` CI](https://github.com/lecodev-26/nexus-q/actions) before relying on any validation statement.

| ✅ Claimed and evidenced | ❌ Not claimed |
|---|---|
| Standardized algorithms through maintained libraries | Independent external audit |
| Secrets zeroized when no longer needed | FIPS validation or Common Criteria certification |
| Tamper-evident, HMAC-authenticated audit log | Formal verification |
| Deny-by-default policy engine | Production readiness |
| Security CI, SDK CI, benchmark CI and fuzz targets | Registry publication as an audit or production-readiness endorsement |
| Published threat model and security model | Hardware isolation from the default software backend |

Report suspected vulnerabilities through the [private GitHub Security Advisories form](https://github.com/lecodev-26/nexus-q/security/advisories/new), not in public issues. See [`SECURITY.md`](SECURITY.md) for the private-reporting process and safe public fallback.

## Support NEXUS-Q

NEXUS-Q is free and open-source software (MIT OR Apache-2.0). If it is useful to you, you can support its maintenance and development with a one-time tip or a monthly membership on Ko-fi: [ko-fi.com/nexusq](https://ko-fi.com/nexusq).

Donations fund independent security audits, hosting and infrastructure, and full-time development of the Rust core, CLI, server and apps. Support is voluntary; the project stays free for everyone.

## Contributing

Contributions of code, tests, documentation, security research, reviews, and design feedback are welcome. **You do not need to contact the maintainer before opening a focused, non-sensitive Pull Request.**

- **New contributors:** start with [CONTRIBUTING.md](CONTRIBUTING.md) for the complete workflow and [AGENT.md](AGENT.md) for the repository map and detailed instructions for human and AI-assisted work.
- **Find work:** browse [open issues](https://github.com/lecodev-26/nexus-q/issues), review [GitHub Discussions](https://github.com/lecodev-26/nexus-q/discussions), or propose a focused improvement in a PR.
- **Open a change:** fork the repository, create a topic branch, and open a PR against main. GitHub provides a PR checklist automatically. Explain scope, security/correctness impact, compatibility, validation evidence, and limitations.
- **Ask for help:** see [SUPPORT.md](SUPPORT.md), or ask in [Discussions](https://github.com/lecodev-26/nexus-q/discussions).
- **Community standards:** participation follows [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- **Security vulnerabilities:** report them privately using [SECURITY.md](SECURITY.md), never in public issues, discussions, or PRs.

GitHub Actions is the authoritative validation for configured CI checks. Contributors should report exactly which local commands and Actions runs were executed; a green CI run is not an independent security audit or certification.


## Contributors

NEXUS-Q is grateful to everyone who has contributed code, testing, documentation, and engineering improvements. The contributors below are recognized for changes merged into the repository; feedback and participation in Discussions are appreciated as well.

- **[Khaten](https://github.com/kathennn)** — contributed security and reliability fixes across the vault, storage, cryptography, HSM, ACME, TSA, OCSP, high-availability, audit, and C SDK areas, including secret zeroization, fail-closed behavior, and safer resource handling.
- **[Notrim](https://github.com/notrimmm)** — improved native-backend benchmark and evaluation tooling, including near-parity result handling, and locked the CIRCL adapter's Go dependencies for reproducible builds.
- **[Mohammed Sinan Mk](https://github.com/mks-mk)** — clarified the cryptographic kernel's capabilities and documented upstream implementation provenance ([PR #191](https://github.com/lecodev-26/nexus-q/pull/191)).
- **[dentimoer-official](https://github.com/dentimoer-official)** — strengthened X-Wing validation with official draft-11 test vectors, seed-injectable encapsulation for deterministic testing, and related documentation ([PR #185](https://github.com/lecodev-26/nexus-q/pull/185)).
- **[Harshit Nagila](https://github.com/harshit3355)** — improved the CLI documentation with verified JSON output examples for health and backend status, clearer scripting error guidance, and corrected version-command examples ([PR #219](https://github.com/lecodev-26/nexus-q/pull/219)).

Thank you for helping make NEXUS-Q more reliable, understandable, and useful.


<div align="center">

<picture><source media="(prefers-color-scheme: dark)" srcset="assets/dark/h-license.svg"><img src="assets/light/h-license.svg" alt="License" width="100%"></picture>

</div>

## License

Dual-licensed under your choice of the [MIT License](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE). This follows the Rust ecosystem convention (the same choice as Rust, Tokio and Serde).
