# Installation

NEXUS-Q v4.2.0 is the current published release. This matrix was checked on 2026-12-12. The routine Rust crates listed below were published to crates.io at 4.2.0 on 2026-12-11. Registry availability is not proof that every package was built from the same Git commit; release provenance and artifact hashes are documented in `docs/V4_RELEASE.md`. The v4.1.1 tag/provenance caveat is historical. `nexusq-proxy` is not published to crates.io in v1 and is built from source; see the [Migration Guide](MIGRATION.md).

## Supported installation paths

| Component | Install |
|---|---|
| Rust library (all-in-one metacrate) | `cargo add nexusq@4.2.0` — [crates.io](https://crates.io/crates/nexusq) |
| Rust library (core only) | `cargo add nexusq-core@4.2.0` — [crates.io](https://crates.io/crates/nexusq-core) |
| Rust kernels | `cargo add nexusq-kernels@4.2.0` — [crates.io](https://crates.io/crates/nexusq-kernels) |
| Rust ML-KEM | `cargo add nexusq-ml-kem@4.2.0` — [crates.io](https://crates.io/crates/nexusq-ml-kem) |
| Rust ML-DSA | `cargo add nexusq-ml-dsa@4.2.0` — [crates.io](https://crates.io/crates/nexusq-ml-dsa) |
| Rust CLI | `cargo install nexusq-cli --version 4.2.0` — [crates.io](https://crates.io/crates/nexusq-cli) |
| Rust server | `cargo install nexusq-server --version 4.2.0` — [crates.io](https://crates.io/crates/nexusq-server) |
| C ABI | Build `nexusq-c` from source; no prebuilt SDK runtime binaries are distributed with the [v4.2.0 GitHub release](https://github.com/lecodev-26/nexus-q/releases/tag/v4.2.0). |

The `nexusq` metacrate groups the published Rust library crates (`nexusq-core`, `nexusq-kernels`, `nexusq-ml-kem`, `nexusq-ml-dsa`) so a single `cargo add nexusq` pulls them all in; prefer individual crates for a minimal dependency tree. The Rust CLI and server are independently installable.

## Historical packages — maintenance mode

Previously published packages for Go, Java, Kotlin, PHP, Ruby, TypeScript/Node.js, .NET, Swift and Dart are retained in their respective registries. They are not part of the actively maintained release scope, may expose only a limited subset of the Rust engine, and are not recommended for new production deployments. No routine updates or new releases are planned; existing packages are not being removed or unpublished. See [Legacy language bindings](../legacy-bindings/README.md) for details. Python is the exception: it was reactivated on 2026-12-18 as an active product in development (see [NEXUS-Q for Python](../python/README.md)); the currently published PyPI package is still the historical limited binding until the first complete release, targeted at 4.2.0.

## From source

Requirements:

- Rust 1.88 or newer for v4.2.0 (`rust-version = "1.88"` in the release-tag `Cargo.toml`). The Rust 1.88.0 MSRV pipeline passed on the exact release commit: [CI run 40458251043](https://github.com/lecodev-26/nexus-q/actions/runs/40458251043).
- Git and a compiler toolchain for the selected target. On Ubuntu, install `build-essential`, `cmake`, and `pkg-config` for native builds.
- For a **full workspace** build, install the OpenSSL development files for the target. On Ubuntu, install `libssl-dev` (the OpenSSL command-line program alone does not provide `openssl.pc` or the headers).

To build just the CLI and server without the optional PKI workspace members:

```bash
cargo build --locked --release -p nexusq-cli -p nexusq-server
```

Add `-p nexusq-c` if you also need the C SDK. To build every workspace member after installing the extra prerequisites:

```bash
cargo build --locked --workspace --release
```

The resulting binaries are `target/release/nexusq` and `target/release/nexusq-server`.

## Release archive

Create the portable release package:

    cargo build --workspace --release
    ./deploy/package-release.sh

The package contains versioned binaries, a non-secret server configuration example, deployment/server documentation, and SHA-256 manifests.

Verify both the archive checksum and the internal manifest before installation.

## Installation layout

A portable deployment can use:

    /opt/nexusq/bin/nexusq
    /opt/nexusq/bin/nexusq-server
    /etc/nexusq/server.env
    /var/lib/nexusq/vault.nqx
    /var/log/nexusq/

The exact filesystem layout is an operational convention, not a package-manager requirement.

## Production prerequisites

Before starting the server:

1. Create or provision the vault.
2. Create a production bearer token with at least 32 bytes of entropy.
3. Store the token outside source control.
4. Set restrictive permissions on the configuration and vault.
5. Keep the server bound to loopback unless native TLS is configured or a trusted TLS termination layer is present.
6. Configure a supervisor to allow graceful SIGTERM/SIGINT shutdown.

Docker, systemd, .deb and .rpm packaging are not required by the current deployment boundary. Historical language-binding packages are not part of routine releases.


The reproducible [GitHub v4.2.0 release](https://github.com/lecodev-26/nexus-q/releases/tag/v4.2.0) provides the Linux tarball
(`bin/nexusq`, `bin/nexusq-server`, `lib/libnexusq.so`, `include/nexusq.h`),
a CycloneDX SBOM, release manifest, provenance and SHA256SUMS, with build
provenance attestation. No prebuilt SDK runtime binaries are distributed
with v4.2.0: the language SDKs are in Maintenance Mode and the Rust crates
are installed with Cargo. Historical v4.1.2 runtime archives remain on
that release. See [native runtime packaging](../NATIVE_RUNTIME_PACKAGING.md)
for the historical packaging record.
