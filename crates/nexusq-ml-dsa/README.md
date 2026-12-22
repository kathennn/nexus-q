# nexusq-ml-dsa

ML-DSA (FIPS 204, formerly known as CRYSTALS-Dilithium) as used by [NEXUS-Q](https://github.com/lecodev-26/nexus-q).

This is a fork of the pure Rust [RustCrypto `ml-dsa`](https://github.com/RustCrypto/signatures)
implementation (vendored at version 0.1.1 in the NEXUS-Q repository). It includes
optional integration points for the NEXUS-Q scalar reference kernel set. These
are activated only with the `experimental-kernels` feature. The library target
name remains `ml_dsa`, so code written against the upstream crate keeps compiling.

The upstream license (Apache-2.0 OR MIT) is preserved; see `LICENSE-APACHE` and
`LICENSE-MIT`. Local modifications relative to upstream are recorded in
[`UPSTREAM.md`](UPSTREAM.md). Upstream changes are tracked in the `vendor/ml-dsa`
snapshot of the NEXUS-Q repository and merged here.

## Usage

```toml
[dependencies]
nexusq-ml-dsa = "4.2.0"
```

## Features

| Feature | Effect |
|---------|--------|
| `zeroize` (default) | Signing keys and secret intermediates are wiped on drop (best-effort; not a guarantee of physical memory erasure or of copies inside dependencies). Disabling default features removes this protection for keys/intermediates; `Seed` always wipes on drop. |
| `nexusq-kernels` | Only adds the `nexusq-kernels` dependency (`dep:nexusq-kernels`). It does **not** change which arithmetic runs. |
| `experimental-kernels` | Actually routes NTT / inverse NTT (`src/ntt.rs`) and sampling (`src/sampling.rs`) to the `nexusq-kernels` implementations. |

**Default builds use the upstream RustCrypto arithmetic implementations.**
The local NTT and sampling kernel integrations are activated only with
`experimental-kernels`. Some local structural changes are also documented
in `UPSTREAM.md`.

With only `nexusq-kernels` enabled, the kernel crate is compiled and linked
(requires `nexusq-kernels` from crates.io) but its implementations are not
called. To run the kernels, enable `experimental-kernels` as well:

```toml
[dependencies]
nexusq-ml-dsa = { version = "4.2.0", features = ["nexusq-kernels", "experimental-kernels"] }
```

`experimental-kernels` is experimental: the kernels are correctness-oriented
reference code, not a constant-time production implementation (see the
`nexusq-kernels` README). Do not rely on them for production secrets.

## Secret material

`Seed` is a redacted, non-`Clone`/`Copy`, zeroizing newtype: construct it
with `Seed::from_bytes([u8; 32])` and read it only via the explicit
`seed.expose_bytes()`. The RustCrypto trait surface is kept for
interoperability, so `KeyExport::to_bytes()` still returns the plain
`Array<u8, U32>` — calling it exports raw secret material that does not
wipe itself; wrap the result in `Zeroizing` immediately. The legacy
expanded signing-key encoding is no longer public API and its type is
crate-private (not nameable by callers); use seeds. Controlled secret
temporaries are wiped best-effort, which never guarantees physical
erasure of copies made by moves, registers, or callees.
