# NEXUS-Q browser Playground

The static browser experience lives in `site/playground/`. It uses the `nexusq-wasm` Rust crate for ML-DSA-65 and ML-KEM-768 operations. The browser package is generated into `site/playground/pkg/` and is intentionally not hand-written.

## Build the browser package

Install Rust 1.88.0 with the `wasm32-unknown-unknown` target, `wasm-pack` 0.13.1, and Binaryen `wasm-opt` version 124, then run:

```sh
./scripts/build-playground-wasm.sh
```

Package generation in GitHub Actions is manual. Pull requests and pushes only validate the committed package and manifest (`wasm-provenance.py check --committed-only`, no rebuild), compile the bridge for `wasm32-unknown-unknown`, and dry-run the npm staging package. To regenerate, dispatch the `NEXUS-Q Playground WASM` workflow (`workflow_dispatch`) on the branch: its `generate` job performs the pinned A/B reproducible build and uploads the rebuilt package as `nexusq-playground-wasm-rebuilt` (14-day retention) before checking freshness, printing the producer commit, run ID, and artifact ID in the run summary. Download that artifact into `site/playground/pkg/`, regenerate `build-info.json` with `scripts/wasm-provenance.py write` using those producer values, and commit the package and manifest together by hand; Actions never commits to a branch. The downloadable artifact bundle is likewise manual-only. GitHub attestations are created only by the separate `playground-wasm-attest.yml` workflow, which runs via `workflow_run` from its definition on `main` (never from the producing branch) and only after a successful manual dispatch on `main`. Generation and attestation jobs run on `ubuntu-24.04` (Ubuntu major version pinned; runner-image updates are not frozen) with actions pinned by full SHA. The committed manifest predates `generation_parameters` and keeps its original input-only digest; validation strictly checks the current generate job against its declared tools and the expected pinned configuration, and the next real manual regeneration will bind those parameters into the manifest digest.

## Preview the static site

From the repository root, serve the `site/` directory with any static HTTP server. For example:

```sh
python3 -m http.server 8000 --directory site
```

Then open `http://localhost:8000/playground/`. The WASM-powered labs require the generated package; the password generator and learning content remain available without it.

## Security boundaries

- ML-DSA-65 and ML-KEM-768 are invoked in the browser through the Rust/WASM bridge.
- Private key objects are not exported by the browser API.
- The password generator uses `crypto.getRandomValues()` with rejection sampling; it does not use `Math.random()`.
- The ML-KEM educational flow briefly copies the shared secret into JavaScript memory to compare encapsulation and decapsulation. The UI clears those temporary typed-array copies after comparison. Do not use the demonstration secret as a production session key.
- No account, server-side key storage, analytics event, or secret upload is implemented by this Playground.
- This is an educational proof of concept, not an independently audited or certified cryptographic product.
