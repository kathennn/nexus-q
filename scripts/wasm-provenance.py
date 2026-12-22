#!/usr/bin/env python3
"""Generate and verify provenance for the committed Playground WASM package.

The manifest binds the committed package files to the exact relevant source
inputs (by content digest), the lockfile, the pinned toolchain, the build
flags. Manifests written by a future manual regeneration also bind the
effective generation parameters extracted from the workflow's generate job
(runner image, SHA-pinned action refs, Rust/wasm-pack/Binaryen pins
including the Binaryen archive SHA-256, environment and build commands)
into the digest. The currently committed manifest predates that field: it
is verified with its original input-only digest, and the current generate
job is strictly validated against the tools/options it declares plus the
expected SHA-pinned refs below. No generation parameters are retroactively
attributed to its producer.

Two check modes exist:

- ``check --committed-only`` (automatic on pull requests and pushes):
  validates the manifest against the committed package and the current
  source-input digest without rebuilding anything. A changed binary input
  makes the digest mismatch, so a stale committed package fails here.
- ``check --rebuilt <dir>`` (manual generation only, via workflow_dispatch):
  additionally requires a freshly rebuilt package to be byte-identical to
  the committed package.

Generation is manual: when the committed-only check reports a stale package,
dispatch the "NEXUS-Q Playground WASM" workflow on the branch, download the
``nexusq-playground-wasm-rebuilt`` artifact, copy it into
``site/playground/pkg/``, regenerate ``build-info.json`` with the ``write``
subcommand using that run's producer commit, run ID and artifact ID, and
commit the result by hand. Actions never commits to a branch.
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKAGE_FILES = [
    "nexusq_wasm.d.ts",
    "nexusq_wasm.js",
    "nexusq_wasm_bg.wasm",
    "nexusq_wasm_bg.wasm.d.ts",
    "package.json",
]
# Only files that determine the generated package contents. These existed at
# the producer commit and are the sole inputs to binary_input_digest_sha256.
BINARY_INPUT_PATHS = [
    "Cargo.toml",
    "Cargo.lock",
    "crates/nexusq-core",
    "crates/nexusq-ml-dsa",
    "crates/nexusq-ml-kem",
    "crates/nexusq-wasm",
]
# Verification files are listed for separation only and are deliberately
# excluded from the digest. The workflow file is NOT in this list: the
# effective generation parameters of its generate job are extracted and
# bound into the digest (see generation_parameters), while unrelated
# workflow edits (validation, bundle, npm, summaries) do not stale the
# package.
VERIFICATION_FILES = [
    "scripts/wasm-provenance.py",
    "site/playground/pkg/build-info.json",
]
# The committed manifest predates generation_parameters and lists the
# workflow as excluded; accept exactly that legacy separation, nothing else.
LEGACY_VERIFICATION_FILES = [
    "scripts/wasm-provenance.py",
    ".github/workflows/playground-wasm.yml",
    "site/playground/pkg/build-info.json",
]
EXPECTED_RUNNER = "ubuntu-24.04"
EXPECTED_GENERATE_ACTION_REFS = [
    "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
    "dtolnay/rust-toolchain@b0370f15e7a32973a9170f1a645263f87c5f1d19",
    "Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0",
]
WORKFLOW_PATH = ".github/workflows/playground-wasm.yml"
# The generate job must contain exactly these two web build commands, in
# this order (A/B reproducibility pair), and exactly this wasm-pack
# install command. Any deviation fails closed, including when validating
# a legacy manifest without generation_parameters.
EXPECTED_WASM_PACK_INSTALL = "cargo install wasm-pack --version '=0.13.1' --locked"
EXPECTED_BUILD_COMMANDS = [
    'wasm-pack build crates/nexusq-wasm --target web --release '
    '--out-dir "$RUNNER_TEMP/pkg-a" --out-name nexusq_wasm',
    'wasm-pack build crates/nexusq-wasm --target web --release '
    '--out-dir "$RUNNER_TEMP/pkg-b" --out-name nexusq_wasm',
]
# Documented local generation route; its contents can alter the package.
GENERATION_FILES = [
    "scripts/build-playground-wasm.sh",
]
BUILD_FLAGS = [
    "wasm-pack",
    "build",
    "crates/nexusq-wasm",
    "--target",
    "web",
    "--release",
    "--out-dir",
    "<output-dir>",
    "--out-name",
    "nexusq_wasm",
]
TOOLS = {
    "rust": "1.88.0",
    "target": "wasm32-unknown-unknown",
    "wasm_pack": "0.13.1",
    "wasm_bindgen": "0.2.129",
    "wasm_opt": "124",
    "binaryen_archive_sha256":
        "0290c3779fedf592b8da0ded3032ff55c41a2b7bfa2d6bf7b7bac6f0e6e28963",
    "wasm_opt_flags": [
        "-Os",
        "--enable-bulk-memory",
        "--enable-nontrapping-float-to-int",
        "--enable-mutable-globals",
    ],
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def input_files() -> list[Path]:
    files: list[Path] = []
    for relative in BINARY_INPUT_PATHS:
        path = ROOT / relative
        if path.is_dir():
            files.extend(p for p in sorted(path.rglob("*")) if p.is_file())
        elif path.is_file():
            files.append(path)
        else:
            raise SystemExit(f"missing provenance input: {relative}")
    return files


def generate_job_block() -> str:
    """Return the generate job definition from the workflow file."""
    text = (ROOT / WORKFLOW_PATH).read_text(encoding="utf-8")
    lines = text.splitlines()
    start = None
    for index, line in enumerate(lines):
        if line == "  generate:":
            start = index
            break
    if start is None:
        raise SystemExit(f"generate job not found in {WORKFLOW_PATH}")
    end = len(lines)
    for index in range(start + 1, len(lines)):
        if re.match(r"^  [A-Za-z0-9_-]+:\s*$", lines[index]):
            end = index
            break
    return "\n".join(lines[start:end])


def _extract(pattern: str, block: str, what: str) -> str:
    match = re.search(pattern, block, re.MULTILINE)
    if not match:
        raise SystemExit(
            f"cannot extract {what} from generate job in {WORKFLOW_PATH}; "
            "generation parameters are not bound")
    return match.group(1)


def generation_parameters() -> dict:
    """Effective generation parameters, extracted from the workflow.

    Anything that can alter the binary or its reproducibility is bound:
    runner image, action refs used by the generate job, the pinned Rust,
    wasm-pack and Binaryen versions (including the Binaryen archive
    SHA-256 and download URL), job/step environment, the exact wasm-pack
    build commands, the pinned tools/build flags recorded in the manifest,
    and the documented local build script. Extracted pins must agree with
    TOOLS, so editing only the workflow or only this script fails closed.
    """
    block = generate_job_block()
    params = {
        "runner": _extract(r"^    runs-on:\s*(\S+)\s*$", block,
                           "runner image"),
        # Only actions that can affect the build environment; artifact
        # upload steps cannot alter the binary and are excluded.
        "action_refs": [ref for ref in re.findall(
            r"^\s*(?:-\s*)?uses:\s*(\S+)", block, re.MULTILINE)
            if not ref.startswith("actions/upload-artifact@")],
        # The effective toolchain input, not the readable comment: a
        # missing or changed value must fail closed below.
        "rust_toolchain": _extract(
            r"^\s+toolchain:\s*(\S+)\s*$", block,
            "effective Rust toolchain input"),
        "wasm_pack_install": _extract(
            r"cargo install wasm-pack --version '=?([^']+)'", block,
            "wasm-pack pin"),
        "binaryen_archive_sha256": _extract(
            r"BINARYEN_SHA256:\s*([0-9a-f]{64})", block,
            "Binaryen archive SHA-256"),
        "binaryen_download_url": _extract(
            r"(https://github\.com/WebAssembly/binaryen/releases/download/\S+)",
            block, "Binaryen download URL"),
        "environment": sorted(re.findall(
            r"^\s+([A-Z][A-Z0-9_]*):\s*(\S.*)$", block, re.MULTILINE)),
        "build_commands": [
            " ".join(line.split()).removeprefix("run: ") for line in block.splitlines()
            if "wasm-pack build" in line and "--target web" in line],
        "tools": TOOLS,
        "build_flags": BUILD_FLAGS,
        "generation_files": {
            relative: sha256_file(ROOT / relative)
            for relative in GENERATION_FILES
        },
    }
    if params["runner"] != EXPECTED_RUNNER:
        raise SystemExit(
            f"generate job runner {params['runner']!r} is not the expected "
            f"{EXPECTED_RUNNER!r}; update EXPECTED_RUNNER deliberately")
    if params["action_refs"] != EXPECTED_GENERATE_ACTION_REFS:
        raise SystemExit(
            "generate job action refs are not the expected SHA-pinned refs: "
            f"{params['action_refs']!r}; mutable tags or unreviewed action "
            "changes fail closed")
    if params["rust_toolchain"] != TOOLS["rust"]:
        raise SystemExit(
            f"generate job effective Rust toolchain "
            f"{params['rust_toolchain']!r} is not the expected "
            f"{TOOLS['rust']!r}; set 'toolchain: {TOOLS['rust']}' in the "
            "dtolnay/rust-toolchain step")
    install_commands = [
        " ".join(line.split()).removeprefix("run: ") for line in block.splitlines()
        if "cargo install wasm-pack" in line]
    if install_commands != [EXPECTED_WASM_PACK_INSTALL]:
        raise SystemExit(
            "generate job must contain exactly the expected wasm-pack "
            f"install command {EXPECTED_WASM_PACK_INSTALL!r} (version "
            f"{TOOLS['wasm_pack']} with --locked); found "
            f"{install_commands!r}")
    if params["wasm_pack_install"] != TOOLS["wasm_pack"]:
        raise SystemExit("workflow wasm-pack pin does not match manifest tools")
    if params["binaryen_archive_sha256"] != TOOLS["binaryen_archive_sha256"]:
        raise SystemExit(
            "workflow Binaryen archive SHA-256 does not match manifest tools")
    if f"version_{TOOLS['wasm_opt']}" not in params["binaryen_download_url"]:
        raise SystemExit("workflow Binaryen version does not match manifest tools")
    if params["build_commands"] != EXPECTED_BUILD_COMMANDS:
        raise SystemExit(
            "generate job must contain exactly the two expected web "
            "wasm-pack build commands (A/B destinations, in order): "
            f"{EXPECTED_BUILD_COMMANDS!r}; found "
            f"{params['build_commands']!r}")
    # Environment tuples become lists for a stable JSON representation.
    params["environment"] = [list(pair) for pair in params["environment"]]
    return params


def input_digest(bind_generation_parameters: bool = True) -> str:
    digest = hashlib.sha256()
    for path in input_files():
        relative = path.relative_to(ROOT).as_posix()
        digest.update(relative.encode())
        digest.update(b"\0")
        digest.update(sha256_file(path).encode())
        digest.update(b"\n")
    if bind_generation_parameters:
        digest.update(b"generation_parameters\0")
        digest.update(json.dumps(generation_parameters(), sort_keys=True,
                                 separators=(",", ":")).encode())
        digest.update(b"\n")
    return digest.hexdigest()


def workspace_version() -> str:
    text = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    match = re.search(r"\[workspace\.package\][^\[]*?^version\s*=\s*\"([^\"]+)\"",
                      text, re.MULTILINE | re.DOTALL)
    if not match:
        raise SystemExit("workspace version not found in Cargo.toml")
    return match.group(1)


def package_entries(pkg: Path) -> dict:
    entries = {}
    for name in PACKAGE_FILES:
        path = pkg / name
        if not path.is_file():
            raise SystemExit(f"missing package file: {path}")
        entries[name] = {"sha256": sha256_file(path), "size": path.stat().st_size}
    return entries


def build_manifest(pkg: Path, source_commit: str, source_run_id: str,
                   artifact_id: str) -> dict:
    return {
        "schema": 2,
        "package": "nexusq-wasm",
        "workspace_version": workspace_version(),
        "producer": {
            "source_commit": source_commit,
            "workflow_run_id": source_run_id,
            "artifact_id": artifact_id,
        },
        "binary_input_paths": BINARY_INPUT_PATHS,
        "binary_input_digest_sha256": input_digest(),
        "verification_files_excluded_from_digest": VERIFICATION_FILES,
        "cargo_lock_sha256": sha256_file(ROOT / "Cargo.lock"),
        "tools": TOOLS,
        "build_flags": BUILD_FLAGS,
        "generation_parameters": generation_parameters(),
        "files": package_entries(pkg),
    }


def locked_wasm_bindgen_version() -> str:
    text = (ROOT / "Cargo.lock").read_text(encoding="utf-8")
    match = re.search(r'\[\[package\]\]\nname = "wasm-bindgen"\nversion = "([^"]+)"', text)
    if not match:
        raise SystemExit("wasm-bindgen version not found in Cargo.lock")
    return match.group(1)


STALE_HINT = (
    "the committed Playground WASM package is stale. Regenerate it manually: "
    "dispatch the 'NEXUS-Q Playground WASM' workflow (workflow_dispatch) on "
    "this branch, download the 'nexusq-playground-wasm-rebuilt' artifact, "
    "copy its files into site/playground/pkg/, regenerate build-info.json "
    "with: python3 scripts/wasm-provenance.py write --pkg site/playground/pkg "
    "--out site/playground/pkg/build-info.json --source-commit <producer "
    "commit> --source-run-id <run ID> --artifact-id <artifact ID> "
    "(producer commit, run ID and artifact ID are printed in the manual "
    "run's summary), then commit the package and manifest together. "
    "Do not edit the committed package by hand."
)


def fail(message: str) -> None:
    print(f"wasm provenance check failed: {message}", file=sys.stderr)
    raise SystemExit(1)


def fail_stale(message: str) -> None:
    print(f"wasm provenance check failed: {message}", file=sys.stderr)
    print(STALE_HINT, file=sys.stderr)
    raise SystemExit(1)


def check(args: argparse.Namespace) -> None:
    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    committed = Path(args.pkg)
    rebuilt = Path(args.rebuilt) if args.rebuilt else None

    if manifest.get("schema") != 2:
        fail("unsupported manifest schema")
    if manifest.get("workspace_version") != workspace_version():
        fail("manifest workspace_version does not match Cargo.toml")
    if manifest.get("binary_input_paths") != BINARY_INPUT_PATHS:
        fail("manifest binary input paths do not match the verifier")
    if manifest.get("verification_files_excluded_from_digest") not in (
            VERIFICATION_FILES, LEGACY_VERIFICATION_FILES):
        fail("manifest verification-file separation does not match the verifier")
    # Always strictly validate the current generate job (expected runner,
    # SHA-pinned action refs, Rust/wasm-pack/Binaryen pins vs TOOLS).
    current_parameters = generation_parameters()
    has_generation_parameters = "generation_parameters" in manifest
    if has_generation_parameters and \
            manifest.get("generation_parameters") != current_parameters:
        fail_stale("generation parameters changed (toolchain, Binaryen, "
                   "runner, workflow generate job or build script); "
                   "regenerate package and manifest")
    # Legacy manifests use their original input-only digest; parameters
    # introduced later are never attributed to their producer.
    if manifest.get("binary_input_digest_sha256") != input_digest(
            bind_generation_parameters=has_generation_parameters):
        fail_stale("binary inputs changed; regenerate package and manifest")
    if manifest.get("cargo_lock_sha256") != sha256_file(ROOT / "Cargo.lock"):
        fail_stale("Cargo.lock changed; regenerate package and manifest")
    declared_tools = manifest.get("tools") or {}
    if has_generation_parameters:
        if declared_tools != TOOLS:
            fail("manifest tools do not match the pinned toolchain")
    elif not declared_tools or any(
            TOOLS.get(key) != value for key, value in declared_tools.items()):
        fail("manifest declared tools do not match the current generate job")
    if locked_wasm_bindgen_version() != TOOLS["wasm_bindgen"]:
        fail("Cargo.lock wasm-bindgen version does not match the manifest")
    if manifest.get("build_flags") != BUILD_FLAGS:
        fail("manifest build flags do not match the workflow")

    package_json = json.loads((committed / "package.json").read_text(encoding="utf-8"))
    if package_json.get("version") != workspace_version():
        fail("package.json version does not match workspace version")

    committed_entries = package_entries(committed)
    if manifest.get("files") != committed_entries:
        fail_stale("manifest file hashes do not match the committed package")
    if rebuilt is not None and package_entries(rebuilt) != committed_entries:
        fail_stale("rebuilt package differs from the committed package "
                   "(stale package)")

    producer = manifest.get("producer") or {}
    mode = "committed-only" if rebuilt is None else "rebuilt"
    print(f"wasm provenance check passed ({mode})")
    print(f"producer.source_commit={producer.get('source_commit')}")
    print(f"producer.workflow_run_id={producer.get('workflow_run_id')}")
    print(f"producer.artifact_id={producer.get('artifact_id')}")
    print(f"binary_input_digest_sha256={manifest['binary_input_digest_sha256']}")
    for name in PACKAGE_FILES:
        print(f"{committed_entries[name]['sha256']}  {name}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    write = sub.add_parser("write", help="write build-info.json for a package")
    write.add_argument("--pkg", required=True)
    write.add_argument("--out", required=True)
    write.add_argument("--source-commit", required=True)
    write.add_argument("--source-run-id", required=True)
    write.add_argument("--artifact-id", required=True)

    verify = sub.add_parser("check", help="verify committed package and manifest")
    verify.add_argument("--pkg", required=True)
    mode = verify.add_mutually_exclusive_group(required=True)
    mode.add_argument("--rebuilt",
                      help="freshly rebuilt package dir (manual generation)")
    mode.add_argument("--committed-only", action="store_true",
                      help="validate manifest and committed package against "
                           "the current source inputs without rebuilding")
    verify.add_argument("--manifest", required=True)

    args = parser.parse_args()
    if args.command == "write":
        manifest = build_manifest(Path(args.pkg), args.source_commit,
                                  args.source_run_id, args.artifact_id)
        Path(args.out).write_text(json.dumps(manifest, indent=2) + "\n",
                                  encoding="utf-8")
        print(f"wrote {args.out}")
        print(f"producer.source_commit={args.source_commit}")
        print(f"producer.workflow_run_id={args.source_run_id}")
        print(f"producer.artifact_id={args.artifact_id}")
    else:
        check(args)


if __name__ == "__main__":
    main()
