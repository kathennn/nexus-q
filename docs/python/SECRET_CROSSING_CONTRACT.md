# FFI secret-crossing contract (Python boundary)

Reusable contract for every secret that crosses the Python FFI
boundary (`nexusq._native`, `crates/nexusq-py`), written in Phase
1.3 (issue #337) as part of the Python scope of issue #87. The
[boundary inventory](FFI_BOUNDARY_CHECKLIST.md) records each symbol
against this contract; the
[API contract](README.md) remains the governance reference.

This contract binds future phases: a pull request that adds a
secret-bearing entry point or object must follow it in the same PR,
add its inventory entry, and add the tests described below. It does
not close issue #83 or issue #87; it is the rule set their Python
scope is implemented against.

## 1. Classification

Every value that crosses the boundary is exactly one of:

- **Public** — version strings, backend metadata, paths, labels,
  public keys, ciphertexts, signatures, certificates, inventory
  metadata. May cross as ordinary Python objects.
- **Secret input** — passwords and passphrases supplied by the
  caller. Crosses Python → Rust only, through the A4 extractor
  (section 2), and is never returned, stored in a Python-visible
  object, or logged.
- **Secret handle** — private keys, seeds, KEKs, wrapped material,
  raw shared secrets. Never crosses as bytes. The secret stays in
  Rust behind an opaque handle, or it does not cross at all. No
  `to_bytes()` or equivalent raw export in v1.
- **Plaintext product** — the legitimate result of a decrypt/open
  operation. May cross Rust → Python only as that operation's
  result, with the caveat in section 4 documented at the call site.

Anything that does not fit a class does not cross until the
contract is amended in a reviewed PR.

## 2. Secret input: the A4 extractor

All password/passphrase entry points share one extractor
(`extract_password` in `crates/nexusq-py/src/lib.rs`). New entry
points must reuse it rather than accepting `&str`/`String`/`Vec<u8>`
directly from PyO3.

Rules:

1. **Accepted types:** `str | bytes | bytearray` — nothing else.
   Other types (including `None`, numbers, sequences and
   memoryview) are rejected with a sanitized `TypeError`/`ValueError`
   whose message names the expected types and never embeds the
   supplied value.
2. **Encoding:** `str` is taken as UTF-8 bytes. A `str` that cannot
   be encoded as UTF-8 (lone surrogates) is rejected with a
   sanitized error; no lossy conversion is performed.
3. **Copies:** the extractor copies the password bytes once into a
   Rust buffer and passes a slice to core. Intermediate copies are
   minimized, but **no single-physical-copy claim is made**: the
   caller's original object, CPython internals (interning, encoding
   caches, allocator arenas) and core internals may hold copies
   outside the extractor's control.
4. **Rust buffer:** the copy lives in `Zeroizing<Vec<u8>>` and is
   wiped on drop on every path — success, validation failure after
   extraction, and core error alike. The buffer is never cloned,
   never formatted with `Debug`/`Display`, and never stored beyond
   the call.
5. **Mutable input wipe:** a caller-supplied `bytearray` is
   overwritten with zeros, best-effort, immediately after copying.
   Extraction happens before validation of the remaining arguments
   and before the core call, so the defined failure paths (invalid
   other arguments, core errors) still leave the `bytearray`
   wiped. Best-effort means exactly that: it overwrites the
   object's current buffer; it cannot reach copies CPython or the
   caller made earlier.
6. **Immutable input:** original `str` and `bytes` objects are
   immutable and **cannot be wiped** by the binding. This is
   documented at every call site. Callers who need wipeable input
   must pass a `bytearray` they control. The binding must not
   pretend otherwise in docs, errors or marketing copy.
7. **Pre-body failures:** argument-count, keyword and similar
   errors raised by PyO3 before the function body runs cannot wipe
   a `bytearray`, because the extractor never sees it. Entry
   points take the password as an untyped object and extract it
   first inside the body to keep this window as small as PyO3
   allows; the residual window is a documented limitation, not a
   silent one.
8. **Never argv, never logs:** passwords are never accepted via
   command-line arguments, environment variables echoed to logs, or
   any channel that persists them. The binding logs nothing
   containing secret input. Future CLI/server surfaces follow the
   same rule (prompt or protected file for CLI, sanitized errors
   and logs for the server).
9. **Concurrency:** extraction borrows the `bytearray` buffer only
   while holding the GIL and calling no Python code, then copies
   and wipes before any Python code can run again. Concurrent
   mutation of a shared `bytearray` from another thread during the
   call is caller error; free-threaded CPython semantics are
   revisited when the binding targets them.

## 3. Secret handles and secret-bearing objects

When a phase introduces an object that holds or references secret
material in Rust:

- `repr`/`Debug` are redacted: type name and public metadata only,
  never secret bytes, hex or base64 of secret material.
- No pickle, copy or deepcopy; no writable `__dict__` that could
  smuggle state in or out.
- `close()`/`lock()` are idempotent; use after close/lock raises a
  typed, sanitized error; locking a vault invalidates handles
  derived from its session.
- Dropping the Python object drops the Rust secret with its
  zeroization semantics. No finalizer may resurrect or export it.
- Errors are sanitized: stable messages/codes, no secret material,
  no internal detail beyond what the API contract approves.

## 4. Plaintext product

Plaintext crosses only as the direct result of decrypt/open. Once
in Python it is outside the erasure perimeter: CPython does not
guarantee zeroization of `bytes`/`str` objects, and the binding
must say so wherever plaintext is returned. Returning plaintext
through a mutable buffer does not change this guarantee; at most it
lets the caller wipe their own copy best-effort.

## 5. What is never promised

- No total zeroization: not of CPython objects, not of allocator
  arenas, swap, core dumps or core-internal intermediates beyond
  their own documented `Zeroizing` scope (issue #83).
- No absence of internal copies end to end (section 2.3).
- No protection against a caller who keeps their own copies, logs
  their own password, or passes secrets through argv themselves.
- Canary tests (section 6) demonstrate non-exposure through
  errors, `repr`, logs and validation paths. They are **not**
  proof of physical zeroization and must not be presented as such.

## 6. Required tests for secret-bearing surface

Each PR adding or changing secret-bearing surface includes, in the
same PR:

- **Canary non-exposure:** a distinctive canary password/secret is
  driven through success, invalid-input and failure paths, and
  asserted absent from exception messages, `repr`, and any log
  output the surface produces.
- **Wipe observation:** for `bytearray` input, the buffer is
  observed zeroed after success and after each defined failure
  path. For `str`/`bytes`, tests assert behaviour only; erasure of
  the original is documented as impossible, never asserted.
- **Type validation:** wrong types and unencodable `str` are
  rejected with canary-free messages.
- **Object rules:** no-pickle/copy/deepcopy, redacted `repr`,
  use-after-close typed error, where an object is introduced.
- **Interop:** Rust↔Python round-trip for the area touched.

Validation runs in GitHub Actions; the inventory entry lists the
tests that cover each symbol.

## 7. Current state

As of Phase 1.3 the only secret-input entry point is
`Vault.create(path, password, label=None)`, implemented through the
A4 extractor. There are no secret handles and no plaintext-product
surface yet. Unlock, change-password, backup passphrases and any
future password entry point must reuse the extractor and add their
inventory entries when they land.
