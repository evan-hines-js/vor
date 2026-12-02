# Invariant review

A small scanner that reads Vor's Rust code and points at places worth a
second look: a bare number where a real type could be, a flag that might be
a state, a secret that could print itself. It asks questions. A person
answers them.

Run it from the repository root:

```sh
cargo run -p vor-invariant-audit -- > invariant-candidates.jsonl
cargo run -p vor-invariant-audit -- --check > invariant-candidates.jsonl
cargo run -p vor-invariant-audit -- --security-check
```

An optional last argument names another repository root.

| Mode | Exits nonzero when |
|---|---|
| (none) | The scanner hits a parse or I/O error. |
| `--check` | Any candidate exists, or any policy is violated. |
| `--security-check` | A policy is violated, or the scanner hits an error. |

There is no baseline and no automatic suppression: `--check` goes green
only once every finding has been reviewed. A candidate is a question, and
an empty run is no safety proof.

## What it reads

Each JSON line gives a file, line, column, rule, symbol and review
question.

- **In scope:** `crates/*/src/**/*.rs`, read as a Rust syntax tree.
- **Out of scope:** `vor-sim`, `vor-test-fixtures`, `#[cfg(test)]` items,
  `#[test]` functions, integration tests, `vendor/`, build output and this
  tool. Symlinks are skipped.

## What it looks for

| Rule | Why it might be fine |
|---|---|
| A primitive exposed as a parameter, return or field (arrays and nested generics included) | OS and codec boundaries really do use primitives. |
| A boolean state field | The booleans may be independent facts. |
| A struct or variant with several optional fields | The options may be independent. |
| An explicit cast | It may be a proven widening. |

Private representation inside a validated type doesn't count as exposed.

When a candidate is real, the fix is a type: an enum whose variants carry
their data, a private constructor, a compile-fail test. Ordinary `if`,
loops and arithmetic are welcome.

## What it can't see

The scanner reads syntax only. It does no type or name resolution, macro
expansion, `cfg` evaluation (beyond the test exclusions), dataflow across
functions, alias expansion or generated-code analysis. Repeated validity
checks, and invariants shared across objects, still need a human reviewer.

Its own fixture tests cover nested boundaries, trait methods, lifecycle
combinations, casts, the test exclusion and private validated
representation: `cargo test -p vor-invariant-audit`.

## Sensitive-owner policy

The `SENSITIVE` registry names the types that own plaintext or keys, by
source file and type. For each one the scanner forbids:

- derived `Debug`;
- `Serialize`, `Display`, `Deref`, `AsRef` and `Borrow`, and their mutable
  twins, explicit impls included.

A hand-written, redacted `Debug` is allowed and still deserves review.
Serialization belongs to an explicit boundary adapter, never to the secret
owner. Nothing is grandfathered in.

**The registry fails closed.** Every listed file must be in scope, readable
without following a symlink, parseable, and hold exactly one declaration of
each registered owner. A missing, renamed, moved or ambiguous owner is a
policy violation, so moving one takes an explicit policy update. Both
`--security-check` and `--check` fail on these.

Where this stands today:

- `values::Text` and `values::Document` have no `Serialize`; a private
  `StoredDocument` adapter keeps encoding inside their storage codec, and
  compile-fail doctests keep it that way.
- `VisibleText`'s `Debug` is redacted.
- The registry is a first reviewed slice, with more owners to add.
- The rules don't resolve aliases, macro-generated impls, raw accessor
  calls or unregistered owners, so type confinement and a reviewed boundary
  allowlist still do the real work. `Zeroizing` alone is no confinement,
  since its `Deref` exposes the contents.

## Decoder registry

`src/decoders.rs` registers every decoder of bytes that come from outside
this device: peer frames, membership commits, Welcomes, invitations,
approvals, key grants, entry versions and values, file descriptors and
downloads, bundles, drive headers, bridge lines and the page's requests.

`--security-check` fails when:

- a decoding crate's `lib.rs` lacks `#![forbid(unsafe_code)]`, or its
  `Cargo.toml` lacks `[lints] workspace = true`;
- a registered module is unreadable, or its symbol is missing or ambiguous;
- its fuzz target is missing, or doesn't name the symbol in code (comments
  don't count);
- a module registered as linted lacks the no-panic lint set (indexing,
  slicing, arithmetic, `unwrap`, `expect`, `panic!`, `unreachable!`, `as`);
- a `borsh`, `serde_json` or `tls_codec` decode call in a decoding crate's
  library modules sits outside every registered module.

A module that decodes only bytes this device sealed or wrote itself is
listed with its reason instead. Modules still waiting for the no-panic
rewrite show up as `decoder-panics-queued` candidates until they are
registered as linted.
