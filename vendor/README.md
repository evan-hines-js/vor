# Patched dependencies

Cargo's root `[patch.crates-io]` selects these local packages. Builds do not
depend on temporary checkouts or unpublished Git commits. Original licenses and
package documentation are retained, and every patch under `patches/` is
contributed under its upstream project's own license, not Vor's AGPL, so it
can go back upstream unchanged. These are dependency sources, not workspace
application crates.

| Packages | Published baseline | Applied upstream commits |
| --- | --- | --- |
| `tao` | 0.38.1 | Local Windows drag-coordinate fix; [patch and validation](../patches/tao/README.md). |
| `openmls`, `openmls_traits`, `openmls_rust_crypto`, `openmls_basic_credential` | 0.10.0 / 0.7.0 / 0.7.0 / 0.7.0; OpenMLS `b6ba93c45caede1161d2397e1d346b819ba53d1c` | `patches/openmls` 0001–0006; Vor turns on `openmls_rust_crypto`'s `fast-key-erasure` |
| `openmls_memory_storage` | 0.7.0; OpenMLS `b6ba93c45caede1161d2397e1d346b819ba53d1c` (`memory_storage/`) | `patches/openmls` 0007; Vor turns on `zeroize` |
| `hpke-rs`, `hpke-rs-rust-crypto` | 0.8.3; libcrux `764247886d3fdd0868e9f3af5fc8120c2debfd94` | `patches/hpke` 0001–0003; Vor turns on `hpke-rs-rust-crypto`'s `fast-key-erasure` (through `openmls_rust_crypto`'s) |
| `hpke-rs-crypto` | 0.8.1, same libcrux baseline | Unchanged; included to keep the HPKE trait dependency consistent |
| `openssl-src` | 400.1.1+4.1.1 (OpenSSL 4.1.1), crates.io package | `patches/openssl-src`: path-independent builds, and no run-time configuration or code loading |
| `keepass` | 0.18.14; keepass-rs `d9f0a4d9eb33800e84193e6b2d6772e594448b41` | `patches/keepass` 0001–0007: no panics on malformed files, bounded decompression and XML nesting, a `zeroize` feature, `Zeroize` for an opened database, RustCrypto Argon2 with wiped working memory, Jiff civil timestamps and complete default implementations |
| `wry` | 0.58.3, crates.io package | `patches/wry` 0001: preserve explicit automation opt-in in ephemeral GTK contexts; 0002: declare the existing macOS build cfg |
| `tauri-plugin-clipboard-manager` | 2.5.0; plugins-workspace `44293a5722efcaf27060504e63b17aeba721b40f` | `patches/tauri-plugin-clipboard-manager` 0001 |
| `arti-client` | 0.49.0; Arti `1feb307b60d84e6e87d5477728d2465b785e2f42` | `patches/arti-client` 0001–0009 |
| `tor-config` | 0.49.0, same Arti baseline | `patches/tor-config` 0001: shared Jiff duration configuration |
| `tor-circmgr` | 0.49.0, same Arti baseline | `patches/tor-circmgr` 0001–0004 |
| `tor-keymgr` | 0.49.0, same Arti baseline | `patches/tor-keymgr` 0001: development-only Jiff time fixtures |
| `tor-netdoc` | 0.49.0, same Arti baseline | `patches/tor-netdoc` 0001: development-only Jiff time fixtures |
| `tor-checkable` | 0.49.0, same Arti baseline | `patches/tor-checkable` 0001: Jiff duration diagnostics |
| `tor-log-ratelim` | 0.49.0, same Arti baseline | `patches/tor-log-ratelim` 0001: Jiff duration diagnostics |
| `tor-hscrypto` | 0.49.0, same Arti baseline | `patches/tor-hscrypto` 0001: checked Jiff period timestamps |
| `retry-error` | 0.14.2, same Arti baseline | `patches/retry-error` 0001: checked retry timestamps |
| `tor-netdir` | 0.49.0, same Arti baseline | `patches/tor-netdir` 0001-0002: maintain onion rings as late microdescriptors arrive; remove normal Humantime dependency |
| `tor-dircommon` | 0.49.0, same Arti baseline | `patches/tor-dircommon` 0001: remove unused time dependencies |
| `tor-guardmgr` | 0.49.0, same Arti baseline | `patches/tor-guardmgr` 0001: checked native guard-history timestamps and Jiff duration diagnostics |
| `tor-dirmgr` | 0.49.0, same Arti baseline | `patches/tor-dirmgr` 0001–0003 |
| `tor-persist` | 0.49.0, same Arti baseline | `patches/tor-persist` 0001–0002 |
| `tor-dirclient`, `tor-hsclient` | 0.49.0, same Arti baseline | `patches/tor-dirclient` 0001–0002 and `patches/tor-hsclient` 0001–0002: retain adaptive descriptor deadlines and skip introduction keys already rejected by their relay |
| `tor-hsservice` | 0.49.0, same Arti baseline | `patches/tor-hsservice` 0001–0018 |
| `snow` | 0.10.3; snow `5916408bb44b1039dcaeb40cea08fd56fc0265b7` | `patches/snow` 0001–0003; Vor turns on `zeroize` and `hfs` |

Portable commits, independent test results, and rationale live under
`patches/<crate>`. Each vendored package is exactly its published crate plus
its patch series and that series' `vendor.patch`, and
`scripts/verify-vendor.py` proves it: it fetches each published crate
(checked against the SHA-256 in `baselines.tsv`), applies the series and
compares the result with this directory byte for byte. CI runs it. Do not
edit vendored files directly: change the isolated upstream checkout, test it,
export a focused patch, apply it here, and run the script.

Of each upstream commit, only the files a package carries apply: published
files, and tests copied from the commit. crates.io publishes a normalized
manifest (workspace dependencies resolved), which an upstream manifest hunk
never applies to, so each series' `vendor.patch` holds the matching edits to
the normalized manifest: the traits package's wasm clock dependency, the
replay tests' `rand_chacha` development dependency, and the optional-feature
tables. It also adds license files a published package leaves out (Arti's
crates and `openmls_basic_credential` ship none, so they carry the license
files from the same repository) and drops repository files a published
package carries outside `src/` and `tests/`. The script refuses a
`vendor.patch` that changes anything else. Registry cache metadata and nested
lockfiles are omitted; the application lockfile pins the dependency graph. No test-only HPKE
randomness features are enabled in the production workspace.

Application integration uses `vor_crypto::Provider`: normal system time and
secure entropy by default, or an explicitly supplied crypto backend and clock.
Staged/restored sessions receive isolated storage and a shared advancing entropy
stream. Production must never initialize streams from fixed simulation seeds.
