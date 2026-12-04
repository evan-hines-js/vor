# Supply chain

Vor is built from a lot of other people's code. This page says how that code
is checked before it reaches you, how releases are built so anyone can
rebuild them, and how to check a download. A backdoored or vulnerable
dependency is part of the [threat model](SECURITY.md).

One command runs every gate:

```sh
scripts/supply-chain-check.sh            # online: fetches RustSec and npm data
SUPPLY_CHAIN_OFFLINE=1 scripts/supply-chain-check.sh   # cached data only
```

It runs these in order, and stops at the first failure:

1. `cargo deny check` on the application.
2. `cargo deny check` on the fuzz harness's own lockfile.
3. A check that every package the fuzz harness shares with the application
   is locked at the version the application ships, so fuzzing exercises the
   shipped code.
4. `cargo vet --locked`.
5. `scripts/verify-vendor.py`: every vendored package is rebuilt from its
   crates.io crate (pinned by SHA-256 in `vendor/baselines.tsv`) plus its
   patches, and compared with `vendor/` byte for byte.
6. `npm ci --ignore-scripts`, `npm audit`, `npm audit signatures`.
7. The vendored UI asset hash checks.

The daily advisory run uses the script's `advisories` mode: RustSec over
both lockfiles, and npm's.

**Tools.** `cargo install --locked cargo-deny cargo-vet`; release builds
also need cargo-auditable and tauri-cli. Every tool's pinned version is set
once, in `scripts/tool-versions.env`.

## cargo-deny (`deny.toml`)

`cargo deny` checks licenses, sources, banned crates and advisories. It
looks at the whole graph: every target platform, every feature.

**Licenses.** Vor is AGPL-3.0-or-later, so every dependency's license must
be GPL-3.0-compatible (AGPL-3.0 section 13 allows combining with GPL-3.0
code). The allow list:

> 0BSD, Apache-2.0, Apache-2.0 WITH LLVM-exception, BSD-1/2/3-Clause,
> BSL-1.0, CC0-1.0, CDLA-Permissive-2.0, ISC, LGPL-2.1-or-later,
> LGPL-3.0-or-later, MIT, MIT-0, MPL-2.0, Unicode-3.0, Unlicense, Zlib,
> GPL-3.0-or-later, AGPL-3.0-or-later.

Per-crate exceptions, which no other crate may use:

| Crate | Extra license | Why it's fine |
|---|---|---|
| `sqlcipher-src` (the SQLCipher C source `libsqlite3-sys` builds) | SQLite's public-domain blessing (`blessing`), libtomcrypt's WTFPL | Both are free licenses compatible with the GPL. |
| `equix`, `hashx` (Arti's onion-service proof of work, feature `hs-pow-full`) | LGPL-3.0-only | A GPL-3.0-or-later program may link it. |

Notes on the less common allowed licenses:

- **MPL-2.0** (the hpke-rs family, cssparser, selectors, dtoa-short,
  option-ext, priority-queue, and dynasm and dynasmrt under HashX) is
  GPL-compatible through MPL §3.3. None of these sources carries the
  "Incompatible With Secondary Licenses" notice; a grep over their sources
  finds the phrase only in the stock license text.
- **CDLA-Permissive-2.0** covers `webpki-roots`, the Mozilla root
  certificate data. Its only condition is to keep the license text.
- **LGPL-2.1-or-later and LGPL-3.0-or-later** appear only as alternatives
  in dual and triple licenses (`r-efi`, `priority-queue`) and convert to
  GPL-3.0, which combines with AGPL-3.0.

**What three features bring in.** Every license below is on the allow list,
so `deny.toml` needs no entry for them. The new registry crates are
cargo-vet exemptions at their current versions, in the
[audit backlog](#audit-backlog) with the rest.

| Feature | Brings | Notes |
|---|---|---|
| **Security keys** (`security-keys`, on by default; `crates/vor-authenticator` behind `usb`) | `ctap-hid-fido2` 3.6.1 (MIT); `hidapi` 2.6 (MIT), which builds the HIDAPI C library from its shipped source and links it statically; `ring` (already in the graph); `x509-parser`, `ciborium`, `strum`, `num`, `pad`, `aes`, `cbc` (MIT or Apache-2.0) | HIDAPI is offered under GPL-3.0, BSD or its own permissive license; Vor takes it under BSD. On Linux it is the hidraw backend (`linux-static-hidraw`), which links libudev and talks to `/dev/hidraw*`. Vor uses only credential creation and assertions with hmac-secret: no attestation check, credential management, biometrics or large blobs. |
| **2FA codes** (`vor-app`, RFC 6238) | `hmac` 0.13, `sha1` 0.11, `sha2` 0.11 (RustCrypto), `form_urlencoded` 1.2 for `otpauth://` query strings (all MIT or Apache-2.0) | All four were already in the graph at these versions, so cargo-vet's existing entries cover them. Base32 decoding is Vor's own code in `crates/vor-app/src/totp.rs`. |
| **KeePass import** (`vor-app`, vendored `keepass` 0.17.0, MIT, `vendor/keepass`) | `block-modes` 0.9.1, `salsa20` 0.11.0, `twofish` 0.8.0 (RustCrypto, MIT or Apache-2.0); `secrecy` 0.10.3 (Apache-2.0 or MIT), which `vor-app` also names to move protected values out without a copy | Default features off except `zeroize`: the parser only. Its XML, gzip, AES, ChaCha20, SHA-2, HMAC, Base64, UUID and date crates were already in the graph. |

More on KeePass import:

- Vor checks a file's header and key-derivation settings itself before
  handing it over, and opens it with its own decompression and nesting
  limits ([APP_API.md](APP_API.md#keepass-import)).
- The patches make every malformed file a typed error, wipe key material
  and plaintext buffers, let Vor wipe an opened database, and derive Argon2
  keys with the RustCrypto `argon2` crate Vor's own vaults use, in working
  memory that is wiped.
- Timestamps use Jiff civil dates in place of unmaintained Chrono. Checked
  calendar arithmetic preserves the KDBX epoch and the year-9999 boundary,
  and explicit defaults preserve the Unix epoch.

**Sources.** crates.io is the only registry. Git dependencies are denied
(`unknown-git = "deny"`, empty `allow-git`), and none exist. The only
non-registry packages are path packages:

| Path | Why it is a path package |
| --- | --- |
| `crates/*` | The Vor workspace. |
| `vendor/*` | Published crates with patches Vor needs, selected by `[patch.crates-io]`: OpenMLS and HPKE (provider-controlled time and entropy, wiping), snow (wiping, hfs ML-KEM), openssl-src (reproducible, no run-time loading), keepass (hardened parsing, wiping), the clipboard plugin, Wry (explicit automation in ephemeral GTK contexts), and Arti (dormancy, memory-only state, onion publication fixes). |

- [`vendor/README.md`](../vendor/README.md) is the only list of vendored
  packages: each one's published baseline, the upstream commit it was
  checked against, and the patch numbers applied.
- `vendor/baselines.tsv` pins each baseline's crates.io SHA-256.
- Each vendored package equals its baseline plus its patches, and
  `scripts/verify-vendor.py` proves it byte for byte in CI. Review a
  vendored change as a diff against that baseline.
- Every patch keeps its upstream project's license, so it can go back
  upstream unchanged.

**Bans.**

- Wildcard version requirements are denied.
- `bincode` (unmaintained), `openssl` and `native-tls` are denied. rustls
  is the only TLS stack.
- SQLCipher needs a crypto library for its page cipher, so `openssl-sys` is
  allowed only as a dependency of `libsqlite3-sys`, and `openssl-src` only
  under `openssl-sys` (cargo-deny `wrappers`). rusqlite's
  `bundled-sqlcipher-vendored-openssl` builds that one pinned OpenSSL from
  source and links it statically on macOS, Windows and Linux alike, so no
  platform links a system crypto library.
- Duplicate versions are warnings. They come from upstream crates midway
  through the RustCrypto 0.10 → 0.11 transition (`digest`, `sha2`,
  `aes-gcm`, `chacha20poly1305`, `rand`, `rand_chacha`, `curve25519-dalek`,
  `ed25519-dalek`, `x25519-dalek`), the `windows-sys` family, and
  `syn`/`darling`/`toml` used by build-time macros.
- Vor's crates and Arti are on the new generation (sha2 0.11, aes-gcm 0.11,
  rand 0.10, the dalek 5/3/3 crates). The older one enters through the
  vendored `hpke-rs-rust-crypto` 0.7, `openmls_rust_crypto` 0.6 and `snow`.
  The test fixtures seed OpenMLS's provider with the rand_chacha 0.3
  generator its `with_rng` takes.

**Advisories.** Vulnerabilities, unsound, unmaintained and yanked crates
all fail the gate. Findings without a compatible fix are ignored by ID,
each with its reason in `deny.toml`:

| Advisory | Crate | Why Vor is not exposed | Removal path |
| --- | --- | --- | --- |
| RUSTSEC-2026-0620 | curve25519-dalek 4.1.3 | The pinned stable compiler excludes the affected AVX-512 implementation. The nightly fuzz harness selects the serial backend. Both lockfiles use patched 5.1.0 for dalek 5. | Upgrade the remaining dalek 4 consumers. |
| RUSTSEC-2023-0071 | rsa 0.9 | arti uses RSA for Tor's legacy relay identity verification and keystore parsing. Vor performs no RSA private-key operation. | rsa 0.10 in arti. |
| RUSTSEC-2024-0429 | glib 0.18 | Linux GTK stack under Tauri; Vor never iterates GVariant strings. | Tauri moving to gtk-rs 0.20. |
| RUSTSEC-2024-0436 / -0370 / 2026-0173 | paste, proc-macro-error, proc-macro-error2 | Unmaintained build-time proc macros (arti, Tauri glib-macros, arti getset). | Upstream replacements. |

Revisit every ignore when its upstream moves; `cargo deny` reports an
ignore that no longer matches anything.

**Humantime is gone.** Humantime and humantime-serde are out of the root
dependency graph, with no advisory exception. In their place:

- **Stored state.** The vendored onion service persists exact integer
  reference seconds and unsigned future offsets. Guard history uses checked
  native `SystemTime` serialization, keeps nanosecond precision, and
  refuses missing history fields. Both JSON formats changed on purpose,
  with no legacy decoder.
- **Configuration.** The shared configuration builder uses Jiff's
  unsigned-duration serializer; fixed elapsed-time settings accept hours
  through nanoseconds.
- **Diagnostics.** The Arti client's protocol dates, validity errors,
  rate-limited logs and onion-service period messages use Jiff; the
  directory manager uses native time values. Retry errors use checked
  timestamp conversion and addition, and keep the underlying failures even
  when the end time overflows. Period diagnostics fall back to native
  `SystemTime` for dates outside the calendar range.
- **Unchanged.** Period arithmetic, key derivation, and the runtime
  behaviour of the network directory, descriptor parser and key manager.
  Their test fixtures use Jiff as a development dependency, and boundary
  tests check that validity diagnostics keep the full unsigned `Duration`
  range.

## cargo-vet (`supply-chain/`)

`cargo vet` passes with audits imported from Mozilla, Google, Bytecode
Alliance, ISRG, Zcash and Embark Studios (`supply-chain/config.toml`,
pinned in `imports.lock`).

- **Exemptions are debt, written down.** Each is an unaudited crate
  recorded at its current version. Any version change fails `cargo vet`
  until someone audits it or reviews the exemption. The bridge transport
  manager (`tor-ptmgr`) is a reviewed exemption.
- **Vendored packages are first-party code.** Every package
  `vendor/README.md` lists carries `audit-as-crates-io = false`: their
  code differs from the published crates, so published audits must not
  apply. They are reviewed through `patches/`. Their published baselines
  are unaudited and lead the backlog.
- **The Arti family moves together.** The remaining non-vendored `tor-*`
  and `arti` crates moved from 0.42.0 to 0.48.0 with the Arti upgrade and
  stay exemptions at 0.48.0. The Tor Project publishes them as one release
  train with the vendored Arti crates, which `scripts/verify-vendor.py`
  checks byte for byte against their crates.io release plus `patches/`.
  The family is reviewed together at each Arti upgrade, and its exemptions
  move in that same review.

Record an audit with `cargo vet certify <crate> <version>`; `cargo vet
suggest` lists the cheapest remaining audits. Use `safe-to-deploy` for
anything linked into a release binary.

### Audit backlog

Highest risk first: code that handles secrets or attacker-controlled bytes,
and crates heavy in `unsafe` or C. **None of these has an imported audit.**

| # | Area | Crates |
|---|---|---|
| 1 | Vendored MLS/HPKE baselines | `openmls` 0.9.2, `openmls_rust_crypto`, `openmls_traits`, `openmls_basic_credential`, `tls_codec` and `tls_codec_derive` (MLS wire parsing), the `hpke-rs` family, `libcrux-*`; and `openssl-src` with `openssl-sys` (OpenSSL's C and assembly, which encrypt every SQLCipher page) |
| 2 | Symmetric and curve primitives | `curve25519-dalek` 4 and 5, `ed25519-dalek`, `x25519-dalek`, `aes`, `aes-gcm`, `ghash`, `polyval`, `chacha20poly1305`, `poly1305`, `argon2`, `blake2`, `hkdf`, `snow` (Noise), `ring` (C and assembly) |
| 3 | Storage with C code | `libsqlite3-sys` (bundled SQLCipher C), `rusqlite`, `region` (mlock), `memmap2` |
| 4 | Tor client and onion services | `arti-client`, `tor-proto`, `tor-cell`, `tor-netdoc` (directory document parsing), `tor-hsservice`, `tor-hsclient`, `tor-hscrypto`, `tor-llcrypto`, `tor-keymgr`, `ssh-key-fork-arti`, `tor-dirmgr`, `tor-consdiff`, and `tor-ptmgr` (added with bridges; it launches the pluggable-transport programs the person configures, so it sits at the process boundary) |
| 5 | TLS and HTTP | `rustls`, `rustls-webpki`, `tokio-rustls`, `hyper`, `hyper-util`, `httparse`, `http`, `digest_auth` (HTTP authentication) |
| 6 | Async runtime and unsafe-heavy foundations | `tokio`, `mio`, `socket2`, `bytes`, `libc`, `rustix`, `zerocopy`, `parking_lot`, `crossbeam-*` |
| 7 | Parsers of untrusted input | `serde_json`, `borsh`, `der`, `asn1-rs`/`der-parser` (X.509 in arti), `data-encoding`, the vendored `keepass` baseline and `quick-xml` (KeePass files a person imports) |
| 8 | Desktop shell | `tauri`, `tauri-runtime-wry`, `wry`, `tao`, `muda`, `tauri-plugin-dialog`/`-fs`, the vendored `-clipboard-manager` baseline, `arboard` (text only), `webkit2gtk` bindings |

### Graph findings to raise upstream

- **`tauri-plugin-clipboard-manager`** enables `arboard`'s default
  `image-data`, compiling the `image` crate's PNG and TIFF decoders and
  macOS Core Graphics bindings. Patched locally with a default-on `image`
  feature (`patches/tauri-plugin-clipboard-manager`); Vor turns it off.
- **`hpke-rs-rust-crypto`** compiles every DH-KEM (P-256, P-384,
  secp256k1), and **`openmls_rust_crypto`** and
  **`openmls_basic_credential`** always build ECDSA P-256/P-384, ML-DSA,
  and the experimental ML-KEM and X-Wing KEMs. Patched locally with
  default-on `p256`/`p384`/`k256` and `nist-curves` features
  (`patches/hpke`, `patches/openmls`). Vor builds X25519 and Ed25519 only,
  so elliptic-curve 0.13 and crypto-bigint 0.5 stay out of the build.

## Minimal features

Each dependency is built with the fewest features Vor needs:

| Dependency | Change | Removed |
| --- | --- | --- |
| `tracing-subscriber` | default features off; keep `env-filter`, `fmt`, `std`, `tracing-log`, `smallvec` | `ansi` (Vor already calls `with_ansi(false)`; ANSI escaping of field values does not depend on the feature) |
| `argon2` | default features off; keep `alloc` and `zeroize` (wipes Argon2's memory blocks) | `rand` and the `password-hash` string API (Vor calls `hash_password_into`) |
| `tauri` | default features off; keep `wry`, `common-controls-v6`, `x11`, `dbus` | `compression` (brotli asset decompression at runtime; assets embed uncompressed), `dynamic-acl` (`Manager::add_capability`; the static capability files still apply) |
| `tauri-plugin-clipboard-manager` (patched) | default features off | `image` (arboard `image-data`: the `image` crate with PNG and TIFF decoders); Vor copies, reads, and clears text only |
| `keepass` (patched) | default features off; keep `zeroize` | `save_kdbx4` (writing databases), `totp` (Vor computes 2FA codes itself), `challenge_response` (USB YubiKey challenge-response), `serialization` and `utilities` (JSON dumps and command-line tools) |
| `openmls_rust_crypto`, `openmls_basic_credential` (patched) | default features off | `nist-curves` (ECDSA P-256/P-384, DH-KEM(P-256)/(P-384), and with them elliptic-curve 0.13 and crypto-bigint 0.5); `crates/vor-crypto/tests/security_invariants.rs` pins the X25519/Ed25519-only backend |

Already minimal, and left as they are:

- `arti-client` (default features off), `tokio` (no defaults; explicit
  features), `hyper`/`hyper-util`, `tokio-rustls` (ring, tls12 only),
  `qrcode`, `rusqlite` (no default features beyond `bundled-sqlcipher`),
  `tokio-tungstenite` (dev-only).
- `reqwest` appears only under Tauri for iOS/Android targets and is never
  compiled for desktop.
- `snow` needs its whole default resolver for
  `Noise_IKpsk0+hfs_25519+MLKEM768_ChaChaPoly_BLAKE2s` (its BLAKE2s; Vor
  supplies X25519, ML-KEM-768, ChaCha20-Poly1305 and entropy), plus `hfs`.
- `ml-kem` 0.3.4 (Apache-2.0 OR MIT, RustCrypto; already in the graph
  through `hpke-rs-rust-crypto`, with `module-lattice`, `kem`,
  `hybrid-array`, `sha3` and `shake`) is a direct dependency of
  `vor-crypto` with `alloc`, `zeroize` and `hazmat` (deterministic
  encapsulation, so seeded handshakes replay).

The large remaining trees are arti and Tauri; both are at their minimum
supported feature sets for Vor's use.

## Reproducible builds

Build the same source twice, anywhere, and you get the same bytes. That is
what lets a stranger confirm a release is what the source says.

Inputs are pinned by `rust-toolchain.toml`, `Cargo.lock` (`--locked`) and
the vendored patches. `scripts/reproducible-build.sh` builds from the
committed `HEAD` tree exported with `git archive`, never from the working
copy, with:

- `SOURCE_DATE_EPOCH` set to the commit time;
- `RUSTC_WRAPPER` cleared (no sccache) and `CARGO_INCREMENTAL=0`;
- `--remap-path-prefix` for the source tree, `CARGO_HOME`, and
  `RUSTUP_HOME`, plus `-ffile-prefix-map` in `CFLAGS` for bundled C code
  (SQLCipher, ring);
- `-C strip=symbols`, and `ZERO_AR_DATE=1` for macOS archives;
- on macOS, `-Wl,-oso_prefix,<source dir>/`: ld64 hashes the object-file
  paths of its debug map into `LC_UUID` before symbols are stripped;
- on Windows, `-C link-arg=/Brepro`: MSVC's `link.exe` then writes a hash
  of the output where it would write the link time and a random
  debug-directory identifier;
- `cargo auditable build` (cargo-auditable 0.7.7), which embeds the
  dependency list in the binary for scanners; the list does not depend on
  the build path.

The vendored OpenSSL builds without build paths of its own (see
`patches/openssl-src`).

```sh
scripts/reproducible-build.sh verify                 # vor-headless, twice, compare
scripts/reproducible-build.sh verify vor-desktop vor-desktop
scripts/reproducible-build.sh build dist/            # one release build + SHA256SUMS
```

`verify` builds in two clean directories at different absolute paths with
separate target directories, deletes each target after copying its binary
out, and fails if the SHA-256 differs.

`reproducible.yml` runs `verify` for both shipped executables,
`vor-headless` and `vor-desktop`, on Ubuntu, macOS and Windows, whenever an
input changes, weekly, and before every release build.

### Desktop bundles

Installers add noise of their own: `.msi` embeds creation timestamps, and
macOS code signing and notarization add a signature with a timestamp. So
the reproducible artifact is the executable inside.

- `vor-desktop` always enables `tauri/custom-protocol`, so
  `cargo tauri build` and
  `reproducible-build.sh build OUT vor-desktop vor-desktop` produce the
  same executable.
- The macOS release publishes it unsigned as `vor-desktop-macos-ARCH`.
- To check a signed app against your own rebuild, run
  `scripts/compare-macos-executable.sh /Applications/Vor.app/Contents/MacOS/vor-desktop OUT/vor-desktop`.
  Removing a code signature leaves the `__LINKEDIT` vmsize of the removed
  signature, so that 8-byte field is the only difference allowed.
- Build bundles with `SOURCE_DATE_EPOCH` exported so Tauri's bundlers use
  it where they support it.
- Publish checksums for both the bundles and the inner executables.

### What a rebuild confirms

The release manifest (`vor-VERSION-manifest.json`, written by
`scripts/release-manifest.py` and listed in `SHA256SUMS`) records, for every
file, its hash, size, platform, and which of these a rebuild confirms:

| Release file | Confirmed as | How |
| --- | --- | --- |
| `vor-headless-*`, `vor-desktop-linux-*`, `vor-desktop-macos-*` | `bytes` | Byte-equal to `reproducible-build.sh build` |
| `vor-desktop-windows-*.exe`, `vor-headless-windows-*.exe` | `bytes-or-code` | Byte-equal while unsigned; once Authenticode-signed, the rebuild plus that signature (`scripts/compare-windows-executable.py`: only the CheckSum, the Certificate Table entry and the appended certificate may differ, exactly what the Authenticode digest leaves out) |
| `Vor-VERSION-macos-ARCH*.zip` | `contents` | Every file of the app equals the rebuilt app's; the executable is the rebuild plus a code signature (`scripts/compare-macos-executable.sh`) |
| `.msi`, `-setup.exe`, `.deb` | `contents` | The executable they install is confirmed on its own line; the installer's own bytes carry timestamps and identifiers, and count as confirmed only when they match the rebuild's |
| `vor-VERSION-src.tar.gz` | `bytes` | `git archive --prefix=vor-VERSION/` of the tag, `gzip -n` (`scripts/release-sources.sh`) |
| `vor-VERSION-vendor.tar.gz` | `bytes` | `cargo vendor --locked` of the tag's lockfile, in name order with the commit time and no owners, `gzip -n` |
| `vor-VERSION-manifest.json` | `bytes` | It names the tag's commit and lists every file with the hash `SHA256SUMS` gives it |

### macOS signing and notarization

Vor.app is signed with the hardened runtime and the App Sandbox, from one
entitlements file (`crates/vor-desktop/macos/entitlements.plist`).

- **The hardened runtime** makes dyld ignore `DYLD_INSERT_LIBRARIES`,
  loads only Apple- or same-team-signed libraries, and keeps debuggers
  from attaching.
- **The sandbox** keeps Vor inside its container
  (`~/Library/Containers/org.vor.vault`, where `~/.vor` and every vault's
  `.d/` folder then live), the files the person picks this launch, and
  `/Volumes` for vaults on drives (a temporary exception, allowed outside
  the Mac App Store).
- WebKit's JavaScript JIT runs in Apple's own WebContent process, and Vor
  loads no plugins.

The entitlements are exactly:

| Entitlement | For |
|---|---|
| `app-sandbox` | The sandbox itself |
| `network.client` | Tor |
| `network.server` | Transports listen on loopback for Arti |
| `files.user-selected.read-write` | The file pickers |
| the `/Volumes/` read-write exception | Vaults on drives |
| `device.usb` | Security keys |
| `device.camera`, with `NSCameraUsageDescription` in `Info.plist` | Reading QR codes (the hardened runtime refuses the camera without it) |

Two checks hold this in place:

- `crates/vor-fs/tests/sandbox_macos.rs` signs a copy of its test binary
  ad hoc with the same file and checks, from inside, that the sandbox
  applies, the person's files and `~/Library/LaunchAgents` are refused, a
  child program inherits the walls, and Vor's folder and loopback work.
- `scripts/check-macos-bundle.sh` fails on a missing hardened runtime, any
  entitlement other than the committed set, or any of
  allow-dyld-environment-variables, disable-library-validation,
  allow-unsigned-executable-memory, disable-executable-page-protection,
  allow-jit, cs.debugger or get-task-allow. Its tests are
  `scripts/check-macos-bundle-test.sh`.

`release-macos.sh` builds with the reproducible inputs, signs every Mach-O
and the bundle with `--options runtime`, checks the bundle, and confirms
the signed executable is the built one plus a signature. It writes
`Vor-VERSION-macos-ARCH*.zip` (holding the signed app),
`vor-desktop-macos-ARCH*` and checksums, and stops on any failure. It signs
in one of two ways:

- **Ad-hoc, the default.** `VOR_SIGNING_IDENTITY=- scripts/release-macos.sh OUT`
  signs with an ad-hoc signature, which keeps the hardened runtime and the
  committed entitlements, and skips notarization. Release CI uses this.
- **Developer ID, optional.** With `VOR_SIGNING_IDENTITY="Developer ID
  Application: … (TEAMID)"` and either `VOR_NOTARY_PROFILE` (a
  `notarytool store-credentials` keychain profile) or `VOR_NOTARY_KEY`,
  `VOR_NOTARY_KEY_ID` and `VOR_NOTARY_ISSUER` (an App Store Connect API
  key), it also signs with a secure timestamp, notarizes, staples, and
  runs the distribution checks (Developer ID authority, secure timestamp,
  stapled ticket, Gatekeeper `source=Notarized Developer ID`).

`scripts/check-macos-bundle.sh --probe-injection OUT/Vor.app` confirms that
library injection fails against the real app.

## Release signing

Every release is signed with tools anyone can install. Three signatures
cover every platform:

| Signature | Made by | Over |
|---|---|---|
| GitHub build provenance attestation (Sigstore) | CI | Every artifact |
| [minisign](https://jedisct1.github.io/minisign/) (Ed25519, `SHA256SUMS.minisig`) | A maintainer, offline | The combined `SHA256SUMS` |
| SSHSIG (`ssh-keygen -Y sign`, Ed25519, `SHA256SUMS.sshsig`) | A maintainer, offline | The combined `SHA256SUMS` |

`ssh-keygen` ships with macOS, Linux and Windows 10 and later, so you can
check a release without installing anything. An
[independent rebuild](#independent-rebuild) adds `REBUILD-SHA256SUMS`,
signed the same two ways with the rebuilder's own keys.

| Platform | Code signature | First launch |
| --- | --- | --- |
| macOS | Ad-hoc, hardened runtime, committed entitlements; not notarized | Gatekeeper blocks the first open (see below) |
| Windows | None until SignPath Foundation approves the project; then Authenticode with an RFC 3161 timestamp on `vor-desktop.exe`, `vor-headless.exe`, the MSI and the NSIS installer | SmartScreen warns while unsigned (see below) |
| Linux | None; the attestation and the minisign checksum cover the packages | No prompt |

**Release CI.** `.github/workflows/release.yml` runs on tags `v*` in the
protected `release` environment, whose required reviewers approve every
release build.

- Builds start only once a CI run of the tagged commit has passed. The
  `ci-green` job waits for that run and stops the release if it failed.
- Each platform job uploads `vor-<platform>-<arch>` with its executables,
  bundles and `SHA256SUMS`, and attests every file listed in those
  checksums.
- Once every platform builds and every Trivy scan passes, the `draft` job
  opens a draft GitHub Release for the tag, holding every file and one
  combined `SHA256SUMS`, with the annotated tag's message as its notes.
- A draft stays private to maintainers until one publishes it.

| Platform | Bundles | Executables |
| --- | --- | --- |
| macOS (arm64, x86_64) | `Vor-VERSION-macos-ARCH*.zip` (Vor.app) | `vor-desktop-macos-ARCH*`, `vor-headless-macos-ARCH` |
| Windows (x86_64) | `Vor_VERSION_x64_en-US.msi`, `Vor_VERSION_x64-setup.exe` | `vor-desktop-windows-x86_64.exe`, `vor-headless-windows-x86_64.exe` |
| Linux (x86_64) | `Vor_VERSION_amd64.deb` | `vor-desktop-linux-x86_64`, `vor-headless-linux-x86_64` |

Two signing paths are switched on by repository variables and stay off by
default. Once one is on, a tag build fails if any of its settings is
missing, so it never falls back to unsigned:

- `WINDOWS_SIGNING=signpath`: SignPath Foundation signs the executables
  before bundling and the installers after, and `signtool verify /pa` checks
  each one. Variables `SIGNPATH_ORGANIZATION_ID`, `SIGNPATH_PROJECT_SLUG`,
  `SIGNPATH_POLICY_SLUG`, `SIGNPATH_EXECUTABLES_CONFIGURATION`,
  `SIGNPATH_INSTALLERS_CONFIGURATION`; secret `SIGNPATH_API_TOKEN`.
- `MACOS_SIGNING=developer-id`: Developer ID signing and notarization in a
  temporary keychain that is deleted afterwards. Secrets
  `MACOS_CERTIFICATE_P12_BASE64`, `MACOS_CERTIFICATE_PASSWORD`,
  `MACOS_SIGNING_IDENTITY`, `APPLE_API_ISSUER_ID`, `APPLE_API_KEY_ID`,
  `APPLE_API_KEY_P8_BASE64`. This needs an Apple Developer Program
  membership.

Secrets live only in the `release` environment, so pull requests, pushes
and manual runs never see them. A manual run builds the same artifacts
unsigned and unattested.

**Setup, once.** No release has been cut yet, so `release-keys/` joins the
source with the first one. These are the steps that put it there.

1. Create the GitHub environment `release` (Settings → Environments), add
   required reviewers, and limit it to tags matching `v*`.
2. Generate the release keys on an offline machine, each with a
   passphrase: `minisign -G -p vor.pub -s vor.key` and
   `ssh-keygen -t ed25519 -C vor-release -f vor-release`. Back them up on
   two offline encrypted media held by different maintainers. Commit the
   public halves as `release-keys/vor.pub` and `release-keys/allowed_signers`
   (one line: `vor-release namespaces="file" ssh-ed25519 AAAA…`), and
   publish both on the project site and in the first release notes, so
   people can cross-check them over independent channels. The rebuilder
   does the same with its own keys, committed as `release-keys/rebuild.pub`
   and a `vor-rebuild` line in `release-keys/allowed_signers`.
3. Apply to [SignPath Foundation](https://signpath.org) for its open-source
   code signing. Once approved, create two artifact configurations (a zip of
   `.exe` files, and a zip of the `.msi` and `-setup.exe` installers), a
   release signing policy, and a CI user; then set the variables and the
   secret above and `WINDOWS_SIGNING=signpath`.

**Keys.** To rotate, sign the new public keys with the old keys and publish
both statements. On compromise, publish a revocation signed by the old key
if it is still available, and announce the new key through every channel.

**Release procedure.**

1. Bump `version` in `crates/vor-desktop/tauri.conf.json`, commit, then tag
   that commit with a signed, annotated tag whose message is the release
   notes: `git tag -s v0.1.0 -m "…"`. Push the tag and approve the `release`
   deployment.
2. Wait for the draft release, then start the independent rebuild
   (Actions → Independent rebuild, with the tag), and have the rebuilder
   run `scripts/rebuild-release.sh` on its own infrastructure as well. Any
   file that differs from its rebuild blocks the release.
3. Carry the draft's `SHA256SUMS` to the offline machine and sign it both
   ways: `minisign -S -s vor.key -m SHA256SUMS -t "vor <version> <commit>"`
   and `ssh-keygen -Y sign -f vor-release -n file SHA256SUMS`, then rename
   `SHA256SUMS.sig` to `SHA256SUMS.sshsig`. The rebuilder signs
   `REBUILD-SHA256SUMS` the same way with its keys.
4. Attach `SHA256SUMS.minisig`, `SHA256SUMS.sshsig`,
   `REBUILD-SHA256SUMS.minisig` and `REBUILD-SHA256SUMS.sshsig` to the
   draft, check that every downloadable app and executable appears in
   `REBUILD-SHA256SUMS` (installer wrappers may appear in
   `REBUILD-NOT-CONFIRMED.txt` with their reason), and publish it. The
   release notes end with the SHA-256 of `SHA256SUMS` itself, so that hash
   also travels outside the download.

**User verification.** The README's "Check your download" points here. With
the files from the release page and `release-keys/` from the source:

```sh
ssh-keygen -Y verify -f allowed_signers -I vor-release -n file -s SHA256SUMS.sshsig < SHA256SUMS
ssh-keygen -Y verify -f allowed_signers -I vor-rebuild -n file -s REBUILD-SHA256SUMS.sshsig < REBUILD-SHA256SUMS
minisign -Vm SHA256SUMS -p vor.pub              # the same check with minisign
minisign -Vm REBUILD-SHA256SUMS -p rebuild.pub
shasum -a 256 -c SHA256SUMS --ignore-missing
shasum -a 256 -c REBUILD-SHA256SUMS --ignore-missing
gh attestation verify <downloaded file> --repo <owner>/<repository>   # optional, online
```

Your file must show `OK` in both lists: the release's, and the independent
rebuild's. The minisign trusted comment shows the version and commit; the
attestation shows the workflow run and commit that built the file.

**Updates are your choice.** Vor never checks for updates, so every update
is a download someone chose, checked the same way each time. A signature
proves a file is a release; it cannot tell an old release from the newest
one. Compare the version in the manifest and the release notes with the
release you meant to install.

### Independent rebuild

`scripts/rebuild-release.sh TAG RELEASE_DIR OUT_DIR` rebuilds a release
from a clean checkout of its tag, on the platform it runs on, and compares
every release file of that platform with its rebuild, as
[What a rebuild confirms](#what-a-rebuild-confirms) describes.

- It writes the release's own `SHA256SUMS` lines for the files it
  confirmed, so a person checks one thing: their file's line appears in
  both signed lists.
- Files it leaves unconfirmed go to `REBUILD-NOT-CONFIRMED.txt` with the
  reason.
- A file that differs from its rebuild fails the run.

`.github/workflows/rebuild.yml` runs the script for a drafted release on
fresh runners for every platform, with no artifact or cache from the
release run, combines the lists, checks the manifest, and attaches
`REBUILD-SHA256SUMS` and `REBUILD-NOT-CONFIRMED.txt` to the draft.

The script needs nothing from GitHub, so a second maintainer also runs it
on other infrastructure (GitLab CI for Linux and Windows, and their own
Mac) and signs `REBUILD-SHA256SUMS` with the rebuilder keys. Anyone may run
it and publish their own signed list.

### Checking offline

For a computer that never goes online:

1. Once, on any computer, copy the release and rebuilder public keys
   (`release-keys/` in a clone of the source) and compare them with at least
   one other channel: the release notes, the project site, or a colleague's
   verified copy. Keep them on the transfer drive or on paper.
2. On an online computer, download your file, `SHA256SUMS`, its two
   signatures, `REBUILD-SHA256SUMS` and its signatures, and copy them to a
   fresh USB drive. This computer needs no trust: nothing is checked here.
3. On the offline computer, run the checks above with `ssh-keygen` (no
   installation needed) and `shasum -a 256` (macOS), `sha256sum` (Linux), or
   `Get-FileHash` / `certutil -hashfile FILE SHA256` (Windows).
4. To rebuild offline, carry `vor-VERSION-src.tar.gz`,
   `vor-VERSION-vendor.tar.gz` and the pinned Rust toolchain's offline
   installer. Unpack both archives side by side, append
   `vendor-crates/CONFIG` to `vor-VERSION/.cargo/config.toml`, make the
   source a one-commit repository (`git init`, `git add -A`, `git commit`
   with `GIT_COMMITTER_DATE` set to the release commit's time, which is the
   modification time of every file in the source archive), run
   `scripts/reproducible-build.sh build OUT` in it, and compare the hash
   with both lists.

**First launch on macOS.** Vor is not notarized, so the first open is
blocked. After verifying the download, open Vor once, then choose System
Settings → Privacy & Security → Open Anyway (or Control-click Vor.app →
Open → Open). macOS remembers the choice.

**First launch on Windows**, while unsigned. SmartScreen shows "Windows
protected your PC". After verifying the download, choose More info → Run
anyway.

**WebView2 on Windows.** Vor draws its window with Microsoft Edge WebView2,
which Windows 11 and current Windows 10 include. The installers never
download it (`webviewInstallMode: skip`), so installing Vor contacts no
server. Where it is missing, Vor says so in a message box and exits; install
the Evergreen WebView2 Runtime from Microsoft, then open Vor again.

## Continuous integration

Every gate on this page also runs in GitHub Actions, so a change is checked
the same way on every platform Vor ships for. Every action is pinned by
commit SHA. Every job reads the repository only, with two exceptions:
release builds may write attestations, and the tag's `draft` job may create
its draft release.

| Workflow | Job | Runs on |
| --- | --- | --- |
| `ci.yml` | `cargo clippy --all-targets --all-features -D warnings` and `cargo test --workspace --all-features`, including `vor-desktop` | Ubuntu 24.04, macOS 14 (arm64), Windows 2022 |
| `ci.yml` | Playwright walkthroughs (`npm run test:uat`) | Ubuntu, macOS |
| `ci.yml` | `scripts/supply-chain-check.sh` | Ubuntu |
| `ci.yml` | The loom interleaving models (`--cfg vor_loom`, [SIMULATION.md](SIMULATION.md#interleaving-models)) | Ubuntu |
| `ci.yml` | `scripts/fuzz.sh replay` on a pinned nightly | Ubuntu |
| `reproducible.yml` | `scripts/reproducible-build.sh verify` for `vor-headless` and `vor-desktop`, when the toolchain, locked or vendored dependencies, patches or build scripts change, weekly, and for every release | Ubuntu, macOS, Windows |
| `rebuild.yml` | The independent rebuild of a drafted release (`scripts/rebuild-release.sh`), attaching `REBUILD-SHA256SUMS` and `REBUILD-NOT-CONFIRMED.txt` | manual, per release tag |
| `security.yml` | Trivy over the source tree (`trivy.yaml`) | Ubuntu |
| `advisories.yml` | RustSec advisories over both lockfiles and `npm audit`, so an advisory published after the last commit still fails a run | daily |
| `ci.yml` | The desktop installers as the release workflow bundles them (deb; MSI and NSIS; the ad-hoc signed app as a zip), kept as run artifacts for a week | Ubuntu, Windows, macOS |
| `deep-sims.yml` | Every seeded world at 48 seeds, keeping any shrunk failures as an artifact | weekly, and for every release |
| `release.yml` | A passed CI run of the commit, the reproducible-build check, the 48-seed simulations and the Trivy source gate; builds, signatures, and attestations for `vor-macos-aarch64`, `vor-macos-x86_64`, `vor-windows-x86_64`, and `vor-linux-x86_64`; then Trivy over each unpacked artifact; then a draft GitHub Release on tags | tags `v*` (release environment) and manual runs |

- **Trivy.** `trivy.yaml` downloads the vulnerability database on every
  run; `scan.offline` only stops Trivy from querying package registries.
  Release executables embed their dependency list through
  `cargo auditable`, so the artifact scan checks the Rust crates actually
  linked into each binary, as well as secrets and packaged libraries. The
  source gate covers the Rust and npm lockfiles.
- **Windows.** Builds compile OpenSSL with Strawberry Perl
  (`OPENSSL_SRC_PERL`) and NASM, which provides its AES-NI code; without
  NASM OpenSSL uses table-based AES.

## npm

The Playwright suite and the vendored QR decoder are the only JavaScript
dependencies (`@playwright/test`, `playwright`, `playwright-core`, `pngjs`,
`jsqr`).

- `package-lock.json` (lockfile v3) pins every package to
  `registry.npmjs.org` with an `integrity` hash; `npm ci` refuses any
  mismatch. Install scripts are disabled with `--ignore-scripts`.
- `npm audit` must report no vulnerabilities, and `npm audit signatures`
  must verify every package's registry signature.
- The desktop UI ships `crates/vor-desktop/ui/vendor/jsQR.js` and its license
  as committed files, so native builds never run npm. `scripts/vendor-ui.sha256`
  pins their SHA-256, and `scripts/vendor-ui.mjs --check` confirms they equal
  the lockfile-verified `node_modules/jsqr` copy. Updating jsQR means bumping
  the lockfile, running `npm run vendor:ui`, reviewing the diff, and
  regenerating `scripts/vendor-ui.sha256`.
