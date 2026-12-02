# openssl-src patches

The first two patches make the OpenSSL that SQLCipher encrypts with build the
same bytes at any path and load nothing from disk at run time; the third clears
a compiler warning. They apply to the
crates.io package `openssl-src` 300.6.1+3.6.3 (OpenSSL 3.6.3), vendored
unchanged in `vendor/openssl-src` by the commit before them. Only the build
script `src/lib.rs` changes; the OpenSSL sources are as published.

| Patch | What it does | Upstream |
| --- | --- | --- |
| `0001-Keep-build-paths-out-of-libcrypto.patch` | Builds with fixed `ENGINESDIR` and `MODULESDIR` instead of paths inside `OUT_DIR`, and leaves `-ffile-prefix-map`, `-fdebug-prefix-map` and `-fmacro-prefix-map` out of the flags handed to `Configure` (OpenSSL compiles by relative path, so it needs none of them), and keeps `Configure` from rereading `CFLAGS`/`CXXFLAGS`. libcrypto embeds all three in `OpenSSL_version`, so before this a build at another path, or by another user, differed. | Suitable for openssl-src-rs as is. |
| `0002-Vor-load-no-configuration-or-code-at-run-time.patch` | Configures `no-autoload-config` and `no-dso` (unless `force-engine`). libcrypto then reads no `openssl.cnf` from `OPENSSLDIR` or `OPENSSL_CONF`, and cannot load an engine or provider module, so no file outside Vor can change its crypto or run code inside it. | Vor policy. Upstream would take it as opt-in features. |
| `0003-Drop-the-unread-bin_dir-field.patch` | Removes the `Artifacts::bin_dir` field, which the build script sets and nothing reads, so building the build script raises no `dead_code` warning. | Suitable for openssl-src-rs as is. |

Vor never loads engines, providers, or configuration: SQLCipher uses
libcrypto's built-in default provider for AES-256-CBC, HMAC-SHA512 and
PBKDF2, and `OPENSSLDIR` is only the unused default certificate and
configuration location.

To update openssl-src: vendor the new crates.io package unchanged in its own
commit, apply these patches with `patch -p1` inside `vendor/openssl-src`,
rerun `scripts/reproducible-build.sh verify`, and refresh this table.
