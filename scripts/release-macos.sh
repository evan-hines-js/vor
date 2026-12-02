#!/bin/sh
# Build, sign, notarize, staple, verify, and checksum the macOS desktop app.
# See docs/SUPPLY_CHAIN.md.
#
#   VOR_SIGNING_IDENTITY="Developer ID Application: NAME (TEAMID)" \
#   VOR_NOTARY_PROFILE=vor-notary \
#   scripts/release-macos.sh OUT_DIR
#
#       Release build. The identity's certificate and private key live in the
#       maintainer's keychain. VOR_NOTARY_PROFILE names notarytool credentials
#       stored in the keychain beforehand with
#       `xcrun notarytool store-credentials`. Writes OUT_DIR/Vor.app (stapled),
#       Vor-VERSION-macos-ARCH.zip (holding that app),
#       vor-desktop-macos-ARCH (the inner executable as
#       built, before signing; byte-identical to
#       `reproducible-build.sh build OUT vor-desktop vor-desktop`), and
#       SHA256SUMS over the zip and that executable for the
#       offline minisign step.
#
#   VOR_SIGNING_IDENTITY=... VOR_NOTARY_KEY=AuthKey.p8 VOR_NOTARY_KEY_ID=...
#   VOR_NOTARY_ISSUER=... scripts/release-macos.sh OUT_DIR
#
#       The same release build in CI: notarytool authenticates with an App
#       Store Connect API key instead of a keychain profile. The identity
#       must be in a keychain on the search list (.github/workflows/release.yml
#       imports it into a temporary one).
#
#   VOR_SIGNING_IDENTITY=- scripts/release-macos.sh OUT_DIR
#
#       The default release, and the local check: an ad-hoc signature with
#       the same hardened-runtime flags and entitlements, and every step
#       that needs no Apple credentials. Writes SHA256SUMS.adhoc and names
#       its files with an -adhoc suffix. An ad-hoc build is not notarized,
#       so Gatekeeper asks before its first open (docs/SUPPLY_CHAIN.md).
#
# The build uses the committed HEAD tree and the inputs of
# reproducible-build.sh. The script refuses a dirty working tree and stops on
# the first failed step or verification.
set -eu

repo=$(git rev-parse --show-toplevel)
. "$repo/scripts/reproducible-env.sh"

fail() { echo "release-macos: $*" >&2; exit 1; }

out=${1:?usage: release-macos.sh OUT_DIR (with VOR_SIGNING_IDENTITY set)}
identity=${VOR_SIGNING_IDENTITY:?set VOR_SIGNING_IDENTITY to a Developer ID Application identity, or - for an ad-hoc signature}
if [ "$identity" = - ]; then
    adhoc=1
else
    adhoc=0
    if [ -n "${VOR_NOTARY_KEY:-}" ]; then
        : "${VOR_NOTARY_KEY_ID:?set VOR_NOTARY_KEY_ID with VOR_NOTARY_KEY}"
        : "${VOR_NOTARY_ISSUER:?set VOR_NOTARY_ISSUER with VOR_NOTARY_KEY}"
        [ -f "$VOR_NOTARY_KEY" ] || fail "VOR_NOTARY_KEY is not a file: $VOR_NOTARY_KEY"
    else
        profile=${VOR_NOTARY_PROFILE:?set VOR_NOTARY_PROFILE to a notarytool keychain profile, or VOR_NOTARY_KEY, VOR_NOTARY_KEY_ID and VOR_NOTARY_ISSUER}
    fi
fi

# notarytool with whichever credentials were given.
notary() {
    if [ -n "${VOR_NOTARY_KEY:-}" ]; then
        xcrun notarytool "$@" --key "$VOR_NOTARY_KEY" --key-id "$VOR_NOTARY_KEY_ID" --issuer "$VOR_NOTARY_ISSUER"
    else
        xcrun notarytool "$@" --keychain-profile "$profile"
    fi
}

[ "$(uname -s)" = Darwin ] || fail "macOS releases are built on macOS"
[ -z "$(git -C "$repo" status --porcelain --untracked-files=all)" ] ||
    fail "working tree is dirty; release builds use committed sources only"
installed=$(cargo tauri --version 2> /dev/null) ||
    fail "tauri-cli missing: cargo install --locked tauri-cli --version $TAURI_CLI_VERSION"
[ "$installed" = "tauri-cli $TAURI_CLI_VERSION" ] ||
    fail "expected tauri-cli $TAURI_CLI_VERSION, found: $installed"
if [ $adhoc = 0 ]; then
    security find-identity -v -p codesigning | grep -qF "\"$identity\"" ||
        fail "signing identity not found in the keychain: $identity"
fi

mkdir -p "$out"
out=$(cd "$out" && pwd)
[ -z "$(ls -A "$out")" ] || fail "$out is not empty"

desktop="$repo/crates/vor-desktop"
version=$(plutil -extract version raw -o - "$desktop/tauri.conf.json")
entitlements="$desktop/$(plutil -extract bundle.macOS.entitlements raw -o - "$desktop/tauri.conf.json")"
arch=$(uname -m)
commit=$(git -C "$repo" rev-parse HEAD)

work=$(mktemp -d "${TMPDIR:-/tmp}/vor-release-macos.XXXXXX")
trap 'rm -rf "$work"' EXIT

echo "== build $commit"
export_tree "$repo" "$work/src"
(
    cd "$work/src/crates/vor-desktop"
    reproducible_env "$repo" "$work/src"
    release_build vor-desktop vor-desktop
    cargo tauri bundle --ci --no-sign --bundles app
)
app="$out/Vor.app"
ditto "$work/src/target/release/bundle/macos/Vor.app" "$app"
cp "$app/Contents/MacOS/vor-desktop" "$work/vor-desktop"
rm -rf "$work/src"

echo "== sign with ${identity}"
if [ $adhoc = 1 ]; then
    timestamp=--timestamp=none
else
    timestamp=--timestamp
fi
xattr -cr "$app"
# Inside out: every Mach-O file, then the bundle seal.
find "$app/Contents" -type f > "$work/files"
while IFS= read -r file; do
    if file -b "$file" | grep -q '^Mach-O'; then
        codesign --force --options runtime "$timestamp" --entitlements "$entitlements" --sign "$identity" "$file"
    fi
done < "$work/files"
codesign --force --options runtime "$timestamp" --entitlements "$entitlements" --sign "$identity" "$app"
"$repo/scripts/check-macos-bundle.sh" "$app"
"$repo/scripts/compare-macos-executable.sh" "$app/Contents/MacOS/vor-desktop" "$work/vor-desktop"

if [ $adhoc = 0 ]; then
    echo "== notarize"
    ditto -c -k --keepParent "$app" "$work/notarize.zip"
    notary submit "$work/notarize.zip" --wait --output-format json > "$work/notary.json" ||
        fail "notarytool submit failed: $(cat "$work/notary.json")"
    status=$(plutil -extract status raw -o - "$work/notary.json")
    submission=$(plutil -extract id raw -o - "$work/notary.json")
    notary log "$submission" "$work/notary-log.json" ||
        fail "cannot fetch the notarization log for $submission"
    [ "$status" = Accepted ] ||
        fail "notarization $submission ended with status $status: $(cat "$work/notary-log.json")"
    echo "== staple"
    xcrun stapler staple "$app"
    "$repo/scripts/check-macos-bundle.sh" --distribution "$app"
else
    echo "== skipped for an ad-hoc build: notarization, stapling, Gatekeeper assessment"
fi

echo "== checksums"
suffix=
[ $adhoc = 0 ] || suffix=-adhoc
zip="Vor-$version-macos-$arch$suffix.zip"
exe="vor-desktop-macos-$arch$suffix"
ditto -c -k --keepParent "$app" "$out/$zip"
cp "$work/vor-desktop" "$out/$exe"
sums=SHA256SUMS
[ $adhoc = 0 ] || sums=SHA256SUMS.adhoc
(cd "$out" && shasum -a 256 "$zip" "$exe" > "$sums")
cat "$out/$sums"
if [ $adhoc = 1 ]; then
    echo "ad-hoc build: not notarized; Gatekeeper asks before the first open"
fi
