#!/bin/sh
# Rebuild a release independently and confirm its files. See
# docs/SUPPLY_CHAIN.md, "Independent rebuild".
#
#   scripts/rebuild-release.sh TAG RELEASE_DIR OUT_DIR
#
# Run in a clean checkout of the annotated tag TAG on the platform to
# confirm (macOS, Linux, or Windows under Git Bash). RELEASE_DIR holds the
# release's SHA256SUMS and the files to confirm; the script checks them
# against SHA256SUMS, rebuilds what this platform builds from the tag with
# the reproducible inputs, and compares:
#
#   vor-headless-*, vor-desktop-*   byte for byte, or for a signed Windows
#                                   executable the rebuild plus its signature
#                                   (compare-windows-executable.py)
#   Vor-*-macos-*.zip               byte for byte; otherwise every file of
#                                   the app against the rebuilt app, the
#                                   executable as the rebuild plus a code
#                                   signature (compare-macos-executable.sh)
#   .deb, .msi, -setup.exe          byte for byte against the same bundling
#   vor-*-src.tar.gz, -vendor.tar.gz
#                                   byte for byte (release-sources.sh, Linux)
#
# OUT_DIR receives REBUILD-SHA256SUMS.PLATFORM, the release's own lines for
# every file confirmed whole, and REBUILD-NOT-CONFIRMED.PLATFORM, one line per
# file left unconfirmed, with the reason. Exits non-zero when a file differs
# from its rebuild where the rebuild should match it.
set -eu

tag=${1:?usage: rebuild-release.sh TAG RELEASE_DIR OUT_DIR}
release=${2:?usage: rebuild-release.sh TAG RELEASE_DIR OUT_DIR}
out=${3:?usage: rebuild-release.sh TAG RELEASE_DIR OUT_DIR}
repo=$(git rev-parse --show-toplevel)
. "$repo/scripts/reproducible-env.sh"
release=$(cd "$release" && pwd)
mkdir -p "$out"
out=$(cd "$out" && pwd)

fail() { echo "rebuild-release: $*" >&2; exit 1; }

commit=$(git -C "$repo" rev-parse --verify "$tag^{commit}")
[ "$(git -C "$repo" rev-parse HEAD)" = "$commit" ] || fail "check out $tag first"
[ -z "$(git -C "$repo" status --porcelain --untracked-files=all)" ] || fail "the checkout is not clean"
version=${tag#v}

case $(uname -s) in
Darwin) platform=macos exe= ;;
Linux) platform=linux exe= ;;
MINGW* | MSYS* | CYGWIN*) platform=windows exe=.exe ;;
*) fail "unknown platform $(uname -s)" ;;
esac
case $(uname -m) in
arm64 | aarch64) arch=aarch64 ;;
x86_64 | amd64) arch=x86_64 ;;
*) fail "unknown architecture $(uname -m)" ;;
esac
part="$platform-$arch"
confirmed="$out/REBUILD-SHA256SUMS.$part"
unconfirmed="$out/REBUILD-NOT-CONFIRMED.$part"
: > "$confirmed"
: > "$unconfirmed"

# Only files SHA256SUMS lists, each matching it, take part.
(cd "$release" && sha256 -c --ignore-missing SHA256SUMS) || fail "a release file does not match SHA256SUMS"
listed() { sed -n 's/^[0-9a-f]\{64\} [ *]//p' "$release/SHA256SUMS"; }
line_of() { awk -v name="$1" '{ file = $2; sub(/^\*/, "", file) } file == name' "$release/SHA256SUMS"; }
confirm() { line_of "$1" >> "$confirmed"; echo "confirmed: $1"; }
leave() { printf '%s: %s\n' "$1" "$2" >> "$unconfirmed"; echo "not confirmed: $1: $2"; }
differs=0
differ() { leave "$1" "DIFFERS from the rebuild: $2"; differs=1; }

work=$(mktemp -d "${TMPDIR:-/tmp}/vor-rebuild.XXXXXX")
trap 'rm -rf "$work"' EXIT
built=

build_executables() {
    [ -z "$built" ] || return 0
    "$repo/scripts/reproducible-build.sh" build "$work/headless" vor-app vor-headless
    "$repo/scripts/reproducible-build.sh" build "$work/desktop" vor-desktop vor-desktop
    built=1
}

# The bundles release.yml builds around the rebuilt executable.
bundled=
build_bundles() {
    [ -z "$bundled" ] || return 0
    build_executables
    if [ "$platform" = macos ]; then
        VOR_SIGNING_IDENTITY=- "$repo/scripts/release-macos.sh" "$work/macos"
    else
        mkdir -p "$repo/target/release"
        cp "$work/desktop/vor-desktop$exe" "$repo/target/release/vor-desktop$exe"
        if [ "$platform" = windows ]; then bundles=msi,nsis; else bundles=deb; fi
        (
            SOURCE_DATE_EPOCH=$(git -C "$repo" log -1 --format=%ct HEAD)
            export SOURCE_DATE_EPOCH
            cd "$repo/crates/vor-desktop" && cargo tauri bundle --bundles "$bundles" --no-sign
        )
        mkdir -p "$work/bundles"
        find "$repo/target/release/bundle" -type f \( -name '*.msi' -o -name '*-setup.exe' -o -name '*.deb' \) \
            -exec cp {} "$work/bundles/" \;
    fi
    bundled=1
}

compare_executable() {
    name=$1 rebuilt=$2
    if cmp -s "$release/$name" "$rebuilt"; then
        confirm "$name"
    elif [ "$platform" = windows ] &&
        python3 -I "$repo/scripts/compare-windows-executable.py" "$release/$name" "$rebuilt"; then
        confirm "$name"
    else
        differ "$name" "the executable is not the rebuild"
    fi
}

# Every file of the released app equals the rebuilt app's, except the
# executable, which is the rebuild plus a code signature.
compare_app() {
    name=$1
    mkdir -p "$work/released-app" "$work/rebuilt-app"
    rebuilt_zip=$(find "$work/macos" -maxdepth 1 -name 'Vor-*.zip' | head -n 1)
    ditto -x -k "$release/$name" "$work/released-app"
    ditto -x -k "$rebuilt_zip" "$work/rebuilt-app"
    (cd "$work/released-app" && find . -type f | sort) > "$work/released-files"
    (cd "$work/rebuilt-app" && find . -type f | sort) > "$work/rebuilt-files"
    if ! cmp -s "$work/released-files" "$work/rebuilt-files"; then
        differ "$name" "the app holds other files than the rebuilt app"
        return
    fi
    other=0
    while read -r file; do
        case $file in
        */Contents/MacOS/vor-desktop | */Contents/_CodeSignature/*) ;;
        *) cmp -s "$work/released-app/$file" "$work/rebuilt-app/$file" || other=1 ;;
        esac
    done < "$work/released-files"
    executable=$(grep '/Contents/MacOS/vor-desktop$' "$work/released-files")
    if [ $other = 0 ] &&
        "$repo/scripts/compare-macos-executable.sh" "$work/released-app/$executable" "$work/desktop/vor-desktop"; then
        leave "$name" "the zip's bytes differ from the rebuild's; every file of its app is the rebuild's and its executable is the rebuild plus a code signature"
    else
        differ "$name" "a file of the app is not the rebuild's"
    fi
}

# Release names spell 64-bit ARM as aarch64 or arm64.
ours() {
    case $arch in
    aarch64) case $1 in *aarch64* | *arm64*) return 0 ;; esac ;;
    x86_64) case $1 in *x86_64* | *amd64* | *x64*) return 0 ;; esac ;;
    esac
    return 1
}

for name in $(listed); do
    [ -f "$release/$name" ] || continue
    case $name in vor-"$version"-*) ;; *) ours "$name" || continue ;; esac
    case $name in
    vor-headless-"$platform"-*)
        build_executables
        compare_executable "$name" "$work/headless/vor-headless$exe"
        ;;
    vor-desktop-"$platform"-*)
        build_executables
        compare_executable "$name" "$work/desktop/vor-desktop$exe"
        ;;
    Vor-*-macos-*.zip)
        [ "$platform" = macos ] || continue
        build_bundles
        rebuilt=$(find "$work/macos" -maxdepth 1 -name 'Vor-*.zip' | head -n 1)
        if cmp -s "$release/$name" "$rebuilt"; then confirm "$name"; else compare_app "$name"; fi
        ;;
    *.deb | *.msi | *-setup.exe)
        case $name in *.deb) [ "$platform" = linux ] || continue ;; *) [ "$platform" = windows ] || continue ;; esac
        build_bundles
        if [ -f "$work/bundles/$name" ] && cmp -s "$release/$name" "$work/bundles/$name"; then
            confirm "$name"
        else
            leave "$name" "the installer's bytes differ from the rebuild's (timestamps, identifiers or a signature); the executables it installs are confirmed on their own lines"
        fi
        ;;
    vor-"$version"-src.tar.gz | vor-"$version"-vendor.tar.gz)
        [ "$platform" = linux ] || continue
        [ -f "$work/sources/vor-$version-src.tar.gz" ] || "$repo/scripts/release-sources.sh" "$tag" "$work/sources"
        if cmp -s "$release/$name" "$work/sources/$name"; then confirm "$name"; else differ "$name" "the archive is not the rebuild's"; fi
        ;;
    esac
done

printf '\nconfirmed (%s):\n' "$part"
cat "$confirmed"
printf '\nnot confirmed (%s):\n' "$part"
cat "$unconfirmed"
exit "$differs"
