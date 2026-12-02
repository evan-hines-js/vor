#!/bin/sh
# The release's source and dependency archives, byte for byte reproducible.
# See docs/SUPPLY_CHAIN.md.
#
#   scripts/release-sources.sh TAG OUT_DIR
#
# Writes into OUT_DIR, for the annotated tag TAG (vVERSION):
#   vor-VERSION-src.tar.gz     git archive of the tag under vor-VERSION/
#   vor-VERSION-vendor.tar.gz  `cargo vendor --locked` of every crates.io
#                              dependency of Cargo.lock, under vendor-crates/,
#                              with the .cargo/config.toml snippet that
#                              builds from it offline (vendor-crates/CONFIG,
#                              for vor-VERSION/.cargo/config.toml with both
#                              archives unpacked side by side)
# Both are gzip without names or times, and the vendor archive is a tar in
# name order with the tag's commit time and no owners, so anyone with GNU
# tar (gtar on macOS) and the same tag gets the same bytes.
set -eu

tag=${1:?usage: release-sources.sh TAG OUT_DIR}
out=${2:?usage: release-sources.sh TAG OUT_DIR}
repo=$(git rev-parse --show-toplevel)
version=${tag#v}

if command -v gtar > /dev/null; then tar=gtar; else tar=tar; fi
"$tar" --version 2> /dev/null | grep -q 'GNU tar' || {
    echo "release-sources: needs GNU tar (install gtar on macOS)" >&2
    exit 1
}

commit=$(git -C "$repo" rev-parse --verify "$tag^{commit}")
epoch=$(git -C "$repo" log -1 --format=%ct "$commit")
mkdir -p "$out"
out=$(cd "$out" && pwd)

git -C "$repo" archive --format=tar --prefix="vor-$version/" "$commit" |
    gzip -n -9 > "$out/vor-$version-src.tar.gz"

work=$(mktemp -d "${TMPDIR:-/tmp}/vor-sources.XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/src"
git -C "$repo" archive --format=tar "$commit" | tar -x -C "$work/src"
(
    cd "$work/src"
    cargo vendor --locked --versioned-dirs "$work/vendor-crates" > "$work/CONFIG"
)
# The snippet names the directory it was written to; name it relative to an
# unpacked source tree with the archive beside it instead.
sed 's|^directory = .*|directory = "../vendor-crates"|' "$work/CONFIG" > "$work/vendor-crates/CONFIG"
"$tar" --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
    --mode='u+rwX,go+rX,go-w' --format=gnu -C "$work" -cf - vendor-crates |
    gzip -n -9 > "$out/vor-$version-vendor.tar.gz"

(cd "$out" && shasum -a 256 "vor-$version-src.tar.gz" "vor-$version-vendor.tar.gz")
