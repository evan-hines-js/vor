#!/bin/sh
# Check that a signed macOS executable is a given build plus a code signature.
# See docs/SUPPLY_CHAIN.md.
#
#   scripts/compare-macos-executable.sh SIGNED BUILT
#
# SIGNED is Vor.app/Contents/MacOS/vor-desktop from a release; BUILT is the
# output of `reproducible-build.sh build OUT vor-desktop vor-desktop`. Both
# lose their signatures, and the remaining bytes must be identical except for
# the __LINKEDIT segment's 8-byte vmsize field, which keeps the page-rounded
# size of the larger signature that was removed. Exits non-zero otherwise.
set -eu

signed=${1:?usage: compare-macos-executable.sh SIGNED BUILT}
built=${2:?usage: compare-macos-executable.sh SIGNED BUILT}

work=$(mktemp -d "${TMPDIR:-/tmp}/vor-compare.XXXXXX")
trap 'rm -rf "$work"' EXIT

cp "$signed" "$work/signed"
cp "$built" "$work/built"
codesign --remove-signature "$work/signed"
codesign --remove-signature "$work/built"

[ "$(wc -c < "$work/signed")" -eq "$(wc -c < "$work/built")" ] || {
    echo "DIFFERENT: sizes without signatures differ" >&2
    exit 1
}

# segment_command_64: cmd, cmdsize, segname[16], vmaddr, vmsize. vmsize starts
# 24 bytes after the segment name. cmp -l counts bytes from 1.
name=$(grep -obUa __LINKEDIT "$work/built" | head -1 | cut -d: -f1)
[ -n "$name" ] || { echo "DIFFERENT: no __LINKEDIT segment in $built" >&2; exit 1; }
first=$((name + 24 + 1)) last=$((name + 24 + 8))

cmp -l "$work/signed" "$work/built" > "$work/diff" || true
while read -r offset _ _; do
    if [ "$offset" -lt $first ] || [ "$offset" -gt $last ]; then
        echo "DIFFERENT: byte $offset differs outside the __LINKEDIT vmsize field" >&2
        exit 1
    fi
done < "$work/diff"
echo "same code: $signed is $built plus a code signature"
