#!/bin/sh
# Reproducible release builds. See docs/SUPPLY_CHAIN.md.
#
#   scripts/reproducible-build.sh build  OUT_DIR [PACKAGE BIN]
#       Build BIN from the committed HEAD tree into OUT_DIR and write
#       OUT_DIR/SHA256SUMS.
#   scripts/reproducible-build.sh verify [PACKAGE BIN]
#       Build BIN twice from the committed HEAD tree, in two clean source
#       directories at different paths with separate target directories, and
#       compare the SHA-256 of the two binaries. Exits non-zero on mismatch.
#
# PACKAGE and BIN default to vor-app and vor-headless.
set -eu

repo=$(git rev-parse --show-toplevel)
mode=${1:?usage: reproducible-build.sh build OUT_DIR [PACKAGE BIN] | verify [PACKAGE BIN]}
shift

. "$repo/scripts/reproducible-env.sh"

# Windows (Git Bash) executables carry .exe.
case $(uname -s) in
MINGW* | MSYS* | CYGWIN*) exe=.exe ;;
*) exe= ;;
esac

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi
}

# Build PACKAGE/BIN from an exported tree at $1 and copy the binary to $2.
build_tree() {
    src=$1 out=$2 package=$3 bin=$4
    (
        if [ "$exe" = .exe ]; then
            # Give MSVC, Perl, and Cargo the same native path to each clean
            # tree. Some native build scripts embed their working directory.
            MSYS2_ARG_CONV_EXCL="*" subst V: "$(cygpath -aw "$src")"
            trap 'cd / && MSYS2_ARG_CONV_EXCL="*" subst V: /D' 0
            src=/v
        fi
        cd "$src"
        reproducible_env "$repo" "$src"
        release_build "$package" "$bin"
    )
    mkdir -p "$out"
    cp "$src/target/release/$bin$exe" "$out/$bin$exe"
}

case $mode in
build)
    out=${1:?OUT_DIR required}
    package=${2:-vor-app} bin=${3:-vor-headless}
    work=$(mktemp -d "${TMPDIR:-/tmp}/vor-release.XXXXXX")
    export_tree "$repo" "$work/src"
    build_tree "$work/src" "$out" "$package" "$bin"
    rm -rf "$work"
    (cd "$out" && sha256 "$bin$exe" > SHA256SUMS)
    cat "$out/SHA256SUMS"
    ;;
verify)
    package=${1:-vor-app} bin=${2:-vor-headless}
    work=$(mktemp -d "${TMPDIR:-/tmp}/vor-repro.XXXXXX")
    for side in first second-build-at-a-longer-path; do
        export_tree "$repo" "$work/$side/src"
        build_tree "$work/$side/src" "$work/out-$side" "$package" "$bin"
        # Keep disk use to one target directory at a time.
        rm -rf "$work/$side"
    done
    a="$work/out-first/$bin$exe" b="$work/out-second-build-at-a-longer-path/$bin$exe"
    ha=$(sha256 "$a")
    hb=$(sha256 "$b")
    ha=${ha%% *} hb=${hb%% *}
    echo "first:  $ha"
    echo "second: $hb"
    if [ "$ha" = "$hb" ]; then
        echo "reproducible: $bin is bit-for-bit identical"
        rm -rf "$work"
    else
        echo "NOT reproducible: binaries kept in $work" >&2
        if [ "$exe" = .exe ] && [ -n "${GITHUB_OUTPUT:-}" ]; then
            echo "mismatch_directory=$(cygpath -aw "$work")" >> "$GITHUB_OUTPUT"
        fi
        echo "sizes: $(wc -c < "$a") $(wc -c < "$b")" >&2
        echo "differing bytes: $(cmp -l "$a" "$b" | wc -l)" >&2
        if command -v diffoscope > /dev/null; then diffoscope "$a" "$b" || true; fi
        exit 1
    fi
    ;;
*)
    echo "unknown mode: $mode" >&2
    exit 2
    ;;
esac
