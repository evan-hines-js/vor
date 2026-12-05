# Shared inputs for reproducible release builds. See docs/SUPPLY_CHAIN.md.
# Sourced by reproducible-build.sh and release-macos.sh once they set $repo:
# loads the pinned tool versions and defines functions.
. "$repo/scripts/tool-versions.env"

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi
}

# Export the committed HEAD tree of repository $1 (never the working copy)
# into $2.
export_tree() {
    mkdir -p "$2"
    git -C "$1" archive --format=tar HEAD | tar -x -C "$2"
}

# Export the fixed build environment for an exported tree at $2 taken from
# repository $1: commit time, no caching wrapper, no incremental state, and
# every absolute build path rewritten to a constant prefix.
reproducible_env() {
    env_repo=$1 env_src=$2
    cargo_home=${CARGO_HOME:-$HOME/.cargo}
    rustup_home=${RUSTUP_HOME:-$HOME/.rustup}
    SOURCE_DATE_EPOCH=$(git -C "$env_repo" log -1 --format=%ct HEAD)
    export SOURCE_DATE_EPOCH
    # The commit the build is made from, which the app's About shows.
    VOR_BUILD_COMMIT=$(git -C "$env_repo" rev-parse HEAD)
    export VOR_BUILD_COMMIT
    export RUSTC_WRAPPER='' CARGO_BUILD_RUSTC_WRAPPER='' CARGO_INCREMENTAL=0
    export CARGO_TARGET_DIR="$env_src/target"
    export ZERO_AR_DATE=1
    prefix_map="-ffile-prefix-map=$env_src=/vor -ffile-prefix-map=$cargo_home=/cargo"
    export CFLAGS="$prefix_map" CXXFLAGS="$prefix_map"
    # Hardware AES-GCM on 64-bit ARM, as in .cargo/config.toml.
    rustflags="--cfg aes_armv8 --cfg polyval_armv8 --remap-path-prefix=$env_src=/vor --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$rustup_home=/rustup -C strip=symbols"
    # ld64 hashes the object-file paths in its debug map into LC_UUID
    # before stripping; drop the build directory from those paths.
    case $(uname -s) in
    Darwin)
        rustflags="$rustflags -C link-arg=-Wl,-oso_prefix,$env_src/"
        ;;
    # MSVC's link.exe writes the link time into the PE header and a random
    # debug-directory GUID; /Brepro replaces both with a hash of the output.
    MINGW* | MSYS* | CYGWIN*)
        # Native tools see drive-letter paths, even when invoked by Git Bash.
        # Keep the C compilation and the PDB reference deterministic too.
        export CARGO_TARGET_DIR="$(cygpath -aw "$env_src/target")"
        # Git Bash otherwise expands /Brepro into its installation directory
        # before the native cargo process receives these variables.
        export MSYS2_ENV_CONV_EXCL="${MSYS2_ENV_CONV_EXCL:+$MSYS2_ENV_CONV_EXCL;}CFLAGS;CXXFLAGS;CARGO_ENCODED_RUSTFLAGS"
        export CFLAGS="/Brepro" CXXFLAGS="/Brepro"
        # Cargo's unit-separated flags preserve spaces in Windows user paths.
        CARGO_ENCODED_RUSTFLAGS=$(printf '%s\037' --cfg aes_armv8 --cfg polyval_armv8 \
            "--remap-path-prefix=$(cygpath -aw "$env_src")=/vor" \
            "--remap-path-prefix=$(cygpath -aw "$cargo_home")=/cargo" \
            "--remap-path-prefix=$(cygpath -aw "$rustup_home")=/rustup" \
            -C strip=symbols -C link-arg=/Brepro -C link-arg=/PDBALTPATH:%_PDB%)
        export CARGO_ENCODED_RUSTFLAGS=${CARGO_ENCODED_RUSTFLAGS%?}
        ;;
    esac
    export RUSTFLAGS="$rustflags"
}

# The one release build of PACKAGE's BIN, in the current directory's tree
# under reproducible_env. cargo-auditable embeds the dependency list, so
# scanners such as Trivy can read it from the binary; the list is the same
# at any path.
release_build() {
    # cargo-auditable reports no version of its own; cargo install does.
    cargo install --list | grep -qx "cargo-auditable v$CARGO_AUDITABLE_VERSION:" || {
        echo "need cargo-auditable $CARGO_AUDITABLE_VERSION: cargo install --locked cargo-auditable@$CARGO_AUDITABLE_VERSION" >&2
        return 1
    }
    cargo auditable build --release --locked -p "$1" --bin "$2"
}
