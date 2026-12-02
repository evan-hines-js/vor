#!/bin/sh
# Every supply-chain gate in one command, for local use and CI.
# See docs/SUPPLY_CHAIN.md. Requires cargo-deny, cargo-vet, python3, git,
# node, and npm.
#
#   scripts/supply-chain-check.sh             every gate
#   scripts/supply-chain-check.sh advisories  only the RustSec advisories over
#                                             both lockfiles and npm's, for the
#                                             daily advisory run
#
# SUPPLY_CHAIN_OFFLINE=1 uses the cached RustSec database and skips the npm
# registry queries (audit and signatures).
set -eu

cd "$(git rev-parse --show-toplevel)"
offline=${SUPPLY_CHAIN_OFFLINE:-0}

step() { printf '\n== %s\n' "$1"; }

if [ "${1:-}" = advisories ]; then
    step "cargo deny: advisories"
    cargo deny --locked check advisories
    step "cargo deny: the fuzz harness's advisories"
    cargo deny --locked --manifest-path fuzz/Cargo.toml check --config deny.toml advisories
    step "npm: advisories"
    npm audit --include=dev
    exit 0
fi

step "cargo deny: advisories, licenses, bans, sources"
if [ "$offline" = 1 ]; then
    cargo deny --locked check --disable-fetch
else
    cargo deny --locked check
fi

step "cargo deny: the fuzz harness's own lockfile, under the same policy"
if [ "$offline" = 1 ]; then
    cargo deny --locked --manifest-path fuzz/Cargo.toml check --config deny.toml --disable-fetch
else
    cargo deny --locked --manifest-path fuzz/Cargo.toml check --config deny.toml
fi

step "fuzz lockfile: every shared package at the version the application ships"
versions() { awk '/^name = /{n=$3} /^version = /{print n, $3}' "$1" | tr -d '"' | sort -u; }
shared=$(versions Cargo.lock)
fuzz=$(versions fuzz/Cargo.lock)
names=$(printf '%s\n' "$shared" | cut -d' ' -f1 | sort -u)
lagging=$(printf '%s\n' "$fuzz" | while read -r name version; do
    if printf '%s\n' "$names" | grep -qxF "$name" &&
        ! printf '%s\n' "$shared" | grep -qxF "$name $version"; then
        echo "$name $version"
    fi
done)
if [ -n "$lagging" ]; then
    printf 'fuzz/Cargo.lock differs from Cargo.lock for:\n%s\n' "$lagging"
    echo 'Refresh it: cp Cargo.lock fuzz/Cargo.lock && (cd fuzz && cargo metadata --format-version 1 >/dev/null)'
    exit 1
fi

step "fuzz lockfile: every package the application patches comes from vendor/"
patched=$(sed -n '/^\[patch.crates-io\]/,/^\[/s/^\([A-Za-z0-9_-]*\) = { path = .*/\1/p' Cargo.toml)
unpatched=$(awk '/^name = /{n=$3} /^source = "registry/{print n}' fuzz/Cargo.lock | tr -d '"' | sort -u |
    while read -r name; do
        if printf '%s\n' "$patched" | grep -qxF "$name"; then echo "$name"; fi
    done)
if [ -n "$unpatched" ]; then
    printf 'fuzz/Cargo.lock takes these patched packages from crates.io:\n%s\n' "$unpatched"
    echo 'Add them to fuzz/Cargo.toml [patch.crates-io] as in Cargo.toml.'
    exit 1
fi

step "cargo vet: audits and exemptions (imports pinned by supply-chain/imports.lock)"
cargo vet --locked

step "vendored crates: each one its crates.io baseline plus its patches, byte for byte"
python3 scripts/verify-vendor.py

step "npm: lockfile integrity (npm ci verifies every package hash)"
npm ci --ignore-scripts --no-audit --no-fund

if [ "$offline" != 1 ]; then
    step "npm: advisories"
    npm audit --include=dev
    step "npm: registry signatures and provenance"
    npm audit signatures
fi

step "vendored UI assets: pinned hashes and lockfile copy"
shasum -a 256 -c scripts/vendor-ui.sha256
node scripts/vendor-ui.mjs --check

printf '\nAll supply-chain gates passed.\n'
