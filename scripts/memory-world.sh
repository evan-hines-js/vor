#!/bin/sh
# Run the memory checks on Linux, as root with CAP_SYS_PTRACE, in Docker:
# they read the live memory of Vor's processes, which the kernel allows
# only with that capability.
#
#   scripts/memory-world.sh                         # the memory world: every test of crates/vor-forensics
#   scripts/memory-world.sh seeded_memory_world     # a cargo test filter
#   VOR_SIM_SEEDS=48 scripts/memory-world.sh seeded # more seeds
#   VOR_MEMORY_VERBOSE=1 scripts/memory-world.sh committed  # where each regression's canary is
#   scripts/memory-world.sh --private-only          # private-only backup/restore memory checks
#   scripts/memory-world.sh --webview               # tests/uat/memory.spec.mjs, renderer memory included
#   scripts/memory-world.sh --swap                  # the swap world: a privileged container, a loop swap device, cgroup v2
#   scripts/memory-world.sh --desktop               # the desktop world: vor-desktop's GTK secure windows and web view under Xvfb
#   scripts/memory-world.sh --macos                 # the macOS desktop world, on this Mac (sudo, Accessibility access)
#   VOR_SLEEP_GUEST=dir cargo test -p vor-forensics --test memory_world -- --ignored sleep_world  # the sleep world (QEMU)
#   docker volume rm vor-memory-world vor-memory-world-node   # drop the build caches
#
# Builds go to named Docker volumes, never to the checkout's target/ or
# node_modules/.
set -eu
cd "$(dirname "$0")/.."
volume=${VOR_MEMORY_VOLUME:-vor-memory-world}
toolchain=$(sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)
cargo_env="--env CARGO_HOME=/cache/cargo --env CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-4}"

if [ "${1:-}" = "--webview" ]; then
  shift
  playwright=$(node -p "require('./package-lock.json').packages['node_modules/@playwright/test'].version")
  image=vor-memory-webview
  docker build --quiet --tag "$image" - <<EOF >/dev/null
FROM mcr.microsoft.com/playwright:v${playwright}-noble
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential perl libudev-dev libdbus-1-dev pkg-config curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
ENV RUSTUP_HOME=/usr/local/rustup PATH=/usr/local/cargo/bin:\$PATH
RUN curl -sSf https://sh.rustup.rs | CARGO_HOME=/usr/local/cargo sh -s -- -y --profile minimal --default-toolchain ${toolchain}
EOF
  # shellcheck disable=SC2086
  exec docker run --rm --init --ipc=host \
    --cap-add SYS_PTRACE \
    --volume "$PWD:/src" \
    --volume "$volume:/cache" \
    --volume "$volume-node:/src/node_modules" \
    $cargo_env --env CARGO_TARGET_DIR=/cache/target-webview \
    --workdir /src \
    "$image" sh -ec '
      cargo build --locked -p vor-app --features uat --bin vor-uat
      cargo build --locked --release -p vor-forensics --bin vor-memory-scan
      npm ci --ignore-scripts --no-audit --no-fund >/dev/null
      VOR_MEMORY=1 VOR_UAT_BIN=/cache/target-webview/debug/vor-uat \
      VOR_MEMORY_SCAN=/cache/target-webview/release/vor-memory-scan \
        npx playwright test tests/uat/memory.spec.mjs "$@"
    ' sh "$@"
fi

if [ "${1:-}" = "--macos" ]; then
  shift
  # A debug build, signed here with get-task-allow so root may read its
  # task; release builds keep the hardened runtime, which refuses that.
  if [ "$(id -u)" = 0 ]; then
    echo "Run scripts/memory-world.sh --macos as yourself, not with sudo: it builds as you and asks for sudo only to read the app's memory." >&2
    exit 2
  fi
  target=${CARGO_TARGET_DIR:-target}
  cargo build --locked -p vor-desktop
  signing=$(mktemp -d)
  entitlements="$signing/get-task-allow.plist"
  cat >"$entitlements" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>com.apple.security.get-task-allow</key><true/></dict></plist>
PLIST
  codesign --force --sign - --entitlements "$entitlements" "$target/debug/vor-desktop"
  rm -r "$signing"
  # Only the built test runs as root, so nothing in the build directory
  # becomes root's.
  world=$(cargo test --locked -p vor-forensics --test desktop_world --no-run --message-format=json \
    | python3 -c 'import json,sys
for line in sys.stdin:
    message = json.loads(line)
    if message.get("reason") == "compiler-artifact" and message.get("executable") and message["target"]["name"] == "desktop_world":
        print(message["executable"])')
  exec sudo VOR_DESKTOP="$PWD/$target/debug/vor-desktop" "$world" --ignored --nocapture "$@"
fi

if [ "${1:-}" = "--desktop" ]; then
  shift
  image=vor-memory-desktop
  docker build --quiet --tag "$image" - <<EOF >/dev/null
FROM rust:${toolchain}-bookworm
RUN apt-get update \
 && apt-get install -y --no-install-recommends libudev-dev libdbus-1-dev pkg-config \
      libwebkit2gtk-4.1-dev libgtk-3-dev libxdo-dev librsvg2-dev libssl-dev \
      webkit2gtk-driver xvfb x11-utils xdotool openbox dbus \
 && rm -rf /var/lib/apt/lists/*
EOF
  # shellcheck disable=SC2086
  exec docker run --rm --init \
    --cap-add SYS_PTRACE \
    --volume "$PWD:/src" \
    --volume "$volume:/cache" \
    $cargo_env --env CARGO_TARGET_DIR=/cache/target-desktop \
    --workdir /src \
    "$image" sh -ec '
      cargo build --locked -p vor-desktop
      install -D -m 755 /cache/target-desktop/debug/vor-desktop /opt/vor-memory/vor-desktop
      VOR_DESKTOP=/opt/vor-memory/vor-desktop \
        cargo test --locked -p vor-forensics --test desktop_world -- --ignored --nocapture "$@"
    ' sh "$@"
fi

if [ "${1:-}" = "--swap" ]; then
  shift
  image=vor-memory-world
  docker build --quiet --tag "$image" - <<EOF >/dev/null
FROM rust:${toolchain}-bookworm
RUN apt-get update \
 && apt-get install -y --no-install-recommends libudev-dev libdbus-1-dev pkg-config \
 && rm -rf /var/lib/apt/lists/*
EOF
  # Turning swap on, attaching a loop device and writing cgroup files need
  # a privileged container with its own cgroup namespace. The swap device
  # joins the host's swap at the highest priority until the world ends.
  # shellcheck disable=SC2086
  exec docker run --rm --init --privileged --cgroupns=private \
    --volume "$PWD:/src" \
    --volume "$volume:/cache" \
    $cargo_env --env CARGO_TARGET_DIR=/cache/target \
    --workdir /src \
    "$image" sh -ec '
      cargo build --locked --release -p vor-app --bin vor-headless
      install -D -m 755 /cache/target/release/vor-headless /opt/vor-memory/vor-headless
      truncate -s 1G /cache/swap-world.img
      device=$(losetup --find --show /cache/swap-world.img)
      trap "swapoff $device 2>/dev/null; losetup -d $device" EXIT
      VOR_HEADLESS=/opt/vor-memory/vor-headless VOR_MEMORY_SWAP_DEVICE=$device \
        cargo test --locked --release -p vor-forensics --test memory_world -- --ignored --nocapture swap_world "$@"
    ' sh "$@"
fi

private_only=0
if [ "${1:-}" = "--private-only" ]; then
  shift
  private_only=1
  # The remaining model actions exercise shared vaults. This profile has no
  # such commands; run both private backup and restore scenarios instead.
  set -- private_backup "$@"
fi
image=vor-memory-world
docker build --quiet --tag "$image" - <<EOF >/dev/null
FROM rust:${toolchain}-bookworm
RUN apt-get update \
 && apt-get install -y --no-install-recommends libudev-dev libdbus-1-dev pkg-config \
 && rm -rf /var/lib/apt/lists/*
EOF
# shellcheck disable=SC2086
exec docker run --rm --init \
  --cap-add SYS_PTRACE \
  --volume "$PWD:/src" \
  --volume "$volume:/cache" \
  $cargo_env --env CARGO_TARGET_DIR=/cache/target \
  --env VOR_SIM_SEEDS --env VOR_SIM_FIRST_SEED --env VOR_MEMORY_VERBOSE \
  --env VOR_MEMORY_PRIVATE_ONLY="$private_only" \
  --workdir /src \
  "$image" sh -ec '
    if [ "$VOR_MEMORY_PRIVATE_ONLY" = 1 ]; then
      cargo build --locked --release -p vor-app --no-default-features --bin vor-headless
    else
      cargo build --locked --release -p vor-app --bin vor-headless
    fi
    VOR_HEADLESS=/cache/target/release/vor-headless \
      cargo test --locked --release -p vor-forensics -- --nocapture "$@"
  ' sh "$@"
