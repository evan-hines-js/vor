#!/usr/bin/env bash
# Fuzz every decoder at a trust boundary (targets in fuzz/fuzz_targets).
#
#   scripts/fuzz.sh [run] [--time S] [--runs N] [--seed N] [TARGET...]
#       Fuzz each target (default: all) for --time seconds (default 300) or
#       --runs executions, starting from the committed corpus and regression
#       inputs. --seed fixes libFuzzer's mutation seed (default 1). New
#       coverage goes to fuzz/work/TARGET, emptied first, so the committed
#       corpus is always the starting point. Crashes land in
#       fuzz/artifacts/TARGET/. With --runs (and a fixed seed, commit, and
#       corpus) a run replays exactly; --time bounds wall-clock time instead.
#   scripts/fuzz.sh replay [TARGET...]
#       Run every committed corpus and regression input once (-runs=0).
#       Deterministic; suitable for CI.
#   scripts/fuzz.sh merge [TARGET...]
#       Fold fuzz/work/TARGET into the committed corpus, keeping only inputs
#       that add coverage (-merge=1).
#   scripts/fuzz.sh seed
#       Regenerate the seed inputs from real encodings (fuzz/examples/seed_corpus.rs).
#
# Fuzzing needs a nightly toolchain and cargo-fuzz:
#   rustup toolchain install nightly --profile minimal
#   cargo install --locked cargo-fuzz
# FUZZ_TOOLCHAIN pins the nightly (default: nightly); FUZZ_SANITIZER picks the
# sanitizer (default: address on Linux, none on macOS). The main workspace never builds fuzz/.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fuzz="$root/fuzz"
toolchain="${FUZZ_TOOLCHAIN:-nightly}"
# On macOS, Apple's linker rejects AddressSanitizer objects from the Tor
# crates ("initializer pointer has no target") and the classic linker breaks
# libFuzzer's start-up, so macOS fuzzes without a sanitizer. Every target caps
# single allocations itself (vor_fuzz::Capped) either way.
if [[ "$(uname -s)" == Darwin ]]; then
    sanitizer="${FUZZ_SANITIZER:-none}"
else
    sanitizer="${FUZZ_SANITIZER:-address}"
fi
# The transitive dalek 4.1.3 would otherwise select its affected AVX-512
# backend on capable x86_64 CPUs with nightly (RUSTSEC-2026-0620).
export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }--cfg=curve25519_dalek_backend=\"serial\""
export CARGO_INCREMENTAL=0

mode=run
case "${1:-}" in
    run | replay | merge | seed)
        mode="$1"
        shift
        ;;
esac

time=300
runs=""
seed=1
targets=()
while (($#)); do
    case "$1" in
        --time)
            time="$2"
            shift 2
            ;;
        --runs)
            runs="$2"
            shift 2
            ;;
        --seed)
            seed="$2"
            shift 2
            ;;
        -h | --help)
            sed -n '2,27p' "$0"
            exit 0
            ;;
        -*)
            echo "unknown option $1" >&2
            exit 2
            ;;
        *)
            targets+=("$1")
            shift
            ;;
    esac
done

cd "$fuzz"
if ((${#targets[@]} == 0)); then
    while IFS= read -r target; do
        targets+=("$target")
    done < <(cargo "+$toolchain" fuzz list)
fi

commit="$(git -C "$root" rev-parse HEAD)"
if ! git -C "$root" diff --quiet HEAD -- . 2>/dev/null; then
    commit="$commit (with uncommitted changes)"
fi
echo "commit:     $commit"
echo "toolchain:  $(rustc "+$toolchain" -V)"
echo "cargo-fuzz: $(cargo "+$toolchain" fuzz --version)"
echo "sanitizer:  $sanitizer"
echo "mode:       $mode"

if [[ "$mode" == seed ]]; then
    cargo "+$toolchain" run --release --example seed_corpus -- corpus
    exit 0
fi

fuzz_cargo() {
    local command="$1"
    shift
    cargo "+$toolchain" fuzz "$command" --release --debug-assertions --sanitizer "$sanitizer" "$@"
}

# `run` builds its selected target. Prebuilding without a target would compile
# every harness even for a focused run, replay or merge.
failed=()
for target in "${targets[@]}"; do
    corpus="corpus/$target"
    regressions="artifacts-regressions/$target"
    mkdir -p "$corpus" "$regressions" "artifacts/$target"
    case "$mode" in
        replay)
            args=(-runs=0)
            dirs=("$corpus" "$regressions")
            ;;
        merge)
            args=(-merge=1)
            dirs=("$corpus" "work/$target")
            mkdir -p "work/$target"
            ;;
        run)
            rm -rf "work/$target"
            mkdir -p "work/$target"
            args=("-seed=$seed" "-artifact_prefix=artifacts/$target/")
            if [[ -n "$runs" ]]; then
                args+=("-runs=$runs")
            else
                args+=("-max_total_time=$time")
            fi
            dirs=("work/$target" "$corpus" "$regressions")
            ;;
    esac
    echo "== $target: (cd fuzz && cargo +$toolchain fuzz run --release --debug-assertions --sanitizer $sanitizer $target ${dirs[*]} -- ${args[*]})"
    if ! fuzz_cargo run "$target" "${dirs[@]}" -- "${args[@]}"; then
        failed+=("$target")
    fi
done

if ((${#failed[@]})); then
    echo "failed: ${failed[*]}" >&2
    exit 1
fi
echo "all ${#targets[@]} targets passed"
