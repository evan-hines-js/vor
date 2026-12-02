#!/usr/bin/env bash
# Canonical `cargo mutants` invocation for Vor.
#
# Mutation testing requires running the full test suite per mutant, so the
# proptest sweep that's appropriate for normal CI (256 cases, 1024 shrink
# iters) becomes costly when repeated across N mutants. We tighten the sweep ONLY for
# the mutation run — `cargo test` itself keeps full fidelity.
#
# Override any of these on the command line:
#     PROPTEST_CASES=128 ./scripts/mutants.sh --shard 1/4
set -euo pipefail

PROPTEST_CASES="${PROPTEST_CASES:-64}" \
PROPTEST_MAX_SHRINK_ITERS="${PROPTEST_MAX_SHRINK_ITERS:-64}" \
exec cargo mutants -j 8 "$@"
