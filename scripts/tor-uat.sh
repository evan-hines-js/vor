#!/bin/sh
# Real-Tor engine for the Playwright backend: each test home is its own HOME,
# and the production Tor launcher of vor-headless carries every connection.
# Run: VOR_UAT_TOR=1 VOR_UAT_BIN=scripts/tor-uat.sh npx playwright test tests/uat/group.spec.mjs
HOME="$VOR_UAT_HOME" exec "$(dirname "$0")/../target/debug/vor-headless" --api-stdio --read-write
