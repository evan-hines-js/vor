#!/bin/sh
# Tests for check-macos-bundle.sh against small ad-hoc-signed fixture
# bundles: the checker accepts a hardened bundle with the committed
# entitlements and rejects each weakened variant.
set -eu

repo=$(cd "$(dirname "$0")/.." && pwd)
check="$repo/scripts/check-macos-bundle.sh"
entitlements="$repo/crates/vor-desktop/macos/entitlements.plist"
work=$(mktemp -d "${TMPDIR:-/tmp}/vor-bundle-check-test.XXXXXX")
trap 'rm -rf "$work"' EXIT

printf 'int main(void) { sleep(10); return 0; }\n' > "$work/main.c"
cc -include unistd.h -o "$work/fixture" "$work/main.c"

# Build a fixture bundle at $1 signed with the remaining codesign arguments.
fixture() {
    app=$1
    shift
    mkdir -p "$app/Contents/MacOS"
    cp "$work/fixture" "$app/Contents/MacOS/fixture"
    cat > "$app/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key><string>fixture</string>
  <key>CFBundleIdentifier</key><string>org.vor.check-fixture</string>
  <key>CFBundlePackageType</key><string>APPL</string>
</dict>
</plist>
EOF
    if [ $# -gt 0 ]; then
        codesign --force --sign - "$@" "$app/Contents/MacOS/fixture" 2> /dev/null
        codesign --force --sign - "$@" "$app" 2> /dev/null
    fi
}

# Entitlements file with one forbidden key set to true.
with_key() {
    out="$work/$1.plist"
    cp "$entitlements" "$out"
    /usr/libexec/PlistBuddy -c "Add :$1 bool true" "$out"
    echo "$out"
}

failures=0
# expect pass NAME ARGS... | expect "FAIL MESSAGE PATTERN" NAME ARGS...
expect() {
    want=$1 name=$2
    shift 2
    if "$check" "$@" > "$work/out" 2>&1; then got=pass; else got=fail; fi
    if [ "$want" = pass ] && [ $got = pass ]; then
        echo "ok: $name"
    elif [ "$want" != pass ] && [ $got = fail ] && grep -q "$want" "$work/out"; then
        echo "ok: $name: $(grep "$want" "$work/out" | head -1)"
    else
        echo "WRONG: $name: expected '$want', got $got" >&2
        cat "$work/out" >&2
        failures=$((failures + 1))
    fi
}

fixture "$work/good.app" --options runtime --entitlements "$entitlements"
expect pass "hardened, committed entitlements" "$work/good.app"
expect pass "injection probe on hardened fixture" --probe-injection "$work/good.app"
expect "FAIL: .* not signed with a Developer ID" "ad-hoc signature is not a distribution signature" --distribution "$work/good.app"

fixture "$work/unsigned.app"
expect "rejected" "unsigned" "$work/unsigned.app"

fixture "$work/no-runtime.app" --entitlements "$entitlements"
expect "lacks the hardened runtime" "no hardened runtime" "$work/no-runtime.app"

for key in \
    com.apple.security.cs.allow-dyld-environment-variables \
    com.apple.security.cs.disable-library-validation \
    com.apple.security.cs.allow-unsigned-executable-memory \
    com.apple.security.cs.allow-jit \
    com.apple.security.get-task-allow; do
    fixture "$work/$key.app" --options runtime --entitlements "$(with_key "$key")"
    expect "forbidden entitlement $key" "forbidden $key" "$work/$key.app"
done

extra="$work/extra.plist"
cp "$entitlements" "$extra"
/usr/libexec/PlistBuddy -c "Add :com.apple.security.device.camera bool true" "$extra"
fixture "$work/extra.app" --options runtime --entitlements "$extra"
expect "differ from" "entitlement outside the committed set" "$work/extra.app"

fixture "$work/tampered.app" --options runtime --entitlements "$entitlements"
printf 'x' >> "$work/tampered.app/Contents/Info.plist"
expect "rejected" "modified after signing" "$work/tampered.app"

if [ $failures -gt 0 ]; then
    echo "$failures check-macos-bundle test(s) failed" >&2
    exit 1
fi
echo "all check-macos-bundle tests passed"
