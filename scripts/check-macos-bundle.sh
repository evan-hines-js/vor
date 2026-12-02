#!/bin/sh
# Inspect a signed macOS app bundle. See docs/SUPPLY_CHAIN.md.
#
#   scripts/check-macos-bundle.sh [--distribution] [--probe-injection] APP
#
# Always: the bundle passes `codesign --verify --deep --strict`, and every
# Mach-O file inside it is signed with the hardened runtime, carries exactly
# the committed entitlements (crates/vor-desktop/macos/entitlements.plist),
# and carries none of the entitlements that reopen code injection.
#
# --distribution: the signature is a timestamped Developer ID signature, the
# notarization ticket is stapled, and Gatekeeper accepts the app as notarized.
#
# --probe-injection: launch the main executable with DYLD_INSERT_LIBRARIES
# pointing at a probe dylib and fail if the probe runs. A control run against
# a copy signed without the hardened runtime confirms the probe itself works.
# This opens the app window for a few seconds.
#
# Exits non-zero on the first failed check.
set -eu

repo=$(cd "$(dirname "$0")/.." && pwd)
expected="$repo/crates/vor-desktop/macos/entitlements.plist"

# Entitlements that defeat the hardened runtime's injection and debugging
# protections.
forbidden="
com.apple.security.cs.allow-dyld-environment-variables
com.apple.security.cs.disable-library-validation
com.apple.security.cs.allow-unsigned-executable-memory
com.apple.security.cs.disable-executable-page-protection
com.apple.security.cs.allow-jit
com.apple.security.cs.debugger
com.apple.security.get-task-allow
"

distribution=0 probe=0
while [ $# -gt 1 ]; do
    case $1 in
    --distribution) distribution=1 ;;
    --probe-injection) probe=1 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done
app=${1:?usage: check-macos-bundle.sh [--distribution] [--probe-injection] APP}
[ -d "$app/Contents/MacOS" ] || { echo "FAIL: $app is not an app bundle" >&2; exit 1; }

fail() { echo "FAIL: $*" >&2; exit 1; }

work=$(mktemp -d "${TMPDIR:-/tmp}/vor-bundle-check.XXXXXX")
trap 'rm -rf "$work"' EXIT

plutil -convert json -o "$work/expected.json" "$expected"

codesign --verify --deep --strict --verbose=2 "$app" ||
    fail "codesign --verify --deep --strict rejected $app"

check_macho() {
    file=$1
    details=$(codesign --display --verbose=4 "$file" 2>&1) ||
        fail "$file is not signed"
    flags=$(printf '%s\n' "$details" | sed -n 's/^CodeDirectory .*flags=0x[0-9a-f]*(\([^)]*\)).*/\1/p')
    case ",$flags," in
    *,runtime,*) ;;
    *) fail "$file lacks the hardened runtime (flags: ${flags:-none})" ;;
    esac

    codesign --display --entitlements - --xml "$file" > "$work/raw.plist" 2> /dev/null ||
        fail "cannot read entitlements of $file"
    # A signature without an entitlements blob means an empty dictionary.
    if [ -s "$work/raw.plist" ]; then
        mv "$work/raw.plist" "$work/actual.plist"
    else
        rm -f "$work/actual.plist"
        plutil -create xml1 "$work/actual.plist"
    fi
    for key in $forbidden; do
        if /usr/libexec/PlistBuddy -c "Print :$key" "$work/actual.plist" > /dev/null 2>&1; then
            fail "$file carries forbidden entitlement $key"
        fi
    done
    plutil -convert json -o "$work/actual.json" "$work/actual.plist"
    cmp -s "$work/expected.json" "$work/actual.json" ||
        fail "$file entitlements $(cat "$work/actual.json") differ from $expected"

    if [ $distribution = 1 ]; then
        printf '%s\n' "$details" | grep -q '^Authority=Developer ID Application: ' ||
            fail "$file is not signed with a Developer ID Application identity"
        printf '%s\n' "$details" | grep -q '^Timestamp=' ||
            fail "$file signature has no secure timestamp"
    fi
    echo "ok: $file (flags: $flags)"
}

machos=0
find "$app" -type f > "$work/files"
while IFS= read -r file; do
    if file -b "$file" | grep -q '^Mach-O'; then
        check_macho "$file"
        machos=$((machos + 1))
    fi
done < "$work/files"
[ $machos -gt 0 ] || fail "no Mach-O files in $app"

if [ $distribution = 1 ]; then
    xcrun stapler validate "$app" || fail "no valid stapled notarization ticket"
    assessment=$(spctl --assess --type execute --verbose=4 "$app" 2>&1) ||
        fail "Gatekeeper rejected $app: $assessment"
    printf '%s\n' "$assessment" | grep -q 'source=Notarized Developer ID' ||
        fail "Gatekeeper did not accept $app as notarized: $assessment"
    echo "ok: $assessment"
fi

if [ $probe = 1 ]; then
    main=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$app/Contents/Info.plist")
    cat > "$work/probe.c" <<'EOF'
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>
__attribute__((constructor)) static void probe(void) {
    const char *path = getenv("VOR_INJECTION_MARKER");
    if (path) close(open(path, O_CREAT | O_WRONLY, 0600));
}
EOF
    cc -dynamiclib -o "$work/probe.dylib" "$work/probe.c"
    codesign --force --sign - "$work/probe.dylib"

    # Launch $1 with the probe and report whether the probe ran.
    injected() {
        rm -f "$work/marker"
        VOR_INJECTION_MARKER="$work/marker" DYLD_INSERT_LIBRARIES="$work/probe.dylib" "$1" > /dev/null 2>&1 &
        pid=$!
        sleep 3
        kill "$pid" 2> /dev/null || true
        wait "$pid" 2> /dev/null || true
        [ -e "$work/marker" ]
    }

    ditto "$app" "$work/control.app"
    codesign --force --sign - "$work/control.app/Contents/MacOS/$main"
    injected "$work/control.app/Contents/MacOS/$main" ||
        fail "probe dylib did not load into the unhardened control copy; the probe is broken"
    if injected "$app/Contents/MacOS/$main"; then
        fail "DYLD_INSERT_LIBRARIES injected code into $main"
    fi
    echo "ok: DYLD_INSERT_LIBRARIES is ignored by $main (control copy without the hardened runtime was injected)"
fi

echo "bundle checks passed: $app"
