#!/usr/bin/env python3
"""Write a release's manifest: what each file is and how a rebuild confirms it.

    python3 -I scripts/release-manifest.py TAG COMMIT DIST

DIST holds every release file and SHA256SUMS (every file but the manifest).
Writes DIST/vor-VERSION-manifest.json and appends its line to SHA256SUMS,
so the one signature over SHA256SUMS covers it. The output depends only on
its inputs (sorted keys, no times), so a rebuilder regenerates the same
bytes from the same files. See docs/SUPPLY_CHAIN.md.

"reproducible" says what an independent rebuild can confirm:
  bytes      the whole file, byte for byte
  bytes-or-code
             a Windows executable: the whole file while unsigned; once
             Authenticode-signed, the rebuild plus that signature
             (scripts/compare-windows-executable.py)
  contents   not the wrapper (timestamps, GUIDs, signatures); the
             executable it installs is listed separately
"""
import hashlib
import json
import re
import sys
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[1]

# (pattern, kind, platform, reproducible), first match wins.
KINDS = [
    (r"^vor-(?P<v>[^-]+)-src\.tar\.gz$", "source", "any", "bytes"),
    (r"^vor-(?P<v>[^-]+)-vendor\.tar\.gz$", "dependencies", "any", "bytes"),
    (r"^vor-(?P<bin>headless|desktop)-(?P<p>macos|linux|windows)-(?P<a>[a-z0-9_]+)(?P<adhoc>-adhoc)?(\.exe)?$",
     "executable", None, None),
    (r"^Vor-.*-macos-(?P<a>[a-z0-9_]+).*\.zip$", "bundle", "macos", "contents"),
    (r"^Vor_.*\.msi$", "installer", "windows-x86_64", "contents"),
    (r"^Vor_.*-setup\.exe$", "installer", "windows-x86_64", "contents"),
    (r"^Vor_.*\.deb$", "package", "linux-x86_64", "contents"),
]


def describe(name):
    for pattern, kind, platform, reproducible in KINDS:
        match = re.match(pattern, name)
        if not match:
            continue
        groups = match.groupdict()
        if kind == "executable":
            platform = f"{groups['p']}-{groups['a']}"
            # The inner macOS desktop executable is published unsigned; every
            # other executable is byte-equal until a platform signs it.
            reproducible = "bytes" if groups["p"] != "windows" else "bytes-or-code"
        elif kind == "bundle":
            platform = f"macos-{groups['a']}"
        return {"kind": kind, "platform": platform, "reproducible": reproducible}
    raise SystemExit(f"release-manifest: no kind for {name}")


def toolchain():
    rust = re.search(r'channel = "([^"]+)"', (REPOSITORY / "rust-toolchain.toml").read_text()).group(1)
    tools = {"rust": rust}
    for line in (REPOSITORY / "scripts/tool-versions.env").read_text().splitlines():
        if line and not line.startswith("#"):
            key, value = line.split("=", 1)
            tools[key.removesuffix("_VERSION").lower()] = value
    return tools


def main():
    if len(sys.argv) != 4:
        raise SystemExit(__doc__)
    tag, commit, dist = sys.argv[1], sys.argv[2], Path(sys.argv[3])
    if not re.fullmatch(r"v\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?", tag):
        raise SystemExit(f"release-manifest: {tag} is not a release tag")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise SystemExit("release-manifest: COMMIT must be 40 hex digits")
    version = tag[1:]
    sums = {}
    for line in (dist / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split(maxsplit=1)
        sums[name.lstrip("*")] = digest
    artifacts = []
    for name in sorted(sums):
        data = (dist / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != sums[name]:
            raise SystemExit(f"release-manifest: {name} does not match SHA256SUMS")
        artifacts.append({"file": name, "sha256": sums[name], "size": len(data), **describe(name)})
    source = f"vor-{version}-src.tar.gz"
    if source not in sums:
        raise SystemExit(f"release-manifest: {source} is missing")
    manifest = {
        "version": version,
        "tag": tag,
        "commit": commit,
        "source": {"file": source, "sha256": sums[source]},
        "toolchain": toolchain(),
        "artifacts": artifacts,
    }
    name = f"vor-{version}-manifest.json"
    text = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    (dist / name).write_text(text)
    with open(dist / "SHA256SUMS", "a") as out:
        out.write(f"{hashlib.sha256(text.encode()).hexdigest()}  {name}\n")
    print(text, end="")


if __name__ == "__main__":
    main()
