#!/usr/bin/env python3
"""Prove every vendored package is its crates.io baseline plus its patches.

For each patch series in vendor/baselines.tsv, lay the series' published
packages out where they sit in their upstream repository, apply
patches/<series>/NNNN-*.patch in order with `git apply`, then the series'
vendor.patch, and compare each package with vendor/<package> byte for byte.

The numbered patches are upstream commits. Of each, only the files a
vendored package carries apply: a file of the published package, or one
vendor/ adds from the commit (a new test). Manifests are the exception:
crates.io publishes a normalized Cargo.toml, so an upstream manifest hunk
never applies to it, and vendor.patch holds the normalized manifest's
matching edits instead, with the license files a published package leaves
out, and it deletes the repository files a published package carries
outside src/ and tests/ that vendor/ leaves out. vendor.patch may touch
nothing else.

Baseline .crate files come from the local Cargo cache or from
static.crates.io, and each must match the SHA-256 crates.io publishes.

Exit status 0 when every package matches; otherwise every difference is
listed and the status is 1.
"""
import hashlib
import io
import os
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[1]
VENDOR = REPOSITORY / "vendor"
PATCHES = REPOSITORY / "patches"
# What a published .crate carries that vendor/ leaves out (vendor/README.md):
# registry metadata and the original, unnormalized manifest.
REGISTRY_ONLY = {".cargo_vcs_info.json", ".cargo-ok", "Cargo.lock"}
# What vendor.patch may change: the normalized manifest and license files.
VENDOR_PATCH_FILES = ("Cargo.toml", "Cargo.toml.orig", "LICENSE", "LICENSE-APACHE", "LICENSE-MIT", "COPYING")


def baselines():
    rows = []
    for line in (VENDOR / "baselines.tsv").read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        package, version, sha256, series, root = line.split("\t")
        rows.append({"package": package, "version": version, "sha256": sha256,
                     "series": None if series == "-" else series, "root": root})
    return rows


# Downloaded baselines, kept for the next run (Cargo never fetches them,
# since the build takes these packages from vendor/).
DOWNLOADS = REPOSITORY / "target" / "vendor-baselines"


def crate_bytes(package, version, sha256):
    """The published .crate, from the local Cargo cache, an earlier
    download, or crates.io, matching its published SHA-256."""
    name = f"{package}-{version}.crate"
    cargo = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")) / "registry" / "cache"
    for found in [*sorted(cargo.glob(f"*/{name}")), DOWNLOADS / name]:
        if found.is_file():
            data = found.read_bytes()
            if hashlib.sha256(data).hexdigest() == sha256:
                return data
    if os.environ.get("SUPPLY_CHAIN_OFFLINE") == "1":
        raise SystemExit(f"{name} is not cached; run once with the network to fetch it")
    request = urllib.request.Request(
        f"https://static.crates.io/crates/{package}/{name}",
        headers={"User-Agent": "vor-verify-vendor"})
    data = urllib.request.urlopen(request, timeout=60).read()
    if hashlib.sha256(data).hexdigest() != sha256:
        raise SystemExit(f"{name} does not match its published SHA-256")
    DOWNLOADS.mkdir(parents=True, exist_ok=True)
    (DOWNLOADS / name).write_bytes(data)
    return data


def unpack(data, package, version, into):
    """The .crate's files, unpacked at `into`."""
    prefix = f"{package}-{version}/"
    into.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive.getmembers():
            if not member.name.startswith(prefix) or not member.isfile():
                continue
            relative = member.name[len(prefix):]
            if relative in REGISTRY_ONLY:
                continue
            target = into / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(archive.extractfile(member).read())
            target.chmod(member.mode & 0o777)


def files_under(root, skip):
    """Every file under `root` by relative path, leaving out nested roots in `skip`."""
    found = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file() or ".git" in path.relative_to(root).parts:
            continue
        relative = path.relative_to(root).as_posix()
        if any(relative == s or relative.startswith(s + "/") for s in skip):
            continue
        found[relative] = path
    return found


def compare(package, built, vendored, skip):
    """Every difference between a rebuilt package and its vendored copy."""
    ours = files_under(vendored, skip)
    theirs = files_under(built, skip)
    problems = []
    for relative in sorted(set(ours) | set(theirs)):
        if relative not in theirs:
            problems.append(f"{package}: vendor/ adds {relative}")
        elif relative not in ours:
            problems.append(f"{package}: vendor/ lacks {relative}")
        elif ours[relative].read_bytes() != theirs[relative].read_bytes():
            problems.append(f"{package}: {relative} differs")
    return problems


def deleted_paths(patch):
    """Every path a patch deletes."""
    deleted = []
    old = None
    for line in patch.read_text(errors="replace").splitlines():
        if line.startswith("--- "):
            old = line[4:].split("\t")[0]
        elif line.startswith("+++ ") and old is not None:
            if line[4:].split("\t")[0] == "/dev/null":
                deleted.append(old[2:] if old[:2] == "a/" else old)
            old = None
    return deleted


def vendor_patch_allows(relative, deleted):
    """Whether vendor.patch may make this change to a package's file."""
    if relative in VENDOR_PATCH_FILES:
        return True
    return deleted and relative.split("/")[0] not in ("src", "tests")


def patched_paths(patch):
    """Every path a patch touches, as its `---`/`+++` lines name them: the
    new path, or the old one for a deleted file."""
    paths = []
    old = None
    for line in patch.read_text(errors="replace").splitlines():
        if line.startswith("--- "):
            old = line[4:].split("\t")[0]
        elif line.startswith("+++ ") and old is not None:
            new = line[4:].split("\t")[0]
            named = old if new == "/dev/null" else new
            paths.append(named[2:] if named[:2] in ("a/", "b/") else named)
            old = None
    return list(dict.fromkeys(paths))


def carried(path, tree, group):
    """The package of `group` that carries `path`, or None: a file under a
    package's root that the published package or vendor/ holds."""
    for row in sorted(group, key=lambda row: -len(row["root"])):
        root = row["root"]
        if root != "." and not path.startswith(root + "/"):
            continue
        relative = path if root == "." else path[len(root) + 1:]
        if (tree / path).is_file() or (VENDOR / row["package"] / relative).is_file():
            return row, relative
        return None
    return None


def apply_series(series, tree, group):
    """Apply patches/<series> in order inside `tree`, then its vendor.patch."""
    problems = []
    for patch in sorted((PATCHES / series).glob("[0-9][0-9][0-9][0-9]-*.patch")):
        includes = []
        for path in patched_paths(patch):
            hit = carried(path, tree, group)
            if hit and hit[1] != "Cargo.toml":
                includes.append(f"--include={path}")
        if not includes:
            continue
        applied = subprocess.run(
            ["git", "apply", "--whitespace=nowarn", *includes, str(patch)],
            cwd=tree, capture_output=True, text=True)
        if applied.returncode != 0:
            problems.append(f"{series}: {patch.name} does not apply: {applied.stderr.strip()}")
            return problems
    vendor_patch = PATCHES / series / "vendor.patch"
    if vendor_patch.exists():
        deleted = set(deleted_paths(vendor_patch))
        for path in patched_paths(vendor_patch):
            hit = carried(path, tree, group)
            if hit is None or not vendor_patch_allows(hit[1], path in deleted):
                problems.append(f"{series}: vendor.patch changes {path}, beyond manifests, "
                                "license files and packaging leftovers")
        if problems:
            return problems
        applied = subprocess.run(["git", "apply", "--whitespace=nowarn", str(vendor_patch)],
                                 cwd=tree, capture_output=True, text=True)
        if applied.returncode != 0:
            problems.append(f"{series}: vendor.patch does not apply: {applied.stderr.strip()}")
    return problems


def main():
    rows = baselines()
    problems = []
    listed = {row["package"] for row in rows}
    for path in sorted(VENDOR.iterdir()):
        if path.is_dir() and path.name not in listed:
            problems.append(f"vendor/{path.name} has no baseline in vendor/baselines.tsv")
    series_names = sorted({row["series"] for row in rows if row["series"]} | {None},
                          key=lambda name: name or "")
    for series in series_names:
        members = [row for row in rows if row["series"] == series]
        groups = [members] if series else [[row] for row in members]
        for group in groups:
            with tempfile.TemporaryDirectory(prefix="vor-verify-vendor-") as scratch:
                tree = Path(scratch)
                for row in group:
                    unpack(crate_bytes(row["package"], row["version"], row["sha256"]),
                           row["package"], row["version"], tree / row["root"])
                if series:
                    subprocess.run(["git", "init", "-q"], cwd=tree, check=True)
                    problems += apply_series(series, tree, group)
                for row in group:
                    nested = [
                        Path(other["root"]).relative_to(row["root"]).as_posix()
                        for other in group
                        if other is not row and row["root"] != "."
                        and Path(other["root"]).is_relative_to(row["root"])
                    ]
                    problems += compare(row["package"], tree / row["root"],
                                        VENDOR / row["package"], nested)
    if problems:
        print("\n".join(problems))
        return 1
    print(f"every vendored package is its baseline plus its patches ({len(rows)} packages)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
