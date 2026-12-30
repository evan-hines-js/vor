#!/usr/bin/env python3
"""Move vendored packages to their newest releases, their patches with them.

  scripts/update-vendor.py                      every package
  scripts/update-vendor.py PACKAGE[=VERSION]... these alone, to that release
  scripts/update-vendor.py --check              say what would move; exit 1 if anything

For each patch series in vendor/baselines.tsv: the packages' present releases
with the series applied, a commit a patch, are rebased onto their newest
releases (yanked releases and pre-releases are left out). What git merges is
written back: the patches that changed, vendor/<package>, and the release, its
SHA-256 and its upstream commit in vendor/baselines.tsv, vendor/README.md and
the base that patches/<series>/README.md names.

Where a patch conflicts, that series is left as it was, and its rebase is left
in target/vendor-update/<series>, its files with conflict markers. Edit those
until none is left and run this again: it goes on with the rebase. Where that
would leave a patch with nothing in it, it stops: `git rebase --skip` there says
that the release needs the patch no longer, and is a person's to say.

scripts/verify-vendor.py is the proof of the result. Exit status 0 when all is
moved, 1 when a series needs a hand.
"""
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path

SPEC = importlib.util.spec_from_file_location("verify_vendor", Path(__file__).with_name("verify-vendor.py"))
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)

WORK = verify.REPOSITORY / "target" / "vendor-update"
IDENTITY = ["-c", "user.name=update-vendor", "-c", "user.email=update-vendor@localhost", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false",
            "-c", "core.editor=true", "-c", "core.autocrlf=false", "-c", "merge.conflictStyle=diff3"]


def git(tree, *args, check=True, **kwargs):
    done = subprocess.run(["git", *IDENTITY, *args], cwd=tree, capture_output=True, text=True, errors="surrogateescape", **kwargs)
    if check and done.returncode != 0:
        raise SystemExit(f"git {' '.join(args)} in {tree}: {done.stderr.strip() or done.stdout.strip()}")
    return done


def number(version):
    return [int(part) for part in version.split("+")[0].split(".")]


def released(package, version):
    """(version, SHA-256) of the package's release `version`; without one, of
    its newest that stands. One in Cargo's cache, which Cargo checked against
    the index, needs no network."""
    cached = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")) / "registry" / "cache"
    for crate in cached.glob(f"*/{package}-{version}.crate") if version else []:
        return version, hashlib.sha256(crate.read_bytes()).hexdigest()
    lower = package.lower()
    place = f"{lower[:2]}/{lower[2:4]}" if len(lower) > 3 else (f"3/{lower[0]}" if len(lower) == 3 else str(len(lower)))
    request = urllib.request.Request(f"https://index.crates.io/{place}/{lower}", headers={"User-Agent": "vor-update-vendor"})
    with urllib.request.urlopen(request, timeout=60) as reply:
        releases = [json.loads(line) for line in reply.read().decode().splitlines()]
    standing = [r for r in releases if not r["yanked"] and "-" not in r["vers"].split("+")[0]
                and version in (None, r["vers"])]
    if not standing:
        raise SystemExit(f"crates.io has no release {version or ''} of {package} that stands")
    found = max(standing, key=lambda r: number(r["vers"]))
    return found["vers"], found["cksum"]


def lay_out(tree, rows):
    """The published packages, where they sit upstream, in place of all in `tree`."""
    for path in tree.iterdir():
        if path.name != ".git":
            shutil.rmtree(path) if path.is_dir() else path.unlink()
    for row in rows:
        verify.unpack(verify.crate_bytes(row["package"], row["version"], row["sha256"]),
                      row["package"], row["version"], tree / row["root"])


def patches(series):
    """The series' patches, in the order they apply."""
    directory = verify.PATCHES / series
    last = directory / "vendor.patch"
    return [*sorted(directory.glob("[0-9][0-9][0-9][0-9]-*.patch")), *([last] if last.exists() else [])]


def applied_paths(patch, tree, rows):
    """The paths of `patch` a vendored package takes from it (verify-vendor.py's rule)."""
    paths = []
    for path in verify.patched_paths(patch):
        hit = verify.carried(path, tree, rows)
        if hit and (patch.name == "vendor.patch" or hit[1] != "Cargo.toml"):
            paths.append(path)
    return paths


def begin(series, old, new):
    """A repository whose `series` branch is being rebased from `old` onto `new`."""
    tree = WORK / series
    if tree.exists():
        shutil.rmtree(tree)
    tree.mkdir(parents=True)
    git(tree, "init", "-q", "-b", "series")
    lay_out(tree, old)
    git(tree, "add", "-A", "-f")
    git(tree, "commit", "-q", "-m", "old releases")
    git(tree, "tag", "old")
    for patch in patches(series):
        paths = applied_paths(patch, tree, old)
        if paths:
            git(tree, "apply", "--index", "--whitespace=nowarn", *(f"--include={path}" for path in paths), str(patch))
        git(tree, "commit", "-q", "--allow-empty", "-m", patch.name)
    git(tree, "checkout", "-q", "-b", "new", "old")
    lay_out(tree, new)
    git(tree, "add", "-A", "-f")
    git(tree, "commit", "-q", "--allow-empty", "-m", "new releases")
    # Kept outside the packages: what a run after a conflict goes on with.
    (tree / ".git" / "moving.json").write_text(json.dumps(new))
    git(tree, "rebase", "-q", "--empty=keep", "--onto", "new", "old", "series", check=False)
    return tree


def conflicts(tree):
    """Go on with the rebase while the files it stopped at hold no conflict
    marker: the patch it stops at then and why, or None when it is through."""
    while any((tree / ".git" / name).exists() for name in ("rebase-merge", "rebase-apply")):
        stopped = git(tree, "log", "-1", "--format=%s", "REBASE_HEAD").stdout.strip()
        files = git(tree, "diff", "--name-only", "--diff-filter=U").stdout.split()
        # Changed on one side and removed on the other: no marker shows it.
        sides = lambda path: {row.split()[2] for row in git(tree, "ls-files", "-u", "--", path).stdout.splitlines()}  # noqa: E731
        gone = [path for path in files if not {"2", "3"} <= sides(path)]
        if gone:
            return f"{stopped} changes what the release removed, or the reverse, which is a person's to settle: {', '.join(gone)}"
        marked = [path for path in files if (tree / path).is_file()
                  and re.search(rb"(?m)^(?:<{7}|\|{7}|>{7}) ", (tree / path).read_bytes())]
        if marked:
            return f"{stopped} conflicts in " + ", ".join(str((tree / path).relative_to(verify.REPOSITORY)) for path in marked)
        git(tree, "add", "-A", "-f")
        if git(tree, "diff", "--cached", "--quiet", "HEAD", check=False).returncode == 0:
            return f"{stopped} would change nothing now: whether the release needs it no longer is a person's to say"
        git(tree, "rebase", "--continue", check=False)
    return None


def rewritten(patch, tree, commit, paths):
    """`patch` with the files a package takes as `commit` changes them. Its
    message, and what it does to files no package carries, stay as they are."""
    text = patch.read_bytes().decode(errors="surrogateescape")
    parts = re.split(r"(?m)^(?=diff --git )", text)
    head, sections = parts[0], parts[1:]
    if not sections:
        # A plain `---`/`+++` patch has no sections of its own to keep.
        head = text[:re.search(r"(?m)^--- ", text).start()]
    signature = re.search(r"(?m)^-- \n[^\n]*\n*\Z", text)
    tail = signature.group(0) if signature else ""
    if sections and tail:
        sections[-1] = sections[-1][:-len(tail)]
    kept = [s for s in sections if not any(re.match(rf"diff --git a/\S+ b/{re.escape(path)}\n", s) for path in paths)]
    changed = git(tree, "diff", "--no-ext-diff", "--no-renames", f"{commit}^", commit).stdout
    return (head + "".join(kept) + changed + tail).encode(errors="surrogateescape")


def finish(series, tree, old, new):
    """Write what the rebase made back into patches/ and vendor/."""
    commits = git(tree, "rev-list", "--reverse", "new..series").stdout.split()
    named = {git(tree, "log", "-1", "--format=%s", commit).stdout.strip(): commit for commit in commits}
    git(tree, "checkout", "-q", "new")
    for patch in patches(series):
        if patch.name not in named:  # Skipped: the release has it, or does without.
            patch.unlink()
            continue
        commit = named[patch.name]
        paths = applied_paths(patch, tree, new)
        # vendor.patch is all the packages' own: what they no longer ship leaves it.
        packaging = patch.name == "vendor.patch"
        whole = not packaging or set(paths) == set(verify.patched_paths(patch))
        stands = not paths or whole and git(tree, "apply", "--check", "--whitespace=nowarn",
                                  *(f"--include={path}" for path in paths), str(patch), check=False).returncode == 0
        if stands and paths and whole:
            git(tree, "apply", "--index", "--whitespace=nowarn", *(f"--include={path}" for path in paths), str(patch))
            stands = git(tree, "diff", "--cached", "--quiet", commit, check=False).returncode == 0
        if not stands:
            was = git(tree, "diff", "--name-only", "--no-renames", f"{commit}^", commit).stdout.split()
            gone = verify.patched_paths(patch) if packaging else []
            patch.write_bytes(rewritten(patch, tree, commit, {*paths, *was, *gone}))
        git(tree, "checkout", "-q", "--force", commit)
    for row in new:
        target = verify.VENDOR / row["package"]
        shutil.rmtree(target, ignore_errors=True)
        root = tree / row["root"]
        nested = [(tree / other["root"]).resolve() for other in new if other is not row and other["root"] != row["root"]
                  and (row["root"] == "." or Path(other["root"]).is_relative_to(row["root"]))]
        shutil.copytree(root, target, ignore=lambda at, names: [
            n for n in names if n == ".git" or (Path(at) / n).resolve() in nested])
    record(old, new)
    git(tree, "checkout", "-q", "series")


def upstream(row):
    """The upstream commit a release was packed from, if it says."""
    import io
    import tarfile
    with tarfile.open(fileobj=io.BytesIO(verify.crate_bytes(row["package"], row["version"], row["sha256"])), mode="r:gz") as archive:
        try:
            info = json.load(archive.extractfile(f"{row['package']}-{row['version']}/.cargo_vcs_info.json"))
        except KeyError:
            return None
    return info.get("git", {}).get("sha1")


def record(old, new):
    """The new releases in baselines.tsv, in README.md's table and in the base
    the series' own README.md names."""
    table, readme = verify.VENDOR / "baselines.tsv", verify.VENDOR / "README.md"
    lines, text = table.read_text(), readme.read_text()
    own = verify.PATCHES / (new[0]["series"] or new[0]["package"]) / "README.md"
    # Only the sentence that names the base: the rest is history.
    notes = re.split(r"(?ms)^(Base(?:line)?: .*?[.;])(?=\s)", own.read_text(), maxsplit=1) if own.exists() else [""]
    for was, now in zip(old, new):
        lines = lines.replace(f"{was['package']}\t{was['version']}\t{was['sha256']}\t",
                              f"{now['package']}\t{now['version']}\t{now['sha256']}\t")
        rows = text.splitlines(keepends=True)
        for n, line in enumerate(rows):
            if line.startswith("|") and f"`{was['package']}`" in line.split("|")[1]:
                cells = line.split("|")
                cells[2] = cells[2].replace(was["version"], now["version"])
                rows[n] = "|".join(cells)
        text = "".join(rows)
        before, after = upstream(was), upstream(now)
        if before and after:
            text = text.replace(before, after)
        if len(notes) == 3:
            notes[1] = re.sub(rf"(?<![\d.]){re.escape(was['version'])}(?![\d.]*\d)", now["version"], notes[1])
            if before and after:
                notes[1] = notes[1].replace(before, after)
    if len(notes) == 3:
        own.write_text("".join(notes))
    table.write_text(lines)
    readme.write_text(text)


def main(args):
    rows = verify.baselines()
    asked = dict((arg.split("=", 1) if "=" in arg else (arg, None)) for arg in args if arg != "--check")
    unknown = set(asked) - {row["package"] for row in rows}
    if unknown:
        raise SystemExit(f"vendor/ has no {', '.join(sorted(unknown))}")
    behind = by_hand = 0
    for series in sorted({row["series"] or row["package"] for row in rows}):
        old = [row for row in rows if (row["series"] or row["package"]) == series]
        new = []
        for row in old:
            version, sha256 = (released(row["package"], asked.get(row["package"])) if not asked or row["package"] in asked
                               else (row["version"], row["sha256"]))
            new.append(dict(row, version=version, sha256=sha256))
        if new == old:
            continue
        behind += 1
        moves = ", ".join(f"{a['package']} {a['version']} -> {b['version']}" for a, b in zip(old, new) if a != b)
        if "--check" in args:
            print(f"{series}: {moves}")
            continue
        tree = WORK / series
        begun = tree / ".git" / "moving.json"
        if not (begun.is_file() and json.loads(begun.read_text()) == new):
            begin(series, old, new)
        stopped = conflicts(tree)
        if stopped:
            by_hand += 1
            print(f"{series}: {moves}: {stopped}")
            continue
        finish(series, tree, old, new)
        shutil.rmtree(tree)
        print(f"{series}: {moves}")
    return 1 if by_hand or ("--check" in args and behind) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
