#!/usr/bin/env python3
"""Reject transport dependencies in the private-only desktop's production tree."""
import subprocess

result = subprocess.run(
    ["cargo", "tree", "--locked", "--color", "never", "-p", "vor-desktop",
     "--no-default-features", "--features", "security-keys", "-e", "normal",
     "--prefix", "none", "--format", "{p}"],
    check=True, text=True, capture_output=True,
)
packages = {line.split()[0] for line in result.stdout.splitlines() if line.strip()}
if not {"vor-desktop", "vor-app"}.issubset(packages):
    raise SystemExit("Could not identify the private-only desktop dependency tree")
forbidden = sorted(name for name in packages
                   if name == "arti-client" or name.startswith("tor-") or name == "vor-gossip")
if forbidden:
    raise SystemExit("Transport dependencies in private-only build: " + ", ".join(forbidden))
print("Private-only desktop: no Arti, Tor, or gossip transport dependencies")
