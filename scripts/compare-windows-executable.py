#!/usr/bin/env python3
"""Check that a Windows executable is a given build, alone or plus an
Authenticode signature. See docs/SUPPLY_CHAIN.md.

    python3 -I scripts/compare-windows-executable.py RELEASED BUILT

RELEASED is a release's vor-desktop or vor-headless .exe; BUILT is the
output of `reproducible-build.sh build`. An unsigned RELEASED must equal
BUILT byte for byte. A signed one may differ only where signing writes:
the optional header's CheckSum (4 bytes), the Certificate Table entry of
the data directory (8 bytes), and the certificate data appended at the end
with its alignment padding of zero bytes. Those are exactly the fields the
Authenticode digest leaves out. Exits non-zero otherwise.
"""
import struct
import sys
from pathlib import Path

CERTIFICATE_TABLE = 4  # data directory index (PE/COFF specification)


def layout(data: bytes):
    """Offsets of the CheckSum field and the Certificate Table entry, and the
    entry's (file offset, size)."""
    if data[:2] != b"MZ":
        raise SystemExit("not a PE file: no MZ header")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        raise SystemExit("not a PE file: no PE signature")
    optional = pe + 4 + 20
    magic = struct.unpack_from("<H", data, optional)[0]
    directories = {0x10B: optional + 96, 0x20B: optional + 112}.get(magic)
    if directories is None:
        raise SystemExit(f"unknown optional header magic {magic:#x}")
    count = struct.unpack_from("<I", data, directories - 4)[0]
    if count <= CERTIFICATE_TABLE:
        raise SystemExit("no Certificate Table entry in the data directory")
    entry = directories + 8 * CERTIFICATE_TABLE
    return optional + 64, entry, struct.unpack_from("<II", data, entry)


def unsigned(data: bytes) -> bytes:
    checksum, entry, (offset, size) = layout(data)
    if size == 0:
        return data
    if offset + size != len(data):
        raise SystemExit("the certificate data is not at the end of the file")
    body = bytearray(data[:offset])
    body[checksum:checksum + 4] = bytes(4)
    body[entry:entry + 8] = bytes(8)
    return bytes(body)


def main():
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    released = Path(sys.argv[1]).read_bytes()
    built = Path(sys.argv[2]).read_bytes()
    if released == built:
        print(f"same bytes: {sys.argv[1]} is {sys.argv[2]}")
        return
    stripped = unsigned(released)
    _, _, (_, signed) = layout(released)
    if signed == 0:
        raise SystemExit(f"DIFFERENT: {sys.argv[1]} is unsigned and differs from {sys.argv[2]}")
    reference = bytearray(built)
    checksum, entry, _ = layout(built)
    reference[checksum:checksum + 4] = bytes(4)
    reference[entry:entry + 8] = bytes(8)
    padding = stripped[len(reference):]
    if stripped[:len(reference)] != bytes(reference) or len(padding) >= 8 or any(padding):
        raise SystemExit(f"DIFFERENT: {sys.argv[1]} differs from {sys.argv[2]} outside its signature")
    print(f"same code: {sys.argv[1]} is {sys.argv[2]} plus an Authenticode signature")


if __name__ == "__main__":
    main()
