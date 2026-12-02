#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Write the KeePass databases the KeePass import tests open.

    python3 scripts/keepass-fixtures.py crates/vor-app/tests/fixtures/keepass

Every seed, salt, IV and UUID is fixed, so the same script writes the same
bytes. It needs Python 3.9+ and the `cryptography` package (44 or later,
for Argon2id). The files are KDBX 4.1 with Argon2id at tiny settings
(64 KiB, 2 passes), so the tests open them in milliseconds:

- `vault.kdbx` (ChaCha20, gzip), password in VAULT_PASSWORD: nested groups,
  a recycle bin, a KeePassXC `otp` field and KeePass 2 `TimeOtp-*` fields,
  custom fields, an attachment, an entry
  with history, two entries at one path, titles with characters a key path
  cannot hold, an empty title, and an entry too large for one vault value,
  with an attachment of its own.
- `attachments.kdbx`: multiple attachments, an empty attachment, protected
  binary data, reused binary references, and a custom field named `file`.
- `keyfile.kdbx` (AES-256, no compression), opened by KEYFILE_PASSWORD
  together with `keyfile.keyx`, a KeePass XML 2.0 key file.
- `deep.kdbx`, with groups nested 80 deep, and `bomb.kdbx`, a few hundred
  KiB that unpack to 257 MiB, both opened by VAULT_PASSWORD.
"""
import base64
import gzip
import hashlib
import hmac
import os
import struct
import sys
from xml.sax.saxutils import escape

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

VAULT_PASSWORD = "a friendly KeePass password"
KEYFILE_PASSWORD = "key file friend"

ARGON2ID = bytes.fromhex("9e298b1956db4773b23dfc3ec6f0a1e6")
AES256 = bytes.fromhex("31c1f2e6bf714350be5805216afc5aff")
CHACHA20 = bytes.fromhex("d6038a2b8b6f4cb5a524339a31dbb59a")
INNER_CHACHA20 = 3
ARGON2_MEMORY = 64 * 1024
ARGON2_ITERATIONS = 2


def seeded(label, length):
    """Fixed bytes for one named seed, salt or key."""
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(f"vor keepass fixture {label} {counter}".encode()).digest()
        counter += 1
    return out[:length]


def uuid(label):
    return base64.b64encode(seeded("uuid " + label, 16)).decode()


def variant_dictionary(items):
    out = struct.pack("<H", 0x100)
    for type_id, key, value in items:
        out += bytes([type_id]) + struct.pack("<I", len(key)) + key
        out += struct.pack("<I", len(value)) + value
    return out + b"\x00"


def header_field(type_id, value):
    return bytes([type_id]) + struct.pack("<I", len(value)) + value


class InnerStream:
    """The ChaCha20 stream that hides protected values, in document order."""

    def __init__(self, key):
        digest = hashlib.sha512(key).digest()
        self.cipher = Cipher(algorithms.ChaCha20(digest[:32], b"\0\0\0\0" + digest[32:44]), None).encryptor()

    def protect(self, text):
        return base64.b64encode(self.cipher.update(text.encode())).decode()


def string_field(stream, key, value, protected=False):
    if protected:
        return f"<String><Key>{escape(key)}</Key><Value Protected=\"True\">{stream.protect(value)}</Value></String>"
    if value == "":
        return f"<String><Key>{escape(key)}</Key><Value/></String>"
    return f"<String><Key>{escape(key)}</Key><Value>{escape(value)}</Value></String>"


def entry(stream, label, fields, binaries=(), history=()):
    """An entry: `fields` are (key, value, protected) in file order, and
    `history` holds earlier versions, written after the fields as KeePass
    does, so the protected stream runs in document order."""
    parts = [f"<Entry><UUID>{uuid(label)}</UUID>"]
    parts += [string_field(stream, key, value, protected) for key, value, protected in fields]
    parts += [f"<Binary><Key>{escape(name)}</Key><Value Ref=\"{ref}\"/></Binary>" for name, ref in binaries]
    if history:
        parts.append("<History>")
        for old in history:
            parts.append(f"<Entry><UUID>{uuid(label)}</UUID>")
            parts += [string_field(stream, key, value, protected) for key, value, protected in old]
            parts.append("</Entry>")
        parts.append("</History>")
    parts.append("</Entry>")
    return "".join(parts)


def group(label, name, children):
    return f"<Group><UUID>{uuid(label)}</UUID><Name>{escape(name)}</Name>{''.join(children)}</Group>"


def document(meta, root):
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f"<KeePassFile><Meta><Generator>vor fixtures</Generator>{meta}</Meta>"
        f"<Root>{root}<DeletedObjects/></Root></KeePassFile>"
    ).encode()


def kdbx4(name, xml, binaries, password, keyfile_key, outer, compressed):
    """Encrypt `xml` and its inner-header `binaries` the way KeePassXC writes KDBX 4.1."""
    master_seed = seeded(name + " master seed", 32)
    salt = seeded(name + " argon2 salt", 32)
    iv = seeded(name + " iv", 16 if outer == AES256 else 12)
    kdf = variant_dictionary([
        (0x42, b"$UUID", ARGON2ID),
        (0x05, b"I", struct.pack("<Q", ARGON2_ITERATIONS)),
        (0x05, b"M", struct.pack("<Q", ARGON2_MEMORY)),
        (0x04, b"P", struct.pack("<I", 1)),
        (0x42, b"S", salt),
        (0x04, b"V", struct.pack("<I", 0x13)),
    ])
    header = bytes.fromhex("03d9a29a67fb4bb5") + struct.pack("<HH", 1, 4)
    header += header_field(2, outer)
    header += header_field(3, struct.pack("<I", 1 if compressed else 0))
    header += header_field(4, master_seed)
    header += header_field(7, iv)
    header += header_field(11, kdf)
    header += header_field(0, b"\r\n\r\n")

    elements = [hashlib.sha256(password.encode()).digest()]
    if keyfile_key is not None:
        elements.append(keyfile_key)
    composite = hashlib.sha256(b"".join(elements)).digest()
    transformed = Argon2id(salt=salt, length=32, iterations=ARGON2_ITERATIONS, lanes=1,
                           memory_cost=ARGON2_MEMORY // 1024, ad=None, secret=None).derive(composite)
    master_key = hashlib.sha256(master_seed + transformed).digest()
    hmac_base = hashlib.sha512(master_seed + transformed + b"\x01").digest()

    def block_key(index):
        return hashlib.sha512(struct.pack("<Q", index) + hmac_base).digest()

    payload = header_field(1, struct.pack("<I", INNER_CHACHA20))
    payload += header_field(2, seeded(name + " inner stream key", 64))
    for flags, data in binaries:
        payload += header_field(3, bytes([flags]) + data)
    payload += header_field(0, b"")
    payload += xml
    if compressed:
        payload = gzip.compress(payload, mtime=0)
    if outer == AES256:
        padder = padding.PKCS7(128).padder()
        padded = padder.update(payload) + padder.finalize()
        encryptor = Cipher(algorithms.AES(master_key), modes.CBC(iv)).encryptor()
        encrypted = encryptor.update(padded) + encryptor.finalize()
    else:
        encrypted = Cipher(algorithms.ChaCha20(master_key, b"\0\0\0\0" + iv), None).encryptor().update(payload)

    out = header + hashlib.sha256(header).digest()
    out += hmac.new(block_key(2**64 - 1), header, hashlib.sha256).digest()
    for index, block in enumerate([encrypted, b""]):
        size = struct.pack("<I", len(block))
        out += hmac.new(block_key(index), struct.pack("<Q", index) + size + block, hashlib.sha256).digest()
        out += size + block
    return out


def vault():
    stream = InnerStream(seeded("vault inner stream key", 64))
    totp = "otpauth://totp/Mail:ada?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Mail"
    gmail = entry(stream, "gmail", [
        ("Notes", "recovery codes are in the blue box", False),
        ("Password", "gmail-secret-1", True),
        ("Recovery email", "backup@example.org", False),
        ("Security answer", "a grey cat", True),
        ("Title", "Gmail", False),
        ("URL", "https://mail.example", False),
        ("UserName", "ada@example.org", False),
        ("otp", totp, True),
    ], history=[[
        ("Password", "gmail-old-password", True),
        ("Title", "Gmail", False),
        ("UserName", "ada@example.org", False),
    ]])
    work_gmail = entry(stream, "work gmail", [
        ("Password", "gmail-secret-2", True),
        ("Title", "Gmail", False),
        ("UserName", "ada.work@example.org", False),
    ])
    vpn = entry(stream, "vpn", [
        ("Password", "vpn-secret", True),
        ("Title", "VPN/Office", False),
    ], binaries=[("office.ovpn", 0)])
    untitled = entry(stream, "untitled", [
        ("Password", "untitled-secret", True),
        ("Title", "", False),
        ("UserName", "nobody@example.org", False),
    ])
    bank = entry(stream, "bank", [
        ("Notes", "", False),
        ("Password", "bank-secret", True),
        ("Title", "Bank", False),
        ("URL", "", False),
        ("UserName", "lovelace", False),
    ])
    wifi = entry(stream, "wifi", [
        ("Password", "wifi-secret", True),
        ("Title", "Wi​Fi", False),
    ])
    huge = entry(stream, "huge", [
        ("Notes", "a very long note " * 5000, False),
        ("Title", "Huge notes", False),
    ], binaries=[("huge.txt", 1)])
    router = entry(stream, "router", [
        ("Password", "router-secret", True),
        ("TimeOtp-Algorithm", "HMAC-SHA-256", False),
        ("TimeOtp-Length", "8", False),
        ("TimeOtp-Period", "60", False),
        ("TimeOtp-Secret-Base32", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", False),
        ("Title", "Router", False),
    ])
    old = entry(stream, "old", [
        ("Password", "deleted-secret", True),
        ("Title", "Old account", False),
    ])
    root = group("root", "Passwords", [
        group("work", "Work", [group("email", "Email", [gmail, work_gmail]), vpn, untitled]),
        bank,
        wifi,
        huge,
        router,
        group("recycle bin", "Recycle Bin", [old]),
    ])
    meta = f"<RecycleBinEnabled>True</RecycleBinEnabled><RecycleBinUUID>{uuid('recycle bin')}</RecycleBinUUID>"
    attachments = [(0, b"client\nremote vpn.example 1194\n"), (0, b"left behind with its entry\n")]
    return kdbx4("vault", document(meta, root), attachments, VAULT_PASSWORD, None, CHACHA20, True)


def attachments():
    """Multiple binary references, including protected, empty, and reused bytes."""
    stream = InnerStream(seeded("attachments inner stream key", 64))
    first = entry(stream, "attachment bundle", [
        ("Title", "Bundle", False),
        ("file", "custom field kept", True),
        ("Notes", "bundle notes", False),
    ], binaries=[("all-bytes.bin", 0), ("empty.bin", 1), ("again.bin", 0)])
    second = entry(stream, "attachment reference", [
        ("Title", "Reference", False),
        ("Password", "reference password", True),
    ], binaries=[("copy.bin", 0)])
    root = group("attachments root", "Attachments", [first, second])
    return kdbx4("attachments", document("", root), [(1, bytes(range(256)) * 257), (0, b"")],
                 VAULT_PASSWORD, None, AES256, True)


def keyfile():
    key = seeded("keyfile key", 32)
    digest = hashlib.sha256(key).digest()[:4].hex().upper()
    keyx = (
        '<?xml version="1.0" encoding="UTF-8"?>\n<KeyFile>\n'
        "\t<Meta>\n\t\t<Version>2.0</Version>\n\t</Meta>\n"
        f"\t<Key>\n\t\t<Data Hash=\"{digest}\">{key.hex().upper()}</Data>\n\t</Key>\n</KeyFile>\n"
    ).encode()
    stream = InnerStream(seeded("keyfile inner stream key", 64))
    root = group("keyfile root", "Keys", [group("server", "Server", [entry(stream, "root", [
        ("Password", "root-secret", True),
        ("Title", "root", False),
        ("UserName", "root", False),
    ])])])
    database = kdbx4("keyfile", document("", root), [], KEYFILE_PASSWORD, key, AES256, False)
    return database, keyx


def deep():
    """Groups nested past the depth the import follows."""
    inner = ""
    for level in reversed(range(80)):
        inner = group(f"deep {level}", f"level {level}", [inner] if inner else [])
    root = group("deep root", "Deep", [inner])
    return kdbx4("deep", document("", root), [], VAULT_PASSWORD, None, CHACHA20, True)


def bomb():
    """A small file whose payload unpacks past the size the import allows."""
    root = group("bomb root", "Bomb", [])
    xml = document("", root) + b" " * (257 * 1024 * 1024)
    return kdbx4("bomb", xml, [], VAULT_PASSWORD, None, CHACHA20, True)


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    database, keyx = keyfile()
    files = [
        ("vault.kdbx", vault()),
        ("attachments.kdbx", attachments()),
        ("keyfile.kdbx", database),
        ("keyfile.keyx", keyx),
        ("deep.kdbx", deep()),
        ("bomb.kdbx", bomb()),
    ]
    for name, data in files:
        with open(os.path.join(out, name), "wb") as file:
            file.write(data)


if __name__ == "__main__":
    main()
