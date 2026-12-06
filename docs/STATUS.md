# Where things stand

Vor is a reasonable choice for everyday personal passwords, recovery
codes and private notes. Keep a separate backup. Vault formats may
change before v1.

**If someone’s life or freedom depends on a secret staying private,
don’t rely on Vor to protect it.** Vor has not had an independent
security audit. Someone who compromises your computer while the vault
is open can read what you can read. [What Vor hides, and from whom](PRIVACY.md)

## Carry Vor on a stick

The portable Vor runs from the USB stick that holds your vaults and stores
its vault data on that stick. The host OS can retain traces of use.

```sh
cargo build -p vor-desktop --release --features portable
# or, private vault only:
cargo build -p vor-desktop --release --no-default-features --features security-keys,portable
```

Copy `target/release/vor-desktop` (`vor-desktop.exe` on Windows) into a
folder on the stick and start it from there. It starts only from a
removable drive.

- **On macOS,** start it from Terminal (`/Volumes/STICK/vor/vor-desktop`),
  since macOS records apps it shows in Finder.
- **The computer** may still note that a program ran from a stick, and
  when.
- **Someone who finds the stick** can identify Vor and try password guesses
  offline ([what the computer keeps](SECURITY.md#the-portable-build)).

## Bridges

If Tor is blocked where you are, or you'd rather your network didn't see
it, add [bridges](HOW_IT_WORKS.md#bridges) when you join a vault, or under
**⋯ › Bridges** before you go online.

---

Tor is a trademark of [The Tor Project](https://www.torproject.org). Vor is
not endorsed by, sponsored by, or affiliated with The Tor Project.
