# Vor

<p align="center">
  <img src="docs/assets/vor-mascot.png" alt="Vor's smiling crab in a hoodie holding a key and a folder, with an old padlock behind it" width="640">
</p>

<p align="center"><b>your cosy password keeper</b> (｡•ᴗ•｡) ✧</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-6b3f69" alt="License: AGPL-3.0-or-later"></a>
</p>

a cosy place for passwords, files, and the people you share them with.

Vor keeps your passwords, cards, notes, 2FA codes and files in one place,
locked with your password, on your own computer. Share a vault with your
family, your team, or just your other laptop, and every device keeps its own
copy. Sharing works without a cloud account.

Vor is for everyday personal passwords and secrets. Keep a separate backup.
It hasn’t had an independent security audit. **Don’t rely on it where a
disclosure could cost someone their life or freedom.** [Where things stand](docs/STATUS.md)

## Who's Vor?

In the old Norse stories, Vör was the careful one: wise, endlessly curious,
and so good at finding things out that nothing could stay hidden from her.
She also kept promises, which is a rare combination in someone who knows
everything.

Our Vor is a small crab goddess in a hoodie with the same two habits. She
follows a thread until it leads somewhere, and she keeps what she finds safe
for the people who trusted her with it. She carries a key like a scepter, a
folder under one claw, and the quiet confidence of someone who has read
everything and told no one.

## What it does

- **Keeps everything together.** Logins, cards, notes, files and 2FA codes,
  in folders, with one search across every vault.
- **Imports from KeePass.** Bring your database along, folders, 2FA codes
  and attachments included. Your old file stays just as it was.
- **Shares with the people you choose.** Send an invitation, check a short
  code together, and pick who can edit and who can only read.
- **Works offline.** Sync when you like. If two people change the same
  entry while apart, Vor keeps both and asks which one you want.
- **Remembers.** Every change stays in an entry's history.
- **Adds extra locks.** A security key or a recovery code can sit alongside
  your password.
- **Travels.** Back up your vault, or keep one on a USB stick.

Light and dark, on macOS, Windows and Linux.

## Get started

```sh
cargo run -p vor-desktop
```

Choose **Make my vault**, pick a password, and press **New** to add your
first login. That's it. ✧

**To share:** open the vault switcher, choose **Start a shared vault**, then
**Share vault**. Your friend chooses **Join with an invitation…**; you
compare the short code you both see and let them in under **Members**.

Try it on one Mac with [the local sharing demo](docs/LOCAL_DEMO.md).

**For a computer that stays offline for good:**

```sh
cargo run -p vor-desktop --no-default-features --features security-keys
```

Pair it with your everyday computer and carry entries over on a USB stick
([here's how](docs/HOW_IT_WORKS.md#your-offline-computer)).

## Check your download

For releases with signed checksums, verify the signature and compare the
checksum with your download. [Two commands check a download](docs/SUPPLY_CHAIN.md#release-signing).
Vor never updates itself, so check every new version too.

## For your scripts

Scripts drive Vor with the same commands the app uses, one line of JSON at
a time:

```sh
cargo build -p vor-app --bin vor-headless
target/debug/vor-headless --api-stdio            # look, don't touch
target/debug/vor-headless --api-stdio --read-write
```

```json
{"kind":"open","password":"…"}
{"kind":"list"}
{"kind":"lock"}
```

Here's the [full list of commands](docs/APP_API.md).

## Curious how it works?

| If you want to know… | Read |
|---|---|
| what the buttons do | [How Vor works](docs/HOW_IT_WORKS.md) |
| who can see what | [Privacy](docs/PRIVACY.md) |
| how to share when it really matters | [Sharing carefully](docs/SHARING_CAREFULLY.md) |
| all the way down | [the rest of the docs](docs/README.md) |

## Poking around the code

```sh
cargo test --workspace
npm ci && npx playwright install chromium && npm run test:uat
```

Every change gets tried in a [simulator that replays the tricky stuff over
and over](docs/SIMULATION.md) before it ships.

## Why this exists

Vor is a community open-source project: a cosy home for secrets and files,
for curious people and the few they trust. Some things are worth finding out,
some people are worth protecting while you do, and the two usually turn up
together. Poke around the code (she'd want you to). Bug reports, ideas, and
contributions are welcome: [here's how the code is kept](CONTRIBUTING.md),
[how we treat each other](CODE_OF_CONDUCT.md), and
[where security problems go](SECURITY.md) (privately, please).

## License

Vor is free software under the [GNU Affero General Public License, version 3
or any later version](LICENSE) (`AGPL-3.0-or-later`): the app, the engine,
and every test.

Run it, fork it, tinker with it, host it for your family, your crew or your
club: go wild. Wrap it in a shiny dashboard and rent it back to people?
Lovely; post the source on your way out. ✧

Third-party code under `vendor/` and `patches/` keeps its upstream license,
and so do our fixes to it ([the list](vendor/README.md)).

Copyright (C) 2026 Vor contributors.
# faultdomain-site
