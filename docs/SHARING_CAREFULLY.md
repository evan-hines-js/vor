# Sharing carefully

For when it really matters who sees what. This is the practical page: how
to invite someone well, what Vor does for you, and what stays in your
hands. [How Vor works](HOW_IT_WORKS.md#sharing) explains the buttons, and
[Privacy](PRIVACY.md) lists who can see what.

**Vor has not had an independent security audit. Do not rely on it where a
failure could put your safety or freedom at risk.**

## Inviting someone well

1. **Send the invitation.** It works once, and only within a day.
2. **Ask for the join code back a different way.** It's six groups of four
   digits, shown on both screens. Emailed the invitation? Have them read
   the code out by phone. Anyone who read the invitation on its way could
   fake a reply sent the same way.
3. **Let them in only when the codes match.** A code that doesn't match
   means someone got between you.

A few habits worth keeping:

- **One crowd, one vault.** People in a vault see everything in it and
  nothing of your other vaults. A vault for just the two of you is a
  perfectly ordinary vault.
- **Give the smallest access that works.**
  [Read-only, Contributor or Read and write](HOW_IT_WORKS.md#invite-someone).
  A contributor edits only entries nobody else has changed since. A
  read-only member can copy an entry to Personal and edit that copy.
- **Pick the coordinator on purpose.** **Make coordinator…** in **Members**
  chooses the device that answers invitations. Ownership stays with you,
  and a mailbox can do the job without reading a thing.

## What Vor does for you

- **No server and no account.** Vor never asks who you are and never
  phones home.
- **Tor, and only Tor.** Nobody you share with learns where you are.
- **Offline until you say so.** A vault opens without touching the
  network.
- **Removed means gone.** Someone you remove reads nothing new, and the
  vault [changes its addresses](ONION_ADDRESSES.md), so they lose the
  trail.
- **A locked vault is just noise.** Someone with your computer finds
  randomly named folders and can't tell what any of them are.
- **Files come only when asked for.** Nothing lands on a device uninvited.

## What stays in your hands

- The people in a vault see what's shared, who wrote it and when.
- Someone you remove keeps what they already received.
- A device you download from learns which file was fetched and when, and
  may guess by whom.
- A file exported with **Save a copy** is an ordinary file.
- An unlocked vault is open to whoever is at the keyboard.
- A very powerful observer watching both ends of a connection could match
  its timing.

Before sharing a file, look at what's visible in it: faces, signs, text,
tracked changes.
[File cleaning](HOW_IT_WORKS.md#cleaning-files-before-you-share-them)
takes care of the hidden details.

## Checking your copy is the real one

Before you open a Vor you downloaded, take a minute to make sure it's the
one we built:

```sh
minisign -Vm SHA256SUMS -P <the published release public key>
shasum -a 256 -c SHA256SUMS --ignore-missing
gh attestation verify <downloaded file> --repo <owner>/<repository>
```

Anyone can also rebuild Vor from the tagged commit and get the same bytes
([here's how](SUPPLY_CHAIN.md#reproducible-builds)).
