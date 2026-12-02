# How Vor works

Hello! This is the friendly tour. Vor is a password keeper first, and
everything else is there for the day you want it. Each part links to the
detailed page if you'd like to see how it's really done.

## Your vault

A vault is where your things live: logins, cards, notes, files and 2FA
codes, tucked into folders like `Work/Email`. Your password locks all of
it. To anyone poking around your disk, a locked vault is just noise,
[its name included](DESIGN.md#on-disk).

The everyday bits:

- **Search** looks at names, usernames and sites, and never at a password.
- **Need a new password?** Vor makes you a strong one.
- **Copied something?** It leaves the clipboard after 30 seconds.
- **Walked away?** Vor locks itself when your computer sleeps, when you
  lock the screen, and after ten quiet minutes.
- **Changed your mind?** Every change stays in an entry's history. The
  owner can let old versions go after a number of days under **Tidy
  history** ([how history leaves](DESIGN.md#pruning)).

Codes kept in Vor live next to your passwords, so whoever opens the vault
gets both. A [security key](SECURITY.md#key-slots-password--security-key)
on the vault keeps that door shut.

### A vault in your pocket

A vault can live on a USB stick. Plug it in, type its password, and there
it is. Pull the stick out and Vor locks the vault at once. A stick is
easier to tamper with than your own disk, and
[Vor says so plainly](SECURITY.md#vaults-on-removable-drives).

## Sharing

Share a vault with your family, your team, or just your other laptop.
Next to your private vault you can keep up to eight shared ones, each with
its own people and kept well apart. One search covers them all.

### Invite someone

1. Send an invitation: a link, or a QR code across a café table. It works
   once and lasts a day.
2. Both screens show a join code, six groups of four digits. Ask for it
   back a *different* way than the invitation went: by phone, in person,
   a pigeon if you have one.
3. Codes match? Let them in. Codes differ? Someone got between you, so
   stop there.

Your guest waits outside until you've checked
([joining](DESIGN.md#joining), [join codes](DESIGN.md#join-codes)).

Then choose what they can do:

| Access | What the device can do |
|---|---|
| Read and write | Read and edit shared entries. |
| Contributor | Read everything, add entries, edit its own. |
| Read-only | Read and copy entries. |
| Mailbox | Keep and pass along locked data, unable to read it. |

Everyone who can read sees the whole vault, so a different crowd gets a
different vault.

### When two people change the same thing

Vor keeps both versions and asks which one you want. It
[never picks one quietly](DESIGN.md#versions-and-conflicts).

### When someone leaves

Remove a device and the vault changes its keys and its addresses. The
removed device reads nothing new. What it already received, it keeps.

### Who does what

- **The owner** says yes to joins, removals and settings.
- **The coordinator** answers invitations and keeps approved changes in
  order. It decides nothing. (The technical pages call it the *committer*.)
- **A mailbox** is an always-on computer that keeps a locked copy, so
  friends can sync while everyone else is asleep
  ([what a mailbox can see](PRIVACY.md#the-vaults-mailbox)).

Run `vor-headless` on a server, invite it as a mailbox, make it the
coordinator, and invitations get answered while your laptop naps. Joins
still wait for you.

## Getting around

### Go online when you need to

A vault opens offline, so you can read and edit your things without
touching a network at all. **Go online** connects and **Go offline**
disconnects. Anything that needs the network asks you first, and each
vault has its own **Go online when I open this vault** switch.

### Sync changes

Press **Sync** to swap changes with a couple of members. Each sync spreads
changes a little further, so a far-off device may need a few rounds. Turn
on **Sync automatically** and Vor keeps at it for you. Press too early and
yours waits its turn with a countdown ([sync](DESIGN.md#sync),
[pacing](DESIGN.md#pacing)).

### How devices connect

Vor talks through Tor, and only Tor. Members reach your device at an
address made just for that vault, and nobody learns where you are
([onion addresses](ONION_ADDRESSES.md), [privacy limits](PRIVACY.md)).

## Files

A shared file arrives as a name, a size and an author. Press **Download**
when you want it. Vor keeps at it through restarts and spotty internet,
and checks that what lands is exactly what was shared.

Files stay locked inside Vor. **Save a copy** writes an ordinary file to a
folder you choose, and that copy is on its own from then on.

Two switches stay off until you say so:

- **Download shared files automatically** saves shared files without
  asking. Unwanted or illegal content could land on your computer.
- **Help share files I've downloaded** serves your downloads to other
  members. They can see which files you help with, and you may pass along
  unwanted or illegal content.

### Cleaning files before you share them

Photos and documents carry hidden details: where they were taken, who
wrote them, which camera. Turn on **Clean files before sharing** under
*This home* and Vor runs each file through a cleaner first (exiftool, if
you have it). **Test cleaner** tries it on a sample photo.

If the cleaner stumbles, the file stays unshared. Faces, signs, text and
tracked changes are still yours to check. On Linux, exiftool lives in
`/usr/bin` and other cleaners in `/usr/lib/vor/cleaners`.

## Bridges

Tor blocked where you are? Bridges are side doors. Get some lines from
[Tor's bridge service](https://bridges.torproject.org) and paste them in
when you join a vault, or under **⋯ › Bridges** before you go online.

Some bridges need a helper program. Give its transport name and full path:

```text
obfs4 /usr/local/bin/lyrebird
```

With bridges set, Vor uses only those
([bridge settings](APP_API.md#bridges)).

## Your offline computer

Got a computer that never goes online? The
[private-only build](../README.md#get-started) has no Tor in it at all,
and Vor can carry entries there on a USB stick or a little run of QR
codes.

- **Pair them** under **⋯ › Offline computer**. It takes about two
  minutes, and each step says what to do on which computer. Close the
  window halfway and Vor picks up where you left off.
- **Send an entry** with **send to** and the other computer's name. Carry
  the stick over and choose **keep a copy**
  ([how bundles work](DESIGN.md#bundles)).
- **Tidy up** with **erase my copy** on the networked computer. Other
  members keep theirs
  ([erasing from one device](DESIGN.md#erasing-from-one-device)).

The offline computer can also be the one that says yes to new members,
while a networked computer does the syncing. Requests and approvals ride
over on the stick
([offline approvals](DESIGN.md#split-the-authority-offline-the-vault-networked)).

## Approving changes

Adding or removing a member, changing a vault's settings and tidying old
versions each need a fresh yes from you. Vor shows what's about to happen
in its secure window and asks for your password again, plus your security
key or recovery code if you use one. An unlocked vault on its own approves
nothing.

## What stays visible

The people in your vault see what's in it and when you sync with them. A
device you download a file from knows someone fetched it. Your network can
see Tor. [Here's exactly what Vor hides from whom](PRIVACY.md).
