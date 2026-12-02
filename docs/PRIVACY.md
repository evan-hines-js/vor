# What Vor hides, and from whom

This is the plain list. The careful version is the
[threat model](THREAT_MODEL.md), and every attack Vor considered is in
[the security reference](SECURITY.md#attacks).

**Vor has not had an independent security audit. Do not rely on it where a
failure could put your safety or freedom at risk.**

## At a glance

| Who | Sees | Stays hidden |
|---|---|---|
| Your network | That you use Tor, roughly when and how much | Vault contents and the peer’s onion address during normal sync |
| The people in your vault | Everything shared, who changed it, when you sync with them | Your device’s IP address during normal sync |
| A mailbox | Who's in the vault, counts, authors, times, rough sizes | Names, passwords, notes, file contents |
| A device you download from | Which file was fetched, and when | Who asked (though it may guess) |
| Someone with your locked computer | Folder sizes and when they changed | Vault names and everything inside |

## People on your network

A vault opens offline, and while it's offline Vor sends nothing at all.
Once it goes online, your internet provider can see that you use Tor, and
roughly when and how much. With [bridges](HOW_IT_WORKS.md#bridges) it's
harder to recognise as Tor, though never impossible.

Each shared vault goes online with a Tor client of its own, so someone
watching your connection can count them and see when each one starts and
stops.

## The people in your vault

They can read everything in the vault and see who wrote what, and when.
They see when you sync with them, and which files others help share.

Each vault gives your computer separate keys and an onion address. Peers
connect to that address. What you share, and
when you're around, can still point to you. Files carry hidden details
too; [file cleaning](HOW_IT_WORKS.md#cleaning-files-before-you-share-them)
helps, and what's visible in them is yours to check.

## The vault's mailbox

A mailbox keeps a locked copy of the vault so friends can sync while
others are away. It never gets the key, so every name, password, note and
file it keeps stays sealed.

It does see who's in the vault, how many entries there are, who wrote each
change and when, who shared each file and how big it is, and when each
friend syncs with it. Entries are padded, so it learns a rough size and
never an exact one.

## Someone who learns your address

An address alone finds nothing. Reaching your vault takes a current
member's key.

One exception: while an invitation waits to be used, whoever holds it can
tell whether the owner's computer is online.

## Someone who joins

A newcomer gets today's addresses and none of the earlier ones.

## Someone who was removed

They keep what they already had. Devices that have processed the removal use new keys and addresses. A device that hasn't synced the removal yet may linger at its old
address for a while; the owner's screen shows who's behind.

## Someone holding an old invitation

An invitation works once and lasts a day. After that it opens nothing.

## A computer you download a file from

It learns which file was fetched and when. The download carries no name
tag, but the source can guess: in a vault of two, there's only one other
person. That goes for the author, a helping member and a mailbox alike.

## Someone with your computer

- **Locked:** everything inside is encrypted. Folder sizes, when they
  changed and how many shared vaults you keep still show.
- **Unlocked:** whoever is at the keyboard can read it. Vor
  [locks itself](DESIGN.md#on-disk) once things go quiet.
- **Saved copies:** a file exported with **Save a copy** is an ordinary
  file, readable by anyone who reaches its folder.

## Someone watching everything

A very powerful observer watching both ends of a Tor connection could
match the timing and work out that two devices talked. That is Tor's
limit, and Vor's too ([remaining risks](SECURITY.md#residual-risks)).
