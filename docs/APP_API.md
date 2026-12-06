# Command API

Hello, script authors! Scripts and the desktop app talk to Vor with the same
commands. This page lists every command and every reply.

**The shape of it.** One JSON command goes in and one JSON reply comes out.
Every command has a `kind`. Unknown fields are refused, and a refused
command changes nothing.

| Transport | A command | A reply |
|---|---|---|
| stdio (`vor-headless --api-stdio`, add `--read-write` to allow writes) | One line of JSON, at most 1 MiB with its newline. A longer or unterminated line ends the session. | One line: `{"status":"success","value":<reply>}` or `{"status":"error","error":"<message>"}` |
| Tauri `execute` | The command as `request` | Resolves to the reply, or rejects with the message |

Over stdio, a command refused as it is read says what was wrong (a bridge
line number, a value too large, a malformed key or revision) and never
repeats any text the command carried. A command Vor doesn't know answers
"Invalid command".

**Read-only mode.** The password is the only authentication. Without
`--read-write`, a session may send only commands that change nothing and
start nothing:

`list`, `history`, `entry`, `reveal`, `search`, `summaries`, `entry_key`,
`totp`, `generate_password`, `members`, `bridges`, `drives`,
`computer_check`, `file_job_status`, `computers`, `bundles`, `show_bundle`,
`shortcuts` and `about`, plus `open` and `lock`.

- Opening a home read-only defers expired-history removal and pending home erasures until a writable session.
- A home opened read-only stays offline, whatever its "Go online when I open
  this vault" setting says.
- Every other command, from `sync`, `go_online` and `go_offline` to
  `download`, `cancel_file_job` and every write, is refused with "This
  client has read-only access".
- Read-only mode limits the session. It does not limit someone who knows
  the password.
- A vault is open in one process at a time.

## Model

One password opens a **home**: a **private vault** that never connects to
anything, and up to eight **shared vaults**
(`vor_vault::home::MAX_SHARED_VAULTS`), each one started here
(`create_shared`) or joined from an invitation (`join`). A desktop home and
a server home (`vor-headless`) are the same home.

**Naming a vault**

- Each shared vault has a number in its home, 0 to 7, in the order the home
  added them. It is a handle local to this device: it says nothing about
  the vault and is never sent to anyone.
- A command that reads or changes entries names its vault:
  `"vault": "private"`, or `"vault": {"shared": 1}`.
- A command that reaches the network names exactly one shared vault,
  `"shared": 1`, and acts on that vault alone: going online or offline,
  Sync, invitations, members, bridges, toggles and downloads.
- `shared` takes only a shared vault's number, so no command can take the
  private vault online, sync it or serve its files.
- A number with no shared vault is refused with "This home holds no shared
  vault by that number. Start one or join one first."

**Keys.** A vault is a tree rooted at `/`. A key is one or more segments
joined by `/` (`Work/Email/GitHub`), at most 256 bytes, with no empty, `.`
or `..` segment, spelled in visible text
([how names work](DESIGN.md#entries)). A leading or trailing `/` is dropped,
and replies show keys without it. `Work` and `Work/Email` may both be keys.

**Values.** Each version of a key holds one value: a **document** with its
fields and its files, each list in display order.

```json
{"fields":[{"name":"Username","kind":"plain","value":"me"},
           {"name":"Password","kind":"secret","value":"…"}],
 "files":[{"name":"File","file":{"type":"vor",…}}]}
```

| Field `kind` | What it is |
|---|---|
| `plain` | Shown and searchable. |
| `secret` | Kept out of every listing until revealed. |
| `totp` | A one-time code's secret. At most one per entry. |
| `json` | A secret whose text is one JSON value, such as a script's settings. `reveal` answers it laid out for reading, two spaces a level. Any other text is refused by `set_value` with "A JSON field holds text that isn’t valid JSON. Check its brackets, commas and quotes, then save again." |

Names are non-empty visible text, each used once across fields and files.
Each file is one the file layer describes and signs, created only by
`set_value` with `attach`.

**Versions.** A key can hold several current versions after concurrent
edits. When they all hold identical content they agree and the key shows
one version; otherwise they are a conflict
([versions and conflicts](DESIGN.md#versions-and-conflicts)). Every write
passes `expected`, the full revision set it reviewed (a row's `revisions`),
and replaces exactly that set.

## Commands

| kind | fields | reply |
|---|---|---|
| `create` | `password`, optional `place` | `directory` |
| `create_shared` | optional `bridges`, `programs` | `directory` |
| `open` | `password` | `directory` |
| `join` | `invitation` (JSON text), optional `bridges`, `programs`, `dispatch_within_seconds` | `directory` |
| `drives` | | `drives` |
| `computer_check` | | `computer` |
| `lock` | | `directory` |
| `change_password` | `password`, `new_password` | `directory` |
| `unlock_with_key` | optional `pin` | `directory` |
| `unlock_with_recovery_code` | `recovery_code` | `directory` |
| `add_security_key` | `password`, `name` (1 to 32 bytes), optional `pin` | `directory` |
| `remove_security_key` | `password`, `key` (a key's `id`) | `directory` |
| `create_recovery_code` | `password` | `recovery_code` |
| `forget_home` | `password` | `directory` |
| `set_auto_lock` | `minutes` (1 to 1,440) | `directory` |
| `set_appearance` | `appearance` (`system`, `light` or `dark`) | `directory` |
| `set_cleaner` | `cleaner`: `{"program": "/full/path", "arguments": [...]}` (up to 32, each up to 1024 bytes) or `null` | `directory` |
| `test_cleaner` | `cleaner` | `cleaner_test` |
| `suggest_cleaner` | | `cleaner_suggestion` |
| `set_toggle` | `shared`, `setting` (`auto_sync`, `auto_download`, `help_share` or `online_on_open`), `on` (`true` or `false`) | `directory` |
| `go_online` | `shared` | `directory` |
| `go_offline` | `shared` | `directory` |
| `list` | optional `since`: `[{"vault": "private" \| {"shared": n}, "generation": …}]`, each vault at most once | `directory` |
| `history` | `vault`, `key` | `history` |
| `bridges` | `shared` | `bridges` |
| `set_bridges` | `shared`, `bridges`, `programs` | `bridges` |
| `sync` | `shared` | `directory` or `offline` |
| `cancel_sync` | `shared` | `directory` |
| `set_value` | `vault`, `key`, `value`, `expected`, optional `keep`, optional `attach` | `directory` |
| `delete` | `vault`, `key`, `expected` | `directory` |
| `resolve` | `vault`, `key`, `selected`, `expected` | `directory` |
| `erase` | `vault`, `key`, `expected` | `directory` |
| `erase_versions` | `vault`, `key`, `revisions` (old versions of `key`) | `directory` |
| `keep_history` | `vault`, `key`, `expected` | `directory` |
| `remove_versions` | `vault`, `key`, `revisions` (old versions of `key`) | `directory` |
| `set_onion_retention` | `shared`, `retention`: `{ "kind": "indefinite" }` (default) or `{ "kind": "days", "days": 1..65535 }` | `directory` |
| `set_version_limit` | `vault`, `limit` (1 to 65535, or `null` for every version) | `approval` |
| `set_retention` | `vault`, `retention`: `{ "kind": "forever" }` (default) or `{ "kind": "days", "days": 1..3650 }` | `approval` |
| `approve_due_prunes` | `vault` | `approval` of every old version due to leave the vault |
| `approve` | `plan` (the shown plan's digest), `password` | the directory, or what the plan was for |
| `approve_with_key` | `plan`, `password`, `pin` (optional) | as `approve`, after the key's touch |
| `approve_with_recovery_code` | `plan`, `password`, `recovery_code` | as `approve` |
| `approval_plan` | `plan` | `approval` (the shown plan as the secure window words it) |
| `retention_preview` | `vault`, `retention` (as `set_retention` takes it) | `retention_preview`: `versions` and `entries` it would remove now |
| `copy_entry` | `from` and `to` (two different vaults of the home), `revision` (a version of `from`), `key`, `expected` (of `key` in `to`) | `directory`, or `file_job` for a file |
| `entry` | `vault`, `revision` | `entry` |
| `reveal` | `vault`, `revision`, `field` | `field` |
| `search` | `query` (1 to 256 bytes) | `matches` |
| `summaries` | `vault` | `summaries`: each current entry's `key`, and when it shows one version its `saved` time, its `plain` fields (`[{"name","value"}]`) and its `hidden` fields by name and kind alone (`[{"name","kind"}]`, `kind` `secret` or `totp`); never a hidden field's text |
| `shortcuts` | none | `shortcuts`: `vaults`, Personal first and then each shared vault, each `{"vault", "pinned": [keys], "recent": [keys]}`: the entries pinned on this device in the order they were pinned (at most 64), and the last used here, the latest first (at most 8) |
| `set_pinned` | `vault`, `key`, `pinned` (`true` or `false`) | `shortcuts` |
| `mark_used` | `vault`, `key` (an entry just opened or copied from) | `shortcuts` |
| `about` | none | `about`: `version`, and `commit`, the commit the build was made from (`null` when the build does not say; a release build always does) |
| `totp` | `vault`, `revision` | `totp` |
| `generate_password` | `length` (8 to 128), `characters` (one or more of `letters`, `digits`, `symbols`) | `password` |
| `entry_key` | `title`, optional `folder` (a folder of the vault's keys, empty for the top) | `entry_key`: the `key` of a new entry titled `title` in `folder` |
| `download` | `shared`, `revision`, `file` (the file's `id`) | `file_job` |
| `save_copy` | `vault`, `revision`, `file`, `directory` (an existing folder) | `file_job` |
| `backup` | `password`, `directory` (an existing folder), `name`, `scope`: `private_only`, `{"include_vault_access": n}` or `include_shared_access` | `file_job` (private vault) |
| `restore_backup` | `source` (local archive), `password`, optional `place` as for `create`; current home must be locked | directory or `needs_factor` |
| `file_job_status` | `vault`, `job` | `file_job` |
| `cancel_file_job` | `vault`, `job` | `file_job` |
| `forget_file_job` | `vault`, `job` | `directory` |
| `share` | `shared`, `access` | `invitation` or `offline` |
| `cancel_invitation` | `shared`, `invitation` (id) | `members` |
| `members` | `shared` | `members` |
| `request_removal` | `shared`, `device` | `members` |
| `approve_removal` | `shared`, `request` | `approval` |
| `mark_verified` | `shared`, `device` | `approval` for a join waiting for this home's approval, else `members` |
| `name_committer` | `shared`, `device` (a current member) | `members` |
| `import_keepass` | `vault`, `database` (local path to a `.kdbx` file), `password`, `key_file` (local path); one of `password` and `key_file` at least | `imported` |
| `computers` | | `computers` |
| `pair_computer` | | `bundles` |
| `mark_paired` | `computer` (a computer's id), `name` (1 to 32 bytes) | `computers` |
| `unpair` | `computer` | `computers` |
| `send_entry` | `vault`, `revision`, `computer` (a paired computer) | `bundles` |
| `keep_approvals` | `shared` (a vault this device holds the authority key of and another device is committer), `computer` (a paired computer) | `bundles` |
| `send_approval_requests` | `shared` (a vault whose approvals a paired computer keeps) | `bundles` |
| `bundles` | | `bundles` |
| `receive_bundle` | `from`: `{"file": "<path>"}` or `{"frames": ["VORQ1:…", …]}` | `bundles` |
| `apply_bundle` | `bundle` (an inbox bundle's id); for an entry copy, `into`: `{"vault", "key", "expected"}` | `directory`, `file_job`, `computers` for a pairing, or `bundles` for an approval request or approval |
| `discard_bundle` | `bundle` | `bundles` |
| `save_bundle` | `bundle` (an outbox bundle's id), `directory` (an existing folder) | `saved_bundle` |
| `show_bundle` | `bundle` (an outbox bundle of at most 24 KiB) | `bundle_frames` |

**Native commands (Tauri only)**

| Command | What it does |
|---|---|
| `choose_file` | Returns a path or `null`, for `set_value` with `attach` and `import_keepass`. Optional `purpose` (`keepass_database` or `keepass_key_file`) only changes its title. |
| `choose_folder` | Returns a path or `null`, for `save_copy`. |
| `copy` | Takes the `reveal` or `totp` command that reads a field or a 2FA code, and writes its text to the clipboard from the app, marked to stay out of clipboard history, so the text never reaches the page. |
| `copy_shown` (`text`) | Copies text the page shows openly, or an invitation. |
| `watch_locks` (`channel`) | Tells the page each lock as `{"generation", "reason"}`, where `reason` is `locked`, `forgotten` or `store_lost`. A fresh page that replaced the window after a lock hears it too, and shows a forgotten home's start screen saying it is gone from this device. |
| `lock_cleared` (`generation`) | The page's answer once it dropped what it showed, which brings the window back. |
| `activity` | Restarts the inactivity lock's count. |

- A copy leaves the clipboard again after 30 seconds, and at once when the
  vault locks or Vor quits, while the clipboard still holds it.
- Every lock runs the desktop's one lock path (`NativeHost::run_for`):
  `lock`, and every command that locks the open home itself, `forget_home`
  and a vault whose files went away, alike.
- The page sends `execute`, `show_secret` and `copy` the bytes of the
  command's JSON, which the app decodes once, straight into the command.

**The secure window.** The page never holds a secret
([why](SECURITY.md#in-memory)). Secrets are typed and shown in Vor's secure
window, a native field owned by the main window, and the page refers to
them by slot.

`enter_secret` (`enter`: `{"slot": s, "fill": f}`) opens the window and
fills slot `s` (1 to 64 letters, digits and dashes) with what the person
types. `f` is one of:

| `fill` | What is typed |
|---|---|
| `{"kind":"password"}` | The vault's password. |
| `{"kind":"new_password"}` | A new password, typed twice; the two must match. |
| `{"kind":"pin"}` | A security key's PIN. |
| `{"kind":"recovery_code"}` | The recovery code. |
| `{"kind":"keepass_password"}` | A KeePass database's password. |
| `{"kind":"field","label": l, "lines": "one"\|"several"}` | A field of the entry editor. Optional `"saved"` is the `reveal` command of the saved field it starts from; without it the field starts from what the slot holds. |
| `{"kind":"generated","length": n, "characters": [...]}` | A new random password made by the app, with nothing typed. |

It answers `{"kind":"entered"}`, `{"kind":"empty"}` (the field was left
empty; the slot holds nothing) or `{"kind":"cancelled"}` (the slot is as it
was).

- A request the page sends to `execute` carries `{"entered": s}` in place of
  every `password`, `new_password`, `pin` and `recovery_code`, and of every
  field of a `set_value` draft. The app fills each from its slot as it
  decodes the request.
- A secret typed into the request itself is refused with "Type secrets in
  Vor’s secure window."
- A slot that holds nothing is refused with "That secret is gone. Type it
  again."
- `reveal`, `totp`, `generate_password` and `create_recovery_code` sent to
  `execute` are refused with "Vor shows this only in its secure window."
- `show_secret` takes `reveal`, `totp` or `create_recovery_code` and shows
  what it reads in the secure window, answering once the person hides it.
- `show_entered` (`slot`, `label`) shows what a slot holds.
- A slot is dropped once a request that used it succeeds, and kept when it
  fails, so a draft survives a failed save.
- `close_secrets` drops every slot and closes the secure window, as every
  lock does.

### Homes

A home lives in a folder named by 64 random hex characters, in `~/.vor/` or
at the top of a mounted drive such as a USB stick. Every vault of the home
lives in that folder, and nothing on the computer records a home kept on a
drive ([a home](DESIGN.md#a-home), [on disk](DESIGN.md#on-disk)).

**Opening and making**

- `open` opens the one home the password opens, trying each home's salt in
  turn, in Vor's own folder and at the top of every drive mounted now. It
  opens every vault of the home at once, and refuses a password that opens
  two homes.
- Before a password is entered, `list` replies the same whatever homes
  exist.
- `create` makes a new home, open and offline, with its private vault and
  no shared vault. It refuses a password that already opens a home in any
  of those places.
- `create` keeps the home on this computer (`{"kind": "this_computer"}`, the
  default) or, with `"place": {"kind": "drive", "root": "/Volumes/STICK"}`,
  on the mounted drive whose `root` the `drives` reply gave. A root that is
  not a mounted drive is refused with "That drive is no longer plugged in.
  Plug it in and try again." An unlocked vault's `storage` says what its
  drive can protect ([`directory`](#directory-reply)).
- `create_shared` adds a new shared vault to the open home, owned by this
  device and offline.
- `join` adds the vault an invitation names, and takes that vault online to
  reach its owner. With `dispatch_within_seconds` (0 to 86,400, default 0)
  it sends the access request at a random moment within that many seconds,
  and never after the invitation expires.
- `create_shared` and `join` each take the next free number, and the
  directory lists the new vault under it. The bridges either one gives are
  saved with the new shared vault before its first network start.
- A home that already holds eight shared vaults refuses both, and adds
  nothing: "This home already holds 8 shared vaults, the most one home
  keeps. Nothing was added."
- An invitation into a vault the home already holds is refused with "This
  home already holds that shared vault. Nothing was added."

**`copy_entry`** copies one version of the vault `from` into `to`, another
vault of the home, as `key`. The result is a new entry with no tie to the
one it came from, so later edits to either side stay on that side.

- It takes the one path every copy takes
  ([Computers and bundles](#computers-and-bundles)): the version becomes an
  entry copy bundle the home seals to itself, takes in and applies at once,
  recorded applied in the write of its entry.
- A copy into the vault it came from is refused with "Choose another vault
  to copy into: a copy goes from one vault to a different one."
- A document's value is written at once.
- A stored file streams from this device's encrypted storage into `to`'s
  own, one record at a time, of any size the disk holds. The entry is
  written once the job finishes, as for `set_value` with `attach`.
- A file not stored on this device, a deleted version, or a damaged one is
  refused.
- **Copying into a shared vault cannot be taken back:** every member who
  syncs it keeps it. The desktop says so plainly and waits for a yes before
  sending it.
- The desktop copies a private entry into any shared vault open here, and a
  shared entry into the private vault.

**`drives`** lists the drives mounted now, besides the one the computer
starts from:

```json
{"kind": "drives", "drives": [{"name": "STICK", "root": "/Volumes/STICK"}]}
```

**`computer_check`** says what this computer may write of Vor's memory to
its disk, read from local settings alone: swap, hibernation, disk
encryption, and how this process keeps out of swap. The desktop runs it
each time a vault opens.

| Field | Meaning |
|---|---|
| `exposed` | True when the computer can write that memory unencrypted. |
| `summary` | When exposed, what to change. |
| `findings` | One plain sentence each. |
| `sleep` | Present on the first check after the computer slept before Vor finished locking. |

```json
{"kind": "computer", "exposed": false, "summary": "Vor's memory stays out of swap on this computer.", "findings": ["Vor and its window run in a group the system never swaps.", "/dev/zram0: swap compressed in RAM (zram).", "Hibernation is off."]}
```

**When the files go away.** If the open home's files vanish, as when its
drive is pulled out, the next command locks every vault and every network
stops. That command is refused with "This vault's files went away, so Vor
locked it and saved nothing. If the vault is on a drive, plug the drive back
in and unlock it again.", and `list` then replies `store_lost` until a vault
is opened.

**Settings of the home.** Each is kept sealed in the home's record, on this
device only.

- `change_password` needs the current password and refuses a new one that
  already opens another home on this device. It rewraps the home's one
  header, for every vault.
- `set_auto_lock` sets how long this device waits without activity before
  locking the open home, every vault at once. The default is 10 minutes;
  sleep and screen lock always lock.
- `set_appearance` sets how the open home looks on this device: `system`
  (the default) follows the computer's light or dark setting, `light` and
  `dark` hold whatever it says. The start and locked screens follow the
  computer.
- `set_pinned` and `mark_used` keep this device's shortcuts into each
  vault: the entries the person pinned and the ones last opened or copied
  from, which the desktop lists as Pinned and Recent above All. They are
  never shared with any member, and a vault's shortcuts go when the home no
  longer holds it. A key that names no entry now is kept as it is and
  simply not listed.

**`about`** answers this build's version and the commit it was made from,
so a person can match their build against the release checksums. Release
builds set the commit from the exported tree's `HEAD` (`VOR_BUILD_COMMIT`,
`scripts/reproducible-env.sh`).

**`set_toggle`** turns one of this device's toggles for the shared vault
`shared` on or off. Each is kept encrypted in that vault, never shared with
its members, and off until the person turns it on.

| `setting` | While it is on |
|---|---|
| `auto_sync` | This device starts a Sync on its own while the unlocked vault is online ([Sync](#sync)). |
| `auto_download` | This device downloads every file shared with it after each pull. Turning it on also starts the files already pulled. While it is off, a shared file downloads only on `download`. The desktop asks for confirmation, with a plain warning, before sending `on: true`. |
| `help_share` | "Help share files I've downloaded". A member that writes keeps a copy of every file it downloads, serves it to the other members, and names it in its holdings entry, which every member sees. Turning it off stops serving at once and deletes the entry. A member that only reads never serves. The desktop asks for confirmation, with a plain warning that the device redistributes what others shared, before sending `on: true`. |
| `online_on_open` | Opening the vault on this device also takes it online. |

`auto_sync`, `auto_download` and `help_share` need the vault unlocked;
`online_on_open` works while it joins too.

### Computers and bundles

A home pairs with up to four other computers of the person's and carries
entries to them as bundles: signed, sealed to the other home, and applied
there at most once ([how bundles work](DESIGN.md#bundles)). Nothing travels
over the network. The person carries each bundle on a drive or shows it as
QR codes.

**Pairing**

1. `pair_computer` puts a pairing offer in the outbox.
2. The other home takes it in with `receive_bundle` and applies it: it
   keeps the offering key and puts its answer in its own outbox.
3. This home takes the answer in and applies it.
4. Both now list the other in `computers` with one pairing code,
   `comparing`, until each person compares the codes and sends
   `mark_paired` with a name for the other computer.

```json
{"kind": "computers", "computers": [{"computer": "<64 hex>", "name": "office laptop",
  "code": "0123 4567 8901 2345 6789 0123", "status": "comparing | paired"}]}
```

`unpair` forgets a computer, and every bundle from it or for it.

**Sending and listing.** `send_entry` seals one version of `vault` for a
paired computer into the outbox, as `copy_entry` reads it. `bundles` lists
the inbox and the outbox, each bundle in plain words:

```json
{"kind": "bundles",
 "inbox": [{"bundle": "<64 hex>", "kind": "pairing_offer | pairing_accept | entry_copy | approval_request | approval",
            "from": {"computer": "<64 hex>", "name": "office laptop"} | null,
            "meaning": "A copy of “Wifi”, from office laptop.", "key": "Wifi"}],
 "outbox": [{"bundle": "<64 hex>", "to": {"computer": "<64 hex>", "name": null} | null,
             "meaning": "This home's pairing offer, for your other computer.",
             "bytes": 2660, "qr": true}]}
```

The inbox and outbox live while the home is open.

**Carrying a bundle out**

- `save_bundle` writes an outbox bundle into `directory` as a file named by
  the start of its digest and answers `{"kind": "saved_bundle", "path": …}`.
  The file is written under a `.partial` name as it is sealed and renamed
  once whole.
- `show_bundle` answers its QR codes, `{"kind": "bundle_frames", "frames":
  ["<svg>", …]}`, shown one after another.
- Each save or showing seals the bundle afresh under the same id, its files
  read again from this device's encrypted storage.

**Taking a bundle in**

- `receive_bundle` reads a bundle file, or the texts of every QR frame of
  one bundle in any order, and keeps it in the inbox once its head checks
  out.
- Refused in plain words, with nothing of it kept: a bundle for another
  home, a changed head, one signed for someone else, an entry copy from a
  computer whose code the person has not compared, or one this home already
  applied.
- `apply_bundle` applies an inbox bundle: a pairing at once, an entry copy
  into `into`, a vault of this home and a key there, over the reviewed
  `expected`.
- An entry copy is read again from its file or frames as it applies, its
  files streaming record by record into the vault's encrypted storage in a
  file job. A changed, lost, repeated, moved or missing record fails the
  job and writes nothing, and the bundle can be taken in again.
- A file that now holds another bundle is refused with "The bundle file
  holds another bundle now. Take it in again from where it came. Nothing
  was applied."
- A bundle that fails to apply waits in the inbox again.

#### Approvals between two computers

A home that holds a shared vault's authority key can keep the vault's
approvals while the vault runs on a paired computer
([the split](DESIGN.md#split-the-authority-offline-the-vault-networked)).

**On the home keeping approvals**

- Once the other computer's device has joined and is the vault's committer,
  `keep_approvals` approves this device's own removal, puts that approval
  in the outbox for `computer`, takes the vault offline and keeps it so.
- From then on `go_online` and `sync` on it answer "This vault now runs on
  your other computer. This computer keeps its copy of what the vault held
  until then, and approves for it without going online."
- While this device is still the committer, `keep_approvals` is refused
  with "This device still orders this vault's changes. Make your other
  computer's device the committer first, and sync until it takes the role."
- `computers` lists, for each computer, the shared vaults that run on it
  while this home keeps their approvals, by number: `"kept": [0]`.

**On the networked home**

- It takes the approval in (`apply_bundle`) and applies it through the
  vault. The first one also records which computer keeps the vault's
  approvals.
- `members` then answers `"approvals_on": {"computer": "<64 hex>", "name":
  "offline desk"}`, and every join and removal waiting there in
  `awaiting_elsewhere`, shaped as `awaiting` without `returning`, which
  only the home keeping the authority key knows.
- `send_approval_requests` puts each of them in the outbox for that
  computer, once each.

The inbox shows the two kinds in plain words:

```json
{"bundle": "<64 hex>", "kind": "approval_request",
 "from": {"computer": "<64 hex>", "name": "networked desk"},
 "meaning": "Let a device into shared vault 1 with this access: read and write. Compare its join code with the person you invited before you approve.",
 "code": "0123 4567 8901 2345 6789 0123", "returning": false}
{"bundle": "<64 hex>", "kind": "approval",
 "from": {"computer": "<64 hex>", "name": "offline desk"},
 "meaning": "An approval to let a device into shared vault 1 with this access: read and write, from offline desk."}
```

- Applying an `approval_request` approves it, with the join code this home
  derived from the request itself, and puts the approval in the outbox.
  Discarding it declines.
- Refused when taken in: a request for a vault this home does not keep
  approvals for, or from another computer than the one running it; and an
  approval for a vault whose authority key this home holds.
- Both kinds work in the private-only build on the offline side, which
  opens no shared vault to approve.

### Security keys

The password finds a home. Once the home has two security keys, or a key
and a recovery code, it unlocks with the password + a key, or the password
+ the recovery code. Either way every vault of the home opens
([key slots](SECURITY.md#key-slots-password--security-key)).

**Unlocking**

- `open` on such a home replies `needs_factor` with its keys,
  `[{"name": "blue key", "id": "<hex>", "pin": false}]`, and
  `recovery_code`, whether it has one. Nothing is open yet.
- `unlock_with_key` asks the key plugged in now for its secret. It waits
  for a touch, and needs `pin` when the key was added with one.
- `unlock_with_recovery_code` takes the code as shown, in any case, with or
  without dashes and spaces.
- `lock` forgets the found vault.
- A key answers with a plain reason instead of a secret: no key plugged in,
  more than one, a PIN needed, wrong or blocked, a key this vault does not
  know, no touch in time, or a key that cannot derive secrets.
- While a key waits for a touch, every other command runs, `lock` included.
  A lock, or any other change of the home, cancels the key's wait, and the
  waiting `unlock_with_key` or `add_security_key` answers "The vault locked
  while the security key waited for a touch. Nothing changed."

**Managing keys.** Each of these needs the current password.

- `add_security_key` makes a credential on the key plugged in now and
  derives its secret: two touches, and its PIN at every later use when
  `pin` is given.
- The first key waits for a second way in, and the password alone still
  unlocks. A second key or a recovery code turns on password + key.
- `create_recovery_code` replies `{"kind": "recovery_code", "recovery_code":
  "ABCDE-…"}`, ten groups of five, shown this once. A new one replaces the
  old.
- `remove_security_key` refuses to leave one key without a recovery code.

An unlocked vault's `protection` says what unlocks it
([`directory`](#directory-reply)).

### Forgetting a home

`forget_home` takes the open home's current password, closes the home with
every network, and erases it from this device. It replies `closed`.

- Every vault's files go. Other members keep their copies of each shared
  vault.
- Afterwards `open` with that password answers exactly as a wrong password
  does: "No vault on this computer or its drives opens with this password."

[How the erasure runs](SECURITY.md#forgetting-a-home).

### Online and offline

Each open shared vault is online or offline on its own, and offline until
the person takes it online. A private vault has no network at all
([network startup](DESIGN.md#network-startup)).

- `create`, `create_shared` and `open` start nothing on the network. Each
  vault reads, writes, resolves, and saves copies of files already stored
  here, and no Tor client runs for it.
- `go_online` starts the named shared vault's own Tor client, in that
  vault's own state folder, with its own onion services and file hosting.
  Every other vault's network stays as it was, and `go_online` on an online
  vault changes nothing. Several shared vaults online run several Tor
  clients side by side.
- `go_offline` withdraws the named vault's services, stops its Tor client,
  ends its live Sync, and leaves it open.
- Locking does the same for every shared vault at once, and locks the home.

**Going online at open**

- `online_on_open` (`set_toggle`) is this device's "Go online when I open
  this vault" for one shared vault. `open` takes online each shared vault
  whose setting is on.
- A vault whose setting cannot be read stays offline with `connectivity`
  `{"kind":"stopped","stop":{"kind":"local_state"}}`, where Go online tries
  again. The home opens all the same.
- `join` always takes the vault it adds online, since joining reaches the
  owner's device. The desktop says so on the Join form.

**Needing the network while offline**

| Command on an offline vault | What happens |
|---|---|
| `sync`, `share` | Starts nothing and replies `{"kind":"offline","action":"sync \| share"}`. The desktop then asks "go online to sync?" (or to share), and goes online only on a yes. |
| `download` | Keeps the request and replies with its job `paused`. It starts when the vault goes online, and the desktop asks "go online to download?". |
| `set_bridges` | Leaves an offline vault offline, and restarts the network of an online one, each the named shared vault's. |

On an online vault `share` works while the network still connects; the
invitation's address is hosted once it is ready.

### Bridges

Bridges are this device's way into Tor for one vault. They are kept
encrypted in that vault and never shared with its members.

- `bridges` holds one bridge line per line, exactly as bridges.torproject.org
  gives it: obfs4, Snowflake, webtunnel, or a plain `IP:port fingerprint`,
  with or without a leading `Bridge`.
- `programs` names, one per line, the program for each transport the lines
  use: the transport name (or several, comma-separated), a space, then the
  program's absolute path, such as `obfs4 /usr/local/bin/lyrebird`.
- Both empty means connecting to Tor directly.
- Given with `create_shared` or `join`, they apply before the vault's first
  connection, so that vault reaches Tor only through them. `set_bridges`
  saves new ones; set on an offline vault, they apply before its next
  connection, and an online vault's network restarts with them.
- A refused setting names the line that is wrong.

The reply is `{"kind":"bridges","bridges":"…","programs":"…"}`.

### Sync

`sync` starts one Sync goal on an online vault, or joins the live one. On an
offline vault it replies `offline`
([Online and offline](#online-and-offline)). The engine's rules are in
[Sync](DESIGN.md#sync) and [Pacing](DESIGN.md#pacing).

**The goal**

- It is complete once it has a completed exchange with two distinct peers,
  or with every other current member when there are fewer, so a two-member
  vault completes after one.
- A member that is not the owner tries the owner's device first, and it
  counts as one of the two.
- Each attempt dials one peer; attempts are serial and a pace window apart.
- A failed attempt moves on to the next peer of a privately shuffled roster
  traversal and never comes back to the same peer in that goal.
- A completed exchange carries changes both ways and can resume saved
  progress. It does not prove that every member has the latest state.
- Incoming requests never trigger an outbound connection.

**When it ends.** A person's Sync ends when it is complete, when every
other member was tried, or when `cancel_sync`, going offline or locking
stops it. Nothing dials after it ends.

**Automatic and early**

- With `auto_sync` on, the next goal starts 5 to 10 s after the previous
  one ends while the vault is unlocked and online. A vault of more than 32
  devices waits longer, 25 to 30 s when full.
- Manual and automatic Sync share the engine's pacing reservations. An
  early request is banked as `queued` with `starts_in_seconds`; further
  presses join it.
- Local failures stop automatic goals until the person presses Sync.

**Results.** A goal's result describes only the peers it attempted.

| `sync.kind` | Meaning |
|---|---|
| `waiting` | Sync was pressed while the network is connecting. It starts once connected. |
| `synced` | Complete. `devices` is the number of distinct peers it completed with. |
| `checked` | It tried three peers, or every other member when there are fewer, and completed too few exchanges. `members` lists every attempt in order, each with `member` and `outcome`: `matched`, `received_changes`, `unfinished`, `work_limit` or `state_changed`. |
| `unreached` | No other member answered. |
| `failed` | A local storage failure ended the goal. |

**On a joining device** the same goal first asks the owner's device for
access:

1. `asking` while it reaches the owner's device.
2. `awaiting_verification` on every request until the owner marks this
   device's join code verified. The `directory` reply carries that code as
   `join_code` while this device joins.
3. `running` with `joined_seconds` while it pulls the vault.
4. `synced` with `joined: true`.

Two ways it ends early:

- A vault holds at most 160 devices. When it is full, the owner refuses the
  request and the goal ends with the plain error "This vault is full."
- When the invitation ended before this device was let in (the owner
  cancelled it, or its time ran out), the goal ends with "This invitation
  has ended." This device tells that its time ran out on its own clock,
  with no owner online: at the invitation's signed expiry, or 30 days after
  it once the owner answered it.

### Files

How files are encrypted, served and checked is in
[Files](DESIGN.md#files). The commands:

**Sharing a file: `set_value` with `attach`**

- `attach` is `[{"field":"file","source":"/path"}]`. It saves the form's
  fields with each local file as an attachment field of the same version,
  shared with every member.
- The version is written once every file is encrypted, since each
  attachment carries its file's digest. Until then the job is listed in
  `file_jobs` at the entry's key (`name`) with the files' names (`file`), on
  this device only. Peers see nothing before the entry.
- A canceled or failed share writes no entry.
- Keeping a file, as an edit of the entry's fields does, lists it in the
  draft's `files` as `{"kept": "<name>"}`: the signed file is carried as it
  is, and stays the same file everywhere.

**Cleaning: `set_cleaner`, `test_cleaner`, `suggest_cleaner`**

- `set_cleaner` keeps this device's cleaner, sealed in the home's record,
  or with `null` turns cleaning off, the default.
- While it is on, every file `set_value` with `attach` shares with a shared
  vault's members goes to the program's standard input. What comes back on
  its standard output, held in memory, is what the share encrypts and the
  private vault keeps. The share's job is `cleaning` meanwhile.
- The program runs with only `PATH` in its environment, in `/`, in a
  process group of its own.
- **Any of these fails the job and shares nothing:** a non-zero exit, a
  signal, empty output, output larger than the file plus 64 KiB, a stream
  error, or 30 seconds without a byte moving. Cancel and lock end the
  cleaner and everything it started.
- `test_cleaner` runs `cleaner` on a small built-in photo carrying an author
  tag: `{"kind":"cleaner_test","removed":true}` when the tag is gone from
  what came back, or the refusal.
- `suggest_cleaner` answers `{"kind":"cleaner_suggestion","cleaner":…}`:
  exiftool with `-all= -o - -` when a folder of `PATH` holds a runnable
  `exiftool`, else `null`. It runs nothing.

**Naming an entry: `entry_key`** joins a folder and a title into a new
entry's key, the one place the desktop makes a key path. The title is
trimmed. The desktop names a new folder the same way, with the folder's
name as `title`.

| Refused | With |
|---|---|
| An empty title | "Type a name first." |
| A title holding `/` | "A name can’t contain “/”. Type its folder in the Folder field." |
| A folder and title over 256 bytes | "Keep the folder and title together to 256 bytes or fewer." |

**Downloading: `download`** fetches a file another member shared with this
device into Vor's encrypted storage. With `auto_download` off, the default,
nothing else starts one.

- A download is a request the vault keeps, through lock, unlock and
  restart, until the file is stored, the person cancels it
  (`cancel_file_job`), no current version shares the file with this device,
  or the device loses vault access.
- Until then it starts again by itself on unlock and after every pull or
  membership change.
- Each attempt dials one device that holds the file, paced: the vault's
  mailbox first, then the sharing device and every member that helps share
  it, in an order this device shuffles.
- An attempt that stops, for example because the records it received add up
  to another file, is `waiting` with the reason, never failed.
- While no device holding the file can be reached the download is
  `unreachable` with `sharer` (the device that shared it).
- It is refused for a file this device shared.

**Saving a copy: `save_copy`** decrypts a stored file to
`<directory>/<file name>`, numbered `name (1).ext` when the name exists,
and never replaces a file. **The copy is an ordinary file outside Vor's
protection**, readable while the vault is locked, and Vor never deletes it.
The finished job's `status.path` says where it went.

**File jobs**

- The `file_job` reply is `{"kind":"file_job","job","direction","status"}`,
  with `direction` and `status` as in `file_jobs`
  ([`directory`](#directory-reply)). Each direction reaches only its own
  states: only a download queues, pauses or waits.
- Every job is `starting` until it reports progress (a share with a cleaner
  is `cleaning` first), then `running` with `done` of `total` bytes of its
  file: encrypted for `set_value` with `attach`, stored for `download`,
  written for `save_copy`.
- A download waiting its turn is `queued`. An automatic download that gave
  up its turn because no holder answers stays `unreachable` until its next
  turn.
- A download is `paused` while the vault is offline or its network restarts
  or is lost, and resumes where it stopped once the network is back.
- A job id is text. A download's is `download-` and the 64 hex digits of
  the shared copy it receives, so asking for the same file again, or a pull
  starting it again, names the same job; one that ended is replaced by the
  new try. A share's is `share-` and a saved copy's `save-` with a count.
- Cancel and lock stop a file job before its next write. A job id stays
  valid until it is forgotten (`forget_file_job`) or the vault locks.

### Members and invitations

`share` returns `{"kind":"invitation","invitation":"<JSON text>","qr_svg":"…"}`.
Every share names its `access`, with no default:

| `access` | Admits |
|---|---|
| `"read_write"` | A device that reads and writes. |
| `"contributor"` | A contributor, who adds entries and files and edits or deletes only the ones it wrote. |
| `"read_only"` | A reader. |
| `"mailbox"` | The vault's mailbox: a device that keeps and passes on everything the vault holds and is never given a key to read it. A vault takes at most one, and a second is refused like a full vault. |

- A share without `access`, or with `null`, is refused with "Choose what
  this invitation lets its device do: read and write, contributor, or read
  only."
- Every joining device stays outside the vault, with no vault keys, until
  the owner marks its join code verified. The API has no admission bypass
  option; unrecognized fields are refused
  ([joining](DESIGN.md#joining)).

The `members` reply:

```json
{"kind":"members","membership":{
  "local":"<device>",
  "committer":"<device>",
  "authority":true,
  "awaiting":[{"kind":"join","device":"<hex>",
               "role":"read_write | contributor | read_only",
               "code":"0123 4567 8901 2345 6789 0123","returning":false},
              {"kind":"removal","request":"<id>","device":"<hex>"}],
  "members":[{"device":"<hex>","role":"admin | read_write | contributor | read_only | mailbox",
              "evidence":{"forged":0,"membership_change":0,"foreign_request":0,
                          "past_cap":0},
              "verification":{"code":"0123 4567 8901 2345 6789 0123",
                              "status":"unverified | verified"}}],
  "lagging":[{"device":"<hex>","exposed_to":["<hex>"]}],
  "invitations":[{"invitation":"<id>","expires_at":1700086400,"ready":true,
                  "held":{"device":"<hex>","code":"0123 4567 8901 2345 6789 0123"}}],
  "pending":[{"request":"<id>","device":"<hex>"}],
  "declined":[{"request":"<id>","device":"<hex>",
               "reason":"already_removed | requester_removed | target_is_owner"}]}}
```

**Who's who**

- `committer` is the member that answers invitations and orders every
  change: the owner's device, or a server the owner named. When it is
  another device, the desktop shows "Answered by your server".
- `authority` is true on the device holding the vault's authority key, the
  one whose approval every join, removal, prune and settings change needs.
- `name_committer` (authority only) names a current member the committer.
  The named device takes the role with its next commit once the approval
  reaches it; every other member, this device included, follows it. Naming
  the device itself takes the role back at once.

**Approving (authority only)**

- `awaiting` lists what waits for this person's approval: each join the
  committer answered, and each removal a member asked for.
- A join comes with the join code this device derives from the request
  itself, and `returning`, true when this home's authority approved
  removing that device from the vault before. The desktop then says "This
  device was removed from the vault before. Letting it back in gives it
  everything the vault holds."
- Approve a join with `mark_verified` for its device once the codes match,
  and a removal with `approve_removal`.
- The approval reaches the committer through the vault as members sync.
  With the committer on this device, it applies at once.

**Invitations (committer only)**

- `invitations` lists open invitations; `ready` turns true when the
  invitation's address is reachable.
- `held` names the device an invitation holds until the authority approves
  it, with the join code the committer keeps. `mark_verified` there marks
  the committer's own code; the device joins once the authority's approval
  reaches the committer, and the joining device learns it at its next poll.
- `cancel_invitation` ends one listed invitation before its device joins
  and answers with the `members` reply. Its device then hears "This
  invitation has ended."

| `cancel_invitation` on | Answers |
|---|---|
| An invitation whose device was already let in | "This invitation's device was already let in. Remove it from the members instead." (Such an invitation ends when the device first syncs, and that device leaves by removal.) |
| An invitation that already ended | "This invitation has already ended." |

**Join codes**

- `verification` is the join code this device keeps for a member it joined
  with (the owner on a joined device, and each admitted device on the
  owner's) with this device's own check. The same code shows on both
  devices, and each person compares it with the other any way they trust,
  in person, by phone, even by letter, then marks it.
- `{"kind":"mark_verified","device":"<hex>"}` marks it on this device and
  answers with the `members` reply. The other device keeps its own mark.
- Marking a device with no code answers "This device keeps no join code
  for that device."

**Keeping watch**

- `lagging` (committer only) lists members that have not caught up since
  the last membership change, and the removed devices that can still reach
  each one
  ([who a lagging member exposes](ONION_ADDRESSES.md#55-who-a-lagging-member-exposes)).
- `evidence` appears once this device refused traffic from that member, and
  counts each kind it refused. Only a modified client sends these, and Vor
  removes no one on this alone
  ([evidence](DESIGN.md#evidence-against-a-member)).

| `evidence` | Counts |
|---|---|
| `forged` | An envelope the member did not seal, or a payload that does not decode and verify. |
| `membership_change` | A receipt from a member other than the vault's committer (the owner's device on a vault started there), or a commit from one outside a catch-up. |
| `foreign_request` | A membership request in another device's name, or one asking to add a device. |
| `past_cap` | More concurrent versions of one key than one device may hold. |

- `pending` and `declined` list removal requests. Members see their own;
  the committer sees every request.

## `directory` reply

A `directory` reply's `status` is the home's:

| Home `status` | Carries |
|---|---|
| `closed`, `locked`, `store_lost` | Nothing more. |
| `needs_factor` | `keys` and `recovery_code` ([Security keys](#security-keys)). |
| `open` | The home's `storage`, `protection`, `auto_lock_minutes`, `appearance` and `cleaner`; `private`, the private vault; and `shared`, every shared vault of the home in order. |

`private` is `{"file_jobs": […], "generation": {…}, "entries": […] |
"unchanged"}`, each as described below for a shared vault.

Each item of `shared` names its vault's number (`shared`), carries that
vault's own `connectivity`, `sync` and `file_hosting`, and has a `status`
of its own:

| Vault `status` | Carries |
|---|---|
| `locked`, `copied` | Nothing more. |
| `joining` | `toggles` (`online_on_open` only) and `join_code`. |
| `unlocked` | Every field below but `join_code`. |

```json
{
  "kind": "directory",
  "status": "open",
  "storage": "private | removable",
  "protection": {"unlock": "password | password_and_factor",
                 "keys": [{"name": "blue key", "id": "<hex>", "pin": false}],
                 "recovery_code": false},
  "auto_lock_minutes": 10,
  "appearance": "system | light | dark",
  "cleaner": {"program": "/usr/bin/exiftool", "arguments": ["-all=", "-o", "-", "-"]} | null,
  "private": {"file_jobs": […], "generation": {…}, "entries": […] | "unchanged"},
  "shared": [{
  "shared": 0,
  "status": "unlocked",
  "last_reached": 1700000000 | null,
  "toggles": {"auto_download": false, "auto_sync": false, "help_share": false, "online_on_open": false},
  "role": "admin | read_write | contributor | read_only | mailbox",
  "versions_kept": {"kind": "all"} | {"kind": "at_most", "limit": 10},
  "retention": {"kind": "forever"} | {"kind": "days", "days": 30},
  "this_device": "<hex>",
  "member_devices": ["<hex>", "<hex>"],
  "connectivity": {"kind": "offline | interrupted"}
        | {"kind": "ready", "address": "alone | reachable | publishing | updating | relaunched | unavailable"}
        | {"kind": "connecting", "step": "tor | bridge"}
        | {"kind": "retrying", "failure": {"kind": "tor | bridges | lost"}}
        | {"kind": "stopped", "stop": {"kind": "local_state"}},
  "sync": {"kind": "idle | waiting"}
        | {"kind": "queued", "starts_in_seconds": 12}
        | {"kind": "asking | awaiting_verification", "seconds": 42}
        | {"kind": "running", "joined_seconds": 70 | null,
           "members": [{"member": 2, "state": "unanswered", "seconds": 720},
                       {"member": 3, "state": "syncing | synced"}]}
        | {"kind": "no_peers | joined | unreached"}
        | {"kind": "checked",
           "members": [{"member": 2, "outcome": "matched | received_changes | unfinished | work_limit | state_changed"}]}
        | {"kind": "synced", "devices": 2, "joined": false}
        | {"kind": "refused", "error": "This vault is full. | This invitation has ended."}
        | {"kind": "failed", "error": "This device could not save what it received, so Sync stopped. Press Sync to try again."},
  "file_hosting": "offline | serving | unavailable",
  "membership_frozen": "owner_copied",
  "unanswered_since": 1700000000,
  "file_jobs": [{"job": "share-3", "name": "Work/Report", "file": "report.pdf",
                 "direction": "sharing",
                 "status": {"kind": "starting | canceled"}
                         | {"kind": "running", "done": 65536, "total": 123456}
                         | {"kind": "shared", "revision": "<hex>"}
                         | {"kind": "failed", "error": "…"}}
              | {"job": "download-<hex>", "name": "Work/Report", "file": "report.pdf",
                 "direction": "receiving",
                 "status": {"kind": "starting | queued | paused | canceled | downloaded | downloaded_unconfirmed"}
                         | {"kind": "running", "done": 65536, "total": 123456}
                         | {"kind": "waiting", "error": "…"}
                         | {"kind": "unreachable", "sharer": "<hex>"}
                         | {"kind": "failed", "error": "…"}}
              | {"job": "save-5", "name": "Work/Report", "file": "report.pdf",
                 "direction": "saving",
                 "status": {"kind": "starting | canceled"}
                         | {"kind": "running", "done": 65536, "total": 123456}
                         | {"kind": "saved | saved_unconfirmed", "path": "…"}
                         | {"kind": "failed", "error": "…"}}],
  "entries": [
    {"key": "Work/Email/GitHub", "can_change": true,
     "selection": {"kind": "single", "revision": "<hex>"}
                | {"kind": "agreed", "revision": "<hex>", "agreed_by": 2}
                | {"kind": "conflict"},
     "versions": [{"revision": "<hex>", "kind": "value | deleted",
                   "files": [{"id": "<hex>", "name": "report.pdf", "size": 123456,
                              "here": "stored", "from": "<hex>"}]}],
     "revisions": ["<hex>", "<hex>"],
     "notice": {"by": "<device hex>"}}
  ] | "unchanged",
  "generation": {"vault": 41, "files": 7 | null}
  }]
}
```

**The home's fields**

- `storage` is `private` when only this person's account on this computer
  can change the vault's files, and `removable` when the vault is on a drive
  whose file system cannot keep other people on this computer from changing
  them ([removable drives](SECURITY.md#vaults-on-removable-drives)). The
  desktop says, for a `removable` vault: "This vault is on a drive that
  can't keep other people on this computer from changing its files. Its
  contents stay encrypted, but someone with this computer could swap in an
  older copy."
- `store_lost` means the open vault's files went away, as when its drive
  was pulled out, so it locked.
- `auto_lock_minutes` is this device's inactivity lock for the home, 1 to
  1440 minutes, while the home is open. It locks every vault at once.
- `appearance` is how the open home looks on this device: `system`, `light`
  or `dark`.

**A shared vault's state**

- `copied` means the vault's committer (the owner's device on a vault
  started there) committed a key refresh of this device's own leaf that
  another copy of this vault directory proposed: it was copied to another
  machine or restored from a backup, and the other copy ran on. This copy
  erased its group keys and never syncs again; open the newest copy or join
  again ([a copied device](DESIGN.md#a-copied-device)).
- `join_code` is the code a joining device shows, to compare with the
  owner's.
- `role` is this device's own role in the unlocked vault, named as in the
  `members` reply. Only the vault's committer issues invitations, and on a
  vault started on this computer that is the `admin` device, the owner's,
  which also holds the vault's authority key and approves every admission,
  removal and settings change. The desktop shows Share vault only there.
  From any other device, `share` is refused with "Only the device that
  answers for this vault can invite people: the owner's device, or the
  server the owner named."
- `toggles` names whether each of this device's toggles is on
  (`set_toggle`).
- `last_reached` is when this device last finished an exchange with anyone
  in the vault, in seconds since 1970 on the vault's clock, or `null` if it
  never has. A removed device is never told it was removed; this is what it
  sees instead.
- `membership_frozen` appears once the vault's membership froze because the
  owner's device runs on two machines (`owner_copied`): from then on nobody
  can be added or removed
  ([the committer's device twice](DESIGN.md#the-committers-device-twice)).
- `unanswered_since` appears once this device has dialed for two weeks
  without finishing an exchange with anyone: since when it last reached a
  member, or since its first unanswered dial. It may be an older copy of
  its device, or the others may be offline.

**`connectivity`**

| `kind` | Meaning |
|---|---|
| `offline` | No Tor client runs for that shared vault: it opened offline or the person took it offline. Everything on this device still works; `go_online` naming it starts its network. |
| `connecting` | Entering Tor: `step` is `tor`, or `bridge` when bridges are saved. It has no deadline. |
| `retrying` | A failed start or a lost connection, with the reason in `failure`. It then connects again. |
| `ready` | Tor is up, and sync, sharing and downloads work. `address` says how far this device's current address has spread (below). |
| `stopped` | This device's own vault data failed while the network ran, so the vault went offline and the network is not retried. `go_online` starts it again. |

`address` concerns only others reaching this device; its own Syncs reach
other members' addresses meanwhile.

| `address` | Meaning |
|---|---|
| `alone` | No other member is in the vault, so no member address is hosted. An active invitation still waits for its own address. |
| `publishing` | Until Tor reports its descriptor uploaded to both directory rings, or a member arrives through it. A membership change starts a new address, which reads `publishing` again. |
| `reachable` | The descriptor is up, or a member arrived. |
| `unavailable` | The address could not be hosted and is tried again. |
| `relaunched` | A terminal service failure caused a paced replacement. Publication taking a long time never restarts the service or Tor client. |
| `updating` | The current address is publishing or recovering while a previous catch-up address remains reachable. It does not claim the new address is ready. |

A service stays attached while Tor is publishing or recovering. The UI
keeps its connecting animation until the current address is reachable.

**`sync`**

- `queued` is a Sync pressed before this device may pull again. It starts
  on its own in `starts_in_seconds`, rounded up, and then reports as any
  goal.
- `running.members` names members by their place in the member list.
- `failed` means this device could not save what it received, so the goal
  stopped. `sync` starts a new one.

**`entries`**

- `entries` lists each entry's current versions only; its history comes
  from `history`.
- `generation` names what they were built from: the vault's own state and
  the file copies this device stores (`files` is `null` while file state is
  unavailable).
- `list` with `since` naming, for a vault, the `generation` an earlier
  directory named for it answers that vault's `"entries": "unchanged"`
  while neither changed, and builds nothing. Every other vault lists its
  rows. The desktop refreshes this way every second, naming every vault it
  holds.
- `can_change` tells the UI whether this device may replace the current
  entry. It uses the same capability rule as signed-write authorization,
  across every current version, including agreeing versions. Contributors
  may replace only versions they authored. Membership and entry changes
  refresh this value. This is presentation metadata; every write still
  checks authorization and its expected revisions independently.
- `versions` are the versions to show: every version of a conflict, and
  one for `single` or `agreed`. `agreed` means `agreed_by` concurrent
  versions hold identical content; `revision` is the one shown.
- `revisions` is every current revision, agreeing ones included, and is
  the `expected` set the next write, delete, resolve, erase or
  `keep_history` of that key names.
- A version's `kind` comes from the version's own key and content:
  `deleted` for a deletion and `value` otherwise, with the `files` it
  attaches. It is the same on every device that holds the version, whether
  or not file state is open, so histories match field for field across
  members.
- Each file summary names the file's `id`, which `download` and `save_copy`
  take, its name, size and sharer (`from`), and `here`, this device's own
  fact:

| `here` | Meaning |
|---|---|
| `stored` | This vault holds the whole file, so `save_copy` can run. |
| `private` | A completed download was saved into the private vault. Open its Downloads entry to save a copy. |
| `absent` | This device does not hold it. |
| `unknown` | File state is unavailable (`file_hosting` is `unavailable`). |

- `downloaded_unconfirmed` and `saved_unconfirmed` mean the disk could not
  confirm the write survives a crash.

**Deletion notices.** `notice` appears on an entry another device deleted:
every current version is a deletion, none of them this device's own, and
the person has not kept its history yet. `by` names the device whose
deletion it shows ([deletion notices](DESIGN.md#deletion-notices)).

- The desktop keeps such an entry in its list under a gravestone ("Device 2
  deleted this") with two choices, **Erase my copy** and **Keep its
  history**; either clears the notice.
- `keep_history` keeps the deletion and its history, sets
  `history_kept: true`, and leaves the entry visible for browsing its
  Versions. Other rows have `history_kept: false`.
- On an entry without a notice, `keep_history` is refused with "Nobody else
  deleted this entry, so there is no deletion to keep."
- A device's own deletion never shows one.

**Reading values.** Values never appear in the directory. Each request
decrypts what it reads, answers and wipes it; nothing decrypted is kept.

- `entry` opens one version and replies with what it holds, its fields in
  their saved order: a plain field with its text, a secret or `totp` field
  by name and kind alone.

```json
{"kind":"entry","shape":"fields","fields":
 [{"name":"Username","kind":"plain","value":"me"},{"name":"Password","kind":"secret"}],
 "files":[{"name":"File","file":{…}}]}
```

- A malformed document is damaged and never shown.
- `reveal` requires one named field and answers
  `{"kind":"field","value":"hunter2"}`.
- Files are never decoded as text.

**Writing values.** `set_value`'s `value` is the draft, in order:

```json
{"fields":[{"name":"Username","kind":"plain","value":"me"},
           {"name":"Password","kind":"secret","value":{"entered":"field-2"}},
           {"name":"Notes","kind":"secret","kept":"Notes"}],
 "files":[{"kept":"File"}]}
```

- A field carries its typed `value`: a plain one the page's own text; a
  secret, `totp` or `json` one only its native slot.
- Or a field carries `kept`: the name of a field of the version `keep.from`
  of the same key, saved with its old text under the draft's name and kind.
  So a field changes between plain and secret without being typed again.
- `files` lists the files kept from that version; new ones come from
  `attach`, after them.
- `keep` is `{"from": "<revision>"}`, read in the same write that compares
  `expected` with the entry's current versions.
- An empty typed field is left out.
- Refused: a kept field or file missing from `from`, a `from` of another
  entry, a draft whose names repeat, and a draft that holds two `totp`
  fields.

## Password-manager commands

The desktop's New asks the kind of entry first, then saves it through one
form. Every field shows a choice between shown and hidden.

| Kind | Fields |
|---|---|
| Login | Plain `Username`, secret `Password`, and on request a plain `URL`, secret `Notes`, a `2FA` code or a field the person names. |
| Note | A secret `Notes`. |
| Card | Plain `Cardholder` and `Expiry` (chosen as a month and kept as `MM/YYYY` text), secret `Number`, `CVC` and `PIN`. |
| File | A file. |
| Data | One `json` field, for a script's settings. |
| Blank | Nothing to start with. |

**`search`** replies with one section for the private vault, then one for
each shared vault this device can read:

```json
{"kind":"matches","sections":[{"vault":"private","keys":[...]},
                              {"vault":{"shared":0},"keys":[...]}]}
```

- Each section holds the current entries of that vault, in key order, whose
  key path or any plain field holds `query`, ignoring case.
- A shared vault still joining, locked or copied has no section.
- Secret and `totp` fields are never searched.
- The desktop searches every vault of the open home with one `search`, and
  the list of each vault shows what its own section found.

**`totp`** reads the one `totp` field of the document version `revision` of
`vault`, whatever its name.

- The field holds an `otpauth://totp/` link, whose `algorithm` (`SHA1`,
  `SHA256`, `SHA512`), `digits` (6 to 8) and `period` (1 to 3600 seconds) it
  honours, or a base32 setup key (SHA-1, 6 digits, 30 seconds).
- It replies
  `{"kind":"totp","state":"code","code":"287082","remaining":12,"period":30}`
  with the RFC 6238 code at the device's clock and the seconds until the
  next one, or `{"kind":"totp","state":"absent"}` when the field is missing
  or empty.
- A secret Vor cannot read is refused with a plain reason.
- The page shows codes and never needs the secret itself.
- Keeping 2FA codes in the vault means whoever opens the vault holds both
  factors, so a security key on the vault is worth adding.

**`generate_password`** replies `{"kind":"password","password":"..."}`:
`length` characters holding at least one of each kind asked for.

- Symbols are `!#$%&()*+,-./:;<=>?@[]^_{}~`.
- Every character comes from the provider's entropy, a ChaCha20 stream
  seeded from the operating system.
- The password is only in the reply. The editor puts it in the field and
  nothing is saved until the person saves.
- It reads no vault, so it names none.

The editor's templates, generator and 2FA codes work the same in every
vault.

### KeePass import

`import_keepass` imports a KeePass database, KDBX 3.1 or KDBX 4, into
`vault`, the private vault or a shared one (`vor_app::keepass`). The desktop
imports into the vault being viewed. Server homes have the same private
vault and import path.

**Limits, checked before any work runs**

| What | Limit |
|---|---|
| The database file | 64 MiB |
| The key file | 1 MiB |
| Argon2 | 1 GiB of memory, 64 lanes, 16 GiB of work (memory in KiB times passes) |
| AES-KDF | 300 million rounds |
| The unpacked payload | 256 MiB |
| XML nesting | 64 elements deep |

- The file and the key file are read whole into memory that is wiped
  afterwards. Nothing is written anywhere else, and the opened database is
  wiped from memory once the import is done.
- An empty `password` counts as none, for a database a key file alone
  opens.
- The header's key derivation settings are checked before any key is
  derived. A database asking for more is refused with "This database asks
  for more key derivation work than Vor allows…", before any of that work
  runs.
- A payload or nesting past its limit is refused as it is read.

**Where things land.** Each entry is saved like one a person saves into
that vault (`set_value`'s write, with its permission and size checks), and
each attachment is stored like an attachment is stored there: in the
private vault's own encrypted storage, or shared with the shared vault's
members. Shared attachments also keep private originals under
`Shared by me/`.

- **Keys.** An entry's key is its group path and title,
  `Work/Email/Gmail`, without the root group's name. In each name, `/` and
  every character a key cannot hold become `-` (a tab or line break becomes
  a space), the name is put in NFC, trimmed and cut to 96 bytes, and an
  empty one is `Untitled`. A key over 224 bytes drops its outermost folders
  until it fits.
- **Fields.** `UserName`, `Password`, `URL` and `Notes` become `username`,
  `password`, `url` and `notes`. KeePassXC's `otp` becomes `totp`, so its
  codes show. Without `otp`, KeePass 2's `TimeOtp-*` fields become one
  `totp` link,
  `otpauth://totp/KeePass?secret=…&algorithm=…&digits=…&period=…`. Empty
  ones are left out. Every other field keeps its name; one whose name is
  taken, or is `type`, gets ` (KeePass)` after it.
- **Nothing is written over.** A key the vault holds already, deleted ones
  included, or one an earlier entry of the same file took, keeps what it
  has: the entry is saved at `<key> (from KeePass)`, then
  `<key> (from KeePass 2)`, and so on. Importing the same file again is
  safe; everything arrives again under the next free names.
- **Skipped.** The recycle bin is skipped. An entry larger than one vault
  value (64 KiB of JSON) is skipped and listed, never cut short, and its
  attachments with it, counted. Only each entry's current version is
  imported.
- **Attachments.** Each becomes a file at `<entry key> - <file name>`.

It replies with what it did, by key and count only:

```json
{"kind": "imported", "entries": 7, "folders": 2, "attachments": 1,
 "renamed": [{"from": "Work/Email/Gmail", "to": "Work/Email/Gmail (from KeePass)"}],
 "recycle_bin": 1, "too_large": ["Huge notes"], "too_large_attachments": 1,
 "with_history": 1}
```

- `attachments` counts the files it started sharing; each is a file job
  like any other.
- Refusals say plainly what was wrong: the file is not a KeePass database,
  is in an older format, is damaged, too large, unpacks too large or nests
  too deeply; the password, the key file, or the two together do not open
  it. KDBX cannot tell a wrong password from a wrong key file, so with both
  given the refusal names both.
- A failure after some entries were saved says how many were, and they
  stay.
- No summary or refusal carries a field's text.

## `history` reply

`history` lists every version `key` keeps:

```json
{"kind": "history", "key": "Work/Email/GitHub",
 "versions": [{"number": 1, "revision": "<hex>", "author": "<device hex>",
               "saved": 1794520821, "kind": "value | file | deleted",
               "current": false, "replaced": [], "missing": 0,
               "clock": {"<device hex>": 1}, "arrival": "while_member"},
              {"number": 2, "revision": "<hex>", "author": "<device hex>",
               "saved": 1794520900, "kind": "value", "current": true,
               "replaced": [1, null], "missing": 0,
               "clock": {"<device hex>": 2, "<device hex>": 1},
               "arrival": "after_removal"}],
 "removed": 1, "erased": 0}
```

`versions` is every version the entry keeps, oldest first, each after the
versions it replaced. The desktop fetches the history of the entry it
shows, when it opens and after each change to the vault.

| Field | Meaning |
|---|---|
| `number` | Its place in the list. |
| `author` | The device that saved it. |
| `saved` | When, by that device's clock, in seconds since 1970. |
| `current` | Marks the entry's current versions. |
| `replaced` | The versions it replaced, by `number`, and `null` for one the owner removed. |
| `missing` | How many versions it replaced have not reached this device yet. Sync brings them, and until then the versions they replaced still show. |
| `clock` | For each device, how many of the entry's versions it had saved by this one. |
| `arrival` | `after_removal` when the version first reached this device after its author was no longer a member, so any current member could have sent it in that device's name; `while_member` otherwise. |
| `removed` (top level) | Versions the owner removed from the entry's history. |
| `erased` (top level) | The others this device erased from itself. |

`reveal` reads any version a history keeps, current or not: an old value
stays readable to every member until the owner removes it.

**The owner's history commands** ([pruning](DESIGN.md#pruning))

- `remove_versions`, `set_version_limit` and `set_retention` run only on
  the device holding the vault's authority key, the `admin` device, and are
  refused elsewhere with "Only the vault owner's device can remove old
  versions or change how many are kept, or for how long."
- `remove_versions` takes old versions only: a current version, or one the
  entry does not keep, is refused.
- `versions_kept` is the vault's setting, every version by default. Past
  its `limit`, the owner's device removes each entry's oldest versions that
  are no longer current.
- `retention` is the vault's period, forever by default. An earlier version
  leaves every device that many days after that device saw it replaced, and
  a deleted entry that many days after it saw it deleted. Current values
  always stay. A period outside 1 to 3650 days never decodes.
- `retention_preview` counts what a period would remove now, for the
  owner's confirm. Setting it removes that at once.
- **Both reach every device at its next sync and cannot be undone.**
- A new limit's prunes apply on the owner's device at once. The limit
  itself, and `set_onion_retention`, take effect when the committer commits
  the owner's approval, at once when the owner's device is the committer.
- The host runs each unlocked vault's history rules on this device once an
  hour, offline.

**Erasing from this device**
([how it works](DESIGN.md#erasing-from-one-device))

- `erase` and `erase_versions` run on any member device, read-only ones
  included, and change that device alone. Nothing about them is sent, and
  every other device keeps its copy.
- `erase` erases every version `key` keeps here once its current versions
  are `expected` (a stale set is refused as for a write).
- `erase_versions` erases old versions only. A current one is refused with
  "Only earlier versions can be erased one at a time. To erase the current
  version, erase the whole entry from this device."
- An erased version never comes back to this device: no sync sends it
  again, and a version that only erased versions name is erased as it
  arrives, while a later version building on one arrives as after the
  owner's removal.
- **Erasing cannot be undone.** The desktop asks first: "Erase your copy of
  “Work/Email/GitHub”? This erases it from this device only. Other people's
  copies and saved copies are unaffected.", and for a file this device
  shared, says that members can no longer download it from this device.
- Every completed download stays in the private vault.

**Sync outcomes, precisely.** These belong to a `checked` goal's `members`
([Sync](#sync)). None of them counts as a completed exchange.

- `received_changes` means this engine durably accepted new authenticated
  state from that peer after the goal began, but did not observe a complete
  exchange. It includes an inbound exchange with that peer during the goal.
  It does not claim the other device received this device's changes. Local
  edits, earlier goals and duplicate incoming payloads do not count.
- `work_limit` and `state_changed` name an observed work-limit or
  membership-state boundary. A closed transport alone cannot establish that
  reason.
- Lack of confirmation does not prove that data is missing: the desktop
  says "exchange unfinished", rather than asserting that the data transfer
  was incomplete.

A sync task that ends without publishing a terminal outcome reports
`failed` with "Sync stopped unexpectedly on this device. Press Sync to try
again." Its last progress message cannot keep `running` or `queued` alive.
This is distinct from a confirmed local-store failure, and a new Sync can
start.

## Private backups

`backup` uses the private vault's cancellable save jobs. It copies private
entries, history and stored attachments.

| `scope` | Also carries |
|---|---|
| `private_only` | Nothing more. |
| `{"include_vault_access": n}` | This member's MLS and transport catch-up credentials for shared vault `n`. One vault per archive, never shared contents, the shared database key or any other shared vault's. |
| `include_shared_access` | The catch-up checkpoint a home without shared vaults retains ([Private-only build](#private-only-build)). |

- The vault's committer device (yours, on a vault you started) cannot save
  that vault's access: a backup leaves out the committer's catch-up
  archive, so the request is refused. It can choose `private_only`.
- A pending join cannot supply membership credentials.
- Restoring an archive with shared access adds that shared vault to the new
  home, empty and offline.

**`restore_backup`** installs a fresh home at the chosen location.

- Its source can be renamed or moved: archives contain typed components and
  opaque object IDs, not original filesystem paths or local cleanup
  journals.
- The archived password and security-key requirements still apply. Use
  `unlock_with_key` or `unlock_with_recovery_code` when it returns
  `needs_factor`. Locking discards that pending challenge.
- Restoration verifies the archive and attachments before publishing the
  home. Existing homes are never overwritten.

**Shared recovery** starts with an empty database under a fresh storage key
and uses normal membership catch-up.

- It does not restore shared contents, network configuration or
  automatic-network toggles. Configure Tor for the new device before going
  online.
- A removed member cannot use recovery to bypass removal; stale credentials
  may require a new invitation.
- Private material stays usable.

## Private-only build

`vor-app` defaults to the `networked` feature. The same private commands
and storage implementation serve both profiles.

```sh
cargo build -p vor-app --no-default-features --bin vor-headless
cargo build -p vor-desktop --no-default-features --features security-keys
```

**What's different**

- `VaultName` has only `private`; `{"shared": n}` cannot be decoded.
- Membership, invitations, shared-vault creation, cross-vault copying,
  download and network commands are absent from the request enums.
- Pairing and bundles stay: a private-only home pairs with another computer
  and carries entries to and from it.
- Opening a home never opens its shared database or creates a shared
  session.
- Arti, Tor and the gossip transport are excluded from the production
  dependency tree. `scripts/check-offline-deps.py` and the separate CI
  build enforce this boundary.

**Its directory.** An open private-only directory has `status: "open"`, the
home's storage, protection and auto-lock settings, its usual `private`
entries/jobs projection, and `retained_shared_access`, indicating an
authenticated catch-up envelope is available for export. It has no `shared`
list. Closed, locked, missing-store and security-key challenge states
retain their usual meanings. The UI exposes private entries and backup
controls, with no shared vault or network controls.

**Shared access in backups**

- Restoring a backup with a Membership part retains that authenticated
  encrypted envelope without interpreting MLS state or installing a shared
  database.
- `include_shared_access` can export it again; `private_only` excludes it.
- A networked restore uses the existing membership restore/catch-up path.
  This never overrides removal, catch-up expiry or owner authorization.
- Original absolute paths are not archive contents: restore opens the
  selected source and uses the newly chosen destination.

The private-only unit suite runs separately with
`cargo test --locked -p vor-app --no-default-features --lib`; the default
networked integration suite remains under the normal workspace gate. **An
OS or hardware air gap is still needed when the whole machine must stay
offline.**

## `approval` reply

Every command that needs the vault's authority answers with a plan and
changes nothing ([how approvals go](DESIGN.md#approvals-as-built)):

```json
{"kind":"approval","approval":{"plan":"<hex>","heading":"…","lines":["…"],"factor":"password"|"security_key"}}
```

- `plan` is the digest of exactly what it approves.
- `approve` with that digest and the home's password signs it. When
  `factor` is `security_key`, use `approve_with_key` or
  `approve_with_recovery_code`.
- Another digest answers `PlanChanged`.
- A wrong password approves nothing and keeps the plan shown.
- A shared vault's directory entry carries `prunes_due`, how many old
  versions wait for `approve_due_prunes`.

The desktop page never sends these itself. It calls the `approve` command
with the digest, and Vor's secure window shows the plan and takes the
proof: the password, then a security key's PIN and touch, or the recovery
code when the person cancels the PIN. The page hears the reply, or `null`
when the person cancelled.
