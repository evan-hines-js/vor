// In-memory fake of the docs/APP_API.md command contract for UI-only specs.
// It checks every request the UI sends (required fields, unknown fields, key
// rules, reviewed revision sets) so contract drift fails fast without the Rust
// build. Real-client specs use backend.mjs; this fake never replaces them.
// Its request kinds, limits, alphabets and refusal texts come from the Rust
// source, so the fake cannot drift into a contract the app does not have.
import {isRustMessage, requestKinds, rustMatch, rustNumber, rustStrings} from './rust-source.mjs';

const commands = {
  create: {required: ['password'], optional: ['place']},
  create_shared: {optional: ['bridges', 'programs']},
  open: {required: ['password']},
  backup: {required: ['password', 'directory', 'name', 'scope']},
  restore_backup: {required: ['source', 'password'], optional: ['place']},
  join: {required: ['invitation'], optional: ['bridges', 'programs', 'dispatch_within_seconds']},
  drives: {},
  computer_check: {},
  bridges: {required: ['shared']},
  set_bridges: {required: ['shared', 'bridges', 'programs']},
  lock: {},
  change_password: {required: ['password', 'new_password']},
  unlock_with_key: {optional: ['pin']},
  unlock_with_recovery_code: {required: ['recovery_code']},
  add_security_key: {required: ['password', 'name'], optional: ['pin']},
  remove_security_key: {required: ['password', 'key']},
  create_recovery_code: {required: ['password']},
  forget_home: {required: ['password']},
  forget_shared: {required: ['shared', 'password']},
  set_auto_lock: {required: ['minutes']},
  set_appearance: {required: ['appearance']},
  set_cleaner: {required: ['cleaner']},
  test_cleaner: {required: ['cleaner']},
  suggest_cleaner: {},
  set_toggle: {required: ['shared', 'setting', 'on']},
  go_online: {required: ['shared']},
  go_offline: {required: ['shared']},
  list: {optional: ['since']},
  history: {required: ['vault', 'key']},
  retention_preview: {required: ['vault', 'retention']},
  sync: {required: ['shared']},
  cancel_sync: {required: ['shared']},
  set_value: {required: ['vault', 'key', 'value', 'expected'], optional: ['keep', 'attach']},
  entry_key: {required: ['title'], optional: ['folder']},
  delete: {required: ['vault', 'key', 'expected']},
  resolve: {required: ['vault', 'key', 'selected', 'expected']},
  remove_versions: {required: ['vault', 'key', 'revisions']},
  erase: {required: ['vault', 'key', 'expected']},
  erase_versions: {required: ['vault', 'key', 'revisions']},
  keep_history: {required: ['vault', 'key', 'expected']},
  set_onion_retention: {required: ['shared', 'retention']},
  set_version_limit: {required: ['vault', 'limit']},
  set_retention: {required: ['vault', 'retention']},
  copy_entry: {required: ['from', 'to', 'revision', 'key', 'expected']},
  entry: {required: ['vault', 'revision']},
  reveal: {required: ['vault', 'revision', 'field']},
  download: {required: ['shared', 'revision', 'file']},
  save_copy: {required: ['vault', 'revision', 'file', 'directory']},
  file_job_status: {required: ['vault', 'job']},
  cancel_file_job: {required: ['vault', 'job']},
  forget_file_job: {required: ['vault', 'job']},
  search: {required: ['query']},
  summaries: {required: ['vault']},
  totp: {required: ['vault', 'revision']},
  generate_password: {required: ['length', 'characters']},
  share: {required: ['shared', 'access']},
  members: {required: ['shared']},
  request_removal: {required: ['shared', 'device']},
  approve_removal: {required: ['shared', 'request']},
  mark_verified: {required: ['shared', 'device']},
  name_committer: {required: ['shared', 'device']},
  cancel_invitation: {required: ['shared', 'invitation']},
  import_keepass: {required: ['vault', 'database'], optional: ['password', 'key_file']},
  computers: {},
  bundles: {},
  show_bundle: {required: ['bundle']},
  pair_computer: {},
  receive_bundle: {required: ['from']},
  apply_bundle: {required: ['bundle'], optional: ['into']},
  discard_bundle: {required: ['bundle']},
  save_bundle: {required: ['bundle', 'directory']},
  mark_paired: {required: ['computer', 'name']},
  unpair: {required: ['computer']},
  send_entry: {required: ['vault', 'revision', 'computer']},
  keep_approvals: {required: ['shared', 'computer']},
  send_approval_requests: {required: ['shared']},
  approval_plan: {required: ['plan']},
  confirm_approval: {required: ['plan']},
  cancel_approval: {required: ['plan']},
  approve: {required: ['plan', 'password']},
  approve_with_key: {required: ['plan', 'password'], optional: ['pin']},
  approve_with_recovery_code: {required: ['plan', 'password', 'recovery_code']},
  approve_due_prunes: {required: ['vault']},
  shortcuts: {},
  about: {},
  set_pinned: {required: ['vault', 'key', 'pinned']},
  mark_used: {required: ['vault', 'key']},
};

// The table holds exactly the requests vor-app decodes.
{
  const decoded = requestKinds(), modeled = Object.keys(commands);
  const missing = decoded.filter(kind => !(kind in commands)), stale = modeled.filter(kind => !decoded.includes(kind));
  if (missing.length || stale.length) {
    throw new Error(`contract engine table differs from vor-app's requests: missing [${missing}], not decoded [${stale}]`);
  }
}

// A refusal in the words the app refuses with; text no Rust crate spells
// is the fake's own invention and fails loudly.
function refusal(text) {
  if (!isRustMessage(text)) throw new Error(`contract engine refuses with text the app never says: ${text}`);
  return new Error(text);
}

// The most shared vaults one home holds, as the vault crate says.
const mostSharedVaults = rustNumber('crates/vor-vault/src/home.rs', /pub const MAX_SHARED_VAULTS: u8 = (\d+);/);
// A shared vault's number, as every request that reaches the network names it.
const sharedNumber = value => Number.isInteger(value) && value >= 0 && value <= 0xffffffff;
// A vault as a request names it: "private", or {"shared": n}.
const vaultName = value => value === 'private'
  || (value !== null && typeof value === 'object' && Object.keys(value).length === 1 && sharedNumber(value.shared));
const generationOf = value => {
  const {vault, files, ...rest} = value ?? {};
  return !Object.keys(rest).length && Number.isInteger(vault) && (files === null || Number.isInteger(files));
};

export function contractViolation(request) {
  const spec = commands[request?.kind];
  if (!spec) return `unknown command ${JSON.stringify(request?.kind)}`;
  const allowed = new Set(['kind', ...(spec.required ?? []), ...(spec.optional ?? [])]);
  for (const field of Object.keys(request)) if (!allowed.has(field)) return `${request.kind}: unknown field ${field}`;
  for (const field of spec.required ?? []) if (!(field in request)) return `${request.kind}: missing field ${field}`;
  if ('key' in request && typeof request.key !== 'string') return `${request.kind}: key must be a string`;
  for (const field of ['vault', 'from', 'to']) {
    if (field in request && !vaultName(request[field])) return `${request.kind}: ${field} must be "private" or {"shared": n}`;
  }
  if ('shared' in request && !sharedNumber(request.shared)) return `${request.kind}: shared must be a shared vault's number`;
  if (request.kind === 'set_value' && 'attach' in request && !(Array.isArray(request.attach)
    && request.attach.every(item => item && typeof item.field === 'string' && typeof item.source === 'string' && Object.keys(item).length === 2))) {
    return 'set_value: attach is a list of {field, source}';
  }
  if ('expected' in request && !(Array.isArray(request.expected) && request.expected.every(item => typeof item === 'string'))) {
    return `${request.kind}: expected must be a revision list`;
  }
  if ('since' in request) {
    const since = request.since;
    const named = Array.isArray(since) && since.every(item => item && Object.keys(item).length === 2
      && vaultName(item.vault) && generationOf(item.generation));
    const once = named && new Set(since.map(item => JSON.stringify(item.vault))).size === since.length;
    if (!once) return `${request.kind}: since must list each vault once with a generation a directory named`;
  }

  if ('place' in request) {
    const {kind, root, ...rest} = request.place ?? {};
    const valid = Object.keys(rest).length === 0
      && ((kind === 'this_computer' && root === undefined) || (kind === 'drive' && typeof root === 'string' && root));
    if (!valid) return `${request.kind}: place must be this_computer or a drive root`;
  }
  return null;
}

// How many pins and last used entries one vault keeps, as the app says.
const mostPinned = rustNumber('crates/vor-app/src/shortcuts.rs', /pub const MOST_PINNED: usize = (\d+);/);
const mostRecent = rustNumber('crates/vor-app/src/shortcuts.rs', /pub const MOST_RECENT: usize = (\d+);/);
// Field values never participate in name search.
const longestQuery = rustNumber('crates/vor-app/src/fields.rs', /pub const LONGEST: usize = (\d+);/);
const generator = 'crates/vor-app/src/generator.rs';
const alphabets = Object.fromEntries(['Letters', 'Digits', 'Symbols'].map(set =>
  [set.toLowerCase(), rustStrings(generator, new RegExp(`Self::${set} => b("[^"]*")`))[0]]));
const passwordLength = {shortest: rustNumber(generator, /pub const SHORTEST: usize = (\d+);/), longest: rustNumber(generator, /pub const LONGEST: usize = (\d+);/)};
const longestKey = rustNumber('crates/vor-core/src/vault.rs', /pub const MAX_SECRET_NAME_BYTES: usize = (\d+);/);
const longestAutoLock = rustMatch('crates/vor-app/src/auto_lock.rs', /const LONGEST: u16 = ([\d *]+);/).split('*').reduce((product, factor) => product * Number(factor), 1);
// The appearances the app keeps, its enum's variants in lowercase.
// A cleaner as the app takes it: a full program path and its arguments.
function cleanerOf(cleaner) {
  const {program, arguments: args, ...rest} = cleaner ?? {};
  if (Object.keys(rest).length || typeof program !== 'string' || !Array.isArray(args) || !args.every(arg => typeof arg === 'string')) throw refusal('Invalid command');
  if (!program.startsWith('/')) throw refusal('Give the cleaner program’s full path, such as /usr/bin/exiftool.');
  return {program, arguments: [...args]};
}
const appearances = [...rustMatch('crates/vor-app/src/appearance.rs', /pub enum Appearance \{([^}]*)\}/)
  .matchAll(/^ {4}([A-Z][A-Za-z]*),/gm)].map(([, variant]) => variant.toLowerCase());

// Like the core's EntryPath, in the order it checks, with the app's words.
// Hidden characters stand for the core's whole visible-text rule.
function keyRefusal(key) {
  if (!key) return 'Enter a key path, like Work/Email/GitHub.';
  if (Buffer.byteLength(key) > longestKey) return `Keep the key path to ${longestKey} bytes or fewer.`;
  const segments = key.split('/');
  if (segments.some(segment => !segment)) return 'Every part between “/” needs a name.';
  if (segments.some(segment => segment === '.' || segment === '..')) return '“.” and “..” cannot be used as names.';
  if (/[\u0000-\u001f\u007f-\u009f]/.test(key) || key.normalize('NFC') !== key) {
    return 'Remove characters that do not show, such as tabs, line breaks or direction marks, and type each accented letter as one character.';
  }
  return null;
}

// Like the adapter: every line must look like a bridge. Missing text is empty.
function bridgeSettings({bridges = '', programs = ''}) {
  const lines = bridges.split('\n').map(line => line.trim());
  const bad = lines.findIndex(line => line && !/^(Bridge )?(obfs4|snowflake|webtunnel )?.*\d+\.\d+\.\d+\.\d+:\d+ [0-9A-F]{40}/.test(line));
  if (bad >= 0) throw refusal(`Bridge line ${bad + 1} is not a bridge Vor can use. Copy it exactly as you received it.`);
  return {bridges: lines.filter(Boolean).join('\n'), programs: programs.trim()};
}

// Every home this module makes, so each shared vault it starts has a group
// of its own across engines.
let homesMade = 0;

// `shares: 'held'` keeps every file being added encrypting until a spec
// moves it on with `progress`, `finishShare` or `failShare`; otherwise it is
// added at once. `drives` are the mounted drives, each `{name, root,
// removable}`: a home made on a removable one says so. Like the desktop, a
// home holds a private vault and up to eight shared vaults, each started or
// joined, each with its own number, entries, network and state; what other
// members do arrives in the shared vault a hook names.
// `alone`: every shared vault holds only this device, as a new vault does
// before anyone joins.
// `exiftool` is where this computer's PATH holds exiftool, or null.
export function contractEngine({role = 'admin', transport = true, shares = 'instant', drives = [], awaiting = [], alone = false, exiftool = null} = {}) {
  const home = ++homesMade;
  let storage = 'private', storeLost = false;
  const kept = place => place?.kind === 'drive'
    ? (drives.find(drive => drive.root === place.root) ?? (() => { throw refusal('That drive is no longer plugged in. Plug it in and try again.'); })()).removable ? 'removable' : 'private'
    : 'private';
  // `status` is the home's: closed, locked, needs_factor, store_lost or open.
  let status = 'closed', rev = 0, jobId = 0, password = null, autoLock = 10, appearance = 'system', cleaner = null;
  // `refusals` holds the text of every request the fake refused, in order.
  const violations = [], calls = [], refusals = [];
  const local = 'a'.repeat(64), peer = 'b'.repeat(64);
  // A vault's entries, earlier versions, file jobs, and generation, which
  // like the core's moves with every change to its entries; `device` is this
  // device in it.
  const store = device => ({entries: new Map(), earlier: new Map(), jobs: [], generation: {vault: 0, files: 0}, built: null, device, pinned: [], recent: []});
  const privateVault = store(local);
  // Like the core: each shared vault has this device's own device keys,
  // a member of its own, and its own phase, network, Sync and settings,
  // every toggle off until it is turned on.
  const sharedVault = (number, phase, group) => ({...store(number === 0 ? local : `a${number.toString(16)}`.repeat(32)),
    number, phase, group, peer: number === 0 ? peer : `b${number.toString(16)}`.repeat(32),
    online: false, sync: {kind: 'idle'}, toggles: {auto_sync: false, auto_download: false, online_on_open: false},
    bridges: {bridges: '', programs: ''}, onionRetention: {kind: 'indefinite'}, lastReached: null, pending: [], joinApproved: false});
  // The home's shared vaults, each at its number.
  let shareds = [];
  const toggleNames = ['auto_sync', 'auto_download', 'online_on_open'];
  // The vault a request acts on.
  let acting = privateVault;
  const within = (vault, act) => {
    const previous = acting;
    acting = vault;
    try { return act(); } finally { acting = previous; }
  };
  // The software security keys: `plugged` is the key in the USB port now,
  // `{seed, pin}`; `keys` are the vault's, `{name, id, pin}`, each id its
  // seed. A recovery code is kept as the text shown once.
  let plugged = null, refusesTouch = false, recoveryCode = null;
  // Whether the person forgot the home on this device.
  let erased = false;
  const keys = [];
  const keyed = () => keys.length >= 2 || (keys.length >= 1 && recoveryCode !== null);
  const protection = () => ({unlock: keyed() ? 'password_and_factor' : 'password', keys: keys.map(key => ({...key})), recovery_code: recoveryCode !== null});
  const touch = () => {
    if (!plugged) throw refusal('No security key is plugged in. Plug it in and try again.');
    if (refusesTouch) { refusesTouch = false; throw refusal('The security key was not touched in time. Try again and touch it when it blinks.'); }
  };
  const checkPin = pin => {
    if (pin !== undefined && !plugged.pin) throw refusal('This security key has no PIN. Leave the PIN empty.');
    if (pin !== undefined && pin !== plugged.pin) throw refusal('That PIN is wrong.');
  };
  const currentPassword = given => {
    if (given !== password) throw refusal('That is not this vault\'s current password. Nothing was changed.');
  };
  // Like the app: what needs the vault's authority becomes the open home's
  // one shown plan, approved only in Vor's secure window with a fresh proof
  // (the password, and a security key or the recovery code once the home
  // has them). `apply` is what the approval does.
  let shownPlan = null, plansShown = 0;
  const planChanged = () => refusal('What you were asked to approve changed, or was already approved. Nothing was approved. Review it again.');
  const toApprove = (vault, lines, apply) => {
    const plan = (++plansShown).toString(16).padStart(64, '0');
    const name = vault === privateVault ? 'your private vault' : `shared vault ${vault.number + 1}`;
    const heading = lines.length === 1 ? `Approve for “${name}”` : `Approve ${lines.length} changes for “${name}”`;
    shownPlan = {plan, apply, approval: {plan, heading, lines, requirement: 'authenticate', factor: keyed() ? 'security_key' : 'password'}};
    return {kind: 'approval', approval: structuredClone(shownPlan.approval)};
  };
  const deviceWords = device => `device ${device.slice(0, 8)}`;
  const notApproved = () => refusal('That security key or recovery code does not open this vault. Nothing was approved.');
  const proven = request => {
    if (request.password !== password) throw refusal('That is not your password. Nothing was approved.');
    if (request.kind === 'approve') {
      if (keyed()) throw refusal('This vault approves only with one of its security keys or its recovery code. Nothing was approved.');
      return;
    }
    if (request.kind === 'approve_with_recovery_code') {
      const typed = request.recovery_code.toUpperCase().replace(/[\s-]/g, '');
      if (recoveryCode === null || typed !== recoveryCode.replace(/-/g, '')) throw notApproved();
      return;
    }
    if (!plugged) throw refusal('No security key is plugged in. Plug it in and try again.');
    const key = keys.find(other => other.id === plugged.seed);
    if (!key) throw notApproved();
    if (key.pin && request.pin === undefined) throw refusal('This security key needs its PIN.');
    checkPin(request.pin);
    touch();
  };
  // How every shared vault's network and peer behave, as the hooks set them.
  let address = 'reachable', silence = null, network = null;
  const revision = () => (++rev).toString(16).padStart(16, '0');
  // Every document version set_value saved, as a history keeps it.
  const saving = new Map();
  const current = key => acting.entries.get(key) ?? [];
  // Like the core: a locked vault, or one still waiting to be let in, refuses.
  const unopened = vault => refusal(vault?.phase === 'joining' ? 'this device is waiting for access approval' : 'vault is locked');
  const homeOpen = () => status === 'open';
  const noSuchVault = () => refusal('This home holds no shared vault by that number. Start one or join one first.');
  // The pairing offers the open home made, its whole outbox.
  let offers = [];
  let nextShared = 0;
  const homeOrRefuse = () => { if (!homeOpen()) throw refusal('Open a vault first'); };
  const fullHome = () => refusal(`This home already holds ${mostSharedVaults} shared vaults, the most one home keeps. Nothing was added.`);
  // The vault a request names: "private", or {"shared": n}. The open home
  // refuses a number it holds no shared vault at.
  const storeOf = wire => {
    if (wire === 'private') return privateVault;
    const vault = shareds.find(vault => vault.number === wire.shared) ?? null;
    if (homeOpen() && !vault) throw noSuchVault();
    return vault;
  };
  // The vault `vault` of the open home, when this request may use it.
  const open = vault => {
    if (!homeOpen()) throw refusal('Open a vault first');
    if (vault !== privateVault && vault.phase !== 'unlocked') throw unopened(vault);
    return vault;
  };
  // The open home's shared vault `vault`, once it is let in.
  const unlocked = vault => {
    if (!homeOpen() || vault?.phase !== 'unlocked') throw unopened(vault);
    return vault;
  };
  // The vault a hook names, as a request names it.
  const hooked = wire => {
    const vault = storeOf(wire);
    if (!vault) throw new Error(`the home holds no vault ${JSON.stringify(wire)}`);
    return vault;
  };
  // Like the core, opening takes online each shared vault whose setting says so.
  const opened = () => {
    status = 'open';
    for (const vault of shareds) vault.online = vault.toggles.online_on_open;
    return directory();
  };
  const offline = () => { for (const vault of shareds) vault.online = false; };
  function history(key) {
    const versions = current(key);
    return [...(acting.earlier.get(key) ?? []).map(v => ({...v, current: false})), ...versions.map(v => ({...v, current: true}))]
      .map((v, index, all) => ({number: index + 1, revision: v.revision, author: v.author ?? acting.device, saved: 1794520800 + index,
        kind: v.kind, current: v.current, replaced: all.length > versions.length && index ? [index] : [], missing: 0,
        clock: {[v.author ?? acting.device]: 1}, arrival: v.arrival ?? 'while_member'}));
  }
  // Like the core: an entry whose every current version is another
  // device's deletion, whose history the person has not kept, is a notice.
  const notice = versions => versions.every(v => v.kind === 'deleted' && (v.author ?? acting.device) !== acting.device) && versions.some(v => !v.kept)
    ? {notice: {by: versions[0].author}} : {};
  // A version as the list shows it, including opaque attachments.
  function shownVersion(v) {
    if (v.kind === 'value') return {revision: v.revision, kind: 'value', files: (v.files ?? []).map(({field: _field, ...file}) => ({...file}))};
    return {revision: v.revision, kind: v.kind};
  }
  let fileCount = 0;
  // What each held share writes once its encryption finishes, by its job.
  const writers = new Map();
  const fileId = () => (++fileCount).toString(16).padStart(64, '0');
  // A file this device stores, as a version of the acting vault carries it.
  const ownFile = (name, size) => ({id: fileId(), name, size, here: 'stored', from: acting.device});
  function keepDownload(file) {
    if (file.here === 'private') return;
    let key = `Downloads/${file.name}`, suffix = 2;
    while (privateVault.entries.has(key)) key = `Downloads/${file.name} (${suffix++})`;
    within(privateVault, () => privateVault.entries.set(key, [{revision: revision(), kind: 'value', value: {},
      files: [{...ownFile(file.name, file.size), field: 'file'}]}]));
    file.here = 'private';
  }
  function rows() {
    return [...acting.entries].map(([key, versions]) => ({key,
      can_change: acting === privateVault || ['admin', 'read_write'].includes(role)
        || (role === 'contributor' && versions.every(v => (v.author ?? acting.device) === acting.device)),
      selection: versions.length > 1 ? {kind: 'conflict'} : {kind: 'single', revision: versions[0].revision},
      versions: versions.map(shownVersion),
      revisions: versions.map(v => v.revision), history_kept: versions.every(v => v.kind === 'deleted' && v.kept), ...notice(versions)}));
  }
  // Shared vault `vault`'s part of the directory, with its own network and state.
  function sharedPart(vault, since) {
    const reached = network ?? {kind: 'ready', address};
    const serving = transport && vault.online;
    const part = {shared: vault.number, connectivity: serving ? reached : {kind: 'offline'}, sync: vault.sync,
      file_hosting: serving && vault.phase === 'unlocked' ? 'serving' : 'offline', status: vault.phase};
    if (vault.phase === 'joining') return {...part, toggles: {online_on_open: vault.toggles.online_on_open}, join_code: '0123 4567 8901 2345 6789 0123'};
    return {...part, role, onion_retention: vault.onionRetention, toggles: {...vault.toggles},
      versions_kept: {kind: 'all'}, last_reached: vault.lastReached,
      file_jobs: vault.jobs.map(job => structuredClone(job)),
      this_device: vault.device, member_devices: alone ? [vault.device] : [vault.device, vault.peer],
      ...within(vault, () => shownEntries(since))};
  }
  // `since` lists the generation an earlier directory named for each vault.
  function directory(since = []) {
    const of = vault => since.find(item => storeOf(item.vault) === vault)?.generation ?? null;
    if (status === 'needs_factor') return {kind: 'directory', status, keys: keys.map(key => ({...key})), recovery_code: recoveryCode !== null};
    if (!homeOpen()) return {kind: 'directory', status};
    return {kind: 'directory', status, storage, protection: protection(), auto_lock_minutes: autoLock, appearance, cleaner: structuredClone(cleaner),
      private: within(privateVault, () => ({file_jobs: acting.jobs.map(job => structuredClone(job)), ...shownEntries(of(privateVault))})),
      shared: shareds.map(vault => sharedPart(vault, of(vault)))};
  }
  function shownEntries(since) {
    const listed = rows();
    const fingerprint = JSON.stringify([listed, [...acting.earlier]]);
    if (fingerprint !== acting.built) {
      acting.built = fingerprint;
      acting.generation = {vault: acting.generation.vault + 1, files: 0};
    }
    const generation = acting.generation;
    const unchanged = since?.vault === generation.vault && since?.files === generation.files;
    return {generation: {...generation}, entries: unchanged ? 'unchanged' : listed};
  }
  function checkReviewed(key, expected) {
    const saved = current(key).map(v => v.revision).sort();
    if (JSON.stringify(saved) !== JSON.stringify([...expected].sort())) throw refusal('secret revisions changed; read and resolve the current versions');
  }
  function members(vault) {
    const committer = vault.committer ?? (role === 'admin' ? vault.device : vault.peer);
    return {kind: 'members', membership: {local: vault.device, committer, authority: role === 'admin', awaiting: role === 'admin' ? structuredClone(awaiting) : [], members: alone ? [{device: vault.device, role}] : [{device: vault.device, role}, {device: vault.peer, role: 'read_write'}], pending: vault.pending}};
  }
  // A download is named by the shared copy it receives, so asking again
  // names the same job; shares and saved copies by their count.
  function job(name, file, direction, jobStatus, download) {
    const id = direction === 'receiving'
      ? `download-${[...download].map(c => c.charCodeAt(0).toString(16).padStart(2, '0')).join('').padEnd(64, '0').slice(0, 64)}`
      : `${direction === 'sharing' ? 'share' : 'save'}-${++jobId}`;
    const index = acting.jobs.findIndex(item => item.job === id);
    const item = {job: id, name, file, direction, status: jobStatus};
    if (index === -1) acting.jobs.push(item);
    else acting.jobs[index] = item;
    return {kind: 'file_job', ...structuredClone(item)};
  }
  // The vault a file is being added to at `key`, and its share job.
  const sharing = key => {
    for (const vault of [privateVault, ...shareds]) {
      const item = vault.jobs.findLast(other => other.name === key && other.direction === 'sharing');
      if (item) return {vault, item};
    }
    throw new Error(`no file is being added at ${key}`);
  };
  // The 2FA code every secret shows now, and the seconds it stays current.
  let totpNow = {code: '492039', remaining: 30}, generated = 0;
  // An entry's fields as the core keeps them: an ordered list, each plain,
  // secret or a 2FA code. A flat object a test seeds becomes secret fields.
  const kinds = ['plain', 'secret', 'totp', 'json'];
  // Like the file layer's decoder: a json field's text is one JSON value.
  const isJsonText = text => { try { JSON.parse(text); return true; } catch { return false; } };
  const toFields = value => Array.isArray(value) ? value
    : Object.entries(value ?? {}).map(([name, text]) => ({name, kind: 'secret', value: text}));
  const flat = fields => Object.fromEntries(toFields(fields).map(field => [field.name, field.value]));
  const isDraft = value => value !== null && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).sort().join() === 'fields,files' && Array.isArray(value.fields) && Array.isArray(value.files)
    && value.fields.every(field => field && typeof field.name === 'string' && kinds.includes(field.kind)
      && Object.keys(field).sort().join() === (('kept' in field) ? 'kept,kind,name' : 'kind,name,value')
      && typeof (field.kept ?? field.value) === 'string')
    && value.files.every(file => file && Object.keys(file).join() === 'kept' && typeof file.kept === 'string');
  // Like the core, an earlier version stays readable until it is removed.
  const findValue = revision => {
    for (const versions of [...acting.entries.values(), ...acting.earlier.values()]) for (const v of versions) {
      if (v.revision !== revision) continue;
      if (v.kind !== 'value') throw refusal('This version was deleted');
      return toFields(v.value);
    }
    throw refusal('entry revision not found');
  };
  // The file `id` of version `revision`, with the key that holds it.
  const fileOf = (revision, id) => {
    for (const [key, versions] of acting.entries) for (const v of versions) {
      if (v.revision !== revision) continue;
      const file = (v.files ?? []).find(item => item.id === id);
      if (file && file.id === id) return {key, version: v, file};
    }
    throw refusal('entry revision not found');
  };
  const shortcutsReply = () => ({kind: 'shortcuts', vaults: [privateVault, ...shareds].map(vault => ({
    vault: vault === privateVault ? 'private' : {shared: vault.number}, pinned: [...vault.pinned], recent: [...vault.recent]}))});
  const engine = {
    // The owner lets in every shared vault this home is joining.
    approveJoin() { for (const vault of shareds) if (vault.phase === 'joining') vault.joinApproved = true; },
    calls,
    refusals,
    violations,
    // Simulate how far this device's address has spread: reachable, publishing or unavailable.
    addressReach(reach) { address = reach; },
    // Simulate the peer not answering a Sync for this many seconds.
    peerSilent(seconds) { silence = seconds; },
    // Simulate the connectivity an open vault reports, as the network
    // lifecycle and the address watchdog move it.
    network(connectivity) { network = connectivity; },
    // Simulate `count` older versions of this entry of `vault`, each
    // replacing the one before, which its current version replaced.
    olderVersions(vault, key, count) {
      hooked(vault).earlier.set(key, Array.from({length: count}, (_, index) => ({revision: revision(), kind: 'value', value: {password: `older ${index + 1}`}})));
    },
    // Simulate a version saved separately on another device.
    concurrent(vault, key, value) { within(hooked(vault), () => acting.entries.set(key, [...current(key), {revision: revision(), kind: 'value', value}])); },
    // Simulate a version another device saved separately before every
    // current one, arriving after them: like the core, the history places
    // it before them, so their numbers move up by one.
    concurrentEarlier(vault, key, value) { within(hooked(vault), () => acting.entries.set(key, [{revision: revision(), kind: 'value', value}, ...current(key)])); },
    // Simulate the other member of `vault` deleting `key`: its deletion
    // arrives as the entry's one current version.
    deletedByPeer(vault, key) {
      within(hooked(vault), () => {
        acting.earlier.set(key, [...(acting.earlier.get(key) ?? []), ...current(key)]);
        acting.entries.set(key, [{revision: revision(), kind: 'deleted', author: acting.peer}]);
      });
    },
    // Simulate a version by a removed device that a current member relayed
    // to this device after it applied that removal.
    afterRemoval(vault, key, value) { within(hooked(vault), () => acting.entries.set(key, [...current(key), {revision: revision(), kind: 'value', value, author: 'c'.repeat(64), arrival: 'after_removal'}])); },
    // A held file being added at `key` has encrypted `done` of its bytes.
    progress(key, done) { const {item} = sharing(key); item.status = {...item.status, done}; },
    // Its encryption finished: the entry is written.
    finishShare(key) {
      const {vault, item} = sharing(key);
      within(vault, () => {
        acting.entries.set(key, [writers.get(item.job)()]);
        item.status = {kind: 'shared', revision: current(key)[0].revision};
      });
    },
    failShare(key, error) { sharing(key).item.status = {kind: 'failed', error}; },
    // Simulate an opaque file the other member of `vault` shared.
    incoming(vault, key, name) {
      const into = hooked(vault);
      const file = {id: fileId(), name, size: 4321, here: 'absent', from: into.peer};
      into.entries.set(key, [{revision: revision(), kind: 'value', value: {}, files: [{...file, field: 'file'}], author: into.peer}]);
    },
    // Simulate the clock reaching a 2FA `code` that stays current for
    // `remaining` seconds.
    totp(code, remaining) { totpNow = {code, remaining}; },
    // The whole document a version of `vault` holds, as the vault keeps it.
    saved(vault, revision) { return flat(structuredClone(within(hooked(vault), () => findValue(revision)))); },
    // The fields of that version in order, each with its kind.
    savedFields(vault, revision) { return structuredClone(within(hooked(vault), () => findValue(revision))); },
    // Plug a software security key into the USB port: `pin` is its PIN.
    plugKey(seed, {pin} = {}) { plugged = {seed, pin}; },
    unplugKey() { plugged = null; },
    // The next touch the key asks for is not given.
    refuseTouch() { refusesTouch = true; },
    // The drive holding the open vault is pulled out.
    pullOutDrive() { storeLost = true; },
    plugInDrive() { storeLost = false; },
    async invoke(request) {
      calls.push(request);
      // Like the core, one leading and one trailing "/" are dropped.
      if (typeof request?.key === 'string') request = {...request, key: request.key.replace(/^\//, '').replace(/\/$/, '')};
      const violation = contractViolation(request);
      if (violation) { violations.push(violation); throw new Error(`contract violation: ${violation}`); }
      // Each vault the request names.
      const target = 'shared' in request ? storeOf({shared: request.shared}) : null;
      for (const field of ['vault', 'from', 'to']) if (field in request) request = {...request, [field]: storeOf(request[field])};
      for (const item of request.since ?? []) storeOf(item.vault);
      acting = request.vault ?? target ?? privateVault;
      if ('key' in request) {
        const refused = keyRefusal(request.key);
        if (refused) throw refusal(refused);
      }
      // Like the core, an open vault whose files went away locks, and the
      // request that found it is refused.
      if (storeLost && homeOpen()) {
        status = 'store_lost';
        for (const vault of shareds) { vault.online = false; vault.sync = {kind: 'idle'}; }
        throw refusal('This vault\'s files went away, so Vor locked it and saved nothing. If the vault is on a drive, plug the drive back in and unlock it again.');
      }
      switch (request.kind) {
        case 'list': return directory(request.since ?? []);
        case 'history':
          open(request.vault);
          // Like the core, a key with no versions has an empty history.
          return {kind: 'history', key: request.key, versions: history(request.key), removed: 0, erased: acting.erased?.get(request.key) ?? 0};
        case 'drives': return {kind: 'drives', drives: drives.map(({name, root}) => ({name, root}))};
        // Like a computer whose swap Vor stays out of.
        case 'computer_check': return {kind: 'computer', exposed: false, summary: 'Vor\'s memory stays out of swap on this computer.', findings: ['Vor and its window run in a group the system never swaps.', 'This computer has no swap.', 'Hibernation is off.']};
        // Like the core, a new home has no shared vault yet, and every vault
        // of it is offline.
        case 'create': erased = false; storage = kept(request.place); password = request.password; status = 'open'; shareds = []; nextShared = 0; return directory();
        // Like the core: the next free number, offline, owned here.
        case 'create_shared': {
          if (!homeOpen()) throw refusal('Open a vault first');
          if (shareds.length >= mostSharedVaults) throw fullHome();
          const bridges = bridgeSettings(request);
          const vault = sharedVault(nextShared++, 'unlocked', `contract-${home}-${nextShared}`);
          vault.bridges = bridges;
          shareds.push(vault);
          return directory();
        }
        case 'open': {
          if (erased || (password !== null && request.password !== password)) throw refusal('No vault on this computer or its drives opens with this password.');
          if (keyed()) { status = 'needs_factor'; return directory(); }
          return opened();
        }
        case 'unlock_with_key': {
          if (status !== 'needs_factor') throw refusal('Enter the vault\'s password first.');
          if (!plugged) throw refusal('No security key is plugged in. Plug it in and try again.');
          const key = keys.find(other => other.id === plugged.seed);
          if (!key) throw refusal('This security key was not added to this vault.');
          if (key.pin && request.pin === undefined) throw refusal('This security key needs its PIN.');
          checkPin(request.pin);
          touch();
          return opened();
        }
        case 'unlock_with_recovery_code': {
          if (status !== 'needs_factor') throw refusal('Enter the vault\'s password first.');
          const typed = request.recovery_code.toUpperCase().replace(/[\s-]/g, '');
          if (recoveryCode === null || typed !== recoveryCode.replace(/-/g, '')) throw refusal('That security key or recovery code does not unlock this vault.');
          return opened();
        }
        case 'add_security_key':
          if (!homeOpen()) throw unopened(null);
          currentPassword(request.password);
          touch(); checkPin(request.pin);
          if (keys.some(key => key.id === plugged.seed)) throw refusal('That security key is already added to this vault.');
          keys.push({name: request.name.trim(), id: plugged.seed, pin: request.pin !== undefined});
          return directory();
        case 'remove_security_key': {
          if (!homeOpen()) throw unopened(null);
          currentPassword(request.password);
          const index = keys.findIndex(key => key.id === request.key);
          if (index < 0) throw refusal('That security key was never added to this vault.');
          const left = keys.length - 1;
          if (keyed() && !(left >= 2 || (left >= 1 && recoveryCode !== null))) {
            throw refusal('This vault would be left with a single security key and no recovery code, so losing that key would lose the vault. Add another key or create a recovery code first.');
          }
          keys.splice(index, 1);
          return directory();
        }
        case 'create_recovery_code':
          if (!homeOpen()) throw unopened(null);
          currentPassword(request.password);
          recoveryCode = Array.from({length: 10}, (_, group) => `${'ABCDEFGHJK'[group]}${group}${group}${group}${group}`).join('-');
          return {kind: 'recovery_code', recovery_code: recoveryCode};
        // Like the core: every vault's network stops, and every vault goes.
        case 'forget_shared':
          if (!homeOpen()) throw unopened(null);
          currentPassword(request.password);
          shareds = shareds.filter(vault => vault !== target);
          return directory();
        case 'forget_home':
          if (!homeOpen()) throw unopened(null);
          currentPassword(request.password);
          offline();
          erased = true; status = 'closed'; shareds = [];
          return directory();
        case 'change_password':
          if (!homeOpen()) throw unopened(null);
          currentPassword(request.password);
          password = request.new_password;
          return directory();
        case 'set_onion_retention': {
          unlocked(target);
          if (role !== 'admin') throw refusal('Only the owner can change how long old onion addresses stay available.');
          const retention = request.retention;
          if (!retention || !['indefinite', 'days'].includes(retention.kind) || (retention.kind === 'days' && (!Number.isInteger(retention.days) || retention.days < 1 || retention.days > 65535))) throw refusal('Invalid command');
          if (JSON.stringify(target.onionRetention) === JSON.stringify(retention)) return directory();
          return toApprove(target, [retention.kind === 'days'
            ? `Keep hosting old addresses for ${retention.days} days after members move on.`
            : 'Keep hosting old addresses until every member has moved on.'],
          () => { target.onionRetention = structuredClone(retention); });
        }
        case 'set_auto_lock':
          if (!homeOpen()) throw unopened(null);
          if (!Number.isInteger(request.minutes) || request.minutes < 1 || request.minutes > longestAutoLock) throw refusal('Auto-lock must be between 1 minute and 1 day.');
          autoLock = request.minutes;
          return directory();
        case 'set_appearance':
          if (!homeOpen()) throw unopened(null);
          if (!appearances.includes(request.appearance)) throw refusal('Invalid command');
          appearance = request.appearance;
          return directory();
        // Like the core: going online on open works while joining; the
        // other toggles need an unlocked vault.
        case 'set_toggle':
          if (!toggleNames.includes(request.setting)) throw refusal('Invalid command');
          if (!(homeOpen() && (target.phase === 'unlocked' || (target.phase === 'joining' && request.setting === 'online_on_open')))) throw unopened(target);
          if (typeof request.on !== 'boolean') throw refusal('Invalid command');
          target.toggles[request.setting] = request.on;
          return directory();
        // Like the core: each shared vault goes online and offline on its own.
        case 'go_online':
          if (!homeOpen()) throw unopened(target);
          target.online = true; return directory();
        case 'go_offline':
          if (target) { target.online = false; target.sync = {kind: 'idle'}; }
          return directory();
        // Like the core: the next free number, online to reach the owner.
        case 'join': {
          if (!homeOpen()) throw refusal('Open a vault first');
          const invitation = JSON.parse(request.invitation);
          const group = typeof invitation?.group === 'string' ? invitation.group : null;
          if (group !== null && shareds.some(vault => vault.group === group)) throw refusal('This home already holds that shared vault. Nothing was added.');
          if (shareds.length >= mostSharedVaults) throw fullHome();
          const bridges = bridgeSettings(request);
          const vault = sharedVault(nextShared++, 'joining', group);
          vault.bridges = bridges; vault.online = true;
          shareds.push(vault);
          return directory();
        }
        case 'lock': status = status === 'needs_factor' ? 'closed' : 'locked'; offline(); offers = []; shownPlan = null; return directory();
        case 'approval_plan':
          homeOrRefuse();
          if (shownPlan?.plan !== request.plan) throw planChanged();
          return {kind: 'approval', approval: structuredClone(shownPlan.approval)};
        case 'cancel_approval':
          homeOrRefuse();
          if (shownPlan?.plan === request.plan) shownPlan = null;
          return directory();
        case 'confirm_approval':
          homeOrRefuse();
          // This UI model creates ordinary authentication-required plans only.
          // Real carried-history preparation is exercised by the Rust split SIM.
          throw planChanged();
        // A wrong proof approves nothing and keeps the plan shown.
        case 'approve': case 'approve_with_key': case 'approve_with_recovery_code': {
          homeOrRefuse();
          if (shownPlan?.plan !== request.plan) throw planChanged();
          proven(request);
          const {apply} = shownPlan;
          shownPlan = null;
          apply();
          return directory();
        }
        case 'sync':
          if (!target?.online) return {kind: 'offline', action: 'sync'};
          if (target.phase === 'joining' && !target.joinApproved) { target.sync = {kind: 'awaiting_verification', seconds: 0}; return directory(); }
          if (target.phase === 'joining') { target.phase = 'unlocked'; target.sync = {kind: 'synced', devices: 1, joined: true}; target.lastReached = 1794520800; }
          else if (alone) target.sync = {kind: 'no_peers'};
          else if (silence !== null) target.sync = {kind: 'running', joined_seconds: null, members: [{member: 2, state: 'unanswered', seconds: silence}]};
          else { target.sync = {kind: 'synced', devices: 2, joined: false}; target.lastReached = 1794520800; }
          return directory();
        case 'cancel_sync':
          if (target) target.sync = {kind: 'idle'};
          return directory();
        case 'set_value': {
          open(request.vault);
          if (!isDraft(request.value)) throw refusal('Each field of an entry holds text.');
          if (request.keep && Object.keys(request.keep).join() !== 'from') throw refusal('Invalid command');
          const earlier = request.keep ? saving.get(request.keep.from) : null;
          if (request.keep && (!earlier || earlier.key !== request.key)) throw refusal('Unchanged fields come from a saved version of the entry you are saving.');
          const keptFrom = () => {
            if (!earlier) throw refusal('A field to keep is not in the saved version, or is in your draft too. Review the saved versions and save again.');
            return earlier;
          };
          const value = [];
          for (const field of request.value.fields) {
            if ('kept' in field) {
              const found = toFields(keptFrom().value).find(saved => saved.name === field.kept);
              if (!found) throw refusal('A field to keep is not in the saved version, or is in your draft too. Review the saved versions and save again.');
              value.push({name: field.name, kind: field.kind, value: found.value});
            } else if (field.value !== '') {
              // Like the core, a field left empty is not saved.
              value.push({name: field.name, kind: field.kind, value: field.value});
            }
          }
          const files = request.value.files.map(({kept}) => {
            const attached = keptFrom().files.find(file => file.field === kept);
            if (!attached) throw refusal('A field to keep is not in the saved version, or is in your draft too. Review the saved versions and save again.');
            return attached;
          });
          const attach = request.attach ?? [];
          if (value.some(field => field.kind === 'json' && !isJsonText(field.value))) {
            throw refusal('A JSON field holds text that isn’t valid JSON. Check its brackets, commas and quotes, then save again.');
          }
          const names = [...value.map(field => field.name), ...files.map(file => file.field), ...attach.map(({field}) => field)];
          if (new Set(names).size !== names.length || value.filter(field => field.kind === 'totp').length > 1) {
            throw refusal('Give each field its own name, and keep at most one 2FA code in an entry.');
          }
          checkReviewed(request.key, request.expected);
          const into = acting;
          const written = () => within(into, () => {
            const all = [...files, ...attach.map(({field, source}) => ({...ownFile(source.split('/').pop(), 123456), field}))];
            const saved = {revision: revision(), kind: 'value', value, files: all};
            saving.set(saved.revision, {key: request.key, value: structuredClone(value), files: structuredClone(all)});
            return saved;
          });
          if (!attach.length) {
            acting.entries.set(request.key, [written()]);
            return directory();
          }
          const name = attach.map(({source}) => source.split('/').pop()).join(', ');
          if (shares === 'held') {
            const reply = job(request.key, name, 'sharing', {kind: 'running', done: 0, total: 123456 * attach.length});
            writers.set(reply.job, written);
            return reply;
          }
          acting.entries.set(request.key, [written()]);
          return job(request.key, name, 'sharing', {kind: 'shared', revision: current(request.key)[0].revision});
        }
        case 'entry_key': {
          const title = request.title.trim();
          if (!title) throw refusal('Type a name first.');
          if (title.includes('/')) throw refusal('A name can’t contain “/”. Type its folder in the Folder field.');
          const key = request.folder ? `${request.folder}/${title}` : title;
          if (Buffer.byteLength(key) > longestKey) throw refusal('Keep the folder and title together to 256 bytes or fewer.');
          const refused = keyRefusal(key);
          if (refused) throw refusal(refused);
          return {kind: 'entry_key', key};
        }
        case 'copy_entry': {
          const from = request.from;
          if (from === request.to) throw refusal('Choose another vault to copy into: a copy goes from one vault to a different one.');
          open(from); open(request.to);
          const version = within(from, () => [...acting.entries.values()].flat().find(v => v.revision === request.revision));
          if (!version || version.kind === 'deleted') throw refusal('This version was deleted');
          return within(request.to, () => {
            checkReviewed(request.key, request.expected);
            const files = version.files ?? [];
            if (files.some(file => file.here !== 'stored')) throw refusal('this file is not stored on this device yet');
            acting.entries.set(request.key, [{revision: revision(), kind: 'value', value: structuredClone(toFields(version.value)),
              files: files.map(file => ({...file, id: fileId(), from: acting.device}))}]);
            if (!files.length) return directory();
            return job(request.key, files.map(file => file.name).join(', '), 'sharing', {kind: 'shared', revision: current(request.key)[0].revision});
          });
        }
        case 'delete':
          open(request.vault);
          checkReviewed(request.key, request.expected);
          acting.entries.set(request.key, [{revision: revision(), kind: 'deleted'}]);
          return directory();
        case 'resolve': {
          open(request.vault);
          checkReviewed(request.key, request.expected);
          const chosen = current(request.key).find(v => v.revision === request.selected);
          if (!chosen) throw refusal('entry revision not found');
          const {author: _author, arrival: _arrival, ...content} = chosen;
          acting.entries.set(request.key, [{...content, revision: revision()}]);
          return directory();
        }
        case 'entry': {
          open(request.vault);
          const value = findValue(request.revision);
          const version = [...acting.entries.values(), ...acting.earlier.values()].flat().find(v => v.revision === request.revision);
          const fields = value.map(({name, kind, value: text}) => kind === 'plain' ? {name, kind, value: text} : {name, kind});
          const files = (version.files ?? []).map(({field, ...file}) => ({name: field, file}));
          return {kind: 'entry', shape: 'fields', fields, files};
        }
        case 'reveal': {
          open(request.vault);
          const found = findValue(request.revision).find(field => field.name === request.field);
          if (!found) throw refusal('This version has no field by that name.');
          // Like the app, a JSON field shows laid out for reading.
          return {kind: 'field', value: found.kind === 'json' ? JSON.stringify(JSON.parse(found.value), null, 2) : found.value};
        }
        // Like the core: one section for the private vault, then one for
        // each shared vault this device can read, in order.
        case 'search': {
          open(privateVault);
          const query = request.query.trim().toLowerCase();
          if (!query || Buffer.byteLength(query) > longestQuery) throw refusal('Type something to search for, up to 256 bytes.');
          const holds = text => typeof text === 'string' && text.toLowerCase().includes(query);
          // Like the core: an entry's key, or a plain field of the one
          // version it shows; never a secret field.
          const plainOf = versions => versions.length === 1 && versions[0].kind === 'value'
            ? toFields(versions[0].value).filter(field => field.kind === 'plain') : [];
          const found = vault => [...vault.entries].filter(([key, versions]) => holds(key) || plainOf(versions).some(field => holds(field.value)))
            .map(([key]) => key).sort();
          const sections = [{vault: 'private', keys: found(privateVault)},
            ...shareds.filter(vault => vault.phase === 'unlocked').map(vault => ({vault: {shared: vault.number}, keys: found(vault)}))];
          return {kind: 'matches', sections};
        }
        // Like the core: this device's pins and last used entries, Personal
        // first, then each shared vault, kept across locks.
        case 'shortcuts': homeOrRefuse(); return shortcutsReply();
        case 'set_pinned': {
          homeOrRefuse();
          if (typeof request.pinned !== 'boolean') throw refusal('Invalid command');
          const vault = request.vault;
          vault.pinned = vault.pinned.filter(key => key !== request.key);
          if (request.pinned) vault.pinned = [...vault.pinned, request.key].slice(-mostPinned);
          return shortcutsReply();
        }
        case 'mark_used': {
          homeOrRefuse();
          const vault = request.vault;
          vault.recent = [request.key, ...vault.recent.filter(key => key !== request.key)].slice(0, mostRecent);
          return shortcutsReply();
        }
        case 'about': return {kind: 'about', version: '0.1.0', commit: null};
        case 'set_cleaner':
          if (!homeOpen()) throw unopened(null);
          cleaner = request.cleaner === null ? null : cleanerOf(request.cleaner);
          return directory();
        // The fake's cleaner works whenever it is exiftool with its
        // arguments, and anything else leaves the sample as it was.
        case 'test_cleaner': {
          const tested = cleanerOf(request.cleaner);
          return {kind: 'cleaner_test', removed: tested.program === exiftool && tested.arguments.join(' ') === '-all= -o - -'};
        }
        case 'suggest_cleaner':
          return {kind: 'cleaner_suggestion', cleaner: exiftool ? {program: exiftool, arguments: ['-all=', '-o', '-', '-']} : null};
        case 'summaries': {
          open(request.vault);
          const entries = [...acting.entries].sort(([a], [b]) => a < b ? -1 : 1).map(([key, versions]) => ({
            key, saved: versions.length === 1 ? 1794520800 : null,
            plain: versions.length === 1 && versions[0].kind === 'value'
              ? toFields(versions[0].value).filter(field => field.kind === 'plain').map(({name, value}) => ({name, value})) : [],
            hidden: versions.length === 1 && versions[0].kind === 'value'
              ? toFields(versions[0].value).filter(field => field.kind !== 'plain').map(({name, kind}) => ({name, kind})) : [],
          }));
          return {kind: 'summaries', entries};
        }
        case 'totp': {
          open(request.vault);
          const secret = findValue(request.revision).find(field => field.kind === 'totp')?.value;
          if (typeof secret !== 'string' || !secret.trim()) return {kind: 'totp', state: 'absent'};
          if (!/^(otpauth:\/\/totp\/.*[?&]secret=[A-Za-z2-7]+|[A-Za-z2-7 =-]+)$/i.test(secret.trim())) throw refusal('The 2FA secret in this entry isn’t one Vor can read. Paste the otpauth:// link or the setup key the site showed.');
          return {kind: 'totp', state: 'code', code: totpNow.code, remaining: totpNow.remaining, period: 30};
        }
        case 'generate_password': {
          if (!Number.isInteger(request.length) || request.length < passwordLength.shortest || request.length > passwordLength.longest) throw refusal('Choose a password length from 8 to 128 characters.');
          if (!Array.isArray(request.characters) || !request.characters.length || request.characters.some(kind => !(kind in alphabets))) throw refusal('Choose at least one kind of character: letters, digits or symbols.');
          // Distinct and predictable for specs: each kind in turn, offset by the count.
          const every = request.characters.map(kind => alphabets[kind]);
          generated++;
          const password = Array.from({length: request.length}, (_, index) => {
            const alphabet = every[index % every.length];
            return alphabet[(index + generated) % alphabet.length];
          }).join('');
          return {kind: 'password', password};
        }
        case 'download': {
          open(target);
          const {key, version, file} = fileOf(request.revision, request.file);
          if (file.here === 'stored') throw refusal('This device shared this file, so it is already stored here.');
          keepDownload(file);
          return job(key, file.name, 'receiving', {kind: 'downloaded'}, version.revision);
        }
        case 'save_copy': {
          open(request.vault);
          const {key, file} = fileOf(request.revision, request.file);
          if (file.here !== 'stored') throw refusal('this file is not stored on this device yet');
          return job(key, file.name, 'saving', {kind: 'saved', path: `${request.directory}/${file.name}`});
        }
        case 'file_job_status': return {kind: 'file_job', ...structuredClone(acting.jobs.find(item => item.job === request.job))};
        case 'cancel_file_job': {
          const item = acting.jobs.find(other => other.job === request.job);
          if (['starting', 'queued', 'running', 'paused'].includes(item.status.kind)) item.status = {kind: 'canceled'};
          return {kind: 'file_job', ...structuredClone(item)};
        }
        case 'forget_file_job': acting.jobs.splice(acting.jobs.findIndex(item => item.job === request.job), 1); return directory();
        case 'share':
          if (!['read_write', 'contributor', 'read_only'].includes(request.access)) throw refusal('Choose what this invitation lets its device do: read and write, contributor, or read only.');
          // Like the core: only the owner's device issues invitations.
          open(target);
          if (role !== 'admin') throw refusal('Only the device that answers for this vault can invite people: the owner\'s device, or the server the owner named.');
          if (!target.online) return {kind: 'offline', action: 'share'};
          return {kind: 'invitation', invitation: JSON.stringify({vault: 'contract', group: target.group, access: request.access}),
            qr_svg: '<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><rect width="10" height="10"/></svg>'};
        case 'members': return members(open(target));
        case 'request_removal': open(target).pending = [{device: request.device, request: 'removal-1'}]; return members(target);
        case 'approve_removal': {
          const pending = open(target).pending.find(item => item.request === request.request);
          if (role !== 'admin') throw refusal('Only the vault owner\'s device can do this.');
          if (!pending) return members(target);
          return toApprove(target, [`Remove ${deviceWords(pending.device)}. It keeps what it already saw and reads nothing written from now on.`],
            () => { target.pending = []; });
        }
        // Like the core: any member marks a join code verified; only the
        // owner's device ends an invitation.
        case 'mark_verified': {
          const waiting = role === 'admin' && awaiting.find(item => item.kind === 'join' && item.device === request.device);
          if (!waiting) return members(open(target));
          open(target);
          return toApprove(target, [
            `Let a new device join, able to ${{read_write: 'read and write', read_only: 'read only', contributor: 'add files and edit only their own'}[waiting.role] ?? waiting.role}. It will read everything in this vault, past and future, until it is removed.`,
            `Join code: ${waiting.code}`,
            'Approve only if this matches the code the joining person reads to you.'],
          () => { awaiting.splice(awaiting.indexOf(waiting), 1); });
        }
        // Only the device holding the vault's approval key names a committer.
        case 'name_committer':
          if (role !== 'admin') throw refusal('Only the vault owner\'s device can do this.');
          open(target);
          if ((target.committer ?? target.device) === request.device) return members(target);
          return toApprove(target, [`Let ${deviceWords(request.device)} order this vault's changes. It sees every join and removal request, join codes included.`],
            () => { target.committer = request.device; });
        case 'cancel_invitation':
          open(target);
          if (role !== 'admin') throw refusal('Only the device that answers for this vault can invite people: the owner\'s device, or the server the owner named.');
          return members(target);
        case 'erase': {
          open(request.vault);
          checkReviewed(request.key, request.expected);
          if (!acting.entries.has(request.key)) throw refusal('entry revision not found');
          acting.entries.delete(request.key);
          acting.earlier.delete(request.key);
          return directory();
        }
        case 'erase_versions': {
          open(request.vault);
          if (current(request.key).some(v => request.revisions.includes(v.revision))) {
            throw refusal('Only earlier versions can be erased one at a time. To erase the current version, erase the whole entry from this device.');
          }
          const earlier = acting.earlier.get(request.key) ?? [];
          if (!request.revisions.every(revision => earlier.some(v => v.revision === revision))) throw refusal('entry revision not found');
          acting.earlier.set(request.key, earlier.filter(v => !request.revisions.includes(v.revision)));
          acting.erased = acting.erased ?? new Map();
          acting.erased.set(request.key, (acting.erased.get(request.key) ?? 0) + request.revisions.length);
          return directory();
        }
        case 'keep_history': {
          open(request.vault);
          checkReviewed(request.key, request.expected);
          if (!notice(current(request.key)).notice) throw refusal('Nobody else deleted this entry, so there is no deletion to keep.');
          for (const version of current(request.key)) version.kept = true;
          return directory();
        }
        case 'remove_versions': {
          const vault = open(request.vault);
          return toApprove(vault, [`Delete ${request.revisions.length} past versions of “${request.key}” from every device in the vault. This cannot be undone.`],
            () => { vault.earlier.set(request.key, (vault.earlier.get(request.key) ?? []).filter(v => !request.revisions.includes(v.revision))); });
        }
        case 'bridges':
          if (!homeOpen() || !target) throw noSuchVault();
          return {kind: 'bridges', ...target.bridges};
        case 'set_bridges':
          if (!homeOpen() || !target) throw noSuchVault();
          target.bridges = bridgeSettings(request);
          return {kind: 'bridges', ...target.bridges};
        // A home in this fake is paired with no computer; its outbox
        // holds the pairing offers it made.
        case 'computers': homeOrRefuse(); return {kind: 'computers', computers: []};
        case 'bundles': homeOrRefuse(); return {kind: 'bundles', inbox: [], outbox: offers};
        case 'pair_computer':
          homeOrRefuse();
          offers.push({bundle: String(offers.length + 1).padStart(64, '0'), to: null,
            meaning: "This home's pairing offer, for your other computer.", bytes: 2660, qr: true});
          return {kind: 'bundles', inbox: [], outbox: offers};
        case 'show_bundle': case 'save_bundle': case 'discard_bundle': case 'apply_bundle':
          homeOrRefuse();
          if (!offers.some(offer => offer.bundle === request.bundle)) throw refusal("This bundle is no longer in this home's inbox or outbox. Read it again from where it came.");
          if (request.kind === 'discard_bundle') { offers = offers.filter(offer => offer.bundle !== request.bundle); return {kind: 'bundles', inbox: [], outbox: offers}; }
          if (request.kind === 'save_bundle') return {kind: 'saved_bundle', path: `${request.directory}/${request.bundle.slice(0, 16)}`};
          if (request.kind === 'show_bundle') return {kind: 'bundle_frames', frames: ['<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><rect width="10" height="10"/></svg>']};
          throw refusal("This bundle is no longer in this home's inbox or outbox. Read it again from where it came.");
        case 'receive_bundle': homeOrRefuse(); throw refusal('This is not a Vor bundle, or it was cut short. Nothing was applied.');
        case 'mark_paired': case 'unpair': case 'send_entry': case 'keep_approvals': homeOrRefuse(); throw refusal('This home is not pairing with that computer.');
        case 'send_approval_requests': homeOrRefuse(); throw refusal("Vor does not know yet which computer approves for this vault. Carry this computer's first bundle from your other computer here, then try again.");
        default: throw new Error(`contract engine does not model ${request.kind}`);
      }
    },
  };
  const answer = engine.invoke;
  engine.invoke = async request => {
    try { return await answer(request); } catch (error) { refusals.push(error.message); throw error; }
  };
  withDesk(engine);
  return engine;
}

// Like the desk (crates/vor-app/src/native_secrets.rs) over the scripted
// person: the page's secrets come from slots typed into Vor's secure
// window, and every reply that carries a secret goes to that window or the
// clipboard, never back to the page.
const secretFields = ['password', 'new_password', 'pin', 'recovery_code'];
const promptLabels = {password: 'Password', new_password: 'New password', pin: 'Security key PIN', recovery_code: 'Recovery code', keepass_password: 'KeePass password'};
const readings = {reveal: 'field', totp: 'totp', create_recovery_code: 'recovery_code'};
export function withDesk(engine) {
  const slots = new Map(), typing = [], decisions = [], shown = [], asked = [];
  // Like the desktop, every lock drops every secret typed for the page.
  const invoke = engine.invoke;
  engine.invoke = request => {
    if (request.kind === 'lock') slots.clear();
    return invoke(request);
  };
  const decoded = bytes => JSON.parse(Buffer.from(bytes).toString('utf8'));
  const slotOf = value => value && typeof value === 'object' && Object.keys(value).length === 1 && typeof value.entered === 'string' ? value.entered : null;
  const take = (value, used) => {
    const slot = slotOf(value);
    if (slot === null) throw refusal('Type secrets in Vor’s secure window.');
    if (!slots.has(slot)) throw refusal('That secret is gone. Type it again.');
    used.push(slot);
    return slots.get(slot);
  };
  // Like the desk: a secret or 2FA field's typed text comes only from its
  // slot; a plain field carries the page's own text and never a slot.
  const fillDraft = (draft, used) => {
    if (!draft || !Array.isArray(draft.fields)) {
      if (JSON.stringify(draft ?? null).includes('"entered"')) throw refusal('Invalid command');
      return draft;
    }
    const fields = draft.fields.map(field => {
      if (!field || !('value' in field)) {
        if (JSON.stringify(field ?? null).includes('"entered"')) throw refusal('Invalid command');
        return field;
      }
      if (field.kind !== 'plain') return {...field, value: take(field.value, used)};
      if (JSON.stringify(field.value ?? null).includes('"entered"')) throw refusal('Invalid command');
      return field;
    });
    if (JSON.stringify(draft.files ?? null).includes('"entered"')) throw refusal('Invalid command');
    return {...draft, fields};
  };
  const fill = request => {
    const used = [], filled = {...request};
    for (const [name, value] of Object.entries(request)) {
      if (secretFields.includes(name)) filled[name] = take(value, used);
      else if (request.kind === 'set_value' && name === 'value') filled.value = fillDraft(value, used);
      else if (JSON.stringify(value ?? null).includes('"entered"')) throw refusal('Invalid command');
    }
    return {filled, used};
  };
  const run = async request => {
    const {filled, used} = fill(request);
    const reply = await engine.invoke(filled);
    for (const slot of used) slots.delete(slot);
    return reply;
  };
  const read = async request => {
    const reading = readings[request.kind];
    if (!reading) throw refusal('Invalid command');
    const reply = await run(request);
    if (reading === 'field') return {label: request.field, value: reply.value};
    if (reading === 'recovery_code') return {label: 'your recovery code', value: reply.recovery_code};
    if (reply.state !== 'code') throw refusal('This entry has no 2FA code.');
    return {label: '2FA code', value: reply.code};
  };
  const enter = async ({slot, fill: how}) => {
    let text;
    if (how.kind === 'generated') {
      text = (await engine.invoke({kind: 'generate_password', length: how.length, characters: how.characters})).password;
    } else {
      const start = how.kind !== 'field' ? undefined : how.saved ? (await engine.invoke(how.saved)).value : slots.get(slot);
      asked.push(promptLabels[how.kind] ?? how.label);
      const next = typing.shift();
      if (!next || next.does === 'cancels') return {kind: 'cancelled'};
      if (next.does === 'keeps') text = start ?? '';
      else if (next.does === 'types_twice' && (how.kind !== 'new_password' || next.text !== next.again)) throw refusal('The two passwords are not the same. Type the same one twice.');
      else text = next.text;
    }
    if (!text) { slots.delete(slot); return {kind: 'empty'}; }
    slots.set(slot, text);
    return {kind: 'entered'};
  };
  // Like the desk's approval: the secure window reads the plan the page
  // names, shows it, and takes the password, then a security key's PIN
  // and touch, or the recovery code when the person cancels the PIN.
  // Cancelling approves nothing: the page hears null.
  const typed = label => {
    asked.push(label);
    const next = typing.shift();
    return !next || next.does === 'cancels' ? null : next.text;
  };
  const approveStage = async plan => {
    const {approval} = await engine.invoke({kind: 'approval_plan', plan});
    if (approval.requirement === 'confirm') {
      shown.push({label: approval.heading, value: approval.lines.join('\n\n')});
      try {
        if (decisions.shift() !== true) return null;
        return await engine.invoke({kind: 'confirm_approval', plan});
      } finally {
        await engine.invoke({kind: 'cancel_approval', plan});
      }
    }
    const password = typed('Your password');
    if (password === null) return null;
    if (approval.factor === 'password') return engine.invoke({kind: 'approve', plan, password});
    const pin = typed('Security key PIN');
    if (pin !== null) return engine.invoke({kind: 'approve_with_key', plan, password, ...(pin ? {pin} : {})});
    const code = typed('Recovery code');
    if (code === null) return null;
    return engine.invoke({kind: 'approve_with_recovery_code', plan, password, recovery_code: code});
  };
  const approve = async plan => {
    const reply = await approveStage(plan);
    if (reply?.kind !== 'approval') return reply;
    const confirmed = await approveStage(reply.approval.plan);
    if (confirmed?.kind === 'approval') throw new Error('Native approval exceeded two decisions');
    return confirmed;
  };
  const approvals = ['approve', 'approve_with_key', 'approve_with_recovery_code', 'confirm_approval', 'cancel_approval'];
  engine.page = async command => {
    switch (command.command) {
      case 'execute': {
        const request = decoded(command.request);
        if (readings[request.kind] || request.kind === 'generate_password') throw refusal('Vor shows this only in its secure window.');
        if (approvals.includes(request.kind)) throw refusal('Vor asks for approvals only in its secure window.');
        return run(request);
      }
      case 'approve': return approve(command.plan);
      case 'enter_secret': return enter(command.enter);
      case 'show_secret': shown.push(await read(decoded(command.request))); return null;
      case 'show_entered':
        if (!slots.has(command.slot)) throw refusal('That secret is gone. Type it again.');
        shown.push({label: command.label, value: slots.get(command.slot)});
        return null;
      case 'copy': {
        const request = decoded(command.request);
        if (!['reveal', 'totp'].includes(request.kind)) throw refusal('Invalid command');
        return {text: (await read(request)).value};
      }
      case 'close_secrets': slots.clear(); return null;
      // The model replaces no window, so no page hears a lock it missed.
      case 'watch_locks': return null;
      default: throw new Error(`contract engine does not model the page's ${command.command}`);
    }
  };
  engine.person = async action => {
    switch (action.does) {
      case 'decides': decisions.push(action.approve === true); return null;
      case 'reads': return shown.splice(0);
      case 'looks': return asked.slice();
      default: typing.push(action); return null;
    }
  };
}
