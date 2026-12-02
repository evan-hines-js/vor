'use strict';
// Core state and the single command path. Every vault-derived string enters the
// DOM through textContent or form values; nothing here builds HTML from data.
const $ = id => document.getElementById(id);
// A reply to a command sent before the latest lock is never used: it may
// carry secrets, or a vault the lock has closed.
class StaleReply extends Error {}
// A command goes to the app as the bytes of its JSON, which the app decodes
// once, straight into the command.
async function invoke(command, args) {
  const locks = app.locks;
  const sent = command === 'execute' ? commandBytes(args.request) : args;
  try {
    const reply = await window.__TAURI__.core.invoke(command, sent);
    if (locks !== app.locks) throw new StaleReply('This vault locked.');
    return reply;
  } finally {
    // We own this mutable command buffer. Wipe it even on refusal or lock;
    // immutable JS strings and copies made by the webview are separate.
    if (sent instanceof Uint8Array) sent.fill(0);
  }
}
const commandBytes = request => new TextEncoder().encode(JSON.stringify(request));

// Each vault of the open home goes by a key of this page's own: 'private',
// or 'shared-N' for the shared vault the app numbers N. A request names it
// as the app does: "private", or {"shared": N}.
const isShared = vault => typeof vault === 'string' && vault.startsWith('shared-');
const sharedNumber = vault => Number(vault.slice('shared-'.length));
const sharedKey = number => `shared-${number}`;
const vaultWire = vault => isShared(vault) ? {shared: sharedNumber(vault)} : vault;
// Which kind of vault `vault` is, for how it looks: private or shared.
const vaultKind = vault => isShared(vault) ? 'shared' : 'private';
// The vault a reply names, as this page keys it.
const vaultKey = wire => wire === 'private' ? 'private' : sharedKey(wire.shared);
// The most shared vaults one home holds.
const mostSharedVaults = 8;

const app = {
  status: null,
  directory: null,
  // The home's vaults as the latest directory showed them, by key: each
  // one's entries, the generation they were built from, and its file tasks.
  vaults: {private: {entries: [], since: null, jobs: []}},
  // The vault the person is looking at: the tree item, entry or new entry
  // they chose belongs to it. Private until they choose otherwise.
  vault: 'private',
  // The shared vault last in view, which the bar keeps acting on while the
  // private vault is in view.
  lastShared: null,
  // The folder of that vault the list shows, '' for the whole vault.
  folder: '',
  get entries() { return this.vaults[this.vault].entries; },
  // The generation the shown vault's entries were built from.
  get entriesSince() { return this.vaults[this.vault].since; },
  generation: 0,
  // The latest lock the desktop reported.
  locks: 0,
  serial: 0,
  pending: 0,
  commands: 0,
  polling: false,
  selected: null,
  view: null,
  scanGeneration: 0,
  syncKind: null,
  syncFinishedAt: null,
  finishedJobs: new Set(),
  // The version whose details the person opened on its entry's Versions
  // tab: {vault, key, revision}.
  versionShown: null,
  // The shown entry's history, fetched on its own: {key, generation,
  // versions, removed}.
  history: null,
  historyLoading: null,
  // Each vault's entries as this device last knew them, {key: revisions},
  // and the keys that changed on a sync since the person last opened them.
  known: {private: new Map()},
  fresh: {private: new Set()},
};

// Hold a place for the vault `vault` in every per-vault record.
function holdVault(vault) {
  app.vaults[vault] ??= {entries: [], since: null, jobs: []};
  app.known[vault] ??= new Map();
  app.fresh[vault] ??= new Set();
}
// Let go of a shared vault the home no longer lists.
function dropVault(vault) {
  for (const record of [app.vaults, app.known, app.fresh]) delete record[vault];
  nav.forgetVault(vault);
  if (app.vault === vault) {
    resetView();
    app.versionShown = null;
    app.history = null;
    app.vault = 'private';
    app.folder = '';
    app.selected = null;
  }
}
// The shared vaults the latest directory lists, in order, by key.
const sharedVaults = () => (app.directory?.shared ?? []).map(part => sharedKey(part.shared));
// What the latest directory says of the shared vault `vault`, or null.
function sharedPart(vault = app.vault) {
  if (!isShared(vault)) return null;
  return (app.directory?.shared ?? []).find(part => part.shared === sharedNumber(vault)) ?? null;
}
// A mailbox stores sealed data; its UI is about syncing, not editing entries.
const isMailbox = (vault = app.vault) => sharedPart(vault)?.role === 'mailbox';
// Presentation only: the application still authorizes every write.
const entryWritesUnavailable = (vault = app.vault) => isMailbox(vault) || sharedPart(vault)?.role === 'read_only';
const entryChangeUnavailable = (entry, vault = app.vault) => entryWritesUnavailable(vault) || entry?.can_change !== true;
// The shared vault the bar's network, Sync, members and sharing act on: the
// shared vault in view, or, while the private vault is in view, the shared
// vault last in view, else the home's first.
function barVault() {
  const listed = sharedVaults();
  if (isShared(app.vault) && listed.includes(app.vault)) app.lastShared = app.vault;
  if (!listed.includes(app.lastShared)) app.lastShared = listed[0] ?? null;
  return app.lastShared;
}
// That vault by the number requests that reach the network name it with;
// null while the home holds no shared vault.
const sharedHere = () => { const vault = barVault(); return vault === null ? null : sharedNumber(vault); };
// Where a vault stands: the private vault opens with its home; a shared
// vault is unlocked, joining, locked or copied, as its part says.
function statusOf(vault) {
  if (isShared(vault)) return sharedPart(vault)?.status ?? null;
  return homeOpen(app.status) ? 'unlocked' : null;
}
// What a vault is called wherever it shows: the private vault is Personal.
// One shared vault is simply Shared; beside others, each takes its number.
function vaultName(vault) {
  if (!isShared(vault)) return 'Personal';
  return sharedVaults().length > 1 ? `Shared ${sharedNumber(vault) + 1}` : 'Shared';
}
// Whether the home holds more than one shared vault, so each one's name
// says which it is.
const severalShared = () => sharedVaults().length > 1;
// A vault as a sentence names it.
function vaultPhrase(vault) {
  if (!isShared(vault)) return 'your private vault';
  return severalShared() ? `shared vault ${sharedNumber(vault) + 1}` : 'your shared vault';
}
// The shared vault in view, as a sentence about it names it.
const thisVault = (vault = app.vault) => severalShared() ? vaultPhrase(vault) : 'this vault';
// A request as the app reads it: every vault it names in the app's own words.
function wire(request) {
  const named = {...request};
  for (const field of ['vault', 'from', 'to']) if (field in named) named[field] = vaultWire(named[field]);
  return named;
}

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = text;
  if (className) node.className = className;
  return node;
}
function button(text, action, className) {
  const node = element('button', text, className);
  node.type = 'button';
  node.onclick = action;
  return node;
}
// Everyday messages fade after a few seconds. Problems and work in progress
// stay until the next message replaces them.
let messageTimer = null;
// `detail`, when given, is the full text shown on hover.
function message(text, {stays = false, detail = text} = {}) {
  const box = $('message');
  clearTimeout(messageTimer);
  box.classList.remove('fading');
  box.textContent = text;
  box.title = detail;
  if (!text || stays) return;
  messageTimer = setTimeout(() => {
    box.classList.add('fading');
    messageTimer = setTimeout(() => { box.textContent = ''; box.title = ''; box.classList.remove('fading'); }, 600);
  }, 4000);
}
const problem = text => message(text, {stays: true});
const quietly = () => {};

// A choice among a few plain options, as a row of segments: native radios,
// so arrow keys move between them and each reads as one choice of a group.
// `options` are [value, text]; `chose` runs with the new value.
function choices(container, name, options, chosen, chose) {
  container.replaceChildren(...options.map(([value, text]) => {
    const label = element('label', null, 'segment');
    const radio = element('input');
    radio.type = 'radio';
    radio.name = name;
    radio.value = value;
    radio.checked = value === chosen;
    radio.onchange = () => chose(value);
    label.append(radio, text);
    return label;
  }));
}
const chosenValue = container => container.querySelector('input:checked')?.value ?? null;
// A switch that shows `fields` while it is on.
function revealWith(toggle, fields) {
  const sync = () => { fields.hidden = !toggle.checked; };
  toggle.addEventListener('change', sync);
  sync();
  return sync;
}

// What a vault on a removable drive cannot protect, said wherever it shows.
const removableNotice = 'This vault is on a drive that can’t keep other people on this computer from changing its files. Its contents stay encrypted, but someone with this computer could swap in an older copy.';
// What a copy older than its device's last key refresh can and can't do.
const copiedTitle = 'this copy can’t sync any more';
const copiedText = 'This copy is older than its device’s last key refresh, so it needs a new invitation. Another copy of this device refreshed its keys after this one was copied or backed up, and this copy can never sync again. Its entries stay here. Ask the owner for a new invitation and join again, or open the newest copy of this vault.';
$('copied-note').textContent = copiedText;

// A new vault goes on this computer, or on a drive plugged in now; the
// choice shows only while a drive is. The list is read again whenever the
// start screen shows or the choice is pointed at.
async function refreshDrives() {
  const place = $('create-place');
  const reply = await call({kind: 'drives'}, {background: true, report: quietly});
  // What the person chose while the list was read stays chosen.
  const chosen = chosenValue(place) ?? '';
  const drives = reply?.drives ?? [];
  const options = [['', 'on this computer'], ...drives.map(drive => [drive.root, `on the drive ${drive.name}`])];
  choices(place, 'create-place', options, options.some(([value]) => value === chosen) ? chosen : '', () => {});
  $('place-field').hidden = drives.length === 0;
}
$('place-field').addEventListener('pointerenter', refreshDrives);

// A press in progress. A background redraw under it would replace the
// control between pointer down and up, and the click would land nowhere.
// Every background redraw goes through `afterPress`: it runs at once, or,
// while a press is held, once the press ends, after the click it carries.
// A redraw queued again under the same name replaces the earlier one.
const press = {held: false, queued: new Map()};
function afterPress(name, redraw) {
  if (!press.held) { redraw(); return; }
  press.queued.set(name, redraw);
}
function pressEnded() {
  if (!press.held) return;
  press.held = false;
  // The click follows the release in the same input event; the queued
  // redraws run in the next task, after it.
  setTimeout(() => {
    if (press.held) return;
    const queued = [...press.queued.values()];
    press.queued.clear();
    for (const redraw of queued) redraw();
  }, 0);
}
document.addEventListener('pointerdown', () => { press.held = true; }, {capture: true, passive: true});
for (const kind of ['pointerup', 'pointercancel']) document.addEventListener(kind, pressEnded, {capture: true, passive: true});
window.addEventListener('blur', pressEnded);

// The one command path. A command the person gives bumps the serial; a
// background command (a read, a refresh, a tidy-up) runs beside theirs and
// leaves the serial alone. `commandOutcome` answers what the command did,
// even when a later command overtook it: `{reply, current}` once it ran, or
// `{error, current}` once it failed, where `current` says no later command
// of the person's was given meanwhile. A lock since it was sent answers
// `{locked: true}`.
async function commandOutcome(request, {background = false} = {}) {
  const serial = background ? app.serial : ++app.serial;
  app.pending++;
  if (!background) { app.commands++; document.body.setAttribute('aria-busy', 'true'); }
  try {
    let reply = await invoke('execute', {request: wire(request)});
    // What needs the vault's authority is approved in Vor's secure window,
    // which shows the plan and takes the proof; the page names the plan.
    if (reply?.kind === 'approval') {
      reply = await invoke('approve', {plan: reply.approval.plan});
      if (reply === null) return {error: 'Nothing was approved.', current: background || serial === app.serial};
    }
    return {reply, current: background || serial === app.serial};
  } catch (error) {
    if (error instanceof StaleReply) return {locked: true};
    return {error: String(error?.message ?? error), current: background || serial === app.serial};
  } finally {
    app.pending--;
    if (!background && !--app.commands) document.body.removeAttribute('aria-busy');
  }
}
// A command whose reply matters only while it is the latest: a reply to an
// older command, or a poll that crossed it, is dropped as `null`. It says
// why it failed through `report`: the status line, unless the caller shows
// its errors in place.
async function call(request, {background = false, report = problem} = {}) {
  const done = await commandOutcome(request, {background});
  if (done.error !== undefined && done.current) report(done.error);
  return done.current && done.reply !== undefined ? done.reply : null;
}

// What a joining shared vault says: shown in that vault's place in the
// detail pane, so every other vault stays usable beside it.
const joiningCard = $('joining-screen'), joiningCode = $('joining-code'), joiningCodeCard = $('joining-code-card');

// The open home: its own private vault and each of its shared vaults,
// which may still be joining.
const homeOpen = status => status === 'open';
// This build keeps the private vault alone and never goes online.
const privateOnly = () => homeOpen(app.status) && !Array.isArray(app.directory?.shared);
// The file tasks of `vault`.
const fileJobs = (vault = app.vault) => app.vaults[vault]?.jobs ?? [];

// Fetch the local directory now. `list` never touches the network.
async function refreshNow() {
  const reply = await call({kind: 'list'}, {background: true, report: quietly});
  applyDirectory(reply);
  return reply;
}

function findEntry(key) { return app.entries.find(entry => entry.key === key) ?? null; }
// Every current revision, agreeing ones included: what the next write names.
function revisions(entry) { return entry ? entry.revisions : []; }
function sameRevisions(a, b) { return JSON.stringify([...a].sort()) === JSON.stringify([...b].sort()); }
function selectedVersion(entry) {
  if (!entry || entry.selection.kind === 'conflict') return null;
  return entry.versions.find(version => version.revision === entry.selection.revision) ?? null;
}
// A key whose chosen version is a deletion is gone from the tree, unless
// someone else deleted it and the person has not decided yet what to do
// with it (`notice`), or has explicitly kept its history. Conflicts stay visible so
// they can be reviewed.
function isVisible(entry) {
  if (entry.selection.kind === 'conflict' || entry.notice || entry.history_kept) return true;
  return selectedVersion(entry)?.kind !== 'deleted';
}

// The network state machine, one plain line per state. Connecting is entering
// Startup includes publishing the address. Only a reachable address is online.
// Waiting states show how long they have been running.
const connectingSteps = {
  tor: 'opening a private route',
  bridge: 'connecting through your bridge',
};
const failureText = {
  tor: 'the private route would not open',
  bridges: 'none of your bridges answered',
};
// A replacement publishes after Tor reports a terminal service failure.
const addressRetries = {
  relaunched: 'trying again with a fresh launch',
};
function secondsIn(phase, now) {
  if (app.network?.phase !== phase) app.network = {phase, since: now};
  return Math.floor((now - app.network.since) / 1000);
}
function connectivityText(connectivity, now = Date.now()) {
  switch (connectivity?.kind) {
    case 'offline': app.network = null; return 'offline · changes wait here until you go online';
    case 'connecting': {
      const label = connectingSteps[connectivity.step] ?? connectivity.step;
      return `connecting · ${label} · ${secondsIn(`connecting ${connectivity.step}`, now)}s`;
    }
    case 'stopped':
      app.network = null;
      return 'offline. this device could not read its own vault data, so the network stopped. press Go online to try again.';
    case 'retrying': {
      app.network = null;
      const failure = connectivity.failure;
      if (failure?.kind === 'lost') return 'the connection dropped. reconnecting soon.';
      return `couldn’t connect: ${failureText[failure?.kind] ?? 'something went wrong'}. trying again soon.`;
    }
    case 'ready':
      // Publishing only concerns others reaching this device: its own Syncs
      // reach other members' addresses meanwhile.
      if (connectivity.address === 'updating') {
        return `Updating your address… · your previous address still works · ${secondsIn('updating', now)}s`;
      }
      if (connectivity.address === 'publishing') {
        return `Publishing your address… · ${secondsIn('publishing', now)}s`;
      }
      if (addressRetries[connectivity.address]) {
        return `Publishing your address… · ${addressRetries[connectivity.address]} · ${secondsIn(connectivity.address, now)}s`;
      }
      app.network = null;
      if (connectivity.address === 'alone') return 'online ✧ · just you here so far';
      return connectivity.address === 'unavailable'
        ? 'The Tor network is slow right now; Vor keeps trying.'
        : 'online ✧';
    case 'interrupted': app.network = null; return 'Sharing interrupted. Your vault is unchanged.';
    default: app.network = null; return '';
  }
}
const fileHostingText = {
  serving: 'sharing your files.',
  unavailable: 'File sharing unavailable. Your files are unchanged.',
};
function plural(count, one, many) { return `${count} ${count === 1 ? one : many}`; }
// A member's name is its place in the member list, counted from 1.
function memberName(number) { return `Device ${number}`; }
// A device as every screen names it, from the member list of the shared
// vault in view.
function deviceName(device, vault = app.vault) {
  const part = sharedPart(vault);
  if (device === part?.this_device) return 'This device';
  const position = (part?.member_devices ?? []).indexOf(device);
  return position < 0 ? 'A former member device' : memberName(position + 1);
}
// Admission keeps asking the owner. A data round ends after its selected
// peer attempt, whether it completed or needs a later round.
const liveSync = new Set(['waiting', 'queued', 'asking', 'awaiting_verification', 'running']);
const waited = seconds => seconds < 60 ? 'under a minute' : `${Math.floor(seconds / 60)} min`;
// When this device last finished syncing with anyone, said only while a
// Sync is waiting, so a device nobody answers any more can tell since when.
function lastInTouch(seconds) {
  if (seconds === undefined) return '';
  if (seconds === null) return ' · not in touch with anyone yet';
  const date = new Date(seconds * 1000).toLocaleDateString([], {month: 'short', day: 'numeric'});
  return ` · last in touch ${date}`;
}
function andList(names) {
  return names.length < 2 ? names.join('') : `${names.slice(0, -1).join(', ')} and ${names.at(-1)}`;
}
// Names the members a Sync is still waiting on, as the members list names
// them. Completed exchanges describe only the peers this Sync contacted.
function pullText(sync, lastReached) {
  const members = sync.members ?? [];
  const unanswered = members.filter(member => member.state === 'unanswered').sort((a, b) => a.member - b.member);
  if (unanswered.length) {
    const lead = members.some(member => member.state === 'syncing') ? 'exchanging with selected peers · '
      : members.some(member => member.state === 'synced') ? 'some selected peers checked · ' : '';
    const names = andList(unanswered.map(member => memberName(member.member)));
    const longest = Math.max(...unanswered.map(member => member.seconds));
    return `${lead}${names} ${unanswered.length === 1 ? 'hasn’t' : 'haven’t'} answered · ${waited(longest)}${lastInTouch(lastReached)}`;
  }
  return sync.joined_seconds == null ? 'syncing...' : `bringing over the vault · ${waited(sync.joined_seconds)}`;
}
function memberCheckText(check) {
  const result = {
    matched: 'checked',
    received_changes: 'changes received; exchange unfinished',
    unfinished: 'exchange unfinished',
    work_limit: 'paused at its work limit',
    state_changed: 'vault changed during the exchange',
  }[check.outcome];
  return `${memberName(check.member)}: ${result}`;
}
function syncText(sync, status, lastReached, connectivity) {
  switch (sync?.kind) {
    case 'waiting': return status === 'joining' ? 'waiting for the network, then i’ll ask the owner’s device' : 'waiting for the network, then i’ll sync';
    case 'queued': return `sync queued · starts in ${sync.starts_in_seconds} s`;
    case 'asking': return `asking the owner’s device · ${waited(sync.seconds)}`;
    case 'awaiting_verification': return `waiting for the owner to check your code · ${waited(sync.seconds)}`;
    case 'running': return sync.joined_seconds == null ? pullText(sync, lastReached) : `you’re in! ${pullText(sync, lastReached)}`;
    case 'no_peers': return 'no other member to check yet.';
    case 'joined': return 'you’re in!';
    case 'unreached': return `no other member answered, so this sync ended${lastInTouch(lastReached)} · press sync to try again`;
    case 'checked': return sync.members.map(memberCheckText).join(' · ');
    case 'synced': return `${sync.joined ? 'you’re in! ' : ''}checked selected peers ♡ (${plural(sync.devices, 'device', 'devices')})`;
    case 'idle': return isOffline(connectivity) ? 'Go online when you want to sync.' : 'Press Sync to check for changes.';
    case 'refused': return sync.error;
    case 'failed': return sync.error;
    default: return '';
  }
}

// The network, Sync, members and file sharing belong to one shared vault:
// the vault page and the strip under the bar show them for the shared
// vault in view, and only then.
function renderStatus(reply) {
  const part = homeOpen(reply.status) && barVault() ? sharedPart(barVault()) : null;
  const inVault = part?.status === 'unlocked' || part?.status === 'joining';
  const unlocked = part?.status === 'unlocked';
  $('sync-box').hidden = !inVault;
  const named = severalShared() ? `${vaultName(barVault())} · ` : '';
  const network = inVault ? connectivityText(part.connectivity) : '';
  $('network').textContent = inVault ? `${named}${network}` : '';
  $('file-hosting').textContent = unlocked ? fileHostingText[part.file_hosting] ?? '' : '';
  const kind = inVault ? part.sync?.kind ?? null : null;
  const live = liveSync.has(kind);
  if (liveSync.has(app.syncKind) && kind === 'synced') app.syncFinishedAt = new Date();
  app.syncKind = kind;
  let text = inVault ? syncText(part.sync, part.status, part.last_reached, part.connectivity) : '';
  if (text && app.syncFinishedAt && kind === 'synced') {
    text += ` · ${app.syncFinishedAt.toLocaleTimeString([], {hour: '2-digit', minute: '2-digit'})}`;
  }
  // A vault only this device is in has no one to sync with yet.
  const alone = unlocked && (part.member_devices ?? []).length < 2;
  if (alone) text = aloneText;
  $('sync-status').textContent = text;
  joiningCode.textContent = part?.join_code ?? '';
  joiningCodeCard.hidden = !part?.join_code;
  // Only the owner's device invites people; the core refuses every other.
  // A frozen membership invites no one, on any device.
  const frozen = unlocked && part.membership_frozen === 'owner_copied';
  $('frozen-note').hidden = !frozen;
  const unanswered = unlocked ? part.unanswered_since : undefined;
  $('unanswered-note').hidden = unanswered === undefined || unanswered === null;
  if (!$('unanswered-note').hidden) {
    const since = new Date(unanswered * 1000).toLocaleDateString();
    $('unanswered-note').textContent = `No one in ${thisVault(barVault())} has answered since ${since}. If this is an older copy of your device, it needs a new invitation; otherwise the others may simply be offline.`;
  }
  const owner = unlocked && part.role === 'admin' && !frozen;
  for (const control of document.querySelectorAll('[data-owner]')) control.hidden = !owner;
  for (const control of document.querySelectorAll('[data-protected]')) control.hidden = !reply.protection;
  // An online device can share, sync and download while it connects and its
  // address spreads; an offline one asks to go online first.
  const offline = isOffline(part?.connectivity);
  const ready = addressReady(part?.connectivity);
  $('sync-box').dataset.state = offline ? 'offline' : !ready ? 'connecting' : live ? 'syncing' : 'online';
  renderStrip({part, shown: inVault && isShared(app.vault), offline, ready, live, alone, text, network});
  $('status-line').textContent = statusSentence(reply);
  window.renderVaultPage?.();
}
const aloneText = 'only you are in this vault so far. share it to sync with someone.';
// Set a node's text only when it changes, so a press on it survives the
// poll that redraws it.
function setText(node, text) { if (node.textContent !== text) node.textContent = text; }
// A control that stays focusable while it cannot act, so its reason can
// still be read on hover and focus.
function setUnavailable(control, unavailable) {
  if (unavailable) control.setAttribute('aria-disabled', 'true');
  else control.removeAttribute('aria-disabled');
}
const unavailable = control => control.getAttribute('aria-disabled') === 'true';
// Where the network stands, in one word beside its switch.
function networkWord(connectivity, ready) {
  switch (connectivity?.kind) {
    case 'offline': case 'stopped': return ['offline', 'Offline'];
    case 'retrying': return ['trouble', 'Reconnecting…'];
    case 'interrupted': return ['trouble', 'Interrupted'];
    default: return ready ? ['online', 'Online'] : ['connecting', 'Connecting…'];
  }
}
// What the strip says beside Sync: how the last one went, in a few words.
function syncWhen(part, {offline, live, alone}) {
  if (alone) return ['alone', 'just you so far'];
  if (live) return ['running', ''];
  if (part.status === 'joining') return ['idle', 'not let in yet'];
  if (part.sync?.kind === 'unreached') return ['warn', 'nobody answered'];
  if (['failed', 'refused'].includes(part.sync?.kind)) return ['warn', 'didn’t finish'];
  if (offline) return ['offline', 'offline'];
  return ['idle', part.last_reached ? `synced ${shortAgo(part.last_reached)}` : 'not synced yet'];
}
// How long ago `seconds` was, in as few words as the strip has room for.
function shortAgo(seconds) {
  const passed = Math.max(0, Date.now() / 1000 - seconds);
  if (passed < 60) return 'just now';
  if (passed < 3600) return `${Math.floor(passed / 60)} min ago`;
  if (passed < 86400) return `${Math.floor(passed / 3600)} h ago`;
  if (passed < 86400 * 60) return plural(Math.floor(passed / 86400), 'day ago', 'days ago');
  return `on ${new Date(seconds * 1000).toLocaleDateString([], {month: 'short', day: 'numeric'})}`;
}
// The strip under the bar, for the shared vault in view: its network with
// Go online or Go offline, Members, Share vault and Sync. Each state is
// said in words: on the control, beside it, and as its description.
function renderStrip({part, shown, offline, ready, live, alone, text, network}) {
  $('vault-strip').hidden = !shown;
  if (!shown) return;
  const [netState, word] = networkWord(part.connectivity, ready);
  $('strip-net').dataset.state = netState;
  setText($('network-word'), word);
  setText($('network-toggle'), offline ? 'Go online' : 'Go offline');
  setText($('network-tip'), network);
  const devices = (part.member_devices ?? []).length, waiting = waitingIn(barVault());
  setText($('members-count'), devices ? String(devices) : '');
  setText($('members-waiting'), waiting ? String(waiting) : '');
  $('members-waiting').hidden = !waiting;
  setText($('people-summary'), [devices ? `${plural(devices, 'device', 'devices')} in this vault` : '', waiting ? waitingText(waiting) : '']
    .filter(Boolean).join(' · '));
  const [state, when] = syncWhen(part, {offline, live, alone});
  $('sync').dataset.state = state;
  $('sync-wrap').dataset.state = state;
  setText($('sync-label'), live ? 'Syncing…' : 'Sync');
  setText($('sync-when'), when);
  setText($('sync-tip'), offline && !alone && !live ? 'offline. sync asks before going online.' : text);
  setUnavailable($('sync'), live || alone);
  $('cancel-sync').hidden = !live;
}
// The one sentence under the panes: where the vault in view stands, in
// plain words. A problem shows here until it is fixed.
function statusSentence(reply) {
  if (!homeOpen(reply.status)) return '';
  if (!isShared(app.vault)) return privateOnly() ? 'Saved on this computer · this version stays offline' : 'Saved on this computer · Personal never connects to anything';
  const part = sharedPart(app.vault);
  if (!part) return '';
  if (part.status === 'joining') return 'Waiting to be let in · its page checks with the owner';
  if (part.status === 'copied') return `${copiedTitle[0].toUpperCase()}${copiedTitle.slice(1)}`;
  if (part.status === 'locked') return 'This shared vault is locked';
  const connectivity = part.connectivity, sync = part.sync;
  if (['stopped', 'retrying', 'interrupted'].includes(connectivity?.kind)) return connectivityText(connectivity);
  if (['failed', 'refused'].includes(sync?.kind)) return sync.error;
  if (isOffline(connectivity)) return 'Offline · changes stay here until you go online';
  if (!addressReady(connectivity)) return 'Going online · opening a private route';
  if (liveSync.has(sync?.kind)) return 'Online · syncing';
  if (part.last_reached) {
    const devices = sync?.kind === 'synced' ? ` with ${plural(sync.devices, 'device', 'devices')}` : '';
    return `Saved on this computer · synced ${ago(part.last_reached)}${devices}`;
  }
  return 'Online · not synced yet';
}
const addressReady = connectivity => connectivity?.kind === 'ready' && ['reachable', 'alone'].includes(connectivity.address);
const isOffline = connectivity => ['offline', 'stopped'].includes(connectivity?.kind);

// Nothing reaches the network until the person goes online. A command that
// needs the network on an offline vault asks first, and goes online only on
// a yes.
const goOnlineDialog = $('go-online-dialog');
const onlineQuestions = {
  sync: 'go online to sync?',
  share: 'go online to share?',
  download: 'go online to download?',
};
function askToGoOnline(action) {
  $('go-online-title').textContent = onlineQuestions[action] ?? 'go online?';
  return new Promise(resolve => {
    let answered = false;
    const answer = yes => () => {
      if (answered) return;
      answered = true;
      goOnlineDialog.close();
      resolve(yes);
    };
    $('confirm-go-online').onclick = answer(true);
    $('stay-offline').onclick = answer(false);
    goOnlineDialog.oncancel = event => { event.preventDefault(); nav.dismiss(goOnlineDialog, answer(false)); };
    nav.overlay(goOnlineDialog, answer(false));
  });
}
// Take the shared vault number `shared` online, the one in view unless
// another is named. Every other vault keeps its network as it is.
async function goOnline(shared = sharedHere()) {
  const reply = await call({kind: 'go_online', shared});
  if (reply) applyDirectory(reply);
  return reply?.kind === 'directory';
}
// Run `request`, which names its shared vault; an offline answer asks to
// take that vault online, then runs it again.
window.callOnline = async (request, action) => {
  const reply = await call(request);
  if (reply?.kind !== 'offline') return reply;
  if (!await askToGoOnline(action) || !await goOnline(request.shared)) return null;
  return call(request);
};
window.askToGoOnline = askToGoOnline;
window.goOnline = goOnline;
$('network-toggle').onclick = async () => {
  message('');
  const shared = sharedHere();
  if (shared === null) return;
  const name = thisVault(barVault());
  if (isOffline(sharedPart(barVault())?.connectivity)) {
    if (await goOnline(shared)) message(`going online ✧ opening a private route for ${name}.`);
    return;
  }
  const reply = await call({kind: 'go_offline', shared});
  if (reply) {
    applyDirectory(reply);
    message(severalShared()
      ? `${name} is offline now. everything stays right here on this device.`
      : 'offline now. everything stays right here on this device.');
  }
};

function showScreen(status) {
  const home = homeOpen(status), factor = status === 'needs_factor';
  $('connect-screen').hidden = home || factor;
  $('factor-screen').hidden = !factor;
  $('vault-screen').hidden = !home;
  $('vault-bar').hidden = !home;
  showVaultControls();
  if (!home) {
    refreshDrives();
    if (factor) nav.welcome({place: 'factor', back: () => $('factor-back').click()});
    else nav.welcome({});
  }
}

// The controls that belong to the bar's shared vault: Members while it is
// unlocked, Bridges while it is unlocked or joining, and the note of a
// copied one. Joining another shared vault stays offered in every open home
// that can go online.
function showVaultControls() {
  $('new-entry').hidden = statusOf(app.vault) !== 'unlocked' || entryWritesUnavailable();
  const open = homeOpen(app.status), vault = open ? barVault() : null;
  const status = vault ? statusOf(vault) : null;
  for (const control of document.querySelectorAll('[data-unlocked]')) control.hidden = status !== 'unlocked';
  for (const control of document.querySelectorAll('[data-shared-vault]')) control.hidden = !['unlocked', 'joining'].includes(status);
  $('copied-note').hidden = status !== 'copied';
  joiningCard.hidden = statusOf(app.vault) !== 'joining';
}
// The vault in view changed: the bar follows it.
window.vaultShown = () => {
  showVaultControls();
  window.renderSwitcher();
  if (app.directory) renderStatus(app.directory);
};

// Drop everything secret: revealed values, drafts, dialogs, and pending views.
function leaveVault() {
  press.queued.clear();
  resetView();
  app.versionShown = null;
  app.history = null;
  app.finishedJobs.clear();
  app.selected = null;
  app.vault = 'private';
  app.lastShared = null;
  app.folder = '';
  for (const vault of Object.keys(app.vaults)) if (isShared(vault)) dropVault(vault);
  Object.assign(app.vaults.private, {entries: [], since: null, jobs: []});
  app.known.private.clear();
  app.fresh.private.clear();
  window.closeMenu?.();
  window.clearApprovals?.();
  window.renderSwitcher?.();
  window.resetList?.();
  window.closeMembers?.();
  window.closeBridges?.();
  window.closeSecurity?.();
  window.closeKeys?.();
  window.closeForget?.();
  window.closeShare?.();
  window.closeKeepass?.();
  window.closeBackup?.();
  window.clearComputers?.();
  window.closeHistorySettings?.();
  window.clearFactors?.();
  clearJoinFields();
}
// The join form's fields move into the shared vault's page when an open
// home joins, and go back to their hidden holder, emptied, whenever that
// page goes; a QR read still running then is dropped.
const joinFields = $('join-fields');
const joinShown = () => $('detail').contains(joinFields);
function resetView() {
  app.generation++;
  app.view = null;
  if (joinShown()) {
    $('join-holder').append(joinFields);
    cancelQrRead();
    clearJoinFields();
  }
  window.leaveVaultPage?.();
  wipeFields($('detail'));
  $('detail').replaceChildren();
  closeSecrets();
}
// Empty every field under `root` before it leaves the page, so what was
// typed there is dropped with its element rather than kept in its value.
function wipeFields(root) {
  for (const field of root.querySelectorAll('input, textarea')) field.value = '';
}

// What the page says once the home is gone from this device.
const forgottenText = 'this home and its vaults are gone from this device.';
// The desktop takes the window off screen for every lock (sleep, the screen
// lock, auto-lock, the Lock button, and a command that locked the home,
// such as forgetting it), locks the vault, replaces the page, and then
// sends lock `generation` here with its `reason`. A home that was forgotten
// or lost its files shows what the app says of it now. The window comes
// back once this has dropped everything secret and said so.
async function lockedByDesktop({generation, reason}) {
  app.locks = Math.max(app.locks, generation);
  const previous = app.status;
  leaveVault();
  app.directory = null;
  window.showAppearance?.(null);
  // The status this page shows, so the next refresh's matching status is
  // no change and leaves an unlock under way alone.
  app.status = reason === 'locked' ? 'locked' : null;
  if (reason === 'locked') {
    showScreen('locked');
    renderStatus({status: 'locked'});
    if (homeOpen(previous)) message('locked tight. see you soon. revealed values were cleared.');
  } else {
    await refreshNow();
    if (reason === 'forgotten') message(forgottenText);
  }
  invoke('lock_cleared', {generation}).catch(() => {});
}

// Take in what one vault's part of the directory says: `part` is one shared
// vault's fields or the private vault's, when that vault is open. Entries
// a sync brought (`synced`) that changed since this device last knew them
// are new until the person opens them; what this device wrote itself, and
// the first listing after unlocking, are not.
function takeVault(vault, part, synced) {
  const held = app.vaults[vault];
  if (!part) {
    Object.assign(held, {entries: [], since: null, jobs: []});
    app.known[vault].clear();
    app.fresh[vault].clear();
    return false;
  }
  held.jobs = part.file_jobs;
  if (part.entries === 'unchanged') return false;
  if (part.entries === 'awaiting_keys') {
    Object.assign(held, {entries: [], since: null, awaitingKeys: true});
    return true;
  }
  held.awaitingKeys = false;
  const known = app.known[vault], first = held.since === null;
  const mine = key => part.file_jobs.some(job => job.direction === 'sharing' && job.name === key);
  for (const entry of part.entries) {
    const revisions = JSON.stringify(entry.versions.map(version => version.revision).sort());
    const looking = app.vault === vault && app.selected === entry.key;
    if (synced && !first && known.get(entry.key) !== revisions && isVisible(entry) && !looking && !mine(entry.key)) app.fresh[vault].add(entry.key);
    known.set(entry.key, revisions);
  }
  for (const key of app.fresh[vault]) {
    const entry = part.entries.find(item => item.key === key);
    if (!entry || !isVisible(entry)) app.fresh[vault].delete(key);
  }
  held.entries = part.entries;
  held.since = part.generation;
  return true;
}

// `synced` marks a directory the poll read, which carries what syncs brought.
function applyDirectory(reply, {synced = false} = {}) {
  if (reply?.kind !== 'directory') return;
  const previous = app.status;
  // A shared vault in view whose state changes (let in, locked, copied)
  // drops what it showed; every other vault keeps its view and drafts.
  const before = statusOf(app.vault);
  app.directory = reply;
  app.status = reply.status;
  window.showAppearance?.(reply.appearance ?? null);
  if (previous !== reply.status) {
    // Leaving the home, or coming into it, drops everything shown.
    leaveVault();
    showScreen(reply.status);
    if (reply.status === 'locked' && homeOpen(previous)) message('locked tight. see you soon. revealed values were cleared.');
    // Each time a home opens, check what this computer may write of Vor's
    // memory to its disk; the banner goes when it locks.
    if (homeOpen(reply.status) && !homeOpen(previous)) { window.checkComputer?.(); window.refreshComputers?.(); }
    else if (!homeOpen(reply.status)) window.clearComputer?.();
  }

  const parts = reply.shared ?? [];
  const listed = new Set(parts.map(part => sharedKey(part.shared)));
  for (const vault of Object.keys(app.vaults)) if (isShared(vault) && !listed.has(vault)) dropVault(vault);
  const changed = {private: takeVault('private', reply.private, synced)};
  for (const part of parts) {
    const vault = sharedKey(part.shared);
    holdVault(vault);
    changed[vault] = takeVault(vault, part.status === 'unlocked' ? part : null, synced);
  }
  if (isShared(app.vault) && before !== null && before !== statusOf(app.vault)) { resetView(); app.selected = null; }
  showVaultControls();
  renderStatus(reply);
  if (reply.status === 'needs_factor') window.showFactors?.(reply);
  if (!homeOpen(reply.status)) return;
  for (const vault of Object.keys(app.vaults)) settleFileJobs(vault);
  const running = noteProgress(Object.keys(app.vaults).flatMap(fileJobs));
  for (const job of jobSamples.keys()) if (!running.has(job)) jobSamples.delete(job);
  window.renderSwitcher?.();
  window.renderList?.();
  window.renderFileJobs?.();
  if (app.view) app.view.refresh?.();
  else window.showHome?.();
  if (changed[app.vault] && app.view?.kind === 'entry') window.loadHistory?.(app.view.key);
}

// A finished file task says so once, then clears itself. Running and failed
// tasks stay listed.
const finishedJob = job => ['shared', 'downloaded', 'downloaded_unconfirmed', 'saved', 'saved_unconfirmed'].includes(job.status.kind);
const activeJob = job => ['starting', 'cleaning', 'queued', 'running', 'paused', 'unreachable'].includes(job.status.kind);
// A file being added at `key` of the shown vault: its share job, shown on
// this device only, until the entry is written.
function pendingShare(key, vault = app.vault) {
  return fileJobs(vault).find(job => job.direction === 'sharing' && job.name === key && activeJob(job)) ?? null;
}
const progressVerbs = {sharing: 'encrypting', receiving: 'downloading', saving: 'saving a copy'};
function percent(job) {
  const {done, total} = job.status;
  return total ? Math.floor(done * 100 / total) : 100;
}
// How fast each running file task moves: the bytes it did over the last few
// seconds of polls. Unknown until two polls are in.
const SPEED_WINDOW_MS = 5000;
const jobSamples = new Map();
function noteProgress(jobs) {
  const now = performance.now();
  const running = new Set();
  for (const job of jobs) {
    if (job.status.kind !== 'running') continue;
    running.add(job.job);
    const samples = jobSamples.get(job.job) ?? [];
    samples.push({at: now, done: job.status.done});
    while (samples.length > 2 && now - samples[1].at >= SPEED_WINDOW_MS) samples.shift();
    jobSamples.set(job.job, samples);
  }
  return running;
}
function speed(job) {
  const samples = jobSamples.get(job.job);
  if (!samples || samples.length < 2) return null;
  const first = samples[0], last = samples.at(-1);
  const seconds = (last.at - first.at) / 1000;
  return seconds > 0 ? Math.max(0, last.done - first.done) / seconds : null;
}
// Bytes per second in decimal units, as a person reads them.
function perSecond(bytes) {
  const units = ['B', 'kB', 'MB', 'GB'];
  let unit = 0;
  while (bytes >= 1000 && unit < units.length - 1) { bytes /= 1000; unit += 1; }
  const shown = unit && bytes < 10 ? bytes.toFixed(1) : Math.round(bytes);
  return `${shown} ${units[unit]}/s`;
}
function progressText(job) {
  const rate = speed(job);
  const moving = rate === null ? '' : ` · ${perSecond(rate)}`;
  return `${progressVerbs[job.direction] ?? 'working'} · ${percent(job)}%${moving}`;
}
const jobLabels = {
  starting: 'getting ready...',
  cleaning: 'cleaning hidden details...',
  queued: 'waiting its turn...',
  paused: 'waiting for the network...',
  waiting: 'waiting for the sharing device. i’ll try again after the next sync...',
  unreachable: 'waiting for a device that holds this file to come online. i’ll keep asking...',
  canceled: 'stopped.',
};
// What a file task is doing, in a few words, wherever it is listed.
function jobLabel(job) {
  if (job.status.kind === 'running') return progressText(job);
  return jobLabels[job.status.kind] ?? `Could not finish. ${job.status.error ?? ''}`.trim();
}
// A file that could not be added says so once, plainly.
function settleEndedShare(job) {
  if (job.direction !== 'sharing' || !['failed', 'canceled'].includes(job.status.kind) || app.finishedJobs.has(job.job)) return;
  app.finishedJobs.add(job.job);
  if (job.status.kind === 'canceled') message(`Stopped adding ${job.file}. Nothing was saved at ${job.name}.`);
  else problem(`Could not add ${job.file} at ${job.name}. ${job.status.error ?? ''}`.trim());
}
function settleFileJobs(vault) {
  const jobs = fileJobs(vault);
  for (const job of jobs) {
    settleEndedShare(job);
    if (!finishedJob(job) || app.finishedJobs.has(job.job)) continue;
    app.finishedJobs.add(job.job);
    const kind = job.status.kind;
    if (kind === 'shared') message(`saved ${job.name} ✧`);
    else if (kind === 'downloaded') message(`Saved to your private vault (Downloads): ${job.name}.`);
    else if (kind === 'downloaded_unconfirmed') problem(`Downloaded ${job.name}. The disk could not confirm it was stored safely.`);
    else if (kind === 'saved') message('saved a copy ✧', {detail: job.status.path});
    else problem(`Saved a copy to ${job.status.path}. The disk could not confirm it was saved safely.`);
    // Earlier failed tries of the same task, listed before it, are settled
    // by this success.
    const settled = jobs.filter(other => other.job === job.job
      || (other.name === job.name && other.direction === job.direction && jobs.indexOf(other) < jobs.indexOf(job) && !finishedJob(other) && !activeJob(other)));
    for (const other of settled) call({kind: 'forget_file_job', vault, job: other.job}, {background: true, report: quietly});
  }
}

// The local refresh. A refusal it meets, such as the vault's files going
// away, is said once in the status line, in the app's own words.
async function poll() {
  if (app.polling || app.pending) return;
  app.polling = true;
  const serial = app.serial;
  try {
    // Each vault's entries come again only once they changed.
    const since = Object.entries(app.vaults).filter(([, held]) => held.since !== null)
      .map(([vault, held]) => ({vault: vaultWire(vault), generation: held.since}));
    const reply = await call({kind: 'list', since}, {background: true});
    if (!reply || serial !== app.serial || app.pending) return;
    // Losing access clears the screen immediately, even during a held press.
    // Only ordinary redraws may wait for the person's click to finish.
    if (!homeOpen(reply.status)) {
      applyDirectory(reply, {synced: true});
      return;
    }
    afterPress('directory', () => {
      // A command the person gave meanwhile carries a newer directory.
      if (serial === app.serial) applyDirectory(reply, {synced: true});
    });
    if (homeOpen(reply.status)) { await window.pollMembers?.(serial); await window.pollApprovals?.(); }
  } finally {
    app.polling = false;
  }
}

// The invitation text pasted at `field`, or null after saying why it is
// not one.
function invitationText(field) {
  const text = field.value.trim();
  try { JSON.parse(text); } catch (_) {
    problem('That invitation is incomplete. Paste the whole invitation text, or read its QR image.');
    return null;
  }
  return text;
}

// The shared vault a reply added beside the ones `before` listed.
const addedVault = (reply, before) => (reply?.shared ?? []).map(part => sharedKey(part.shared))
  .find(vault => !before.includes(vault)) ?? null;
// Whether the open home holds as many shared vaults as one home keeps.
const homeFull = () => sharedVaults().length >= mostSharedVaults;
const fullText = `This home already holds ${mostSharedVaults} shared vaults, the most one home keeps.`;

// Add the vault `invitation` names to the open home's shared vaults.
// Joining takes that vault online at once to reach the owner's device,
// through bridges when the person gave them.
async function joinShared(invitation, bridges = {}) {
  await refreshNow();
  const token = app.generation, before = sharedVaults();
  const reply = await call({kind: 'join', invitation, ...bridges});
  if (!reply) return false;
  clearJoinFields();
  applyDirectory(reply);
  const joined = addedVault(reply, before);
  if (token === app.generation && joined) window.showVaultHome(joined);
  return true;
}

// The join form, in the detail pane: the one way in to someone else's
// shared vault.
function clearJoinFields() {
  $('invite').value = '';
  $('qr-image').value = '';
  $('join-bridges').checked = false;
  window.clearConnectBridges?.();
  showJoinBridges();
}
const showJoinBridges = revealWith($('join-bridges'), $('join-bridge-fields'));
const joinBridges = () => $('join-bridges').checked ? window.connectBridges() : {};
window.showJoin = () => leaveDraftThen(() => {
  resetView();
  nav.push({place: 'join', vault: app.vault, key: null, label: 'Join a shared vault'});
  const form = element('form', null, 'card join-shared');
  form.noValidate = true;
  const submit = element('button', 'Request access', 'primary');
  submit.type = 'submit';
  form.append(element('h2', 'join a shared vault'),
    element('p', 'It joins this home beside your other vaults, with its own members and its own private route. Your private vault and your other shared vaults stay as they are.', 'hint'),
    joinFields, actionsRow(submit));
  form.onsubmit = async event => {
    event.preventDefault();
    const invitation = invitationText($('invite'));
    if (invitation === null) return;
    submit.disabled = true;
    if (!await joinShared(invitation, joinBridges()) && submit.isConnected) submit.disabled = false;
  };
  $('detail').append(form);
  app.view = {kind: 'join', refresh() {}};
  $('invite').focus();
});
// Joining, from the vault switcher: the join form while the home has room
// for another shared vault, and otherwise why it has none.
window.offerJoin = () => {
  if (homeFull()) { problem(`${fullText} Nothing was added.`); return; }
  window.showJoin();
};
// Start a new shared vault in the open home, owned by this device, offline.
window.startShared = async () => {
  if (homeFull()) { problem(`${fullText} Nothing was added.`); return; }
  message('Creating your shared vault…', {stays: true});
  // The vault added is the one the latest directory did not list.
  await refreshNow();
  const before = sharedVaults();
  const reply = await call({kind: 'create_shared'});
  if (!reply) return;
  applyDirectory(reply);
  const started = addedVault(reply, before);
  if (!started) return;
  window.showVaultHome(started);
  message(`${vaultPhrase(started)} is ready ✧`);

};
const leaveDraftThen = next => { if (app.view?.dirty?.()) app.view.confirmLeave(next); else next(); };

// Open a home, or make one. Opening and making one start no network, so
// they ask only for the password, in the secure window (and where a new
// one goes).
async function connect(kind) {
  message('');
  const slot = newSlot('vault-password');
  const opening = kind === 'open';
  const fill = opening ? {kind: 'password'} : {kind: 'new_password'};
  if (!await enterNeeded(slot, fill, opening ? 'type your password to unlock.' : 'choose a password for your new vault.')) return;
  if (opening) {
    applyDirectory(await call({kind: 'open', password: entered(slot)}));
    return;
  }
  const request = {kind: 'create', password: entered(slot)};
  const place = chosenValue($('create-place'));
  if (place) request.place = {kind: 'drive', root: place};
  applyDirectory(await call(request));
}
$('connect').onsubmit = event => { event.preventDefault(); connect('open'); };
$('create').onclick = () => connect('create');
$('lock').onclick = async () => {
  leaveVault();
  message('');
  applyDirectory(await call({kind: 'lock'}));
};
$('sync').onclick = async () => {
  if (unavailable($('sync'))) return;
  message('');
  setUnavailable($('sync'), true);
  const reply = await window.callOnline({kind: 'sync', shared: sharedHere()}, 'sync');
  if (reply?.kind === 'directory') applyDirectory(reply);
  else setUnavailable($('sync'), false);
};
$('cancel-sync').onclick = async () => {
  message('');
  const reply = await call({kind: 'cancel_sync', shared: sharedHere()});
  if (reply) applyDirectory(reply);
};

// The button that sends the join form, while it is shown.
const joinSubmit = () => joinFields.closest('form')?.querySelector('button[type=submit]');
function cancelQrRead() {
  app.scanGeneration++;
  message('');
  $('qr-image').value = '';
  const submit = joinSubmit();
  if (submit) submit.disabled = false;
}
$('invite').oninput = cancelQrRead;
$('qr-image').onchange = async () => {
  const file = $('qr-image').files[0];
  cancelQrRead();
  if (!file || !joinShown()) return;
  const token = app.scanGeneration, submit = joinSubmit();
  $('invite').value = '';
  submit.disabled = true;
  message('reading the invitation qr...', {stays: true});
  try {
    const invitation = await readInvitationQr(file);
    if (token !== app.scanGeneration || !joinShown()) return;
    $('invite').value = invitation;
    message('got it! press Request access when you’re ready.');
  } catch (error) {
    if (token === app.scanGeneration) problem(String(error.message));
  } finally {
    if (token === app.scanGeneration) submit.disabled = false;
  }
};

// Vor clears the clipboard 30 seconds after a copy, if it still holds it.
// A field or a 2FA code goes from the vault to the clipboard in the app:
// `request` is the `reveal` or `totp` command that reads it, and its text
// never comes to the page.
async function copyFromVault(request) {
  await copied(null, () => invoke('copy', commandBytes(wire(request))), fieldCopy);
}
const fieldCopy = {done: 'copied ✧ i’ll clear it in 30 seconds', failed: 'Could not copy. Try again, or show the field and copy it yourself.'};
// Secrets are typed and read only in Vor's own secure window, never in
// this page. The page names a slot for each one, and a request carries
// {"entered": slot} where the secret's text would go; all the page learns
// is whether something was entered. A slot keeps its secret until the
// request that used it succeeds, the page leaves what it was showing, or
// the vault locks.
let slots = 0;
const newSlot = name => `${name}-${++slots}`;
const entered = slot => ({entered: slot});
// Ask for one secret into `slot`, filled as `fill` says. Resolves to
// 'entered', 'empty' or 'cancelled', or to null once a refusal is reported.
async function enterSecret(slot, fill, report = problem) {
  try {
    return (await invoke('enter_secret', {enter: {slot, fill}})).kind;
  } catch (error) {
    if (!(error instanceof StaleReply)) report(String(error?.message ?? error));
    return null;
  }
}
// Ask for a secret a request needs: true once one was entered. An empty
// field is reported as `empty`.
async function enterNeeded(slot, fill, empty, report = problem) {
  const outcome = await enterSecret(slot, fill, report);
  if (outcome === 'empty') report(empty);
  return outcome === 'entered';
}
// Show what `request` reads, a field, a 2FA code or a new recovery code, in
// the secure window. Resolves once the person hides it: true, or false
// once a refusal is reported.
async function showSecret(request, report = problem) {
  try {
    await invoke('show_secret', commandBytes(wire(request)));
    return true;
  } catch (error) {
    if (!(error instanceof StaleReply)) report(String(error?.message ?? error));
    return false;
  }
}
// Show what `slot` holds in the secure window, under `label`.
async function showEntered(slot, label, report = problem) {
  try {
    await invoke('show_entered', {slot, label});
  } catch (error) {
    if (!(error instanceof StaleReply)) report(String(error?.message ?? error));
  }
}
// Drop every secret entered for what the page showed, and close the
// secure window.
function closeSecrets() {
  invoke('close_secrets', {}).catch(() => {});
}

// Text the page shows openly, such as an invitation; `words` say how the
// copy went.
async function copyShown(text, status, words) {
  await copied(status, () => invoke('copy_shown', {text}), words);
}
// `status` shows how the copy went, or the status line does.
async function copied(status, copy, words) {
  const say = (text, stays) => { if (status) status.textContent = text; else message(text, {stays}); };
  say('', false);
  try {
    await copy();
    say(words.done, false);
  } catch (error) {
    if (error instanceof StaleReply) return;
    say(words.failed, true);
  }
}

// Someone is using the window. The auto-lock deadline lives in the app, and
// runs exactly while the directory carries `auto_lock_minutes`, or a vault
// waits for its security key or recovery code; this only says so, at most
// once every few seconds.
let lastActivity = 0;
function activity() {
  const now = Date.now();
  const counting = app.directory?.auto_lock_minutes != null || app.directory?.status === 'needs_factor';
  if (!counting || now - lastActivity < 5000) return;
  lastActivity = now;
  invoke('activity').catch(() => {});
}
for (const kind of ['pointerdown', 'pointermove', 'keydown', 'wheel']) {
  document.addEventListener(kind, activity, {capture: true, passive: true});
}

const locks = new window.__TAURI__.core.Channel();
locks.onmessage = lockedByDesktop;
invoke('watch_locks', {channel: locks}).catch(() => {});
