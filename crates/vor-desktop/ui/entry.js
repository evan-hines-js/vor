'use strict';
// The main pane: one key at a time. Opening a version shows its fields in
// their saved order: a plain field with its text, a secret one by name
// alone. A secret's text never comes to the page: Show opens it in Vor's
// secure window, Copy goes from the vault to the clipboard in the app, and
// the editor's secret fields are typed in the secure window too.
// Files are described by name and size and are never opened here.
// A file leaves Vor only as a copy someone asks to save, after a plain warning.
let uniqueId = 0;
const nextId = prefix => `${prefix}-${++uniqueId}`;

// Each field as people read it, and the order an entry shows its fields in.
// A field of the person's own shows by the name they gave it.
const fieldNames = {
  username: 'Username', email: 'Email', password: 'Password', url: 'URL', website: 'Website',
  totp: '2FA code', '2fa': '2FA', cardholder: 'Cardholder', number: 'Card number', expiry: 'Expiry', cvc: 'CVC', pin: 'PIN',
  text: 'Note', notes: 'Notes', value: 'Value', file: 'File', data: 'Data',
};
// Any kind of field can be added again: the second password is
// "password 2", a password still, with its generator.
function fieldKind(name) {
  const [, base, count] = /^(.*?)(?: ([2-9]|[1-9][0-9]+))?$/.exec(name);
  const kind = base.toLowerCase();
  return Object.hasOwn(fieldNames, kind) ? {kind, count: count ?? ''} : {kind: null, count: ''};
}
const kindOf = name => fieldKind(name).kind;
function shownName(name) {
  const {kind, count} = fieldKind(name);
  return kind ? `${fieldNames[kind]}${count ? ` ${count}` : ''}` : name;
}
// Fields that read better on several lines.
const longFields = new Set(['text', 'notes', 'data']);
// The kinds of field shown in the page and found by search unless the
// person hides them; every other field, a custom one included, starts
// hidden, and a 2FA field is always a code.
const shownKinds = new Set(['username', 'email', 'url', 'website', 'cardholder', 'expiry']);
function defaultKind(name) {
  const kind = kindOf(name);
  if (kind === 'totp') return 'totp';
  if (kind === 'data') return 'json';
  return shownKinds.has(kind) ? 'plain' : 'secret';
}
function formatSize(bytes) {
  const units = ['bytes', 'KB', 'MB', 'GB', 'TB'];
  let size = bytes, unit = 0;
  while (size >= 1000 && unit < units.length - 1) { size /= 1000; unit++; }
  const short = unit === 0 ? `${bytes} bytes` : `${size.toFixed(size < 10 ? 1 : 0)} ${units[unit]}`;
  return unit === 0 ? short : `${short} (${bytes.toLocaleString()} bytes)`;
}
function kindLabel(version) {
  return {value: 'Entry', deleted: 'Deleted'}[version.kind] ?? version.kind;
}
// The shown entry's history, once it has arrived for this entry as the
// vault stands now: a version that arrived since can move every number.
function entryHistory(entry) {
  return entry && app.history?.key === entry.key && app.history.vault === app.vault
    && app.history.generation === JSON.stringify(app.entriesSince) ? app.history : null;
}
// Fetch the shown entry's history: when the entry opens, and again after
// each change to the vault. The entry is drawn again only when its history
// changed or it was drawn without one, so a revealed value stays shown.
async function loadHistory(key) {
  const vault = app.vault;
  const generation = JSON.stringify(app.entriesSince);
  const loading = `${vault}\n${key}\n${generation}`;
  const loaded = app.history?.key === key && app.history.vault === vault ? app.history : null;
  if (loaded?.generation === generation || app.historyLoading === loading) return;
  app.historyLoading = loading;
  try {
    // A refusal leaves the history as it was; the next change fetches it again.
    const reply = await call({kind: 'history', vault, key}, {background: true, report: quietly});
    if (reply?.kind !== 'history' || app.selected !== key || app.vault !== vault) return;
    const changed = !loaded || JSON.stringify([loaded.versions, loaded.removed, loaded.erased]) !== JSON.stringify([reply.versions, reply.removed, reply.erased]);
    app.history = {key, vault, generation, versions: reply.versions, removed: reply.removed, erased: reply.erased};
    const drawnWithout = app.view?.key === key && app.view.withoutHistory;
    if (changed || drawnWithout) afterPress('history', () => {
      const view = app.view;
      if (!['entry', 'gone'].includes(view?.kind) || view.key !== key || app.vault !== vault || app.history?.key !== key || app.history.vault !== vault) return;
      // History metadata must not replace fields or a confirmation in progress.
      // Actual entry/revision changes still go through the view's refresh.
      if (view.historyUpdates?.length) {
        for (const update of view.historyUpdates) update();
        view.withoutHistory = false;
      } else showKey(key);
    });
  } finally {
    if (app.historyLoading === loading) app.historyLoading = null;
  }
}
window.loadHistory = loadHistory;
// A version's place in its entry's history: "#3", counted from the oldest
// version the entry still keeps.
function historyNumber(entry, revision) {
  return entryHistory(entry)?.versions.find(version => version.revision === revision)?.number ?? null;
}
function versionLabel(entry, revision) {
  const number = historyNumber(entry, revision);
  return number === null ? 'This version' : `Version ${number}`;
}
function savedAt(seconds) {
  return new Date(seconds * 1000).toLocaleString();
}
function jobsFor(key) { return fileJobs().filter(job => job.name === key && !finishedJob(job)); }
function actionsRow(...controls) {
  const row = element('div', null, 'actions');
  row.append(...controls);
  return row;
}
// A confirmation step for actions with consequences. The question is plain
// text; a warning, when there is one, says what happens next. `closed` runs
// when the person cancels.
function confirmStep(container, question, confirmLabel, action, danger = true, {warning = null, closed = null} = {}) {
  container.replaceChildren();
  const box = element('div', null, danger ? 'confirm' : 'confirm calm');
  box.setAttribute('role', 'group');
  box.setAttribute('aria-label', 'Confirm');
  const yes = button(confirmLabel, async () => { yes.disabled = true; await action(); }, danger ? 'danger' : 'primary');
  const no = button('Cancel', () => { container.replaceChildren(); closed?.(); });
  box.append(element('p', question));
  if (warning) box.append(element('p', warning, 'notice warn'));
  box.append(actionsRow(yes, no));
  container.append(box);
  no.focus();
}

// The detail pane while no entry is picked: a friendly word, and where the
// list beside it comes from.
window.showVaultHome = vault => {
  resetView();
  app.vault = app.vaults[vault] ? vault : 'private';
  app.selected = null;
  nav.showingVault(app.vault);
  window.vaultShown();
  window.renderList();
  const card = element('div', null, 'empty-state');
  card.dataset.vault = vaultKind(app.vault);
  const joining = statusOf(app.vault) === 'joining';
  card.append(element('h2', joining ? 'Access pending' : isMailbox() ? 'Sealed storage' : 'nothing picked yet'),
    element('p', joining
      ? 'This vault’s entries appear after the owner approves access and you sync. You can use Personal while you wait.'
      : isMailbox()
      ? 'Keep this vault online to help its other devices sync. Use Personal for passwords and files that belong on this computer.'
      : app.vault === 'private'
      ? 'Choose an entry to view its details. Personal stays on this device.'
      : `Choose an entry to view its details. Everyone in ${vaultPhrase(app.vault)} can read it.`));

  if (app.directory?.storage === 'removable') card.append(element('p', removableNotice, 'notice warn'));
  $('detail').append(card);
  app.view = {kind: 'home', vault: app.vault, refresh() {}};
};
window.showHome = () => window.showVaultHome(app.vault);

window.openKey = (key, vault = app.vault) => leaveDraft(() => {
  if (vault !== app.vault) app.folder = '';
  app.vault = vault;
  window.vaultShown();
  showKey(key);
});
// A row's Save a copy: the entry opens and asks where the copy goes, then
// for a clear yes past the warning, as its own Save a copy does.
let saveOnOpen = null;
window.saveFromRow = (vault, key) => { saveOnOpen = {vault, key}; window.openKey(key, vault); };
window.openVault = vault => window.openFolder(vault, '');
// Picking a vault or a folder lists what it holds.
window.openFolder = (vault, folder) => leaveDraft(() => {
  app.folder = folder;
  window.showVaultHome(vault);
});
// A new entry goes in the folder the person is looking at, once its vault
// can hold one.
// New asks one question first: what kind of entry it is.
window.newEntry = () => leaveDraft(() => {
  if (entryWritesUnavailable()) { problem('Open Personal to add an entry. You can’t change entries in this shared vault.'); return; }
  if (statusOf(app.vault) !== 'unlocked') { problem('This vault is not ready for new entries. Open Personal to add one there.'); return; }
  showTypes();
});
const entryTypes = [
  ['login', 'Login', 'a username and a password'],
  ['card', 'Card', 'its number, expiry and codes'],
  ['note', 'Note', 'words kept hidden until you show them'],
  ['file', 'File', 'a file, kept exactly as it is'],
  ['data', 'Data', 'settings for a script, as JSON'],
  ['blank', 'Blank', 'start with just a title'],
];
function showTypes() {
  resetView();
  app.selected = null;
  nav.showingEditor(app.vault, null);
  window.renderList();
  const card = element('section', null, 'card type-chooser');
  card.setAttribute('aria-label', 'What are you adding?');
  const grid = element('div', null, 'type-grid');
  grid.append(...entryTypes.map(([type, name, about]) => {
    const choice = element('button', null, 'type-choice');
    choice.type = 'button';
    choice.setAttribute('aria-label', name);
    choice.append(element('span', name, 'type-name'), element('span', about, 'type-about'));
    choice.onclick = () => window.openEditor({type});
    return choice;
  }));
  card.append(element('h2', 'what are you adding?'), element('p', `in ${vaultName(app.vault)}`, 'hint'), grid);
  $('detail').append(card);
  app.view = {kind: 'types', refresh() {}};
  grid.querySelector('button').focus();
}
$('new-entry').onclick = () => window.newEntry();
function leaveDraft(next) {
  if (app.view?.dirty?.()) app.view.confirmLeave(next);
  else next();
}

// An entry's name and vault, above its tabs.
function entryHeader(key) {
  const header = element('header', null, 'entry-head');
  header.dataset.key = key;
  header.dataset.vault = vaultKind(app.vault);
  header.append(element('h2', titleOf(key)), element('span', vaultName(app.vault), `badge vault-${vaultKind(app.vault)}`));

  return header;
}

// An entry is one page: its fields, then one line each for its history and
// where it lives. Its history opens as a step of its own, so Back returns
// to the entry.
function entryBody(panel, entry, history) {
  const body = element('section', null, 'entry-body');
  body.setAttribute('aria-label', nav.versionsOpen(app.vault, entry.key) ? 'History' : 'Details');
  panel.append(body);
  if (nav.versionsOpen(app.vault, entry.key)) body.append(element('h3', 'History', 'section-title'));
  return body;
}
// How long ago `seconds` was, in a few plain words.
function ago(seconds) {
  const passed = Math.max(0, Date.now() / 1000 - seconds);
  if (passed < 60) return 'just now';
  if (passed < 3600) return plural(Math.floor(passed / 60), 'minute ago', 'minutes ago');
  if (passed < 86400) return plural(Math.floor(passed / 3600), 'hour ago', 'hours ago');
  if (passed < 86400 * 60) return plural(Math.floor(passed / 86400), 'day ago', 'days ago');
  return `on ${new Date(seconds * 1000).toLocaleDateString([], {year: 'numeric', month: 'short', day: 'numeric'})}`;
}
// One line that opens the entry's history: when it last changed and how
// many earlier versions it keeps.
function historyLine(entry, history) {
  const line = element('button', null, 'quiet info-line');
  line.type = 'button';
  const update = history => {
    line.replaceChildren(element('span', 'History', 'info-label'));
    if (!history) return;
    const latest = history.versions.filter(version => version.current).at(-1);
    const earlier = history.versions.length - history.versions.filter(version => version.current).length;
    line.append(element('span', `${latest ? `changed ${ago(latest.saved)} · ` : ''}${earlier ? plural(earlier, 'earlier version', 'earlier versions') : 'no earlier versions'}`, 'info-text'));
  };
  update(history);
  app.view.historyUpdates.push(() => update(entryHistory(entry)));
  line.onclick = () => nav.openVersions(app.vault, entry.key);
  return line;
}
// Where the entry lives, and who can read it there.
function whereLine() {
  const line = element('p', null, 'info-line');
  const part = sharedPart();
  const readers = part ? plural((part.member_devices ?? []).length, 'device', 'devices') : '';
  line.append(element('span', vaultName(app.vault), 'info-label'), element('span', app.vault === 'private'
    ? 'only on this computer'
    : `everyone in it can read this · ${readers}`, 'info-text'));
  return line;
}

// An entry whose current version deletes it. A deletion that came from
// someone else (`notice`) says who, under a gravestone, until the person
// erases this device's copy or keeps its history; either clears it.
function showGone(key, entry) {
  const panel = $('detail');
  app.view = {kind: 'gone', key, historyUpdates: [], refresh() { const fresh = findEntry(key); if (pendingShare(key) || JSON.stringify(fresh) !== JSON.stringify(entry)) showKey(key); }};
  if (!entry) { panel.append(element('div', 'This entry is no longer in the vault.', 'card')); return; }
  panel.append(entryHeader(key));
  const history = entryHistory(entry);
  app.view.withoutHistory = !history;
  loadHistory(key);
  const body = entryBody(panel, entry, history);
  if (nav.versionsOpen(app.vault, key)) { body.append(window.versionsPanel(entry, history)); return; }
  const card = element('div', null, entry.notice ? 'card gone' : 'card');
  if (entry.notice) {
    const head = element('div', null, 'gone-head');
    head.append(stateIcon('deleted'), element('h3', `${deviceName(entry.notice.by)} deleted this`));
    const description = element('p', null, 'hint');
    const update = () => {
      const deletion = entryHistory(entry)?.versions.findLast(version => version.current && version.kind === 'deleted');
      description.textContent = `${deletion ? `${savedAt(deletion.saved)}. ` : ''}You can erase your copy, or keep its history on this device.`;
    };
    update();
    app.view.historyUpdates.push(update);
    card.append(head, description);
    const confirmArea = element('div');
    const vault = app.vault;
    const keep = button('Keep its history', async () => {
      const reply = await call({kind: 'keep_history', vault, key, expected: revisions(entry)});
      if (!reply) return;
      applyDirectory(reply);
      message(`Kept the history of ${key}. You can find it in your vault.`);
    });
    card.append(actionsRow(eraseButton(key, entry, confirmArea), keep), confirmArea);
  } else {
    card.append(element('p', entry.history_kept ? 'Deleted — history kept on this device. Open its history to read it.' : 'This entry is no longer in the vault.'));
    if (entry.history_kept) {
      const confirmArea = element('div');
      card.append(eraseButton(key, entry, confirmArea), confirmArea);
    }
  }
  body.append(card, historyLine(entry, history));
}

// Erase this device's copy of `entry`: every version it keeps here. It
// asks first, plainly, and names what it leaves alone.
function eraseButton(key, entry, confirmArea, style = 'danger-outline') {
  const vault = app.vault;
  const mine = file => file.from === sharedPart(vault)?.this_device;
  const shared = (entry.versions ?? []).some(version => (version.files ?? []).some(mine));
  const question = vault === 'private'
    ? `Erase “${key}” and all its versions from this device? This can't be undone. Saved copies are unaffected.`
    : `Erase your copy of “${key}”? This erases it from this device only. Other people's copies and saved copies are unaffected.`;
  const warning = isShared(vault) && shared ? 'You shared this file, and only this device offers it: once erased, members can no longer download it from you.' : null;
  return button(vault === 'private' ? 'Erase…' : 'Erase my copy…', () => confirmStep(confirmArea, question, vault === 'private' ? 'Erase' : 'Erase my copy', async () => {
    const reply = await call({kind: 'erase', vault, key, expected: revisions(entry)});
    if (!reply) return;
    app.view = null;
    applyDirectory(reply);
    message(vault === 'private' ? `Erased ${key} from this device.` : `Erased your copy of ${key}.`);
  }, true, {warning}), style);
}

function showKey(key) {
  resetView();
  app.selected = key;
  nav.showingEntry(app.vault, key);
  app.fresh[app.vault].delete(key);
  window.renderList();
  const panel = $('detail');
  const entry = findEntry(key);
  if (!entry || !isVisible(entry) || entry.notice || entry.history_kept) {
    if (pendingShare(key)) { showPending(key); return; }
    showGone(key, entry);
    return;
  }
  window.markUsed(app.vault, key);
  const snapshot = JSON.stringify(entry);
  const jobAreas = [];
  const view = {kind: 'entry', key, historyUpdates: [], refresh() {
    if (JSON.stringify(findEntry(key)) !== snapshot) showKey(key);
    else for (const update of jobAreas) update();
  }};
  app.view = view;
  panel.append(entryHeader(key));
  const expected = revisions(entry);
  const confirmArea = element('div');
  const vault = app.vault;
  const title = titleOf(key);
  const deleteButton = button('Delete…', () => confirmStep(confirmArea,
    vault === 'private'
      ? `Delete “${title}”? Its earlier versions stay in its history until you remove them.`
      : `Delete “${title}” for every member? They lose it after their next sync. Its earlier versions stay in its history until the owner removes them. Stopping sharing leaves your own copy in your private vault.`, 'Delete entry', async () => {
      const reply = await call({kind: 'delete', vault, key, expected});
      if (!reply) return;
      app.view = null;
      applyDirectory(reply);
      message(`Deleted ${title}.`);
    }), 'danger-outline');
  const context = {entry, expected, jobAreas};
  deleteButton.hidden = entryChangeUnavailable(entry, vault);
  const history = entryHistory(entry);
  view.withoutHistory = !history;
  loadHistory(key);
  const body = entryBody(panel, entry, history);
  if (nav.versionsOpen(vault, key)) {
    body.append(window.versionsPanel(entry, history));
    return;
  }
  // Versions saved separately: a calm notice at the top, and each version
  // to look over and keep.
  if (entry.selection.kind === 'conflict') {
    const note = element('div', null, 'notice with-icon');
    note.append(stateIcon('conflict'), element('p', `This key has ${entry.versions.length} versions saved separately. ${entryChangeUnavailable(entry, vault) ? 'You can review them; a member allowed to change this entry can choose which to keep.' : 'Look them over and keep one. Vor never picks for you.'}`));
    body.append(note);
    entry.versions.forEach(version => body.append(versionCard(context, version, true)));
    body.append(historyLine(entry, history), whereLine(), actionsRow(deleteButton), confirmArea);
    return;
  }
  const version = selectedVersion(entry);
  if (entry.selection.kind === 'agreed') {
    body.append(element('p', `${entry.selection.agreed_by} devices saved this same version.`, 'notice'));
  }
  // Entry actions stay separate from each field's Show and Copy controls.
  const manage = element('div', null, 'manage-group');
  const edit = button('Edit', () => window.openEditor({key, revision: version.revision}), 'primary');
  edit.hidden = true;
  manage.append(edit);
  manage.append(...copyButtons(entry, version, confirmArea));
  manage.append(...(window.sendButtons?.(app.vault, version) ?? []));
  manage.append(deleteButton);
  const actions = element('div', null, 'entry-actions');
  actions.append(manage);
  body.append(actions, confirmArea);
  body.append(versionCard(context, version, false, opened => {
    if (opened.shape !== 'fields') return;
    edit.hidden = entryChangeUnavailable(entry, vault);
  }), historyLine(entry, history), whereLine());
}
window.showKey = showKey;

// Copy what one version holds into another vault of the home, as a new
// entry of its own there, under the same title in the same folder unless
// the person names it anew. A private entry copies into any shared vault
// open here, and a shared one into the private vault. Copying into a shared
// vault says first, plainly, that everyone in it can read the copy and
// that it can't be taken back.
const copyWarning = to => `Everyone in ${vaultPhrase(to)} will be able to read this copy, and so will anyone who joins it later. You can’t take it back from them: once a member has synced it, they keep it, even if you delete it later. Your private entry stays private and doesn’t change.${severalShared() ? ' Your other shared vaults don’t get it.' : ''}`;
// Where a copy is said to go, in a sentence and on its button.
const copyPlace = vaultPhrase;
const copyTarget = to => isShared(to) ? (severalShared() ? `shared vault ${sharedNumber(to) + 1}` : 'shared vault') : 'private vault';
function copyButtons(entry, version, confirmArea) {
  if (privateOnly()) return [];
  if (version.kind !== 'value' || version.files.some(file => file.here !== 'stored')) return [];
  const from = app.vault;
  const destinations = from === 'private'
    ? sharedVaults().filter(vault => statusOf(vault) === 'unlocked' && !entryWritesUnavailable(vault))
    : ['private'];
  return destinations.map(to => button(`Copy to ${copyTarget(to)}…`, () => copyStep(confirmArea, entry, version, from, to)));
}
function copyStep(container, entry, version, from, to) {
  container.replaceChildren();
  const sharing = isShared(to);
  const box = element('form', null, sharing ? 'confirm' : 'confirm calm');
  box.noValidate = true;
  box.setAttribute('aria-label', 'Copy');
  const titleLabel = element('label', `Title in ${copyPlace(to)}`);
  const titleInput = element('input');
  titleInput.autocomplete = 'off';
  titleInput.spellcheck = false;
  titleInput.value = titleOf(entry.key);
  titleLabel.append(titleInput);
  const error = element('p', '', 'field-error');
  error.setAttribute('aria-live', 'polite');
  const copyLabel = `Copy to ${copyTarget(to)}`;

  const yes = element('button', copyLabel, sharing ? 'danger' : 'primary');
  yes.type = 'submit';
  const no = button(sharing ? 'Keep it private' : 'Cancel', () => container.replaceChildren());
  box.append(element('p', sharing
    ? `Copy “${entry.key}” to ${copyPlace(to)}?`
    : `Keep a private copy of “${entry.key}” on this device?`));
  box.append(element('p', sharing ? copyWarning(to)
    : 'The copy is yours alone, on this device. Changes to either one stay separate.', sharing ? 'notice warn' : 'hint'));
  const saved = element('div');
  // A review belongs to exactly one destination and one set of saved versions.
  // Never refresh its expected revisions silently while the person is deciding.
  let review = {kind: 'unreviewed'};
  titleInput.oninput = () => {
    review = {kind: 'unreviewed'};
    wipeFields(saved);
    saved.replaceChildren();
    yes.textContent = copyLabel;
  };
  function reviewSaved(target, taken) {
    wipeFields(saved);
    saved.replaceChildren(element('p', 'Saving this copy replaces the saved versions below.', 'notice'));
    for (const current of taken.versions) {
      const card = element('article', null, 'card version');
      card.append(element('h3', kindLabel(current)));
      if (current.kind === 'value') revealControls(card, current.revision, 'Saved ', 'Reveal saved version', to);
      saved.append(card);
    }
    review = {kind: 'reviewed', key: target, expected: revisions(taken)};
    yes.textContent = `Update the ${isShared(to) ? (severalShared() ? copyTarget(to) : 'shared') : 'private'} copy`;
  }
  box.append(titleLabel, error, saved, actionsRow(yes, no));
  box.onsubmit = async event => {
    event.preventDefault();
    error.textContent = '';
    const title = titleInput.value;
    const named = await call({kind: 'entry_key', folder: folderOf(entry.key), title}, {report: text => { error.textContent = text; }});
    if (named?.kind !== 'entry_key' || titleInput.value !== title || !box.isConnected) return;
    const target = named.key;
    const taken = app.vaults[to].entries.find(item => item.key === target);
    const current = taken ? revisions(taken) : [];
    if (review.kind === 'reviewed' && review.key === target) {
      if (!sameRevisions(review.expected, current)) {
        if (taken) reviewSaved(target, taken);
        else { review = {kind: 'unreviewed'}; wipeFields(saved); saved.replaceChildren(); }
        error.textContent = 'The saved copy changed. Review it again before updating.';
        return;
      }
    } else if (taken && isVisible(taken)) {
      reviewSaved(target, taken);
      return;
    } else {
      review = {kind: 'reviewed', key: target, expected: current};
    }
    yes.disabled = true;
    const reply = await call({kind: 'copy_entry', from, to, revision: version.revision, key: target, expected: review.expected});
    if (!reply) { yes.disabled = false; return; }
    container.replaceChildren();
    if (reply.kind === 'directory') applyDirectory(reply);
    else await refreshNow();
    app.folder = folderOf(target);
    window.openKey(target, to);
    message(sharing ? `copied to ${vaultName(to)} ✧ ${target} syncs with everyone there.` : `kept a private copy ✧ ${target} is in your private vault.`);
  };
  container.append(box);
  titleInput.focus();
}

// A file still being added: only this device sees it until it is encrypted
// and its entry is written, and then the entry takes this page's place.
function showPending(key) {
  const panel = $('detail');
  const header = entryHeader(key);
  const card = element('article', null, 'card version');
  card.append(element('h3', 'Adding a file', 'version-title'));
  const facts = element('dl', null, 'facts');
  const name = element('dd');
  facts.append(element('dt', 'File name'), name);
  const state = element('p', '', 'job-state running');
  const cancel = button('Cancel', async () => {
    const job = pendingShare(key);
    if (!job) return;
    cancel.disabled = true;
    const reply = await call({kind: 'cancel_file_job', vault: app.vault, job: job.job});
    if (reply) await refreshNow();
    if (cancel.isConnected) cancel.disabled = false;
  });
  card.append(facts, state, element('p', app.vault === 'private' ? 'It shows here once it is encrypted and saved.' : 'Other members see it once it is encrypted and saved. Until then it is only on this device.', 'hint'), actionsRow(cancel));
  panel.append(header, card);
  const update = job => {
    name.textContent = job.file;
    state.textContent = jobLabel(job);
  };
  update(pendingShare(key));
  app.view = {kind: 'pending', key, refresh() {
    const fresh = findEntry(key);
    const job = pendingShare(key);
    if (fresh && isVisible(fresh)) showKey(key);
    else if (job) update(job);
    else window.showHome();
  }};
}

// One version: its fields as soon as the entry opens, each secret one
// masked until Show, or a file's facts. `opened` hears what the version
// holds once the app has said. A version among several to review offers
// Keep this version.
function versionCard(context, version, keepable, opened = () => {}) {
  const {entry, expected} = context;
  const card = element('article', null, 'card version');
  card.dataset.revision = version.revision;
  if (keepable) {
    const title = element('h3', null, 'version-title');
    const update = () => { title.textContent = `${versionLabel(entry, version.revision)} · ${kindLabel(version)}`; };
    update();
    app.view.historyUpdates.push(update);
    card.append(title);
  }
  if (version.kind === 'value') {
    openFields(card, version.revision, opened, context, version);
  }
  if (version.kind === 'deleted') card.append(element('p', 'This version deletes the key.'));
  if (keepable && !entryChangeUnavailable(entry)) {
    const confirmArea = element('div');
    const label = () => versionLabel(entry, version.revision).toLowerCase();
    card.append(actionsRow(button('Keep this version', () => confirmStep(confirmArea,
      app.vault === 'private' ? `Keep ${label()}? The other versions of “${entry.key}” are replaced.` : `Keep ${label()}? The other versions of “${entry.key}” are replaced for everyone after they sync.`, 'Confirm keep', async () => {
        const reply = await call({kind: 'resolve', vault: app.vault, key: entry.key, selected: version.revision, expected});
        if (!reply) return;
        app.view = null;
        applyDirectory(reply);
        showKey(entry.key);
      }, false))), confirmArea);
  }
  return card;
}

// The fields of one version, by name: the app says which there are, with
// every value stays masked until its own Show action. Every field has
// the same Show and Copy controls.
async function openFields(card, revision, opened, context, shown) {
  const output = element('div', null, 'revealed');
  card.append(output);
  const token = app.generation, vault = app.vault;
  const reply = await call({kind: 'entry', vault, revision}, {background: true});
  if (reply?.kind !== 'entry' || reply.shape !== 'fields' || token !== app.generation || !card.isConnected) return;
  const version = {vault, revision};
  if (!reply.fields.length && !reply.files.length) output.append(element('p', 'This entry has no fields.', 'hint'));
  for (const field of reply.fields) {
    if (field.kind === 'totp') totpCode(output, revision, field.name);
    else output.append(fieldView(version, field, field.name));
  }
  // Each file, with what this device holds of it now.
  for (const {name, file} of reply.files) {
    const held = shown.files.find(other => other.id === file.id) ?? file;
    const box = element('section', null, 'attachment');
    box.setAttribute('aria-label', `${shownName(name)}: ${held.name}`);
    box.append(element('h3', shownName(name), 'field-name'));
    fileDetails(context, revision, held, box);
    output.append(box);
  }
  // Files being attached in a later save, until it is written.
  const adding = element('div', null, 'jobs');
  adding.setAttribute('aria-label', 'Files being attached');
  output.append(adding);
  const attachedNames = new Set(shown.files.map(file => file.name));
  const update = () => {
    adding.replaceChildren(...jobsFor(context.entry.key)
      .filter(job => job.direction === 'sharing' && activeJob(job) && !attachedNames.has(job.file))
      .map(job => element('p', job.status.kind === 'running' ? jobLabel(job) : `${jobDirections.sharing}: ${jobLabel(job)}`, `job-state ${job.status.kind}`)));
  };
  update();
  context.jobAreas.push(update);
  opened(reply);
}

// A plain field shows its text; a secret one shows by name alone, and Show
// opens its text in the secure window. Copy goes from the vault to the
// clipboard either way.
function fieldView(version, field, ariaLabel, {copy = true} = {}) {
  const row = element('div', null, 'field-row view');
  const caption = element('span', shownName(field.name), 'field-name');
  const read = {kind: 'reveal', ...version, field: field.name};
  if (field.kind === 'plain') {
    const text = element('span', field.value, 'plain-value');
    text.setAttribute('aria-label', ariaLabel);
    const controls = [];
    if (copy) {
      const copyField = button('Copy', () => copyFromVault(read), 'quiet');
      copyField.setAttribute('aria-label', `Copy ${ariaLabel}`);
      controls.push(copyField);
    }
    row.classList.add(`controls-${controls.length}`);
    row.append(caption, text, ...controls);
    return row;
  }
  const masked = element('span', '••••••••', 'masked-value');
  masked.setAttribute('aria-label', `${ariaLabel}, hidden`);
  const show = button('Show', async () => {
    const token = app.generation;
    show.disabled = true;
    try {
      await showSecret(read);
    } finally {
      if (token === app.generation && show.isConnected) show.disabled = false;
    }
  }, 'quiet');
  show.setAttribute('aria-label', `Show ${ariaLabel}`);
  const controls = [show];
  if (copy) {
    const copyField = button('Copy', () => copyFromVault(read), 'quiet');
    copyField.setAttribute('aria-label', `Copy ${ariaLabel}`);
    controls.push(copyField);
  }
  row.classList.add(`controls-${controls.length}`);
  row.append(caption, masked, ...controls);
  return row;
}

// A derived 2FA code is a secret too: Show opens the code now in the
// secure window, and Copy puts it on the clipboard.
function totpCode(card, revision, name = '2FA') {
  const area = element('div', null, 'totp');
  area.setAttribute('aria-label', '2FA code');
  card.append(area);
  const vault = app.vault;
  const status = element('p', '', 'hint');
  status.setAttribute('aria-live', 'polite');
  const report = text => { status.textContent = text; };
  const show = button('Show', async () => {
    const token = app.generation;
    report('');
    show.disabled = true;
    try {
      await showSecret({kind: 'totp', vault, revision}, report);
    } finally {
      if (token === app.generation && show.isConnected) show.disabled = false;
    }
  }, 'quiet');
  show.setAttribute('aria-label', 'Show 2FA code');
  const copy = button('Copy', () => copyFromVault({kind: 'totp', vault, revision}, status), 'quiet');
  copy.setAttribute('aria-label', 'Copy 2FA code');
  const row = element('div', null, 'totp-row');
  row.append(element('span', shownName(name), 'field-name'), element('span', '••••••', 'masked-value'), show, copy);
  area.append(row, status);
}

// One toggle: Reveal opens the version's fields, every one masked, and
// Hide drops them all. The label always says what the next press does.
function revealControls(card, revision, prefix, label, vault = app.vault) {
  const output = element('div', null, 'revealed');
  const status = element('p', '', 'hint');
  status.setAttribute('aria-live', 'polite');
  const toggle = button(label, async () => {
    if (output.childElementCount) {
      wipeFields(output);
      output.replaceChildren();
      status.textContent = '';
      toggle.textContent = label;
      return;
    }
    const token = app.generation;
    toggle.disabled = true;
    try {
      const reply = await call({kind: 'entry', vault, revision});
      if (reply?.kind === 'entry' && token === app.generation && card.isConnected) {
        renderFields(output, {vault, revision}, reply, prefix, status);
        toggle.textContent = 'Hide';
      }
    } finally {
      if (token === app.generation && toggle.isConnected) toggle.disabled = false;
    }
  });
  card.append(actionsRow(toggle), output, status);
}

// The fields of one opened version, in order, and its files by file name.
function renderFields(output, version, reply, prefix) {
  if (!reply.fields.length && !reply.files.length) output.append(element('p', 'This entry has no fields.', 'hint'));
  for (const field of reply.fields) output.append(fieldView(version, field, `${prefix}${field.name}`));
  for (const {name, file} of reply.files) output.append(element('p', `${shownName(name)}: ${file.name} · ${formatSize(file.size)}`));
}

const jobDirections = {sharing: 'Storing and sharing', receiving: 'Downloading', saving: 'Saving a copy'};
const saveWarning = 'just so you know: the copy you save is an ordinary file, outside vor’s protection. anyone who can open that folder can read it, even while your vault is locked.';

// Saving a copy asks for a folder, then for a clear yes after the warning,
// which takes the button's place until it is answered. The row is redrawn
// with the job list, so it looks up whichever row is current. `request` is
// the attachment's save command without its destination folder.
function saveCopyRow(name, request, confirmArea) {
  const settle = () => {
    const current = confirmArea.previousElementSibling?.querySelector('.save-copy');
    if (current) current.hidden = confirmArea.hasChildNodes();
  };
  const control = button('Save a copy…', async () => {
    const token = app.generation;
    control.disabled = true;
    let directory;
    try {
      directory = await invoke('choose_folder', {});
    } catch (error) {
      if (token === app.generation) problem(String(error?.message ?? error));
      return;
    } finally {
      if (control.isConnected) control.disabled = false;
    }
    if (token !== app.generation || !homeOpen(app.status) || typeof directory !== 'string') return;
    confirmStep(confirmArea, `save a copy of ${name} in ${directory}?`, 'Save copy', async () => {
      if (token !== app.generation) return;
      const reply = await call({...request, directory});
      confirmArea.replaceChildren();
      settle();
      if (reply?.kind === 'file_job') await refreshNow();
    }, false, {warning: saveWarning, closed: settle});
    settle();
  });
  const row = actionsRow(control);
  row.classList.add('save-copy');
  row.hidden = confirmArea.hasChildNodes();
  return row;
}

// One file: its facts, transfer tasks, Download and Save a copy.
function fileDetails(context, revision, file, card) {
  const {entry, jobAreas} = context;
  const facts = element('dl', null, 'facts');
  facts.append(element('dt', 'File name'), element('dd', file.name),
    element('dt', 'Size'), element('dd', formatSize(file.size)));
  card.append(facts, element('p', 'Vor keeps files exactly as they are and never opens or previews them.', 'hint'));
  const area = element('div', null, 'jobs');
  area.setAttribute('aria-label', `File state of ${file.name}`);
  const confirmArea = element('div');
  card.append(area, confirmArea);
  let signature = null;
  const update = () => {
    const jobs = jobsFor(entry.key).filter(job => job.file === file.name);
    const next = JSON.stringify(jobs);
    if (next === signature) return;
    signature = next;
    area.replaceChildren();
    for (const job of jobs) {
      const line = element('div', null, 'job');
      const direction = jobDirections[job.direction] ?? job.direction;
      const label = job.status.kind === 'running' ? jobLabel(job) : `${direction}: ${jobLabel(job)}`;
      line.append(element('p', label, `job-state ${job.status.kind}`));
      if (job.status.kind === 'unreachable') line.append(element('p', `waiting for ${deviceName(job.status.sharer)} or another device holding this file to come online.`, 'hint'));
      if (job.status.path) line.append(element('p', `Location: ${job.status.path}`, 'hint'));
      if (activeJob(job)) {
        line.append(actionsRow(button('Cancel task', async () => {
          const reply = await call({kind: 'cancel_file_job', vault: app.vault, job: job.job});
          if (reply) await refreshNow();
        })));
      } else {
        line.append(actionsRow(button('Dismiss', async () => {
          const reply = await call({kind: 'forget_file_job', vault: app.vault, job: job.job});
          if (reply) applyDirectory(reply);
        })));
      }
      area.append(line);
    }
    if (file.here === 'private') {
      area.append(element('p', 'Saved to your private vault (Downloads)', 'hint'));
      area.append(actionsRow(button('Open Downloads', () => window.openFolder('private', 'Downloads'))));
      return;
    }
    if (file.here === 'stored') {
      const row = saveCopyRow(file.name, {kind: 'save_copy', vault: app.vault, revision, file: file.id}, confirmArea);
      area.append(row);
      if (saveOnOpen?.vault === app.vault && saveOnOpen.key === entry.key) {
        saveOnOpen = null;
        row.querySelector('button').click();
      }
      return;
    }
    if (file.here === 'unknown') {
      area.append(element('p', 'File storage on this device is unavailable, so this file cannot be downloaded or saved right now.', 'hint'));
      return;
    }
    const receiving = jobs.filter(job => job.direction === 'receiving');
    const last = receiving[receiving.length - 1];
    if (last && activeJob(last) && last.status.kind !== 'queued') return;
    const retry = last && ['failed', 'canceled'].includes(last.status.kind);
    const label = retry ? 'Retry download' : ['queued', 'waiting'].includes(last?.status.kind) ? 'Download now' : 'Download';
    const download = button(label, async () => {
      download.disabled = true;
      const shared = sharedNumber(app.vault);
      const reply = await call({kind: 'download', shared, revision, file: file.id});
      if (reply?.kind === 'file_job') await refreshNow();
      // Offline, the download waits for this vault's network; ask to go online.
      if (reply?.status?.kind === 'paused' && isOffline(sharedPart(sharedKey(shared))?.connectivity)
        && await askToGoOnline('download')) await goOnline(shared);

      // A download that finished at once leaves the job list as it was, so
      // this same button stays in place.
      if (download.isConnected) download.disabled = false;
    }, 'primary');
    area.append(actionsRow(download));
  };
  update();
  jobAreas.push(update);
}

// A new random password, made by the app from its secure random source
// straight into the field, never the page. Generate sits in the
// password's row; its length and kinds of character open under the row
// once it is used, for another try. `make` asks for one with them.
function passwordGenerator(make) {
  const box = element('div', null, 'generator');
  box.hidden = true;
  const length = element('input');
  length.type = 'number';
  length.min = '8';
  length.max = '128';
  length.step = '1';
  length.value = '20';
  const lengthLabel = element('label', 'Length');
  lengthLabel.append(length);
  const kinds = [['letters', 'Letters'], ['digits', 'Digits'], ['symbols', 'Symbols']].map(([value, text]) => {
    const input = element('input');
    input.type = 'checkbox';
    input.checked = true;
    input.value = value;
    const label = element('label', null, 'check');
    label.append(input, text);
    return {input, label};
  });
  const generate = button('Generate', async () => {
    const characters = kinds.filter(kind => kind.input.checked).map(kind => kind.input.value);
    generate.disabled = true;
    const made = await make({kind: 'generated', length: Number(length.value), characters});
    if (generate.isConnected) generate.disabled = false;
    if (made) box.hidden = false;
  });
  generate.setAttribute('aria-label', 'Generate password');
  box.append(lengthLabel, ...kinds.map(kind => kind.label));
  return {generate, options: box};
}


// A month and a year, chosen from a small calendar and kept in `input` as
// MM/YYYY text: the button shows what is chosen, and opens twelve months
// under it, with the year before and after.
const monthNames = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
function monthPicker(input, label) {
  const box = element('div', null, 'month-picker');
  const opener = element('button', null, 'month-open');
  opener.type = 'button';
  opener.setAttribute('aria-haspopup', 'true');
  opener.setAttribute('aria-expanded', 'false');
  const panel = element('div', null, 'month-panel');
  panel.setAttribute('role', 'group');
  panel.hidden = true;
  const chosen = () => /^(\d{2})\/(\d{4})$/.exec(input.value);
  let year = Number(chosen()?.[2] ?? new Date().getFullYear());
  const yearText = element('span', '', 'month-year');
  const months = monthNames.map((name, index) => {
    const month = button(name.slice(0, 3), () => {
      input.value = `${String(index + 1).padStart(2, '0')}/${year}`;
      input.dispatchEvent(new Event('input', {bubbles: true}));
      close();
      opener.focus();
    }, 'quiet month');
    return month;
  });
  const earlier = button('‹', () => { year--; draw(); }, 'quiet');
  const later = button('›', () => { year++; draw(); }, 'quiet');
  earlier.setAttribute('aria-label', 'Earlier year');
  later.setAttribute('aria-label', 'Later year');
  const head = element('div', null, 'month-head');
  head.append(earlier, yearText, later);
  const grid = element('div', null, 'month-grid');
  grid.append(...months);
  panel.append(head, grid);
  function draw() {
    const now = chosen();
    yearText.textContent = String(year);
    months.forEach((month, index) => {
      month.setAttribute('aria-label', `${monthNames[index]} ${year}`);
      month.setAttribute('aria-pressed', String(Boolean(now) && Number(now[1]) === index + 1 && Number(now[2]) === year));
    });
  }
  function close() { panel.hidden = true; opener.setAttribute('aria-expanded', 'false'); }
  opener.onclick = () => {
    if (!panel.hidden) { close(); return; }
    year = Number(chosen()?.[2] ?? year);
    draw();
    panel.hidden = false;
    opener.setAttribute('aria-expanded', 'true');
    (months.find(month => month.getAttribute('aria-pressed') === 'true') ?? months[0]).focus({preventScroll: true});
    // Keep the whole calendar above the editor's sticky action footer.
    panel.style.scrollMarginBottom = `${box.closest('form')?.querySelector('.editor-footer')?.offsetHeight ?? 0}px`;
    panel.scrollIntoView({block: 'nearest'});
  };
  panel.addEventListener('keydown', event => {
    if (event.key !== 'Escape') return;
    event.preventDefault();
    event.stopPropagation();
    close();
    opener.focus();
  });
  box.append(opener, panel);
  return {box, show() {
    opener.textContent = input.value || 'choose a month';
    opener.setAttribute('aria-label', `${label()}: ${input.value || 'none chosen'}`);
    panel.setAttribute('aria-label', `${label()} month`);
  }};
}

// What "+ add field" offers, each as often as the entry needs it. A card
// adds its fields together, as one small group.
const offeredFields = [['username', 'Username'], ['password', 'Password'], ['url', 'URL'], ['notes', 'Notes'], ['totp', '2FA code']];
const cardFields = ['cardholder', 'number', 'expiry', 'cvc', 'pin'];

// The editor: one form for every entry, built from fields. A new entry
// starts with the fields its type usually holds, its title focused; "+ add
// field" adds each field, a card's as one group, or a file attached to the
// entry. Drafts live
// only here and in the app, and are never saved because they became stale.
// Each field's text is typed in the secure window into a slot of its own;
// a changed entry's fields start unchanged, and saving keeps every
// unchanged one as the version it came from holds it, filled in by the
// app. A new entry's key is its folder and its title, joined by the app.
window.openEditor = async ({key = null, revision = null, type = 'blank'}) => {
  if (key ? entryChangeUnavailable(findEntry(key)) : entryWritesUnavailable()) { problem('You can’t change this entry here. Copy it to Personal to edit your own copy.'); return; }
  let opened = null;
  let reviewed = [];
  if (key) {
    reviewed = revisions(findEntry(key));
    const token = app.generation;
    const reply = await call({kind: 'entry', vault: app.vault, revision});
    if (token !== app.generation || reply?.kind !== 'entry' || reply.shape !== 'fields') return;
    opened = reply;
  }
  resetView();
  app.selected = key;
  nav.showingEditor(app.vault, key);
  window.renderList();
  const token = app.generation;
  const isNew = key === null;
  const vault = app.vault, folder = isNew ? app.folder : folderOf(key);
  let dirty = false;

  const form = element('form', null, 'card editor');
  form.noValidate = true;
  form.dataset.vault = vault;
  const leaveArea = element('div');
  const heading = element('div', null, 'editor-head');
  const place = element('p', '', 'hint');
  const showPlace = within => { place.textContent = `in ${[vaultName(vault), ...within.split('/').filter(Boolean)].join(' › ')}`; };
  showPlace(folder);
  heading.append(element('h2', isNew ? 'New entry' : `Edit ${titleOf(key)}`), place);
  form.append(leaveArea, heading);

  // The title names the entry in its folder.
  const titleId = nextId('title');
  const titleLabel = element('label', 'Title');
  titleLabel.htmlFor = titleId;
  const titleInput = element('input');
  titleInput.id = titleId;
  titleInput.autocomplete = 'off';
  titleInput.spellcheck = false;
  const titleError = element('p', '', 'field-error');
  titleError.setAttribute('aria-live', 'polite');
  titleInput.addEventListener('input', () => { titleError.textContent = ''; });
  // A new entry's folder: the one the list shows, or any other, typed
  // as its path; a folder exists while something is saved in it.
  const folderId = nextId('folder');
  const folderLabel = element('label', 'Folder');
  folderLabel.htmlFor = folderId;
  const folderInput = element('input');
  folderInput.id = folderId;
  folderInput.autocomplete = 'off';
  folderInput.spellcheck = false;
  folderInput.placeholder = 'none, or a path like Work/Email';
  folderInput.value = folder;
  folderInput.addEventListener('input', () => { titleError.textContent = ''; showPlace(folderInput.value.trim()); });
  if (isNew) form.append(titleLabel, titleInput, folderLabel, folderInput, titleError);

  // The fields: each labeled, typed and shown in the secure window.
  const fieldsSection = element('section', null, 'fields-editor');
  const fieldList = element('div', null, 'field-list');
  const choices = element('div', null, 'field-choices');
  choices.setAttribute('role', 'group');
  choices.setAttribute('aria-label', 'Add a field');
  choices.id = nextId('field-choices');
  choices.hidden = true;
  const addField = button('+ Add field', () => { if (choices.hidden) openChoices(); else closeChoices(); }, 'quiet add-field');
  addField.setAttribute('aria-controls', choices.id);
  addField.setAttribute('aria-expanded', 'false');
  const rows = () => [...fieldList.querySelectorAll('.field-row')];
  const rowNamed = name => rows().find(row => rowName(row) === name);
  const offered = offeredFields.map(([name, text]) => {
    const choice = button(text, () => addNamed(name), 'quiet');
    choice.setAttribute('aria-label', `Add ${['URL', '2FA code'].includes(text) ? text : text.toLowerCase()}`);
    return {name, choice};
  });
  const addCardChoice = button('Card', () => addCard(), 'quiet');
  addCardChoice.setAttribute('aria-label', 'Add card');
  const ownField = button('Custom field', () => addNamed(''), 'quiet');
  ownField.setAttribute('aria-label', 'Add a field of your own');
  const fileChoice = button('Attach file', () => { closeChoices(); attachFile(); }, 'quiet');
  fileChoice.setAttribute('aria-label', 'Attach a file');
  choices.append(...offered.map(({choice}) => choice), addCardChoice, ownField, fileChoice);
  function openChoices() {
    choices.hidden = false;
    addField.setAttribute('aria-expanded', 'true');
  }
  function closeChoices() {
    choices.hidden = true;
    addField.setAttribute('aria-expanded', 'false');
  }
  // The name a new field of `kind` takes: the kind's own, or numbered
  // after the ones the entry has already.
  const taken = name => rowNamed(name) || attachedRows().some(row => row.dataset.field === name);
  function freeName(kind) {
    if (!taken(kind)) return kind;
    let count = 2;
    while (taken(`${kind} ${count}`)) count++;
    return `${kind} ${count}`;
  }
  const attachedRows = () => [...attachments.querySelectorAll('.attachment-row')];
  // One attached file: its field, its name, and ✕ to take it off the entry.
  // `source` is a file chosen here; `kept` a file the saved version holds.
  function attachmentRow(field, {source = null, kept = null}) {
    const row = element('div', null, 'attachment-row');
    row.dataset.field = field;
    if (source) row.dataset.source = source;
    if (kept) row.dataset.kept = field;
    const name = kept ? kept.name : source.split(/[\\/]/).pop();
    row.append(element('span', shownName(field), 'field-name'), element('span', name, 'attachment-name'));
    const remove = button('✕', () => { row.remove(); showCleaning(); markDirty(); }, 'quiet remove-field');
    remove.setAttribute('aria-label', `Remove ${name}`);
    row.append(remove);
    return row;
  }
  async function attachFile() {
    let source;
    try {
      source = await invoke('choose_file', {});
    } catch (error) {
      if (token === app.generation && form.isConnected) problem(String(error?.message ?? error));
      return;
    }
    if (token !== app.generation || !form.isConnected || typeof source !== 'string') return;
    attachments.append(attachmentRow(freeName('file'), {source}));
    showCleaning();
    markDirty();
  }
  // A file chosen for a shared vault goes to every member: say whether this
  // device cleans it first, and plainly when it goes as it is.
  const cleaning = element('p', '', 'notice attachment-cleaning');
  cleaning.hidden = true;
  function showCleaning() {
    const chosen = attachedRows().some(row => row.dataset.source);
    cleaning.hidden = vault === 'private' || !chosen;
    cleaning.classList.toggle('warn', !app.directory?.cleaner);
    cleaning.textContent = app.directory?.cleaner
      ? 'Vor cleans this file’s hidden details before sharing it.'
      : 'This file goes as it is, including hidden details like a photo’s location. Remove them first if they matter.';
  }
  // Add a field of `kind`, or one of the person's own to name.
  function addNamed(kind) {
    closeChoices();
    const row = fieldRow(kind ? freeName(kind) : '', {custom: !kind, removable: true});
    fieldList.append(row);
    markDirty();
    if (kind) focusField(row); else row.querySelector('.field-name-input').focus();
  }
  // A row takes the focus where its text goes: its box when shown, its
  // Type button when hidden.
  const focusField = row => row?.querySelector(row.dataset.kind === 'plain' ? '.plain-input' : '.field-type')?.focus();
  const fieldsError = element('p', '', 'field-error');
  fieldsError.setAttribute('aria-live', 'polite');
  const emptyFields = element('p', 'no fields yet. add the ones this entry needs, or start from a login, a note or a card.', 'hint empty-fields');
  // Files attached to the entry: each a field of its own, kept as the saved
  // version holds it or encrypted from the file chosen here as it saves.
  const attachments = element('div', null, 'attachment-list');
  attachments.setAttribute('aria-label', 'Attached files');
  fieldsSection.append(emptyFields, fieldList, attachments, cleaning, fieldsError, actionsRow(addField), choices);
  fieldsSection.addEventListener('keydown', event => {
    if (event.key !== 'Escape' || choices.hidden) return;
    event.preventDefault();
    event.stopPropagation();
    closeChoices();
    addField.focus();
  });
  form.append(fieldsSection);

  // A field of the opened version that is still unchanged: its name there.
  const keptName = new WeakMap();
  // Each row's slot, and whether it holds text the person typed or the app
  // made.
  const typed = new WeakMap();
  const rowName = row => row.dataset.name ?? row.querySelector('.field-name-input').value.trim();
  // `carried` is a slot an earlier row of the same name filled. `saved` is
  // the opened version's field of this name, when the row starts from it:
  // its kind, and a plain field's text.
  function fieldRow(name, {kept = false, custom = false, removable = false, carried = null, saved = null} = {}) {
    const row = element('div', null, 'field-row edit');
    if (!custom) row.dataset.name = name;
    if (kept) keptName.set(row, name);
    typed.set(row, carried ?? {slot: newSlot('field'), filled: false});
    row.dataset.kind = saved?.kind ?? defaultKind(name);
    // A shown field is typed here, in the page; a hidden one in the secure
    // window. Unchanged, either keeps its saved text whatever its kind.
    const plainInput = element(longFields.has(kindOf(name)) ? 'textarea' : 'input', null, 'plain-input');
    plainInput.autocomplete = 'off';
    plainInput.spellcheck = false;
    plainInput.value = saved?.kind === 'plain' ? saved.value : '';
    plainInput.addEventListener('input', () => { keptName.delete(row); markDirty(); sync(); });
    const hiddenBox = element('input');
    hiddenBox.type = 'checkbox';
    hiddenBox.className = 'field-hidden';
    hiddenBox.checked = row.dataset.kind === 'secret';
    const hiddenLabel = element('label', null, 'field-hidden-label');
    hiddenLabel.append(hiddenBox, document.createTextNode(' Hidden'));
    // A 2FA code and JSON data stay their own kinds, always hidden.
    hiddenLabel.hidden = ['totp', 'json'].includes(row.dataset.kind);
    hiddenBox.addEventListener('change', () => {
      row.dataset.kind = hiddenBox.checked ? 'secret' : 'plain';
      // Text typed in the page never becomes a secret's: a changed field
      // that is hidden now is typed again in the secure window.
      if (hiddenBox.checked && !keptName.has(row)) plainInput.value = '';
      markDirty();
      sync();
    });
    let caption;
    if (custom) {
      caption = element('input', null, 'field-name-input');
      caption.value = name;
      caption.placeholder = 'field name';
      caption.autocomplete = 'off';
      caption.spellcheck = false;
      caption.setAttribute('aria-label', 'Field name');
    } else {
      caption = element('span', shownName(name), 'field-name');
    }
    const kind = custom ? null : kindOf(name);
    const state = element('span', '', 'field-state');
    const label = () => custom ? (caption.value.trim() || 'new field') : shownName(name);
    const report = text => { error.textContent = text; };
    const error = element('p', '', 'field-error');
    error.setAttribute('aria-live', 'polite');
    // Typing fills the row's slot, starting from the saved field when it is
    // unchanged, or from what the slot holds.
    const fill = async request => {
      const slot = typed.get(row);
      report('');
      const outcome = await enterSecret(slot.slot, request, report);
      if (!row.isConnected || (outcome !== 'entered' && outcome !== 'empty')) return false;
      keptName.delete(row);
      slot.filled = outcome === 'entered';
      markDirty();
      sync();
      return true;
    };
    const type = button('Type', () => {
      const request = {kind: 'field', label: label(), lines: longFields.has(kind) ? 'several' : 'one'};
      if (keptName.has(row)) request.saved = wire({kind: 'reveal', vault, revision, field: keptName.get(row)});
      return fill(request);
    }, 'field-type');
    const show = button('Show', async () => {
      show.disabled = true;
      try {
        if (keptName.has(row)) await showSecret({kind: 'reveal', vault, revision, field: keptName.get(row)}, report);
        else await showEntered(typed.get(row).slot, label(), report);
      } finally {
        if (show.isConnected) sync();
      }
    });
    const remove = button('✕', () => { row.remove(); markDirty(); }, 'quiet remove-field');
    remove.hidden = !removable;
    const {generate, options} = passwordGenerator(fill);
    const totpHint = element('p', 'handy, right? just so you know, codes kept here live right next to your passwords, so whoever opens this vault gets both. adding a security key to the vault keeps that door extra shut ✧', 'hint field-hint');
    totpHint.hidden = kind !== 'totp';
    const picker = kind === 'expiry' ? monthPicker(plainInput, () => label()) : null;
    function sync() {
      const shownLabel = label();
      const plain = row.dataset.kind === 'plain';
      plainInput.hidden = !plain || Boolean(picker);
      if (picker) { picker.box.hidden = !plain; picker.show(); }
      plainInput.setAttribute('aria-label', shownLabel);
      hiddenBox.setAttribute('aria-label', `Hide ${shownLabel}`);
      for (const control of [state, type, show]) control.hidden = plain;
      generate.hidden = plain || kind !== 'password';
      const unchanged = keptName.has(row), filled = typed.get(row).filled;
      // A field shown now whose saved text was hidden keeps that text.
      plainInput.placeholder = unchanged && !plainInput.value ? 'unchanged' : '';
      state.textContent = unchanged ? 'unchanged' : filled ? 'typed ✓' : kind === 'totp' ? 'otpauth:// link or setup key' : row.dataset.kind === 'json' ? 'JSON, checked as it saves' : 'empty';
      type.textContent = unchanged || filled ? 'Change' : 'Type';
      type.setAttribute('aria-label', `Type ${shownLabel}`);
      remove.setAttribute('aria-label', `Remove ${shownLabel}`);
      show.setAttribute('aria-label', `Show ${shownLabel}`);
      show.disabled = !unchanged && !filled;
    }
    if (custom) caption.addEventListener('input', sync);
    sync();
    row.classList.toggle('custom', custom);
    row.classList.toggle('password', kind === 'password');
    // One line: the name, where its text goes (or what it holds), then its
    // controls together; the generator, a hint and an error under it.
    const value = element('span', null, 'field-value');
    value.append(plainInput, ...(picker ? [picker.box] : []), state);
    const controls = element('span', null, 'field-controls');
    controls.append(type, generate, show, hiddenLabel, remove);
    row.append(caption, element('span', null, 'row-break'), value, controls, options, totpHint, error);
    row.plainText = () => plainInput.value;
    sync();
    return row;
  }
  // A ready-made start replaces the form's fields with its own. What was
  // typed in a field the start has too stays. Choosing one is no draft:
  // only typing makes one.
  function typedNow() {
    const held = new Map(rows().filter(row => !keptName.has(row)).map(row => [rowName(row), typed.get(row)]));
    wipeFields(fieldList);
    fieldList.replaceChildren();
    return held;
  }
  function startFrom(kinds) {
    const held = typedNow();
    const added = kinds.map(kind => fieldRow(kind, {removable: true, carried: held.get(kind)}));
    fieldList.append(...added);
    focusField(added[0]);
  }
  function startCard() {
    const held = typedNow();
    fieldList.append(cardGroup(Object.fromEntries(cardFields.map(name => [name, held.get(name)]))));
    focusField(fieldList.querySelector('.field-row'));
  }
  // Add a card from "+ add field": its four fields, numbered like the card
  // before them.
  function addCard() {
    closeChoices();
    let count = 1;
    while (rowNamed(count === 1 ? 'cardholder' : `cardholder ${count}`)) count++;
    const group = cardGroup(Object.fromEntries(cardFields.map(name => [count === 1 ? name : `${name} ${count}`, null])));
    fieldList.append(group);
    markDirty();
    focusField(group.querySelector('.field-row'));
  }
  // A card's fields, as one group that comes and goes together. `carried`
  // holds the slot each name brings along, if any.
  function cardGroup(carried, kept = new Set(), saved = new Map()) {
    const group = element('div', null, 'field-group');
    group.setAttribute('role', 'group');
    group.setAttribute('aria-label', 'Card');
    const remove = button('✕', () => { group.remove(); markDirty(); }, 'quiet remove-field');
    remove.setAttribute('aria-label', 'Remove card');
    const head = element('div', null, 'field-group-head');
    head.append(element('span', 'Card', 'field-group-name'), remove);
    group.append(head, ...Object.entries(carried).map(([name, slot]) => fieldRow(name, {kept: kept.has(name), carried: slot ?? null, saved: saved.get(name) ?? null})));
    return group;
  }
  // The draft's fields, in order: a shown one with the text typed here, a
  // hidden one by the slot it was typed into, and each unchanged one by its
  // name in the opened version, which the app fills in as it saves, with
  // the kind its row says now. A field left empty is not saved.
  function collectFields() {
    const fields = [], names = new Set();
    let keeps = false;
    for (const row of rows()) {
      const name = rowName(row), kind = row.dataset.kind;
      const unchanged = keptName.get(row), {slot, filled} = typed.get(row);
      const text = kind === 'plain' ? row.plainText() : '';
      if (unchanged === undefined && (kind === 'plain' ? !text : !filled)) continue;
      if (!name) return {error: 'Every field of your own needs a name.'};
      if (names.has(name)) return {error: `The field name “${name}” is used twice.`};
      names.add(name);
      if (unchanged !== undefined) { fields.push({name, kind, kept: unchanged}); keeps = true; }
      else fields.push({name, kind, value: kind === 'plain' ? text : entered(slot)});
    }
    return {fields, keeps};
  }
  if (opened?.shape === 'fields') {
    // Each whole card, by its number, shows as one group again.
    const byName = new Map(opened.fields.map(field => [field.name, field]));
    const kept = new Set(opened.fields.map(field => field.name));
    const carded = new Set();
    const cards = [];
    for (const name of byName.keys()) {
      const {kind, count} = fieldKind(name);
      if (kind !== 'cardholder') continue;
      const names = cardFields.map(field => count ? `${field} ${count}` : field);
      if (!names.every(other => byName.has(other))) continue;
      names.forEach(other => carded.add(other));
      cards.push(Object.fromEntries(names.map(other => [other, null])));
    }
    for (const field of opened.fields) {
      if (carded.has(field.name)) continue;
      fieldList.append(fieldRow(field.name, {kept: true, custom: !kindOf(field.name), removable: true, saved: field}));
    }
    for (const card of cards) fieldList.append(cardGroup(card, kept, byName));
    for (const {name, file} of opened.files) attachments.append(attachmentRow(name, {kept: file}));
  }

  const changes = element('section', null, 'changes');
  changes.setAttribute('aria-live', 'polite');
  changes.setAttribute('aria-label', 'Saved changes');
  const save = element('button', 'Save', 'primary');
  save.type = 'submit';
  const cancelArea = element('div');
  // The question takes the place of Save and Cancel until it is answered.
  const cancel = button('Cancel', () => {
    if (!dirty) { goBack(); return; }
    finish.hidden = true;
    confirmStep(cancelArea, 'Discard this draft? It has not been saved anywhere.', 'Discard draft', async () => goBack(), true, {closed: () => { finish.hidden = false; }});
  });
  // Where the entry goes, said beside Save.
  const finish = actionsRow(save, cancel, element('span', vault === 'private'
    ? 'private · only on this device'
    : `${vaultName(vault)} · everyone in it can read this`, `hint vault-${vaultKind(vault)}`));
  const footer = element('div', null, 'editor-footer');
  footer.append(finish, cancelArea);
  form.append(changes, footer);

  function goBack() { nav.leaveEditor(); }
  function markDirty() { dirty = true; }
  form.addEventListener('input', markDirty);

  // A changed entry that changed again meanwhile is saved only after the
  // person reviews what is saved now.
  let showingReview = false;
  function check() {
    if (isNew) return;
    const stale = !sameRevisions(reviewed, revisions(findEntry(key)));
    if (stale && !changes.querySelector('.stale')) {
      showingReview = false;
      const note = element('div', null, 'notice warn stale');
      note.append(element('p', 'This entry changed while you were editing. Your draft is only on this device.'),
        actionsRow(button('Review saved changes', review)));
      changes.replaceChildren(note);
    } else if (!stale && !showingReview) {
      changes.replaceChildren();
    }
    save.disabled = stale;
  }
  function review() {
    const latest = findEntry(key);
    reviewed = revisions(latest);
    showingReview = true;
    changes.replaceChildren(element('p', 'The saved versions are below. Saving your draft replaces all of them.', 'notice'));
    (latest?.versions ?? []).forEach(version => {
      const card = element('article', null, 'card version');
      card.append(element('h3', `Saved ${versionLabel(latest, version.revision).toLowerCase()} · ${kindLabel(version)}`, 'version-title'));
      if (version.kind === 'value') revealControls(card, version.revision, 'Saved ', 'Reveal saved version');
      for (const file of version.files ?? []) card.append(element('p', `${file.name} · ${formatSize(file.size)}`));
      if (version.kind === 'deleted') card.append(element('p', 'This version deletes the key.'));
      changes.append(card);
    });
    check();
  }

  // The key a new entry gets, once the app has joined its folder and
  // title, and the versions it would replace: none, unless a deleted entry
  // had that title.
  async function newKey() {
    const reply = await call({kind: 'entry_key', folder: folderInput.value.trim(), title: titleInput.value}, {report: text => { titleError.textContent = text; }});
    if (reply?.kind !== 'entry_key') return null;
    const existing = findEntry(reply.key);
    if (existing && isVisible(existing)) {
      titleError.textContent = `There’s already an entry called “${titleOf(reply.key)}” here. Pick another title, or open that one to change it.`;
      return null;
    }
    reviewed = revisions(existing);
    return reply.key;
  }
  form.onsubmit = async event => {
    event.preventDefault();
    check();
    if (save.disabled) return;
    for (const error of [titleError, fieldsError]) error.textContent = '';
    save.disabled = true;
    const target = isNew ? await newKey() : key;
    if (token !== app.generation) return;
    if (!target) { save.disabled = false; return; }
    const fields = collectFields();
    const attached = attachedRows();
    const empty = !fields.error && !fields.fields.length && !attached.length;
    if (fields.error || empty) {
      fieldsError.textContent = fields.error ?? 'Fill in at least one field.';
      save.disabled = false;
      return;
    }
    // Unchanged fields, and the files the entry keeps, stay as the version
    // this draft started from holds them.
    const keptFiles = attached.filter(row => row.dataset.kept).map(row => ({kept: row.dataset.kept}));
    const request = {kind: 'set_value', vault, key: target, value: {fields: fields.fields, files: keptFiles}, expected: [...reviewed]};
    if (fields.keeps || keptFiles.length) request.keep = {from: revision};
    const sources = attached.filter(row => row.dataset.source).map(row => ({field: row.dataset.field, source: row.dataset.source}));
    if (sources.length) request.attach = sources;
    message('tucking it away...', {stays: true});
    // A save's outcome reaches the draft even when a later command, such
    // as Sync, overtook its reply: a saved draft is saved, and only a
    // failed save keeps it.
    const saved = await commandOutcome(request);
    if (token !== app.generation || saved.locked) return;
    const reply = saved.reply;
    if (!reply) {
      const reason = saved.error;
      await refreshNow();
      if (token !== app.generation) return;
      save.disabled = false;
      check();
      // Only an entry that changed since its draft began needs a review.
      const changed = !isNew && !sameRevisions(reviewed, revisions(findEntry(target)));
      problem(`Could not save. ${reason ? reason + ' ' : ''}Your draft is still here.${changed ? ' Review the current versions before saving again.' : ''}`);
      return;
    }
    app.view = {refresh() {}};
    if (saved.current && reply.kind === 'directory') applyDirectory(reply);
    else await refreshNow();
    if (token !== app.generation) return;
    showKey(target);
    if (reply.kind !== 'file_job') {
      message(isNew
        ? `tucked away ✧ saved ${titleOf(target)}.`
        : vault === 'private'
          ? `tucked away ✧ saved ${titleOf(target)}. The old version stays in this entry’s history until you remove it.`
          : `tucked away ✧ saved ${titleOf(target)}. The old version stays in this entry’s history, readable by everyone in this vault, until the owner removes it.`);
    }
  };

  app.view = {
    kind: 'editor',
    dirty: () => dirty,
    refresh: check,
    confirmLeave(next) {
      confirmStep(leaveArea, 'You have an unsaved draft here. Leave and discard it?', 'Discard draft', async () => next());
      leaveArea.scrollIntoView?.({block: 'nearest'});
    },
  };
  $('detail').append(form);
  check();
  // A new entry starts with the fields its type usually holds, and every
  // field can still go or be added to.
  if (isNew) {
    if (type === 'login') startFrom(['username', 'password']);
    else if (type === 'card') startCard();
    else if (type === 'note') startFrom(['notes']);
    else if (type === 'data') startFrom(['data']);
    else if (type === 'file') attachFile();
    titleInput.focus();
  } else focusField(fieldList.querySelector('.field-row'));
};

// Keyboard shortcuts apply to entries and search, not particular field names.
document.addEventListener('keydown', event => {
  if (!(event.ctrlKey || event.metaKey) || event.altKey || event.shiftKey || event.defaultPrevented) return;
  if ($('vault-screen').hidden || document.querySelector('dialog[open]')) return;
  switch (event.key.toLowerCase()) {
    case 'n': event.preventDefault(); window.newEntry(); break;
    case 'f': event.preventDefault(); $('search').focus(); $('search').select(); break;
    default:
  }
});
