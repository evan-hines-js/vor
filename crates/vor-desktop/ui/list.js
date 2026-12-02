'use strict';
// The list: All entries by title, with explicit pins above, or Recent
// entries last used on this device. The folder chip narrows either view.
// While the search holds text, show matches in every vault.
// Each row shows its title, its shown username or email, and its main
// action: Copy password, Copy code with its countdown, or Save a copy. A
// row carries names and shown text only; hidden text never comes here.

// Each vault's list facts, one answer per generation of its entries; the
// last answer stays shown until the next arrives.
const summaries = {};
function summariesOf(vault) {
  const held = summaries[vault] ??= {asked: null, answer: null};
  const asking = JSON.stringify(app.vaults[vault].since);
  if (held.answer?.asking === asking) return held.answer.value;
  if (app.vaults[vault].since === null) return null;
  if (held.asked !== asking) {
    held.asked = asking;
    call({kind: 'summaries', vault}, {background: true, report: quietly}).then(reply => {
      if (held.asked !== asking) return;
      held.answer = {asking, value: new Map((reply?.kind === 'summaries' ? reply.entries : []).map(row => [row.key, row]))};
      afterPress('list', () => window.renderList());
    });
  }
  return held.answer?.value ?? null;
}

// This device's pins and last used entries, by vault, as the app last said.
const shortcuts = {held: new Map(), asked: false};
const pinnedIn = vault => shortcuts.held.get(vault)?.pinned ?? [];
const recentIn = vault => shortcuts.held.get(vault)?.recent ?? [];
function takeShortcuts(reply) {
  if (reply?.kind !== 'shortcuts') return;
  shortcuts.held = new Map(reply.vaults.map(item => [vaultKey(item.vault), item]));
  afterPress('list', () => window.renderList());
}
async function loadShortcuts() {
  shortcuts.asked = true;
  takeShortcuts(await call({kind: 'shortcuts'}, {background: true, report: quietly}));
}
// The entry `key` of `vault` was opened or copied from just now.
window.markUsed = (vault, key) => {
  if (statusOf(vault) !== 'unlocked') return;
  call({kind: 'mark_used', vault, key}, {background: true, report: quietly}).then(takeShortcuts);
};
async function setPinned(vault, key, pinned) {
  takeShortcuts(await call({kind: 'set_pinned', vault, key, pinned}));
}

window.resetList = () => {
  for (const vault of Object.keys(summaries)) delete summaries[vault];
  shortcuts.held.clear();
  shortcuts.asked = false;
  $('search').value = '';
  searched.asked = null;
  searched.answer = null;
  list.signature = '';
  list.view = 'all';
  for (const id of ['pinned-list', 'recent-list', 'entry-list', 'list-empty', 'file-jobs']) $(id).replaceChildren();
  delete $('file-jobs').dataset.signature;
  $('file-jobs').hidden = true;
  window.closeFolderMenu?.();
};
const list = {signature: '', view: 'all'};
for (const view of ['all', 'recent']) $(`view-${view}`).onclick = () => {
  list.view = view;
  window.renderList();
};

const titleOf = key => key.split('/').at(-1);
const folderOf = key => key.split('/').slice(0, -1).join('/');
const inFolder = (key, folder) => folder === '' || key.startsWith(`${folder}/`);
const titleOrder = new Intl.Collator(undefined, {sensitivity: 'base', numeric: true});
const byTitle = (a, b) => titleOrder.compare(a.title, b.title) || a.key.localeCompare(b.key);

// Every folder of `vault`: each entry's and each file being added's.
function folderPaths(vault) {
  const paths = new Set();
  const add = key => {
    const parts = key.split('/');
    for (let index = 1; index < parts.length; index++) paths.add(parts.slice(0, index).join('/'));
  };
  for (const entry of app.vaults[vault].entries.filter(isVisible)) add(entry.key);
  for (const job of fileJobs(vault).filter(job => job.direction === 'sharing' && activeJob(job))) add(job.name);
  return [...paths].sort((a, b) => a.localeCompare(b));
}

// Files being added to `vault` at keys with no entry to show yet.
function pendingItems(vault) {
  const entries = app.vaults[vault].entries;
  return fileJobs(vault).filter(job => job.direction === 'sharing' && activeJob(job))
    .filter(job => { const entry = entries.find(item => item.key === job.name); return !entry || !isVisible(entry); });
}
function entryRow(vault, entry, facts) {
  return {vault, key: entry.key, title: titleOf(entry.key), entry, pending: null, facts: facts?.get(entry.key) ?? null};
}
const pendingRow = (vault, job) => ({vault, key: job.name, title: titleOf(job.name), entry: null, pending: job, facts: null});

// The rows of the vault in view: All of it in the folder chosen, by title.
function allRows(vault) {
  if (statusOf(vault) !== 'unlocked' || isMailbox(vault)) return [];
  const facts = summariesOf(vault);
  const rows = app.vaults[vault].entries.filter(isVisible).filter(entry => inFolder(entry.key, app.folder))
    .map(entry => entryRow(vault, entry, facts));
  for (const job of pendingItems(vault)) if (inFolder(job.name, app.folder)) rows.push(pendingRow(vault, job));
  return rows.sort(byTitle);
}
// The rows of `keys`, in that order, each an entry the vault shows now.
function shortcutRows(vault, keys) {
  if (statusOf(vault) !== 'unlocked' || isMailbox(vault)) return [];
  const facts = summariesOf(vault);
  return keys.map(key => app.vaults[vault].entries.find(entry => entry.key === key))
    .filter(entry => entry && isVisible(entry)).map(entry => entryRow(vault, entry, facts));
}

// One search answers every vault, a section each, in the switcher's order:
// the matching entries of each, then the files being added whose names match.
const searched = {asked: null, answer: null};
const searchStatus = () => searched.answer?.asking !== searched.asked ? 'pending'
  : searched.answer?.failed ? 'failed' : 'ready';
const searchableVaults = () => ['private', ...sharedVaults()]
  .filter(vault => statusOf(vault) === 'unlocked' && !isMailbox(vault));
function searchRows(query) {
  const asking = JSON.stringify([query, searchableVaults().map(vault => [vault, app.vaults[vault].since])]);
  if (searched.asked !== asking) {
    searched.asked = asking;
    call({kind: 'search', query}, {background: true, report: quietly}).then(reply => {
      if (searched.asked !== asking) return;
      const sections = reply?.kind === 'matches' ? reply.sections : [];
      searched.answer = {asking, sections, failed: reply?.kind !== 'matches'};
      afterPress('list', () => window.renderList());
    });
  }
  return searchStatus() === 'ready' ? searchResultRows(query, searched.answer.sections) : [];
}
// Rendering and Enter use the same vault order, title order and pending rows.
function searchResultRows(query, sections) {
  const found = new Map(sections.map(section => [vaultKey(section.vault), new Set(section.keys)]));
  return searchableVaults().flatMap(vault => {
    const keys = found.get(vault) ?? new Set();
    const facts = summariesOf(vault);
    const rows = app.vaults[vault].entries.filter(isVisible).filter(entry => keys.has(entry.key)).map(entry => entryRow(vault, entry, facts));
    for (const job of pendingItems(vault)) {
      if (job.name.toLowerCase().includes(query.toLowerCase())) rows.push(pendingRow(vault, job));
    }
    return rows.sort(byTitle);
  });
}

// What a row can do at once, from its facts: its password field, its 2FA
// field, and a file this device stores.
const passwordName = name => /^password( \d+)?$/i.test(name);
function mainActions(row) {
  const version = row.entry ? selectedVersion(row.entry) : null;
  if (!version || version.kind !== 'value') return [];
  const actions = [];
  const hidden = row.facts?.hidden ?? [];
  const password = hidden.find(field => field.kind === 'secret' && passwordName(field.name));
  if (password) actions.push({kind: 'password', field: password.name, revision: version.revision});
  if (hidden.some(field => field.kind === 'totp')) actions.push({kind: 'code', revision: version.revision});
  const stored = (version.files ?? []).find(file => file.here === 'stored');
  if (!actions.length && stored) actions.push({kind: 'file'});
  return actions;
}
// The shown username or email a row names under its title.
function rowSubtitle(row) {
  const plain = row.facts?.plain ?? [];
  return plain.find(field => /^(username|email|e-mail|login)( \d+)?$/i.test(field.name))?.value ?? '';
}

// A 2FA code turns over every 30 seconds, on the clock; each Copy code says
// how long the code it copies has left.
const codeLeft = () => 30 - Math.floor(Date.now() / 1000) % 30;
function tickCodes() {
  for (const left of document.querySelectorAll('.code-left')) left.textContent = `${codeLeft()}s`;
}
setInterval(tickCodes, 1000);

// A row's main action is a small icon button: its words are its name and
// tooltip, and a 2FA code's button keeps the seconds left in view.
function rowAction(label, name, action) {
  const control = button('', action, 'quiet row-action');
  control.append(element('span', label, 'row-action-label'));
  control.setAttribute('aria-label', name);
  control.title = label;
  return control;
}
function actionButton(row, action) {
  const vault = row.vault;
  if (action.kind === 'password') return rowAction('Copy password', `Copy password of ${row.title}`, async () => {
    await copyFromVault({kind: 'reveal', vault, revision: action.revision, field: action.field});
    window.markUsed(vault, row.key);
  });
  if (action.kind === 'code') {
    const copy = rowAction('Copy code', `Copy 2FA code of ${row.title}`, async () => {
      await copyFromVault({kind: 'totp', vault, revision: action.revision});
      window.markUsed(vault, row.key);
    });
    copy.classList.add('row-code');
    copy.append(element('span', `${codeLeft()}s`, 'code-left'));
    return copy;
  }
  return rowAction('Save a copy…', `Save a copy of ${row.title}`, () => window.saveFromRow(vault, row.key));
}

function listRow(row) {
  const {vault, entry} = row;
  const item = element('li', null, 'entry-row');
  item.dataset.key = row.key;
  item.dataset.vault = vault;
  if (app.selected === row.key && app.vault === vault) item.setAttribute('aria-current', 'true');
  const open = element('button', null, 'quiet row-open');
  open.type = 'button';
  const file = row.pending || entry?.versions.some(version => version.files?.length);
  const icon = element('span', null, `tree-icon ${file ? 'file' : 'key'}`);
  icon.setAttribute('aria-hidden', 'true');
  const text = element('span', null, 'row-text');
  const line = element('span', null, 'title-line');
  line.append(element('span', row.title, 'cell-title'));
  if (entry?.notice) line.append(stateIcon('deleted', {label: 'deleted by someone else'}));
  else if (entry?.selection.kind === 'conflict') {
    const badge = element('span', null, 'badge warn');
    badge.append(stateIcon('conflict', {label: 'needs review'}));
    line.append(badge);
  }
  if (app.fresh[vault].has(row.key)) line.append(stateIcon('new'));
  const adding = row.pending ?? pendingShare(row.key, vault);
  if (adding) line.append(element('span', adding.status.kind === 'running' ? `${percent(adding)}%` : '…', 'badge'));
  text.append(line);
  const username = rowSubtitle(row);
  const folder = folderOf(row.key).split('/').join(' › ');
  if (username || folder) {
    const under = element('span', null, 'row-sub');
    if (username) under.append(element('span', username, 'row-username'));
    if (username && folder) under.append(element('span', ' · ', 'row-separator'));
    if (folder) under.append(element('span', folder, 'row-folder'));
    text.append(under);
  }
  open.append(icon, text);
  // A press anywhere on the row opens it, but on its own action or star.
  item.onclick = event => { if (!event.target.closest('.row-action, .row-pin')) window.openKey(row.key, vault); };
  // What the row's little marks say, in words.
  const notes = [];
  if (entry?.notice) notes.push(`deleted by ${deviceName(entry.notice.by, vault)}`);
  else if (entry?.selection.kind === 'conflict') notes.push('needs review');
  else if (file) notes.push('file');
  if (adding) notes.push([entry ? 'replacing' : 'adding', adding.status.kind === 'running' ? `${percent(adding)}%` : null].filter(Boolean).join(', '));
  item.setAttribute('aria-label', [row.title, ...notes].join(', '));
  open.setAttribute('aria-label', `Open ${[row.title, ...notes].join(', ')}`);
  item.append(open, ...mainActions(row).map(action => actionButton(row, action)));
  if (entry) {
    const pinned = pinnedIn(vault).includes(row.key);
    const pin = button(pinned ? '★' : '☆', () => setPinned(vault, row.key, !pinned), 'quiet row-pin');
    pin.setAttribute('aria-pressed', String(pinned));
    pin.setAttribute('aria-label', `Pin ${row.title}`);
    item.append(pin);
  }
  return item;
}
// A search's rows under a heading for each vault that has a match.
function vaultGroups(rows) {
  const vaults = [...new Set(rows.map(row => row.vault))];
  return vaults.flatMap(vault => [element('li', vaultName(vault), 'small-heading vault-heading'),
    ...rows.filter(row => row.vault === vault).map(listRow)]);
}

window.renderList = () => {
  const vault = app.vault, query = $('search').value.trim();
  const searching = Boolean(query);
  if (homeOpen(app.status) && !shortcuts.asked) loadShortcuts();
  const unlocked = statusOf(vault) === 'unlocked';
  const narrowed = searching || app.folder !== '';
  const pinned = narrowed ? [] : shortcutRows(vault, pinnedIn(vault));
  const recent = searching ? [] : shortcutRows(vault, recentIn(vault).filter(key => inFolder(key, app.folder)));
  const rows = searching ? searchRows(query) : allRows(vault);
  const signature = JSON.stringify([vault, vaultName(vault), app.folder, query, searching ? searchStatus() : null, list.view, statusOf(vault), sharedPart(vault)?.role, app.selected, privateOnly(), severalShared(),
    Object.keys(app.vaults).map(other => [other, ...app.fresh[other]]),
    Object.keys(app.vaults).flatMap(other => fileJobs(other).filter(job => job.direction === 'sharing' && activeJob(job)).map(job => [other, job.name, job.status])),
    [pinned, recent, rows].map(group => group.map(row => [row.vault, row.key, row.entry?.versions, row.entry?.selection, row.entry?.notice, row.facts, pinnedIn(row.vault).includes(row.key)])),
    unlocked ? folderPaths(vault) : []]);
  if (signature === list.signature) return;
  list.signature = signature;
  $('vault-audience').textContent = vault === 'private'
    ? privateOnly()
      ? 'Personal · this version stays offline.'
      : 'Personal · what you add here stays on this device.'
    : statusOf(vault) === 'joining' ? 'Joining · waiting for the owner to approve access.'
    : isMailbox(vault) ? 'Mailbox · sealed storage for this shared vault.'
    : entryWritesUnavailable(vault) ? 'Read-only · you can view and copy entries, but not change them.'
    : sharedPart(vault)?.role === 'contributor' ? 'Contributor · you can add entries and edit or delete only your own.'
    : severalShared()
      ? `Shared vault ${sharedNumber(vault) + 1} · its members can read what you add here. Your other vaults stay apart.`
      : 'Shared vault · members can read what you add here.';
  $('vault-audience').hidden = searching;
  $('vault-audience').dataset.vault = vaultKind(vault);
  const hadFocus = $('list-sections')?.contains(document.activeElement) || document.querySelector('.list-scroll').contains(document.activeElement);
  const focused = document.activeElement?.closest?.('.entry-row');
  const again = focused ? {
    key: focused.dataset.key, vault: focused.dataset.vault, list: focused.parentElement.id,
    control: document.activeElement.matches('.row-pin') ? '.row-pin'
      : document.activeElement.matches('.row-open') ? '.row-open' : null,
    label: document.activeElement.getAttribute('aria-label'),
  } : null;
  $('pinned-list').replaceChildren(...pinned.map(listRow));
  $('recent-list').replaceChildren(...recent.map(listRow));
  const recentView = !searching && unlocked && !isMailbox(vault) && list.view === 'recent';
  $('pinned-section').hidden = recentView || !pinned.length;
  $('recent-section').hidden = !recentView;
  $('recent-empty').hidden = recent.length > 0;
  $('all-section').hidden = recentView;
  $('view-all').setAttribute('aria-pressed', String(!recentView));
  $('view-recent').setAttribute('aria-pressed', String(recentView));
  $('all-title').textContent = 'All';
  $('all-title').hidden = searching || isMailbox(vault);
  $('list-tools').hidden = searching || !unlocked || isMailbox(vault);
  $('folder-filter').hidden = !folderPaths(vault).length && app.folder === '';
  $('folder-filter').textContent = app.folder ? `Folder: ${app.folder.split('/').join(' › ')}` : 'All folders';
  $('entry-list').replaceChildren(...(searching ? vaultGroups(rows) : rows.map(listRow)));
  $('entry-list').setAttribute('aria-label', searching ? 'Matches in every vault' : `All entries in ${vaultName(vault)}`);
  $('pinned-list').setAttribute('aria-label', 'Pinned');
  $('recent-list').setAttribute('aria-label', 'Recent');
  $('entry-list').hidden = rows.length === 0;
  $('list-empty').replaceChildren(...(rows.length ? [] : [emptyList(vault, searching)]));
  // Follow the same control, even when quick actions appear or a pin moves
  // back into All. Child indexes change when an entry gains a password/2FA.
  if (hadFocus && again) {
    const matches = [...document.querySelectorAll('.list-scroll .entry-row')]
      .filter(item => item.dataset.key === again.key && item.dataset.vault === again.vault && !item.closest('[hidden]'));
    const row = matches.find(item => item.parentElement.id === again.list) ?? matches[0];
    const control = again.control ? row?.querySelector(again.control)
      : [...row?.children ?? []].find(item => item.getAttribute('aria-label') === again.label);
    (control ?? row?.querySelector('.row-open') ?? $('search')).focus({preventScroll: true});
  }
};

// What the list says when it has nothing to show: kind words, and the one
// thing to do next.
function emptyList(vault, searching) {
  const card = element('div', null, 'empty-state');
  if (searching) {
    const state = searchStatus();
    card.append(element('p', state === 'pending' ? 'Searching…'
      : state === 'failed' ? 'Search could not finish. Try again.' : 'no entries match your search.'));
    if (state === 'failed') card.append(actionsRow(button('Try search again', () => {
      searched.asked = null;
      $('search').focus();
      window.renderList();
    })));
    return card;
  }
  const status = statusOf(vault);
  if (isShared(vault) && status === 'joining') return joiningCard;
  if (isShared(vault) && status === 'copied') {
    card.append(element('h2', copiedTitle), element('p', 'Your private vault and your other shared vaults are unaffected.'));
    return card;
  }
  if (isShared(vault) && status !== 'unlocked') {
    card.append(element('p', 'this shared vault is locked.'));
    return card;
  }
  if (isMailbox(vault)) {
    card.append(element('h2', 'Mailbox'),
      element('p', 'This computer keeps a sealed copy so other devices can sync. It can’t read or edit the entries.'),
      actionsRow(button('Open Personal', () => window.openVault('private'))));
    return card;
  }
  if (entryWritesUnavailable(vault) && !app.vaults[vault].entries.some(isVisible)) {
    card.append(element('h2', 'No shared entries yet'),
      element('p', 'You have read-only access. Entries appear here when another member adds them and you sync.'));
    return card;
  }
  const anything = app.vaults[vault].entries.some(isVisible) || pendingItems(vault).length;
  if (!anything) {
    // Sharing starts from the vault switcher at the top.
    const sharing = isShared(vault) || privateOnly() || sharedVaults().length ? [] : [
      element('p', 'To share, start or join a shared vault from the vault menu. Only entries you copy there are shared.', 'hint'),
    ];
    card.append(element('h2', vault === 'private' ? 'nothing tucked away yet ✧' : 'nothing shared yet ✧'),
      element('p', vault === 'private'
        ? 'Save passwords, notes and files on this device.'
        : 'Add an entry or copy one from Personal. Everyone in this vault can read it.'),
      ...sharing,
      actionsRow(button('Add your first entry', () => window.newEntry(), 'primary')));
    return card;
  }
  card.append(element('p', entryWritesUnavailable(vault)
    ? 'This folder has no entries to show.'
    : 'this folder is empty. new entries you add go here.'));
  return card;
}

// The folder chip: All folders, or one folder of the vault in view.
const folderMenu = $('folder-menu');
window.closeFolderMenu = menuButton($('folder-filter'), folderMenu, {opened: () => {
  const choice = (folder, text) => {
    const item = button(text, () => window.openFolder(app.vault, folder), 'quiet');
    item.setAttribute('role', 'menuitemradio');
    item.setAttribute('aria-checked', String(app.folder === folder));
    return item;
  };
  folderMenu.replaceChildren(choice('', 'All folders'), ...folderPaths(app.vault).map(folder => choice(folder, folder.split('/').join(' › '))));
}});

// Follow the visible list, including the boundary between Pinned and All.
document.querySelector('.list-scroll').addEventListener('keydown', event => {
  const row = event.target.closest?.('.entry-row');
  if (!row || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey
      || !['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key)) return;
  const rows = [...document.querySelectorAll('.list-scroll .entry-row')]
    .filter(item => !item.closest('[hidden]'));
  const to = event.key === 'Home' ? rows[0] : event.key === 'End' ? rows.at(-1)
    : rows[rows.indexOf(row) + (event.key === 'ArrowDown' ? 1 : -1)];
  event.preventDefault();
  to?.querySelector('.row-open').focus();
});

// Enter in the search box: the top match's password goes from the vault
// to the clipboard, its text never coming to the page.
window.copyTopMatch = async () => {
  const query = $('search').value.trim();
  if (!query) return;
  // The search is asked again, so the copy follows exactly what was typed.
  const reply = await call({kind: 'search', query}, {background: true});
  if (reply?.kind !== 'matches' || $('search').value.trim() !== query) return;
  const row = searchResultRows(query, reply.sections)[0];
  if (!row) { message('nothing matches yet.'); return; }
  if (!row.entry) { message(`“${row.title}” is still being added. Open it to see its progress.`); return; }
  const version = selectedVersion(row.entry);
  if (!version || version.kind !== 'value') { message(`“${row.title}” has versions to look over first. Open it to choose.`); return; }
  const opened = await call({kind: 'entry', vault: row.vault, revision: version.revision}, {background: true});
  if (opened?.kind !== 'entry') return;
  const field = opened.fields.find(item => item.kind === 'secret' && passwordName(item.name));
  if (!field) { message(`“${row.title}” has no password to copy.`); return; }
  await copyFromVault({kind: 'reveal', vault: row.vault, revision: version.revision, field: field.name});
  window.markUsed(row.vault, row.entry.key);
};

// Every file task of the home, each shared vault's first, under the list.
function jobText(vault, job) {
  return `${vaultName(vault)} · ${job.name || job.file}: ${jobLabel(job)}`;
}
window.renderFileJobs = () => {
  const jobs = [...sharedVaults(), 'private'].flatMap(vault => fileJobs(vault)
    .filter(job => !finishedJob(job)).map(job => ({vault, job})));
  const panel = $('file-jobs');
  panel.hidden = !jobs.length;
  // The labels carry each running task's speed, which moves between polls
  // even when its bytes do not.
  const signature = JSON.stringify([jobs, jobs.map(({vault, job}) => jobText(vault, job))]);
  if (panel.dataset.signature === signature) return;
  panel.dataset.signature = signature;
  panel.replaceChildren();
  if (!jobs.length) return;
  panel.append(element('h2', 'File tasks', 'small-heading'));
  for (const {vault, job} of jobs) {
    const row = element('div', null, 'job-line');
    row.append(element('span', jobText(vault, job)));
    if (activeJob(job)) {
      const stop = button('Stop', async () => {
        stop.disabled = true;
        const reply = await call({kind: 'cancel_file_job', vault, job: job.job});
        if (reply) await refreshNow();
        stop.disabled = false;
      }, 'quiet');
      stop.setAttribute('aria-label', `Stop ${vaultName(vault)} task: ${job.name || job.file}`);
      row.append(stop);
    }
    panel.append(row);
  }
};
