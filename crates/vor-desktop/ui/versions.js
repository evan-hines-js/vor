'use strict';
// An entry's Versions tab: one quiet row per version, newest first (when,
// who, and what kind of change), and the details of one version only when
// the person picks it. Old values stay readable here until the owner
// removes them or the person erases them from this device. The list
// scrolls inside its own region, so the tab always fits beside the entry's
// header.

// The private vault is this device's alone, so it owns its history there.
const isAdmin = () => app.vault === 'private' || sharedPart()?.role === 'admin';
const isPrivate = () => app.vault === 'private';
function keptLine(kept) {
  if (isPrivate()) return 'Your private vault keeps every version of each entry until you remove it.';
  if (!kept || kept.kind === 'all') return 'This vault keeps every version of each entry.';
  return `This vault keeps up to ${plural(kept.limit, 'version', 'versions')} of each entry. Older versions that are no longer current are removed.`;
}
// Who can read the versions, said once above them.
function versionsScope() {
  if (isPrivate()) return 'only on this device, until you remove them.';
  const kept = sharedPart()?.versions_kept;
  const limit = kept?.kind === 'at_most' ? ` up to ${plural(kept.limit, 'version', 'versions')} each.` : '';
  return `everyone in this vault can read these until the owner removes them.${limit}`;
}

// What one version did, in a word.
function changeKind(version, conflict) {
  if (version.current && conflict) return 'conflict';
  if (version.kind === 'deleted') return 'delete';
  return version.replaced.length ? 'edit' : 'added';
}
const shortWhen = seconds => new Date(seconds * 1000).toLocaleString([], {month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit'});
const kindIcons = {delete: 'deleted', conflict: 'conflict'};

window.versionsPanel = (entry, history) => {
  const box = element('div', null, 'versions');
  if (!history) {
    box.append(element('p', 'gathering this entry’s versions…', 'hint'));
    return box;
  }
  const head = element('div', null, 'versions-head');
  head.append(element('p', versionsScope(), 'hint'));
  if (isAdmin()) head.append(button('Tidy history…', () => openHistorySettings(entry, history), 'quiet'));
  // A deletion notice offers the same on its own card.
  const eraseArea = element('div');
  if (!entry.notice) head.append(eraseButton(entry.key, entry, eraseArea, 'quiet'));
  box.append(head, eraseArea);
  if (history.removed) box.append(element('p', `The owner removed ${plural(history.removed, 'older version', 'older versions')} of this entry.`, 'hint'));
  if (history.erased) box.append(element('p', `You erased ${plural(history.erased, 'version', 'versions')} of this entry from this device.`, 'hint'));

  const vault = app.vault;
  const conflict = history.versions.filter(version => version.current).length > 1;
  const newestFirst = [...history.versions].reverse();
  const shown = app.versionShown?.vault === vault && app.versionShown.key === entry.key ? app.versionShown.revision : null;
  const list = element('ul', null, 'version-list');
  list.setAttribute('role', 'listbox');
  list.setAttribute('aria-label', 'Versions');
  const detail = element('div', null, 'version-detail');
  const rows = newestFirst.map(version => {
    const kind = changeKind(version, conflict);
    const who = deviceName(version.author);
    const row = element('li', null, 'version-row');
    row.id = nextId('version');
    row.dataset.revision = version.revision;
    row.setAttribute('role', 'option');
    row.setAttribute('aria-label', `Version ${version.number} · ${kind} · ${shortWhen(version.saved)} · ${who}${version.current ? ' · current' : ''}`);
    const mark = element('span', null, `version-kind kind-${kind.replace(' ', '-')}`);
    if (kindIcons[kind]) mark.append(stateIcon(kindIcons[kind], {label: null, still: true}));
    mark.append(kind);
    row.append(mark, element('span', shortWhen(version.saved), 'version-when'), element('span', who, 'version-who'));
    if (version.current) row.append(element('span', 'current', 'badge'));
    row.onclick = () => choose(version.revision === selectedRevision() ? null : version.revision, row);
    return row;
  });
  let selected = rows.find(row => row.dataset.revision === shown) ?? null;
  const selectedRevision = () => selected?.dataset.revision ?? null;
  function choose(revision, focus) {
    selected = rows.find(row => row.dataset.revision === revision) ?? null;
    app.versionShown = revision ? {vault, key: entry.key, revision} : null;
    for (const row of rows) {
      row.setAttribute('aria-selected', String(row === selected));
      row.tabIndex = row === (focus ?? selected ?? rows[0]) ? 0 : -1;
    }
    detail.replaceChildren();
    if (selected) detail.append(versionDetail(entry, newestFirst[rows.indexOf(selected)]));
    focus?.focus();
  }
  list.onkeydown = event => {
    const index = rows.indexOf(document.activeElement);
    const to = {ArrowDown: index + 1, ArrowUp: index - 1, Home: 0, End: rows.length - 1}[event.key];
    if (to !== undefined) {
      event.preventDefault();
      const row = rows[Math.max(0, Math.min(rows.length - 1, to))];
      choose(row.dataset.revision, row);
    } else if ((event.key === 'Enter' || event.key === ' ') && index >= 0) {
      event.preventDefault();
      rows[index].click();
    }
  };
  list.append(...rows);
  box.append(list, detail);
  choose(selectedRevision());
  return box;
};

// One version, opened: who saved it and when, which versions it replaced,
// and how many of this entry's versions each device had saved by then. An
// earlier version can be erased from this device alone.
function versionDetail(entry, version) {
  const card = element('article', null, 'card version-detail-card');
  card.dataset.revision = version.revision;
  const title = element('div', null, 'version-title-row');
  title.append(element('h3', `Version ${version.number} · ${kindLabel(version)}`, 'version-title'));
  card.append(title);
  const facts = element('dl', null, 'facts');
  const replaced = version.replaced.length === 0
    ? 'nothing (the first version)'
    : version.replaced.map(number => number === null ? 'a removed version' : `version ${number}`).join(', ');
  const counts = Object.entries(version.clock).map(([device, count]) => `${deviceName(device)}: ${count}`).join(' · ');
  facts.append(element('dt', 'Saved by'), element('dd', `${deviceName(version.author)} · ${savedAt(version.saved)}`),
    element('dt', 'Replaced'), element('dd', replaced),
    element('dt', 'Saved so far'), element('dd', counts));
  card.append(facts);
  if (version.arrival === 'after_removal') {
    const author = deviceName(version.author).replace(/^A /, 'a ');
    card.append(element('p', `Arrived after ${author} was removed — anyone still in the vault could have sent it in their name.`, 'notice warn'));
  }
  if (version.missing) {
    card.append(element('p', `${plural(version.missing, 'earlier version hasn’t', 'earlier versions haven’t')} reached this device yet. Sync brings ${version.missing === 1 ? 'it' : 'them'}; until then the versions ${version.missing === 1 ? 'it' : 'they'} replaced still show.`, 'hint'));
  }
  if (version.kind === 'value') revealControls(card, version.revision, '', `Reveal version ${version.number}`);
  if (!version.current) {
    const confirmArea = element('div');
    const vault = app.vault;
    const question = isPrivate()
      ? `Erase version ${version.number} of “${entry.key}” from this device? This can't be undone. Saved copies are unaffected.`
      : `Erase version ${version.number} of “${entry.key}” from this device? This erases it from this device only. Other people's copies and saved copies are unaffected.`;
    title.append(button('Erase from this device…', () => confirmStep(confirmArea, question, 'Erase version', async () => {
      const reply = await call({kind: 'erase_versions', vault, key: entry.key, revisions: [version.revision]});
      if (!reply) return;
      app.versionShown = null;
      applyDirectory(reply);
      message(`Erased version ${version.number} of ${entry.key} from this device.`);
    }), 'quiet'));
    card.append(confirmArea);
  }
  return card;
}

// The owner's two ways to shorten history, in a small dialog: remove this
// entry's old versions now, or set how many versions every entry keeps.
// Both reach every device at its next sync and can't be undone.
const historyDialog = $('history-dialog');
window.closeHistorySettings = () => {
  if (historyDialog.open) historyDialog.close();
  $('history-settings').replaceChildren();
};
function openHistorySettings(entry, history) {
  $('history-settings').replaceChildren(ownerHistoryControls(entry, history));
  nav.overlay(historyDialog, window.closeHistorySettings);
}
$('close-history').onclick = () => nav.dismiss(historyDialog, window.closeHistorySettings);

function ownerHistoryControls(entry, history) {
  const box = element('div', null, 'history-owner');
  const confirmArea = element('div');
  box.append(element('p', keptLine(sharedPart()?.versions_kept), 'hint'));
  const old = history.versions.filter(version => !version.current);
  if (old.length) {
    const where = isPrivate() ? '' : ' from every device';
    box.append(actionsRow(button('Remove old versions…', () => confirmStep(confirmArea,
      `Remove ${plural(old.length, 'old version', 'old versions')} of “${entry.key}”${where}? The current ${history.versions.length - old.length === 1 ? 'version stays' : 'versions stay'}. Removed versions can't be brought back.`,
      'Remove old versions', async () => {
        const reply = await call({kind: 'remove_versions', vault: app.vault, key: entry.key, revisions: old.map(version => version.revision)});
        if (!reply) return;
        window.closeHistorySettings();
        await refreshNow();
        showKey(entry.key);
        message(isPrivate()
          ? `Removed ${plural(old.length, 'old version', 'old versions')} of ${entry.key}.`
          : `Removed ${plural(old.length, 'old version', 'old versions')} of ${entry.key}. Other devices remove them at their next sync.`);
      }), 'danger-outline')));
  } else {
    box.append(element('p', 'Only the current version is kept, so there is nothing older to remove.'));
  }
  if (isPrivate()) {
    box.append(confirmArea);
    return box;
  }
  const kept = sharedPart()?.versions_kept;
  const limit = element('input');
  limit.type = 'number';
  limit.min = '1';
  limit.max = '65535';
  limit.step = '1';
  limit.placeholder = 'every version';
  limit.value = kept?.kind === 'at_most' ? String(kept.limit) : '';
  const label = element('label', 'Versions kept for each entry');
  label.append(limit);
  const save = button('Save', () => {
    const typed = limit.value.trim();
    const value = typed === '' ? null : Number(typed);
    if (value !== null && !(Number.isInteger(value) && value >= 1 && value <= 65535)) {
      problem('Enter a whole number from 1 to 65535, or leave it empty to keep every version.');
      return;
    }
    const question = value === null
      ? 'Keep every version of each entry from now on?'
      : `Keep at most ${plural(value, 'version', 'versions')} of each entry? Older versions that are no longer current are removed from every device, and can't be brought back. Current versions always stay.`;
    confirmStep(confirmArea, question, 'Save setting', async () => {
      const reply = await call({kind: 'set_version_limit', vault: app.vault, limit: value});
      if (!reply) return;
      window.closeHistorySettings();
      await refreshNow();
      showKey(entry.key);
      message(value === null ? 'This vault now keeps every version.' : `This vault now keeps up to ${plural(value, 'version', 'versions')} of each entry.`);
    }, value !== null);
  });
  box.append(label, element('p', 'Leave it empty to keep every version.', 'hint'), actionsRow(save));
  box.append(retentionControls(entry, confirmArea), confirmArea);
  return box;
}

// How long history stays: every earlier version, or N days after each
// version is replaced or each entry deleted. The owner sees what a new
// period removes now before it applies to everyone.
function retentionLine(retention) {
  if (!retention || retention.kind === 'forever') return 'This vault keeps every earlier version and deleted entry.';
  return `Earlier versions leave this vault ${plural(retention.days, 'day', 'days')} after they're replaced, and deleted entries ${plural(retention.days, 'day', 'days')} after they're deleted.`;
}
function retentionControls(entry, confirmArea) {
  const box = element('div', null, 'history-retention');
  const retention = sharedPart()?.retention;
  box.append(element('p', retentionLine(retention), 'hint'));
  const days = element('input');
  days.type = 'number';
  days.min = '1';
  days.max = '3650';
  days.step = '1';
  days.placeholder = 'keep every earlier version';
  days.value = retention?.kind === 'days' ? String(retention.days) : '';
  const label = element('label', 'How long history stays, in days');
  label.append(days);
  const save = button('Save', async () => {
    const typed = days.value.trim();
    const value = typed === '' ? null : Number(typed);
    if (value !== null && !(Number.isInteger(value) && value >= 1 && value <= 3650)) {
      problem('Enter a whole number of days from 1 to 3650, or leave it empty to keep every earlier version.');
      return;
    }
    const chosen = value === null ? {kind: 'forever'} : {kind: 'days', days: value};
    if (value === null) {
      confirmStep(confirmArea, 'From now on this vault keeps every earlier version. What was already removed stays removed.', 'Keep everything', () => setRetention(entry, chosen), false);
      return;
    }
    const preview = await call({kind: 'retention_preview', vault: app.vault, retention: chosen});
    if (!preview) return;
    const now = `Right now this removes ${plural(preview.versions, 'earlier version', 'earlier versions')} and ${plural(preview.entries, 'deleted entry', 'deleted entries')}. This can't be undone.`;
    confirmStep(confirmArea,
      `Remove old history for everyone? Every member's Vor will permanently remove earlier versions ${plural(value, 'day', 'days')} after they're replaced, and deleted entries ${plural(value, 'day', 'days')} after they're deleted. ${now}`,
      `Remove after ${plural(value, 'day', 'days')}`, () => setRetention(entry, chosen), true,
      {warning: "Current versions stay. Vor can't reach copies outside the vault: files someone saved, passwords someone copied, or anything a modified app keeps."});
  });
  box.append(label, element('p', 'Days count from when a version is replaced or an entry is deleted. Leave it empty to keep every earlier version.', 'hint'), actionsRow(save));
  return box;
}
async function setRetention(entry, retention) {
  const reply = await call({kind: 'set_retention', vault: app.vault, retention});
  if (!reply) return;
  window.closeHistorySettings();
  await refreshNow();
  showKey(entry.key);
  message(retention.kind === 'forever'
    ? 'This vault now keeps every earlier version.'
    : `Earlier versions now leave this vault ${plural(retention.days, 'day', 'days')} after they're replaced.`);
}
