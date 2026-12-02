'use strict';
// Import from KeePass: a .kdbx file, its password and an optional key file
// become entries in the vault being viewed. The app reads both files itself from the
// paths the picker returns, so their bytes never pass through this page. The
// password is typed in the secure window as the import starts, and the
// dialog forgets everything whenever it closes or the vault locks. An import goes into the vault being viewed when the dialog
// opens, and the dialog says which.
const keepass = {generation: 0, vault: 'private', database: null, keyFile: null};
// What the vault an import goes into is called in the dialog's words.
const keepassVault = vaultPhrase;
const keepassDialog = element('dialog', null, 'plain');
keepassDialog.id = 'keepass-dialog';
keepassDialog.setAttribute('aria-labelledby', 'keepass-title');

const keepassTitle = element('h2', 'moving in from KeePass');
const keepassInto = element('p', '');
keepassTitle.id = 'keepass-title';
const keepassFile = element('span', 'no file chosen yet', 'hint');
const chooseKeepassFile = button('Choose KeePass file…', () => pickKeepass('database'));
const keyFileName = element('span', 'no key file', 'hint');
const chooseKeyFile = button('Add key file…', () => pickKeepass('keyFile'));
const dropKeyFile = button('No key file', () => { keepass.keyFile = null; showPicked(); });
const keepassProgress = element('p', '', 'hint');
keepassProgress.setAttribute('role', 'status');
const keepassError = element('p', '', 'notice danger');
keepassError.setAttribute('role', 'alert');
const keepassSummary = element('div', null, 'notice');
keepassSummary.setAttribute('aria-label', 'Import summary');
const startImport = button('Import', () => runImport(), 'primary');
const closeImport = button('Done', () => nav.dismiss(keepassDialog, window.closeKeepass));
const fileRow = element('div', null, 'actions');
fileRow.append(chooseKeepassFile, keepassFile);
const keyRow = element('div', null, 'actions');
keyRow.append(chooseKeyFile, dropKeyFile, keyFileName);
const importActions = element('div', null, 'actions');
importActions.append(startImport, closeImport);
keepassDialog.append(
  keepassTitle,
  keepassInto,
  fileRow,
  keyRow,
  element('p', 'Import asks for the KeePass password in vor’s secure window. Leave it empty if a key file alone opens it.', 'hint'),
  keepassProgress,
  keepassError,
  keepassSummary,
  importActions,
);
document.body.append(keepassDialog);

const fileName = path => path.split(/[\\/]/).pop();
function showPicked() {
  keepassFile.textContent = keepass.database ? fileName(keepass.database) : 'no file chosen yet';
  keyFileName.textContent = keepass.keyFile ? fileName(keepass.keyFile) : 'no key file';
  dropKeyFile.hidden = !keepass.keyFile;
}
function showError(text) {
  keepassError.textContent = text;
  keepassError.hidden = !text;
}
function setBusy(busy) {
  for (const control of [chooseKeepassFile, chooseKeyFile, dropKeyFile, startImport]) control.disabled = busy;
}
function clearKeepass() {
  keepass.generation++;
  keepass.database = null;
  keepass.keyFile = null;
  keepassProgress.textContent = '';
  showError('');
  keepassSummary.replaceChildren();
  keepassSummary.hidden = true;
  setBusy(false);
  showPicked();
}
window.closeKeepass = () => { keepassDialog.close(); clearKeepass(); };
keepassDialog.onclose = clearKeepass;
dismissable(keepassDialog, () => window.closeKeepass());

async function pickKeepass(which) {
  const token = keepass.generation;
  let path;
  try {
    path = await invoke('choose_file', {purpose: which === 'database' ? 'keepass_database' : 'keepass_key_file'});
  } catch (error) {
    if (token === keepass.generation && !(error instanceof StaleReply)) showError(String(error?.message ?? error));
    return;
  }
  if (token !== keepass.generation || typeof path !== 'string') return;
  keepass[which] = path;
  showPicked();
}

// What the import did, in plain words: counts, renames and skips.
function summaryLines(summary) {
  const entries = n => plural(n, 'entry', 'entries');
  const list = items => {
    const ul = element('ul');
    ul.append(...items.map(item => element('li', item)));
    return ul;
  };
  const lines = [element('p', summary.folders
    ? `Imported ${entries(summary.entries)} in ${plural(summary.folders, 'folder', 'folders')}.`
    : `Imported ${entries(summary.entries)}.`)];
  if (summary.attachments) {
    lines.push(element('p', summary.attachments === 1
      ? '1 attachment is being added to its entry.'
      : `${summary.attachments} attachments are being added to their entries.`));
  }
  if (summary.renamed.length) {
    lines.push(element('p', `${plural(summary.renamed.length, 'key was', 'keys were')} already taken, so these were saved under new names:`));
    lines.push(list(summary.renamed.map(({from, to}) => `${from} → ${to}`)));
  }
  if (summary.too_large.length) {
    lines.push(element('p', `Skipped ${entries(summary.too_large.length)} too large for one vault entry:`));
    lines.push(list(summary.too_large));
  }
  if (summary.too_large_attachments) {
    lines.push(element('p', `Left ${plural(summary.too_large_attachments, 'attachment', 'attachments')} of those entries behind with them.`));
  }
  if (summary.recycle_bin) {
    lines.push(element('p', `Left ${entries(summary.recycle_bin)} in the KeePass recycle bin behind.`));
  }
  if (summary.with_history) {
    lines.push(element('p', `${plural(summary.with_history, 'entry has', 'entries have')} older versions in KeePass; only the current version came along.`));
  }
  return lines;
}

async function runImport() {
  showError('');
  if (!keepass.database) { showError('Choose a KeePass file first.'); return; }
  const token = keepass.generation;
  const slot = newSlot('keepass-password');
  const outcome = await enterSecret(slot, {kind: 'keepass_password'}, showError);
  if (token !== keepass.generation || (outcome !== 'entered' && outcome !== 'empty')) return;
  if (outcome === 'empty' && !keepass.keyFile) { showError('Type the KeePass password, choose its key file, or both.'); return; }
  const into = keepassVault(keepass.vault);
  const request = {kind: 'import_keepass', vault: keepass.vault, database: keepass.database};
  if (outcome === 'entered') request.password = entered(slot);
  if (keepass.keyFile) request.key_file = keepass.keyFile;
  keepassSummary.hidden = true;
  setBusy(true);
  keepassProgress.textContent = 'unpacking your KeePass file and tucking each entry away…';
  const reply = await call(request, {report: text => { if (token === keepass.generation) showError(text); }});
  if (token !== keepass.generation) return;
  keepassProgress.textContent = '';
  setBusy(false);
  if (reply) {
    keepassSummary.replaceChildren(...summaryLines(reply));
    keepassSummary.hidden = false;
    message(`moved in ✧ your KeePass entries are in ${into} now.`);
  }
  refreshNow();
}

$('import-keepass').onclick = () => {
  clearKeepass();
  keepass.vault = app.vault;
  keepassInto.textContent = `Bring your KeePass entries along, into ${keepassVault(keepass.vault)}. Vor opens the file right here, in memory, and saves each entry there. Your KeePass file stays just as it is.`;
  nav.overlay(keepassDialog, window.closeKeepass);
};
clearKeepass();
