'use strict';
// Clean files before sharing, in This home: this device's cleaner, a
// program that takes each file a person shares with a vault's members on
// its input and gives the cleaned file back. Off until the person turns it
// on; turning it on asks for the program, prefilled with exiftool when it
// is on this computer's PATH, and shows the arguments it runs with.
const cleanerDialog = $('cleaner-dialog'), cleanerForm = $('cleaner-form');
const EXIFTOOL_ARGUMENTS = ['-all=', '-o', '-', '-'];
let cleanerGeneration = 0;

// What the row says of this device's cleaning now.
function cleanerState(cleaner) {
  if (!cleaner) return 'Off. Files go as they are, hidden details included.';
  const name = cleaner.program.split(/[\\/]/).pop();
  return `On. ${name} cleans each file before it’s shared.`;
}
window.renderCleaner = () => {
  $('cleaner-state').textContent = cleanerState(app.directory?.cleaner ?? null);
};

function cleanerFields(cleaner) {
  $('cleaner-program').value = cleaner?.program ?? '';
  $('cleaner-arguments').value = (cleaner?.arguments ?? EXIFTOOL_ARGUMENTS).join('\n');
}
function shownCleaner() {
  return {
    program: $('cleaner-program').value.trim(),
    arguments: $('cleaner-arguments').value.split('\n').filter(line => line !== ''),
  };
}
function showCleanerFields() {
  $('cleaner-fields').hidden = !$('cleaner-on').checked;
}
function clearCleaner() {
  cleanerGeneration++;
  cleanerForm.reset();
  $('cleaner-error').textContent = '';
  $('cleaner-test').textContent = '';
  for (const control of cleanerForm.querySelectorAll('button')) control.disabled = false;
}
window.closeCleaner = () => { cleanerDialog.close(); clearCleaner(); };
cleanerDialog.onclose = clearCleaner;
$('close-cleaner').onclick = () => nav.dismiss(cleanerDialog, window.closeCleaner);
dismissable(cleanerDialog, () => window.closeCleaner());

$('open-cleaner').onclick = () => {
  clearCleaner();
  const cleaner = app.directory?.cleaner ?? null;
  $('cleaner-on').checked = Boolean(cleaner);
  cleanerFields(cleaner);
  showCleanerFields();
  nav.overlay(cleanerDialog, window.closeCleaner);
};

// Turning it on fills in exiftool when this computer's PATH holds it.
// Vor only looks in the folders PATH names, and runs nothing to find it.
$('cleaner-on').onchange = async () => {
  showCleanerFields();
  if (!$('cleaner-on').checked || $('cleaner-program').value.trim()) return;
  const token = cleanerGeneration;
  const reply = await call({kind: 'suggest_cleaner'}, {report: quietly});
  if (token !== cleanerGeneration || reply?.kind !== 'cleaner_suggestion') return;
  if (reply.cleaner && !$('cleaner-program').value.trim()) cleanerFields(reply.cleaner);
  else if (!reply.cleaner) $('cleaner-test').textContent = 'exiftool isn’t on this computer’s PATH. Type the full path of the cleaner you use.';
};

$('test-cleaner').onclick = async () => {
  const token = cleanerGeneration;
  $('cleaner-error').textContent = '';
  $('cleaner-test').textContent = 'cleaning a little sample photo...';
  $('test-cleaner').disabled = true;
  const reply = await call({kind: 'test_cleaner', cleaner: shownCleaner()},
    {report: text => { if (token === cleanerGeneration) { $('cleaner-test').textContent = ''; $('cleaner-error').textContent = text; } }});
  if (token !== cleanerGeneration) return;
  $('test-cleaner').disabled = false;
  if (reply?.kind !== 'cleaner_test') return;
  $('cleaner-test').textContent = reply.removed
    ? 'It works: the cleaner removed the sample photo’s hidden details.'
    : 'The cleaner ran, but the sample photo still has its hidden details. Check the program and its arguments.';
};

cleanerForm.onsubmit = async event => {
  event.preventDefault();
  const token = cleanerGeneration;
  $('cleaner-error').textContent = '';
  const cleaner = $('cleaner-on').checked ? shownCleaner() : null;
  const reply = await call({kind: 'set_cleaner', cleaner},
    {report: text => { if (token === cleanerGeneration) $('cleaner-error').textContent = text; }});
  if (token !== cleanerGeneration || !reply) return;
  applyDirectory(reply);
  window.closeCleaner();
  window.renderCleaner();
  message(cleaner ? 'files get cleaned before sharing ✧' : 'files go as they are now');
};

window.renderCleaner();
