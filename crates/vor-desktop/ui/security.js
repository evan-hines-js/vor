'use strict';
// The open home's auto-lock and its password, in the Security dialog, and
// the device toggles (going online on open, automatic Sync, automatic
// downloads, helping share) and catch-up window of the shared vault whose
// page shows them. Typed passwords live only in Vor's secure window.
// Turning automatic downloads or helping share on first asks, with "Keep
// it off" as the default answer.
const securityDialog = $('security-dialog'), passwordForm = $('password-form');
const autoDownloadDialog = $('auto-download-dialog');
const helpShareDialog = $('help-share-dialog');
const onionRetentionDialog = $('onion-retention-dialog');
const autoLockChoices = [1, 5, 10, 30];
let securityGeneration = 0;
// What the latest directory says of the shared vault in view.
const securityPart = () => isShared(app.vault) ? sharedPart(app.vault) : null;

function showAutoLock(minutes) {
  const offered = autoLockChoices.includes(minutes) || !minutes ? autoLockChoices : [...autoLockChoices, minutes].sort((a, b) => a - b);
  choices($('auto-lock'), 'auto-lock', offered.map(choice => [String(choice), plural(choice, 'minute', 'minutes')]),
    minutes ? String(minutes) : null, setAutoLock);
}
async function setAutoLock(value) {
  const minutes = Number(value);
  const reply = await call({kind: 'set_auto_lock', minutes});
  if (!reply) { showAutoLock(app.directory?.auto_lock_minutes); return; }
  applyDirectory(reply);
  message(`i’ll lock after ${plural(minutes, 'minute', 'minutes')} on my own ✧`);
}

// The device toggles: each switch, the setting it holds, and what turning
// it on or off now means. A private vault has no network, and a joining
// one keeps only whether it goes online on open, so a switch shows only
// while the directory carries its setting.
const toggleSwitches = [
  {id: 'online-on-open', setting: 'online_on_open',
    on: 'this vault now goes online whenever you open it.', off: 'this vault now opens offline. press Go online when you want the network.'},
  {id: 'auto-sync', setting: 'auto_sync',
    on: 'while this vault is online, vor now starts a sync 5–10 seconds after the last one ends, a little longer in a big vault.', off: 'vor now syncs only when you press Sync.'},
  {id: 'auto-download', setting: 'auto_download',
    on: 'vor now downloads every file shared with this device after each sync.', off: 'vor now downloads a shared file only when you press Download.'},
  {id: 'help-share', setting: 'help_share',
    on: 'this device now serves the files it downloaded to the other members, and says so in the vault.', off: 'this device now serves only the files it shared.'},
];
// The switches that turn on only past a plain warning.
const warned = {auto_download: 'auto-download', help_share: 'help-share'};
window.renderToggles = renderToggles;
function renderToggles() {
  const toggles = securityPart()?.toggles ?? {};
  $('open-onion-retention').hidden = securityPart()?.role !== 'admin' || !securityPart()?.onion_retention;
  for (const {id, setting} of toggleSwitches) {
    const label = $(id).closest('label');
    $(id).checked = toggles[setting] === true;
    label.hidden = !(setting in toggles);
    label.nextElementSibling.hidden = label.hidden;
  }
}
async function setToggle(setting, on) {
  const reply = await call({kind: 'set_toggle', shared: sharedNumber(app.vault), setting, on});
  if (reply) applyDirectory(reply);
  renderToggles();
  if (!reply) return;
  const said = toggleSwitches.find(toggle => toggle.setting === setting);
  message(on ? said.on : said.off);
}
for (const {id, setting} of toggleSwitches) {
  if (!(setting in warned)) $(id).onchange = () => setToggle(setting, $(id).checked);
}
// Each warned switch stays off until the person confirms past its warning.
for (const [setting, dialog, keep, turnOn] of [
  ['auto_download', autoDownloadDialog, 'keep-auto-download-off', 'turn-on-auto-download'],
  ['help_share', helpShareDialog, 'keep-help-share-off', 'turn-on-help-share'],
]) {
  const id = warned[setting];
  $(id).onchange = () => {
    if (!$(id).checked) { setToggle(setting, false); return; }
    $(id).checked = false;
    nav.overlay(dialog, () => dialog.close());
    $(keep).focus();
  };
  $(keep).onclick = () => dialog.close();
  $(turnOn).onclick = () => { dialog.close(); setToggle(setting, true); };
}

function showOnionRetention() {
  const retention = securityPart()?.onion_retention;
  $('open-onion-retention').hidden = securityPart()?.role !== 'admin' || !retention;
  $('expire-old-onions').checked = retention?.kind === 'days';
  $('onion-days').value = retention?.kind === 'days' ? retention.days : 30;
  showOnionDays();
}
function showOnionDays() {
  const enabled = $('expire-old-onions').checked;
  $('onion-days-label').hidden = !enabled;
  $('onion-days').disabled = !enabled;
}
$('expire-old-onions').onchange = showOnionDays;
$('open-onion-retention').onclick = () => {
  showOnionRetention();
  $('onion-retention-form').querySelector('button').disabled = false;
  nav.overlay(onionRetentionDialog, () => onionRetentionDialog.close());
};
$('close-onion-retention').onclick = () => nav.dismiss(onionRetentionDialog, () => onionRetentionDialog.close());
$('onion-retention-form').onsubmit = async event => {
  event.preventDefault();
  const token = securityGeneration;
  const retention = $('expire-old-onions').checked
    ? {kind: 'days', days: Number($('onion-days').value)} : {kind: 'indefinite'};
  const button = event.currentTarget.querySelector('button');
  button.disabled = true;
  const reply = await call({kind: 'set_onion_retention', shared: sharedNumber(app.vault), retention});
  if (token !== securityGeneration) return;
  button.disabled = false;
  if (reply) {
    applyDirectory(reply);
    showOnionRetention();
    message('catch-up window saved.');
  }
};

function clearSecurity() {
  securityGeneration++;
  $('password-error').textContent = '';
  for (const control of securityDialog.querySelectorAll('button, input')) control.disabled = false;
}
window.closeSecurity = () => { onionRetentionDialog.close(); autoDownloadDialog.close(); helpShareDialog.close(); securityDialog.close(); clearSecurity(); };
securityDialog.onclose = clearSecurity;
$('close-security').onclick = () => nav.dismiss(securityDialog, window.closeSecurity);
$('security').onclick = () => {
  clearSecurity();
  showAutoLock(app.directory?.auto_lock_minutes);
  $('security-storage').textContent = removableNotice;
  $('security-storage').hidden = app.directory?.storage !== 'removable';
  nav.overlay(securityDialog, window.closeSecurity);
};
// The current password, then the new one twice, in the secure window.
passwordForm.onsubmit = async event => {
  event.preventDefault();
  const token = securityGeneration;
  const report = text => { $('password-error').textContent = text; };
  report('');
  const current = newSlot('current-password'), chosen = newSlot('new-password');
  if (!await enterNeeded(current, {kind: 'password'}, 'type your current password first.', report)) return;
  if (token !== securityGeneration) return;
  if (!await enterNeeded(chosen, {kind: 'new_password'}, 'choose a new password.', report)) return;
  if (token !== securityGeneration) return;
  for (const control of passwordForm.querySelectorAll('button')) control.disabled = true;
  let refused = null;
  const reply = await call({kind: 'change_password', password: entered(current), new_password: entered(chosen)}, {report: text => { refused = text; }});
  if (token !== securityGeneration) return;
  if (reply) {
    window.closeSecurity();
    applyDirectory(reply);
    message('password changed ✧ use the new one next time.');
    return;
  }
  report(refused ?? 'the password was not changed. try again.');
  for (const control of passwordForm.querySelectorAll('button')) control.disabled = false;
};
