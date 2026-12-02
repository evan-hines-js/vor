'use strict';
// "Forget this home on this device", its own place in the More menu. It
// erases the open home through the one erasure, once the person types the
// current password in the secure window.
const forgetDialog = $('forget-dialog'), forgetForm = $('forget-form');
const forgetHomeConsequence = $('forget-consequence').textContent;
let forgetTarget = null, forgetGeneration = 0;

window.clearForget = () => {
  forgetGeneration++;
  forgetTarget = null;
  $('forget-error').textContent = '';
  for (const control of forgetForm.querySelectorAll('button')) control.disabled = false;
};
window.closeForget = () => { forgetDialog.close(); window.clearForget(); };
forgetDialog.onclose = window.clearForget;
function openForget(vault = null) {
  window.clearForget();
  forgetTarget = vault;
  const shared = vault !== null;
  $('forget-title').textContent = shared ? `Forget ${vaultName(vault)} on this device?` : 'forget this home on this device?';
  $('forget-consequence').textContent = shared
    ? 'This removes this shared vault and its locally stored files and frees its slot. Personal and your other vaults stay. If already online, Vor briefly tries to ask for this device’s removal. Forgetting works offline and does not wait for approval. Old backups can still hold membership until removal is approved. Other members and copies already saved keep their data. If this device orders changes, name another device first to keep the vault working.'
    : forgetHomeConsequence;
  $('keep-vault').textContent = shared ? 'Keep this shared vault' : 'Keep this home';
  $('confirm-forget').textContent = shared ? 'Forget this shared vault on this device' : 'Forget this home on this device';
  nav.overlay(forgetDialog, window.closeForget, vault ?? app.vault);
  $('keep-vault').focus();
}
$('open-forget').onclick = () => openForget();
$('open-forget-shared').onclick = () => { if (isShared(app.vault)) openForget(app.vault); };
$('keep-vault').onclick = () => nav.dismiss(forgetDialog, window.closeForget);
forgetForm.onsubmit = async event => {
  event.preventDefault();
  const report = text => { $('forget-error').textContent = text; };
  report('');
  const target = forgetTarget, generation = forgetGeneration;
  const slot = newSlot('forget-password');
  if (!await enterNeeded(slot, {kind: 'password'}, 'type this home’s current password to forget it.', report)) return;
  if (generation !== forgetGeneration || !forgetDialog.open) return;
  for (const control of forgetForm.querySelectorAll('button')) control.disabled = true;
  const request = target === null
    ? {kind: 'forget_home', password: entered(slot)}
    : {kind: 'forget_shared', shared: sharedNumber(target), password: entered(slot)};
  const reply = await call(request, {report});
  if (!reply) {
    for (const control of forgetForm.querySelectorAll('button')) control.disabled = false;
    return;
  }
  window.closeForget();
  applyDirectory(reply);
  if (target !== null) window.refreshComputers?.();
  message(target === null ? forgottenText : 'Local shared vault forgotten. Membership removal is not confirmed; old backups may still have access.', {stays: true});
};
