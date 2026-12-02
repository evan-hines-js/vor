'use strict';
// Security keys and the recovery code. The password finds the vault; once
// it has a second way in (two keys, or a key and a recovery code), it
// unlocks with the password + a key, or the password + the recovery code.
// Passwords, PINs and codes are typed in Vor's secure window, and a new
// recovery code shows there too. Each key request waits for a touch, so
// the screen says to touch the key while it runs.
const keysForm = $('keys-form'), keysDialog = $('keys-dialog');

function keyLine(key) {
  return key.pin ? `${key.name} (asks for its PIN)` : key.name;
}

// The found vault's keys, and the way in by recovery code when it has one.
// `pins` says whether any key asks for its PIN.
let pins = false;
window.showFactors = reply => {
  $('factor-keys').replaceChildren(...reply.keys.map(key => element('li', keyLine(key))));
  pins = reply.keys.some(key => key.pin);
  $('use-recovery-code').hidden = !reply.recovery_code;
};
window.clearFactors = () => {
  $('factor-form').reset();
  $('factor-status').textContent = '';
};

async function unlockWith(request, waiting) {
  for (const control of $('factor-form').querySelectorAll('button')) control.disabled = true;
  $('factor-status').textContent = waiting;
  message('');
  try {
    applyDirectory(await call(request));
  } finally {
    $('factor-status').textContent = '';
    for (const control of $('factor-form').querySelectorAll('button')) control.disabled = false;
  }
}
$('factor-form').onsubmit = async event => {
  event.preventDefault();
  const request = {kind: 'unlock_with_key'};
  if (pins) {
    const slot = newSlot('key-pin');
    const outcome = await enterSecret(slot, {kind: 'pin'});
    if (outcome !== 'entered' && outcome !== 'empty') return;
    if (outcome === 'entered') request.pin = entered(slot);
  }
  unlockWith(request, 'touch your security key now ✧');
};
$('use-recovery-code').onclick = async () => {
  const slot = newSlot('recovery-code');
  if (!await enterNeeded(slot, {kind: 'recovery_code'}, 'type your recovery code to unlock with it.')) return;
  unlockWith({kind: 'unlock_with_recovery_code', recovery_code: entered(slot)}, 'checking your recovery code…');
};
$('factor-back').onclick = async () => {
  window.clearFactors();
  applyDirectory(await call({kind: 'lock'}));
};

// What unlocks the open vault, in the Security dialog and the keys dialog.
window.renderProtection = protection => {
  const keyed = protection.unlock === 'password_and_factor';
  const summary = keyed
    ? `Unlocks with: your password + a security key${protection.recovery_code ? ', or your password + your recovery code' : ''}.`
    : 'Unlocks with: your password alone.';
  $('protection-summary').textContent = summary;
  $('protection-pending').hidden = keyed || (protection.keys.length === 0 && !protection.recovery_code);
  $('security-keys').replaceChildren(...protection.keys.map(key => {
    const item = element('li', keyLine(key));
    item.append(' ', button(`Remove ${key.name}`, () => removeKey(key)));
    return item;
  }));
  if (protection.recovery_code) $('security-keys').append(element('li', 'a recovery code, written down somewhere safe'));
};
window.clearKeys = () => {
  keysForm.reset();
  $('keys-status').textContent = '';
  $('keys-error').textContent = '';
  for (const control of keysForm.querySelectorAll('button')) control.disabled = false;
};

const keysError = text => { $('keys-error').textContent = text; };
// One change to this vault's keys: it asks for the current password first.
// `send` runs the change, given the request with its password slot.
async function changeKeys(request, waiting, send = keyed => call(keyed, {report: keysError})) {
  $('keys-error').textContent = '';
  const slot = newSlot('keys-password');
  if (!await enterNeeded(slot, {kind: 'password'}, 'type this vault’s current password first.', keysError)) return null;
  for (const control of keysForm.querySelectorAll('button')) control.disabled = true;
  $('keys-status').textContent = waiting;
  try {
    return await send({...request, password: entered(slot)});
  } finally {
    $('keys-status').textContent = '';
    for (const control of keysForm.querySelectorAll('button')) control.disabled = false;
  }
}
keysForm.onsubmit = async event => {
  event.preventDefault();
  const name = $('key-name').value.trim();
  if (!name) { $('keys-error').textContent = 'give the key a name, like “blue key”.'; return; }
  // After the password, the new key's PIN, if it has one.
  const reply = await changeKeys({kind: 'add_security_key', name}, 'touch your security key now, then once more when it blinks again ✧', async request => {
    const pin = newSlot('new-key-pin');
    const outcome = await enterSecret(pin, {kind: 'pin'}, keysError);
    if (outcome !== 'entered' && outcome !== 'empty') return null;
    return call(outcome === 'entered' ? {...request, pin: entered(pin)} : request, {report: keysError});
  });
  if (!reply) return;
  $('key-name').value = '';
  applyDirectory(reply);
  window.renderProtection(reply.protection);
  message(reply.protection.unlock === 'password_and_factor' ? `${name} added ✧ this vault now unlocks with your password + a key.` : `${name} added ✧ add a second key or a recovery code to turn it on.`);
};
async function removeKey(key) {
  const reply = await changeKeys({kind: 'remove_security_key', key: key.id}, 'removing the key…');
  if (!reply) return;
  applyDirectory(reply);
  window.renderProtection(reply.protection);
  message(`${key.name} removed. it no longer unlocks this vault.`);
}
// A new recovery code shows once, in the secure window, with what it
// does; the page never holds it.
$('create-recovery-code').onclick = async () => {
  const shown = await changeKeys({kind: 'create_recovery_code'}, 'making a recovery code…', request => showSecret(request, keysError));
  if (!shown) return;
  const listing = await call({kind: 'list'});
  if (listing) { applyDirectory(listing); window.renderProtection(listing.protection); }
};
window.closeKeys = () => { keysDialog.close(); window.clearKeys(); };
$('open-keys').onclick = () => {
  window.clearKeys();
  if (app.directory?.protection) window.renderProtection(app.directory.protection);
  nav.overlay(keysDialog, window.closeKeys);
};
$('close-keys').onclick = () => nav.dismiss(keysDialog, window.closeKeys);
