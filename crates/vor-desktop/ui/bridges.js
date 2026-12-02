'use strict';
// This device's bridges for one vault. The same two fields appear in the
// Bridges dialog of an open vault and in the join form, since joining goes
// online at once; opening or making a vault starts no network, so neither
// asks. The lines are cleared whenever the dialog closes or the vault
// screen changes.
function bridgeFields(container) {
  const field = (name, placeholder) => {
    const label = element('label', name);
    const text = element('textarea');
    text.spellcheck = false;
    text.placeholder = placeholder;
    label.append(text);
    container.append(label);
    return text;
  };
  return {
    lines: field('Bridge lines', 'obfs4 192.0.2.1:443 FINGERPRINT cert=… iat-mode=0'),
    programs: field('Bridge programs', 'obfs4 /full/path/to/lyrebird'),
  };
}

const bridgesDialog = $('bridges-dialog'), bridgesForm = $('bridges-form');
const dialogBridges = bridgeFields($('bridges-fields'));
// The dialog keeps the bridges of the shared vault in view when it opened.
let bridgesGeneration = 0, bridgesShared = null;
function bridgeButtons(disabled) {
  for (const control of bridgesForm.querySelectorAll('button:not(#close-bridges)')) control.disabled = disabled;
}
function clearBridges() {
  bridgesGeneration++;
  bridgesForm.reset();
  $('bridges-error').textContent = '';
  bridgeButtons(false);
}
window.closeBridges = () => { bridgesDialog.close(); clearBridges(); };
bridgesDialog.onclose = clearBridges;
$('close-bridges').onclick = () => nav.dismiss(bridgesDialog, window.closeBridges);
$('bridges').onclick = async () => {
  clearBridges();
  const token = bridgesGeneration, shared = sharedHere();
  if (shared === null) return;
  const reply = await call({kind: 'bridges', shared});
  if (!reply || token !== bridgesGeneration) return;
  dialogBridges.lines.value = reply.bridges;
  dialogBridges.programs.value = reply.programs;
  bridgesShared = shared;
  $('bridges-title').textContent = severalShared() ? `bridges for ${vaultPhrase(sharedKey(shared))}` : 'bridges';
  nav.overlay(bridgesDialog, window.closeBridges);
};
bridgesForm.onsubmit = async event => {
  event.preventDefault();
  const token = bridgesGeneration;
  $('bridges-error').textContent = '';
  bridgeButtons(true);
  const reply = await call({kind: 'set_bridges', shared: bridgesShared, bridges: dialogBridges.lines.value, programs: dialogBridges.programs.value},

    {report: text => { if (token === bridgesGeneration) $('bridges-error').textContent = text; }});
  if (token !== bridgesGeneration) return;
  if (!reply) { bridgeButtons(false); return; }
  window.closeBridges();
  message(reply.bridges ? 'bridges saved ✧' : 'bridges cleared ✧');
  refreshNow();
};

// The join form's bridges go with the join. Left empty, they are not sent.
const connectBridges = bridgeFields($('connect-bridge-fields'));
window.connectBridges = () => {
  const bridges = connectBridges.lines.value, programs = connectBridges.programs.value;
  return bridges.trim() || programs.trim() ? {bridges, programs} : {};
};
window.clearConnectBridges = () => {
  connectBridges.lines.value = '';
  connectBridges.programs.value = '';
};
