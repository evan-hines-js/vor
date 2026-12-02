'use strict';
// Every invitation waits for the owner to verify the joining device. It
// invites into the shared vault in view when the dialog opened, and no other.
let shareGeneration = 0, shareShared = null;
const shareForm = $('share-form');
const shareSubmit = shareForm.querySelector('button[type=submit]');
// The access the owner chose; Read and write until they choose another.
const shareAccess = () => shareForm.querySelector('input[name=share-access]:checked').value;
// What each access level lets the invited device do, in plain words.
const accessSummaries = {
  read_write: 'The invited device can read and edit everything in this vault.',
  contributor: 'The invited device can read everything, add files and entries, and edit or delete only the ones it added.',
  read_only: 'The invited device can read this vault but cannot change it.',
  mailbox: 'An always-on computer that keeps a sealed copy of everything so others can sync while you’re away. It can’t read anything. A vault has one.',
};
function shareAccessChanged() {
  $('share-hint').textContent = accessSummaries[shareAccess()];
}
function clearShare() {
  shareGeneration++;
  shareForm.reset();
  shareAccessChanged();
  shareForm.hidden = false;
  $('share-result').hidden = true;
  $('share-invite').value = '';
  $('share-summary').textContent = '';
  $('share-qr').removeAttribute('src');
  $('share-error').textContent = '';
  $('share-copy-status').textContent = '';
  $('copy-invite').disabled = false;
  shareSubmit.disabled = false;
}
window.closeShare = () => { if ($('share-dialog').open) $('share-dialog').close(); clearShare(); };
for (const option of shareForm.querySelectorAll('input[name=share-access]')) option.onchange = shareAccessChanged;
// An invitation is reached over the network, so an offline vault asks to
// go online first.
$('share').onclick = async () => {
  const shared = sharedHere();
  if (shared === null) return;
  if (isOffline(sharedPart(barVault())?.connectivity)) {
    if (!await askToGoOnline('share') || !await goOnline(shared)) return;
  }
  clearShare();
  shareShared = shared;
  $('share-title').textContent = severalShared() ? `Invite a friend to ${vaultPhrase(sharedKey(shared))}` : 'Invite a friend';
  nav.overlay($('share-dialog'), window.closeShare, sharedKey(shared));
};
$('close-share').onclick = () => nav.dismiss($('share-dialog'), window.closeShare);
$('share-dialog').onclose = clearShare;
$('copy-invite').onclick = async () => {
  const text = $('share-invite').value;
  if (!text || !$('share-dialog').open) return;
  const generation = shareGeneration;
  $('copy-invite').disabled = true;
  await copyShown(text, $('share-copy-status'), invitationCopy);
  // A dialog closed meanwhile shows nothing of that copy.
  if (generation !== shareGeneration) { $('share-copy-status').textContent = ''; return; }
  $('copy-invite').disabled = false;
};
const invitationCopy = {
  done: 'invitation copied ✧ share it privately. i’ll clear it in 30 seconds.',
  failed: 'Could not copy. Select the invitation text and copy it yourself.',
};
shareForm.onsubmit = async event => {
  event.preventDefault();
  const access = shareAccess();
  if (!shareForm.reportValidity()) return;
  let summary = accessSummaries[access];
  summary += ' They wait outside the vault until you check their join code.';
  $('share-error').textContent = '';
  const generation = shareGeneration;
  shareSubmit.disabled = true;
  const reply = await call({kind: 'share', shared: shareShared, access});

  if (generation !== shareGeneration || !$('share-dialog').open) return;
  shareSubmit.disabled = false;
  if (reply?.kind === 'offline') {
    $('share-error').textContent = 'This vault is offline, so no invitation was made. Press Go online, then try again.';
  } else if (reply?.kind === 'invitation') {
    shareForm.hidden = true;
    $('share-result').hidden = false;
    $('share-summary').textContent = summary;
    $('share-invite').value = reply.invitation;
    $('share-qr').src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(reply.qr_svg);
  } else {
    $('share-error').textContent = 'Could not create this invitation. Try again.';
  }
};
