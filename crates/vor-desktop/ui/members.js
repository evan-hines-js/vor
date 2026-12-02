'use strict';
// People in one shared vault and the owner's open invitations to it: the
// shared vault in view when the list opened. Removing a member and ending an
// invitation each take a confirmation that states the consequences.
let membersGeneration = 0, membersBusy = false, membersSnapshot = '', membersShared = null;
const roleNames = {admin: 'Vault owner', read_write: 'Read and write', contributor: 'Can add files and edit only their own', read_only: 'Read-only', mailbox: 'Mailbox'};
function clearMembers() {
  membersGeneration++;
  membersBusy = false;
  membersSnapshot = '';
  membersShared = null;
  $('member-list').replaceChildren();
  $('member-requests').replaceChildren();
  $('member-invitations').replaceChildren();
  $('member-invitations').hidden = true;
  $('members-error').textContent = '';
}
// What this device refused from a member. Only a modified or copied Vor
// sends these, so they are the reason to consider removing it; Vor removes
// no one on its own.
function evidenceLine(evidence) {
  const times = n => plural(n, 'time', 'times');
  const parts = [
    evidence.forged && `sent data that failed its checks ${times(evidence.forged)}`,
    evidence.membership_change && `tried to change who is in the vault ${times(evidence.membership_change)}`,
    evidence.foreign_request && `sent a request in another device’s name ${times(evidence.foreign_request)}`,
    evidence.past_cap && `sent too many conflicting versions of one secret ${times(evidence.past_cap)}`,
  ].filter(Boolean);
  return `This device ${parts.join(', ')}. A normal Vor never does this, so the device may be modified or copied. Removing it is your choice; Vor never removes a device on its own.`;
}

// How to compare a join code, for the person on the other side.
function compareHint(other) {
  return `Compare this code with ${other}, any way you trust — in person, by phone, even by letter.`;
}
// The join code this device keeps for a member, and this device's own mark.
function verificationBlock(member, ownerHere) {
  const verification = member.verification;
  const block = element('div', null, 'verification');
  const verified = verification.status === 'verified';
  block.append(element('p', verified ? 'Join code · verified on this device' : 'Join code · not verified yet'));
  block.append(element('p', verification.code, 'join-code'));
  const other = ownerHere ? 'the person you invited' : 'the vault owner';
  const different = ownerHere
    ? 'If theirs is different, someone may be between you: remove this device.'
    : 'If theirs is different, someone may be between you: stop using this vault and ask for a new invitation.';
  block.append(element('p', `${compareHint(other)} ${different}`, 'hint'));
  if (!verified) {
    block.append(button('Mark as verified', () => changeMembers({kind: 'mark_verified', shared: membersShared, device: member.device})));
  }
  return block;
}

// Each open invitation the committer keeps, with a plain way to end it.
function invitationRow(invitation) {
  const row = element('li', null, 'member');
  row.append(element('span', 'Invitation'));
  if (invitation.held) {
    row.append(element('p', 'A device is waiting outside the vault for approval.'));
  }
  const confirmArea = element('div');
  row.append(button('End invitation…', () => confirmStep(confirmArea,
    'End this invitation? The device holding it can’t use it to join.',
    'End invitation', () => changeMembers({kind: 'cancel_invitation', shared: membersShared, invitation: invitation.invitation}),
    true)), confirmArea);
  return row;
}
// What a join from a device removed from this vault before says, wherever
// it waits for approval.
const RETURNING_WARNING = 'This device was removed from the vault before. Letting it back in gives it everything the vault holds.';

// A join or removal waiting for this person's approval, on the device that
// holds the vault's approval key. A join shows the code this device worked
// out from the request itself, and a returning device says so plainly.
function awaitingRow(awaiting, view) {
  const row = element('div', null, 'card');
  row.append(element('p', 'Waiting for your approval'));
  if (view.committer !== view.local) {
    row.append(element('p', 'Answered by your server', 'hint'));
  }
  const confirmArea = element('div');
  if (awaiting.kind === 'join') {
    const role = roleNames[awaiting.role] ?? awaiting.role;
    row.append(element('p', `A device asks to join with this access: ${role}.`));
    if (awaiting.returning) row.append(element('p', RETURNING_WARNING, 'notice'));
    row.append(element('p', awaiting.code, 'join-code'));
    row.append(element('p', `${compareHint('the person you invited')} Let them in only if their code is the same.`, 'hint'));
    row.append(button('Codes match…', () => confirmStep(confirmArea,
      awaiting.returning
        ? `Let this device back in? ${RETURNING_WARNING} It joins with this access: ${role}.`
        : `Let this device in? It joins with this access: ${role}.`,
      'Let them in', () => changeMembers({kind: 'mark_verified', shared: membersShared, device: awaiting.device}))), confirmArea);
  } else {
    const name = deviceName(awaiting.device, sharedKey(membersShared));
    row.append(element('p', `Someone asked to remove ${name}.`));
    row.append(button('Approve removal', () => confirmStep(confirmArea,
      `Remove ${name} from this vault? It loses access to future changes. Values it already saw cannot be taken back.`,
      'Remove device', () => changeMembers({kind: 'approve_removal', shared: membersShared, request: awaiting.request}))), confirmArea);
  }
  return row;
}

// A device that has not caught up with a removal: until it does, the
// removed device can still reach it. Shown on every member's device.
function lagCard(lag, view) {
  const key = sharedKey(membersShared);
  const name = deviceName(lag.device, key);
  const card = element('div', null, 'card');
  if (lag.stranded) {
    card.append(element('p', `${name} is behind a removal and can’t catch up through the new coordinator. Remove ${name} and invite it again.`));
    return card;
  }
  if (lag.before_you_joined) {
    card.append(element('p', `${name} hasn’t caught up with a removal made before you joined. Until it does, the removed device can still connect to ${name} and read what ${name} writes. Ask whoever uses ${name} to open Vor and sync.`));
  } else {
    const removed = (lag.removed ?? []).map(device => deviceName(device, key));
    const which = removed.length > 1
      ? `the removals of ${removed.slice(0, -1).join(', ')} and ${removed.at(-1)}`
      : `the removal of ${removed[0]}`;
    const who = removed.length > 1 ? 'they' : removed[0];
    card.append(element('p', `${name} hasn’t caught up with ${which}. Until it does, ${who} can still connect to ${name}, read what ${name} writes, and pass changes through it. Ask whoever uses ${name} to open Vor and sync.`));
  }
  for (const device of lag.exposed_to ?? []) {
    card.append(element('p', `${deviceName(device, key)} can also see that ${deviceName(view.committer, key)} is still online at an address it knows.`, 'hint'));
  }
  return card;
}

window.closeMembers = () => { if ($('members-dialog').open) $('members-dialog').close(); clearMembers(); };
$('members-dialog').onclose = clearMembers;
$('close-members').onclick = () => nav.dismiss($('members-dialog'), window.closeMembers);

function renderMembers(reply) {
  if (reply?.kind !== 'members') return;
  const snapshot = JSON.stringify(reply.membership);
  if (snapshot === membersSnapshot) return;
  membersSnapshot = snapshot;
  const view = reply.membership, local = view.members.find(member => member.device === view.local);
  $('member-list').replaceChildren();
  $('member-requests').replaceChildren();
  const invitations = view.invitations ?? [];
  $('member-invitations').replaceChildren(...invitations.map(invitationRow));
  $('member-invitations').hidden = invitations.length === 0;
  for (const lag of view.revocation_lag ?? []) $('member-requests').append(lagCard(lag, view));
  for (const member of view.members) {
    const row = element('li', null, 'member');
    row.dataset.device = member.device;
    row.append(element('span', `${deviceName(member.device, sharedKey(membersShared))} · ${roleNames[member.role] ?? member.role}`));
    if (member.device === view.committer) {
      row.append(element('p', 'Coordinates sync: answers invitations and orders every change in this vault.', 'hint'));
    } else if (view.authority) {
      const committerArea = element('div');
      const name = deviceName(member.device, sharedKey(membersShared));
      const reads = member.role === 'mailbox'
        ? `It still can’t read anything here.`
        : `${name} can read everything in this vault. For an always-on server, use a mailbox instead.`;
      row.append(button('Make coordinator…', () => confirmStep(committerArea,
        `Let ${name} answer invitations and order every change in this vault? ${reads} Every join, removal and settings change still needs your approval on this device. ${name} can delay a change, but it can’t make one.`,
        'Make coordinator', () => changeMembers({kind: 'name_committer', shared: membersShared, device: member.device}))), committerArea);
    }
    if (member.evidence) row.append(element('p', evidenceLine(member.evidence), 'hint'));
    if (member.verification) row.append(verificationBlock(member, local?.role === 'admin'));
    const canRequest = member.role !== 'admin' && member.device !== view.local
      && !view.pending.some(item => item.device === member.device);
    if (canRequest) {
      const confirmArea = element('div');
      row.append(button('Request removal', () => confirmStep(confirmArea,
        `Ask the owner to remove ${deviceName(member.device, sharedKey(membersShared))}? Once approved, it stops receiving this vault’s changes. Anything it already saw stays with it.`,
        'Send removal request', () => changeMembers({kind: 'request_removal', shared: membersShared, device: member.device}))), confirmArea);
    }
    $('member-list').append(row);
  }
  const awaiting = view.awaiting ?? [];
  for (const item of awaiting) {
    if (item.kind === 'removal' && view.pending.some(pending => pending.request === item.request)) continue;
    $('member-requests').append(awaitingRow(item, view));
  }
  // With the approval key on the person's other computer: what waits for
  // them there, and the bundles that carry it.
  const elsewhere = view.awaiting_elsewhere ?? [];
  for (const item of elsewhere) {
    const row = element('div', null, 'card');
    const where = view.approvals_on?.name ?? 'your other computer';
    row.append(element('p', 'Waiting for your approval on your other computer'));
    if (item.kind === 'join') {
      row.append(element('p', `A device asks to join with this access: ${roleNames[item.role] ?? item.role}. ${where} shows this same code before you approve there.`));
      row.append(element('p', item.code, 'join-code'));
    } else {
      row.append(element('p', `Someone asked to remove ${deviceName(item.device, sharedKey(membersShared))}. You approve it on ${where}.`));
    }
    $('member-requests').append(row);
  }
  if (elsewhere.length) {
    const where = view.approvals_on?.name ?? 'your other computer';
    $('member-requests').append(actionsRow(button(`Make bundles for ${where}`, () => window.sendApprovalRequests(membersShared))));
  }
  for (const pending of view.pending) {
    const row = element('div', null, 'card');
    row.append(element('p', `Removal requested for ${deviceName(pending.device, sharedKey(membersShared))}.`));
    if (view.authority) {
      const confirmArea = element('div');
      row.append(button('Approve removal', () => confirmStep(confirmArea,
        `Remove ${deviceName(pending.device, sharedKey(membersShared))} from this vault? It loses access to future changes. Values it already saw cannot be taken back.`,
        'Remove device', () => changeMembers({kind: 'approve_removal', shared: membersShared, request: pending.request}))), confirmArea);
    } else {
      row.append(element('p', 'Waiting for the vault owner.', 'hint'));
    }
    $('member-requests').append(row);
  }
}
async function changeMembers(request) {
  if (membersBusy) return;
  membersBusy = true;
  const token = membersGeneration;
  $('members-dialog').querySelectorAll('button:not(#close-members)').forEach(control => { control.disabled = true; });
  const reply = await call(request);
  if (token !== membersGeneration || !$('members-dialog').open) return;
  membersBusy = false;
  membersSnapshot = '';
  if (reply?.kind === 'members') renderMembers(reply);
  else {
    $('members-error').textContent = 'Could not change who is in this vault. Refreshing the current requests.';
    await window.pollMembers(app.serial);
  }
}
window.pollMembers = async serial => {
  if (!$('members-dialog').open || membersBusy || membersShared === null) return;
  const token = membersGeneration;
  // The directory refresh reports a lock or a revocation.
  const reply = await call({kind: 'members', shared: membersShared}, {background: true, report: quietly});
  afterPress('members', () => {
    // A confirmation the person opened stays as it is; the list catches up
    // on the first poll after it is answered or cancelled.
    const confirming = $('members-dialog').querySelector('.confirm') !== null;
    if (token === membersGeneration && serial === app.serial && $('members-dialog').open && !confirming) renderMembers(reply);
  });
};
$('members').onclick = async () => {
  clearMembers();
  membersShared = sharedHere();
  if (membersShared === null) return;
  $('members-title').textContent = `people in ${thisVault(sharedKey(membersShared))}`;
  nav.overlay($('members-dialog'), window.closeMembers, sharedKey(membersShared));
  await window.pollMembers(app.serial);
};

