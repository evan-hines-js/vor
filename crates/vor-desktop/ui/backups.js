'use strict';
// Paths are picker inputs only. The archive carries opaque object identities,
// and restore installs into a fresh home at the location selected today.
(() => {
  const dialog = element('dialog', null, 'plain');
  dialog.id = 'backup-dialog';
  dialog.setAttribute('aria-labelledby', 'backup-title');
  const title = element('h2', 'back up your private vault');
  title.id = 'backup-title';
  const shared = element('input');
  shared.type = 'checkbox';
  const sharedText = element('span', 'Keep credentials to catch up with the shared vault');
  const sharedLabel = element('label', null, 'sentence');
  sharedLabel.append(shared, sharedText);
  // The access a backup can carry, chosen as the dialog opens: one shared
  // vault's catch-up credentials, or the checkpoint a private-only home keeps.
  let access = null;
  const scopeNote = element('p', '', 'hint');
  const error = element('p', '', 'notice danger');
  error.setAttribute('role', 'alert');
  let generation = 0;
  const report = text => { error.textContent = text; error.hidden = !text; };
  const save = button('Choose where to save…', async () => {
    const token = generation;
    save.disabled = true;
    report('');
    try {
      const slot = newSlot('backup-password');
      if (!await enterNeeded(slot, {kind: 'password'}, 'Type your vault password first.', report)) return;
      if (token !== generation) return;
      const directory = await invoke('choose_folder', {});
      if (token !== generation || typeof directory !== 'string') return;
      const request = {kind: 'backup', password: entered(slot), directory,
        name: 'private-vault.vor', scope: shared.checked && access ? access : 'private_only'};
      const reply = await call(request, {report: text => { if (token === generation) report(text); }});
      if (token !== generation || !reply) return;
      nav.dismiss(dialog, window.closeBackup);
      message('Saving your encrypted private backup…', {stays: true});
      await refreshNow();
    } catch (failure) {
      if (token === generation && !(failure instanceof StaleReply)) report(String(failure?.message ?? failure));
    } finally {
      if (token === generation) save.disabled = false;
    }
  }, 'primary');
  const actions = element('div', null, 'actions');
  actions.append(save, button('Cancel', () => nav.dismiss(dialog, window.closeBackup)));
  dialog.append(title,
    element('p', 'Your private entries, their history and stored attachments travel together. The backup keeps your current password and security-key protection.'),
    element('p', 'vor asks for your vault password in its own secure window first.', 'hint'),
    sharedLabel, scopeNote, error, actions);
  document.body.append(dialog);
  const clear = () => { generation++; shared.checked = false; report(''); save.disabled = false; };
  window.closeBackup = () => { dialog.close(); clear(); };
  dialog.onclose = clear;
  dismissable(dialog, window.closeBackup);
  $('backup-private').onclick = () => {
    clear();
    // A backup carries the access of the shared vault in view, the one
    // shared vault whose catch-up the person picked by looking at it.
    const part = barVault() ? sharedPart(barVault()) : null;
    const retained = privateOnly() && app.directory.retained_shared_access;
    const member = part?.status === 'unlocked' && part.role !== 'admin';
    access = retained ? 'include_shared_access' : member ? {include_vault_access: part.shared} : null;
    sharedText.textContent = member && severalShared()
      ? `Keep credentials to catch up with ${vaultPhrase(barVault())}`
      : 'Keep credentials to catch up with the shared vault';
    shared.disabled = !access;
    shared.checked = Boolean(access);
    scopeNote.textContent = retained
      ? 'Your encrypted catch-up credentials travel with this backup. Shared contents stay out. Use the networked version to request catch-up while you still belong.'
      : member
      ? `Shared entries and shared history stay out. Restoring shared access starts empty and offline; catch-up works only while you still belong.${severalShared() ? ' Your other shared vaults stay out too.' : ''}`
      : part?.role === 'admin'
        ? 'This backup contains only your private vault. Owner recovery is not supported; it does not back up ownership or shared contents.'
        : privateOnly()
          ? 'This backup contains only your private vault. No shared catch-up credentials are retained here.'
          : 'This backup contains only your private vault. To keep catch-up credentials for a shared vault you joined, open that vault first.';
    nav.overlay(dialog, window.closeBackup);
  };

  $('restore-private').onclick = async () => {
    const locks = app.locks;
    const serial = app.serial;
    try {
      const source = await invoke('choose_file', {purpose: 'private_backup'});
      if (typeof source !== 'string' || locks !== app.locks || serial !== app.serial) return;
      const slot = newSlot('restore-password');
      if (!await enterNeeded(slot, {kind: 'password'}, 'type the backup’s vault password to restore it.')) return;
      if (locks !== app.locks || serial !== app.serial) return;
      const request = {kind: 'restore_backup', source, password: entered(slot)};
      const place = chosenValue($('create-place'));
      if (place) request.place = {kind: 'drive', root: place};
      const reply = await call(request);
      applyDirectory(reply);
      if (reply && homeOpen(reply.status)) message(!Array.isArray(reply.shared)

        ? 'Private backup restored. Any shared catch-up credentials stay sealed for the networked version.'
        : 'Private backup restored. Shared access, if included, starts empty and offline.');
    } catch (failure) {
      if (!(failure instanceof StaleReply)) problem(String(failure?.message ?? failure));
    }
  };
})();
