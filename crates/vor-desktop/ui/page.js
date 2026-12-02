'use strict';
// A vault's page, opened from ⋯ beside the switcher: everything about the
// vault in view that is not an entry, as rows of settings: each a name and
// one line on where it stands. A shared vault's page has its settings:
// Online and sync, Files and Advanced, with People saying who invites for
// a member that is not the owner; every page ends with This home, the
// settings of the whole home on this device. The sections are
// the page's own elements, kept in a hidden holder and moved into the
// detail pane while the page shows, so each control keeps its one wiring.
const pageParts = $('vault-page-parts');
const pageShown = () => $('detail').contains($('page-home'));
// Put the page's sections back in their holder as the page goes.
window.leaveVaultPage = () => {
  if (!pageShown()) return;
  pageParts.append(...$('detail').querySelectorAll('.page-section'));
};

// Opening the page of the vault in view while it already shows stays where
// it is: one step, one crumb.
window.showVaultPage = () => leaveDraftThen(() => {
  if (pageShown() && app.view?.kind === 'vault-page' && app.view.vault === app.vault) return;
  resetView();
  app.selected = null;
  const vault = app.vault;
  nav.push({place: 'vault-page', vault, key: null, label: 'This vault'});
  window.renderList();
  const card = element('section', null, 'card vault-page');
  card.setAttribute('aria-label', `${vaultName(vault)}: this vault`);
  const head = element('div', null, 'page-head');
  head.append(element('h2', vaultName(vault)), element('p', '', 'hint page-standing'));
  card.append(head);
  const sections = [...pageParts.querySelectorAll('.page-section')]
    .filter(section => isShared(vault) || !section.hasAttribute('data-shared'));
  card.append(...sections);
  $('detail').append(card);
  app.view = {kind: 'vault-page', vault, refresh: renderVaultPage};
  renderVaultPage();
  card.querySelector('h2').focus?.();
});
$('vault-page-open').onclick = () => window.showVaultPage();

// What the page says of the vault now: where it stands and who is in it.
function renderVaultPage() {
  if (!pageShown()) return;
  const vault = app.vault, part = sharedPart(vault);
  const standingText = vault === 'private'
    ? 'only on this computer. it never connects to anything.'
    : standing(vault);
  $('detail').querySelector('.page-standing').textContent = standingText;
  const minutes = app.directory?.auto_lock_minutes;
  $('security-state').textContent = minutes ? `Locks after ${plural(minutes, 'minute', 'minutes')} idle · change your password` : 'Auto-lock and your password';
  const protection = app.directory?.protection;
  if (protection) $('keys-state').textContent = protection.unlock === 'password_and_factor'
    ? `Password + a key${protection.recovery_code ? ' or the recovery code' : ''}`
    : 'Password only · add a key';
  // Members and Share vault sit in the strip under the bar; People says
  // here why a member that is not the owner has no Share vault.
  if (part) $('page-people').hidden = part.role === 'admin';
  window.renderToggles?.();
  window.renderCleaner?.();
}
window.renderVaultPage = renderVaultPage;

// About Vor: this build's version and the commit it was made from, so a
// person can match their copy against the release checksums.
const aboutDialog = $('about-dialog');
window.closeAbout = () => aboutDialog.close();
$('close-about').onclick = () => nav.dismiss(aboutDialog, window.closeAbout);
$('about').onclick = async () => {
  const reply = await call({kind: 'about'});
  if (reply?.kind !== 'about') return;
  $('about-version').textContent = `Version ${reply.version}`;
  $('about-commit').classList.toggle('commit', Boolean(reply.commit));
  $('about-commit').textContent = reply.commit
    ? `Made from commit ${reply.commit}`
    : 'This build does not say which commit it was made from. A release build always does.';
  nav.overlay(aboutDialog, window.closeAbout);
};
dismissable(aboutDialog, () => window.closeAbout());

// Appearance, in This home: this device's setting for the open home, kept
// sealed in the home and carried by each directory. System follows the
// computer, Light and Dark hold whatever it says. Before a home opens, and
// once it locks, the page follows the computer.
const appearances = [['system', 'System'], ['light', 'Light'], ['dark', 'Dark']];
window.showAppearance = choice => {
  if (choice === 'light' || choice === 'dark') document.documentElement.dataset.theme = choice;
  else delete document.documentElement.dataset.theme;
  const shown = choice ?? 'system';
  if (chosenValue($('appearance')) !== shown) choices($('appearance'), 'appearance', appearances, shown, setAppearance);
};
async function setAppearance(appearance) {
  const reply = await call({kind: 'set_appearance', appearance});
  if (!reply) { window.showAppearance(app.directory?.appearance ?? null); return; }
  applyDirectory(reply);
}
window.showAppearance(app.directory?.appearance ?? null);
