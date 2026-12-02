'use strict';
// The bar: the vault switcher, one search box across every vault, New and
// Lock. The switcher lists Personal and each shared vault, each with where
// it stands, then starting and joining a shared vault; a badge on it says
// when someone waits for this person's approval.
const vaultMenu = $('vault-menu'), switcher = $('vault-switcher');

// Where a shared vault stands, said under its name: still joining, copied,
// or its network, so every vault's state shows at a glance.
function standing(vault) {
  if (!isShared(vault)) return 'only on this computer';
  const part = sharedPart(vault);
  if (!part) return '';
  if (part.status === 'joining') return 'waiting to be let in.';
  if (part.status === 'copied') return `${copiedTitle}.`;
  if (part.status === 'locked') return 'locked.';
  if (part.entries === 'awaiting_keys') return 'let in ✧ its keys arrive with your next sync.';
  if (isOffline(part.connectivity)) return 'offline.';
  return addressReady(part.connectivity) ? 'online ✧' : 'connecting…';
}

// What waits for this person's approval in each shared vault this device
// approves for, by vault, as the latest members reading said.
const approvals = {waiting: new Map(), asked: 0};
const waitingIn = vault => approvals.waiting.get(vault) ?? 0;
const waitingText = count => `${count} waiting for you`;
// Every few seconds, each shared vault this device approves for says what
// waits for its approval. Only a local read: nothing reaches the network.
window.pollApprovals = async () => {
  if (++approvals.asked % 5 !== 1) return;
  const owned = sharedVaults().filter(vault => sharedPart(vault)?.status === 'unlocked' && sharedPart(vault)?.role === 'admin');
  for (const vault of [...approvals.waiting.keys()]) if (!owned.includes(vault)) approvals.waiting.delete(vault);
  for (const vault of owned) {
    const reply = await call({kind: 'members', shared: sharedNumber(vault)}, {background: true, report: quietly});
    if (reply?.kind !== 'members') continue;
    const waiting = (reply.membership.awaiting ?? []).length + (reply.membership.awaiting_elsewhere ?? []).length;
    approvals.waiting.set(vault, waiting);
  }
  window.renderSwitcher();
};
window.clearApprovals = () => { approvals.waiting.clear(); approvals.asked = 0; };

let switcherSignature = '';
window.renderSwitcher = () => {
  const vaults = ['private', ...sharedVaults()];
  const total = vaults.reduce((sum, vault) => sum + waitingIn(vault), 0);
  const signature = JSON.stringify([app.vault, vaults.map(vault => [vaultName(vault), standing(vault), waitingIn(vault)]), privateOnly(), homeFull()]);
  $('vault-switcher-name').textContent = vaultName(app.vault);
  switcher.dataset.vault = app.vault;
  switcher.setAttribute('aria-label', `Vault: ${vaultName(app.vault)}${total ? `, ${waitingText(total)}` : ''}`);
  $('approval-badge').textContent = total ? String(total) : '';
  $('approval-badge').hidden = !total;
  if (signature === switcherSignature) return;
  switcherSignature = signature;
  const hadFocus = vaultMenu.contains(document.activeElement);
  const focusedVault = hadFocus ? document.activeElement.dataset.vault : null;
  const focusedAction = hadFocus ? document.activeElement.dataset.action : null;
  const items = vaults.map(vault => {
    const item = element('button', null, 'quiet vault-item');
    item.type = 'button';
    item.setAttribute('role', 'menuitemradio');
    item.setAttribute('aria-checked', String(vault === app.vault));
    item.dataset.vault = vault;
    const waiting = waitingIn(vault);
    item.append(element('span', vaultName(vault), 'vault-item-name'), element('span', standing(vault), 'vault-item-note'));
    if (waiting) item.append(element('span', waitingText(waiting), 'badge warn'));
    item.setAttribute('aria-label', [vaultName(vault), standing(vault), waiting ? waitingText(waiting) : ''].filter(Boolean).join(', '));
    item.onclick = () => window.openVault(vault);
    return item;
  });
  const adding = [];
  if (!privateOnly()) {
    adding.push(element('div', null, 'menu-separator'));
    if (homeFull()) adding.push(element('p', fullText, 'hint menu-note'));
    else {
      const start = button('Start a shared vault…', () => window.startShared(), 'quiet');
      start.setAttribute('role', 'menuitem');
      start.dataset.action = 'start';
      const join = button('Join with an invitation…', () => window.offerJoin(), 'quiet');
      join.setAttribute('role', 'menuitem');
      join.dataset.action = 'join';
      adding.push(start, join);
    }
  }
  vaultMenu.replaceChildren(...items, ...adding);
  if (hadFocus) {
    const same = [...vaultMenu.querySelectorAll('button')].find(item =>
      focusedVault ? item.dataset.vault === focusedVault
        : focusedAction && item.dataset.action === focusedAction);
    (same ?? vaultMenu.querySelector('[aria-checked=true]'))?.focus({preventScroll: true});
  }
};
window.closeVaultMenu = menuButton(switcher, vaultMenu, {opened: () => { switcherSignature = ''; window.renderSwitcher(); }});

// Search covers every vault: typing filters the list at once, Enter copies
// the top match's password, and Escape clears the search.
const search = $('search');
search.oninput = () => window.renderList();
search.addEventListener('keydown', event => {
  if (event.key === 'Escape' && search.value) {
    event.preventDefault();
    event.stopPropagation();
    search.value = '';
    window.renderList();
  } else if (event.key === 'Enter') {
    event.preventDefault();
    window.copyTopMatch();
  }
});
