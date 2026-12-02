import { expect } from '@playwright/test';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { rustNumber } from './rust-source.mjs';
import { withDesk } from './contract-engine.mjs';

export const uiUrl = () => pathToFileURL(resolve('crates/vor-desktop/ui/index.html')).href;

// The engine behind each page, so the person at its secure window can be
// reached from the page alone.
const engines = new WeakMap();
export async function launch(context, engine, {pickFile, writeClipboard} = {}) {
  const page = await context.newPage();
  // An engine of a spec's own answers only app requests: the desk's model
  // stands in front of it for the page's commands.
  if (!engine.page) withDesk(engine);
  engines.set(page, engine);
  await page.exposeFunction('vorTestWriteClipboard', text => {
    if(!writeClipboard) throw new Error('Native clipboard needs a test adapter');
    return writeClipboard(text);
  });
  await page.exposeFunction('vorTestPickFile', command => {
    if(!pickFile) throw new Error('Native dialogs need a test picker');
    return pickFile(command);
  });
  // The desktop page's commands, as its host runs them: each command
  // arrives as the bytes of its JSON, and its secrets come from the
  // scripted person at Vor's secure window.
  await page.exposeFunction('vorTestPage', command => engine.page(command));
  // The desktop's copy: the app reads the field or code and writes the
  // clipboard itself, so its text never comes back to the page.
  await page.exposeFunction('vorTestCopy', async bytes => {
    if(!writeClipboard) throw new Error('Native clipboard needs a test adapter');
    const {text} = await engine.page({command: 'copy', request: bytes});
    await writeClipboard(text);
  });
  await page.addInitScript(() => {
    // The native lock path: the page watches one channel, and every clear it
    // confirms is recorded here.
    class Channel { constructor() { this.onmessage = () => {}; } }
    window.vorLocksCleared = [];
    window.vorTestAnswered = {};
    const bytes = args => { if (!(args instanceof Uint8Array)) throw new Error('A command is sent as bytes'); return Array.from(args); };
    window.__TAURI__ = { core: { Channel, invoke: (command, args) => {
      // A fresh page hears the latest lock it has not heard yet, as the
      // desktop's page does once a lock replaced the window.
      if (command==='watch_locks') {
        window.vorLockChannel = args.channel;
        return window.vorTestPage({command}).then(notice => { if (notice) setTimeout(() => args.channel.onmessage(notice)); return null; });
      }
      if (command==='lock_cleared') { window.vorLocksCleared.push(args.generation); return Promise.resolve(null); }
      if (command==='copy') return window.vorTestCopy(bytes(args));
      if (command==='copy_shown') return window.vorTestWriteClipboard(args.text);
      if (command==='activity') { window.vorActivity = (window.vorActivity ?? 0) + 1; return Promise.resolve(null); }
      if (command==='choose_file' || command==='choose_folder') return window.vorTestPickFile(command);
      if (command==='execute') {
        // Each request kind the app has answered, refused or not.
        const kind = JSON.parse(new TextDecoder().decode(args)).kind;
        const settled = () => { window.vorTestAnswered[kind] = (window.vorTestAnswered[kind] ?? 0) + 1; };
        const reply = window.vorTestPage({command, request: bytes(args)});
        reply.then(settled, settled);
        return reply;
      }
      if (command==='show_secret') return window.vorTestPage({command, request: bytes(args)});
      if (command==='enter_secret') return window.vorTestPage({command, enter: args.enter});
      if (command==='show_entered') return window.vorTestPage({command, slot: args.slot, label: args.label});
      if (command==='close_secrets') return window.vorTestPage({command});
      if (command==='approve') return window.vorTestPage({command, plan: args.plan});
      throw new Error('Unexpected command');
    } } };
  });
  await page.goto(uiUrl());
  return page;
}

// The person at Vor's secure window: what they type at its next field
// (twice for a new password), and what it showed them.
const person = page => {
  const engine = engines.get(page);
  if (!engine) throw new Error('This page was not launched with an engine');
  return engine.person.bind(engine);
};
export const types = (page, text) => person(page)({does: 'types', text});
export const typesTwice = (page, text, again) => person(page)({does: 'types_twice', text, again});
export const keeps = page => person(page)({does: 'keeps'});
export const cancels = page => person(page)({does: 'cancels'});
// Explicit decision in the next native review, separate from credential typing.
export const decides = (page, approve) => person(page)({does: 'decides', approve});
// Every value the secure window showed since the last read: {label, value}.
export const reads = page => person(page)({does: 'reads'});
// The label of every secure field the window asked with so far.
export const looks = page => person(page)({does: 'looks'});
// What a paste gives now of Vor's copy: {pasted: text}, or {pasted: null}
// once Vor's copy has left the clipboard.
export const pastes = page => person(page)({does: 'pastes'});
// The password each page's person made or unlocked their home with, so they
// can approve at Vor's secure window.
const homePasswords = new WeakMap();
const homePassword = page => {
  const password = homePasswords.get(page);
  if (password === undefined) throw new Error('This page made or unlocked no home');
  return password;
};
// The person approves the next plan Vor's secure window shows: with their
// home's password, then, for a home with security keys, the PIN of the key
// plugged in ('' for a key without one), or the recovery code instead.
export const approves = page => types(page, homePassword(page));
export async function approvesWithKey(page, pin = '') {
  await types(page, homePassword(page));
  await types(page, pin);
}
export async function approvesWithRecoveryCode(page, code) {
  await types(page, homePassword(page));
  await cancels(page);
  await types(page, code);
}
// The person gives a password that is not their home's at the next approval.
export const approvesWithWrongPassword = page => types(page, `${homePassword(page)} but wrong`);
// The value the secure window showed last, read once.
export async function shownLast(page) {
  const shown = await reads(page);
  if (!shown.length) throw new Error('The secure window showed nothing');
  return shown.at(-1).value;
}

// What the desktop does when sleep, the screen lock or auto-lock fires: the
// vault locks, then the page hears lock `generation`.
export async function nativeLock(page, engine, generation) {
  await engine.invoke({kind:'lock'});
  await page.waitForFunction(() => window.vorLockChannel);
  await page.evaluate(generation => window.vorLockChannel.onmessage({generation, reason: 'locked'}), generation);
}
// The desktop replaces the window after a lock: a fresh page loads and
// hears the lock it has not heard yet.
export async function renewedWindow(page) {
  await page.reload();
}

// An entry's row in the list of the vault or folder shown.
export const treeKey = (page, key) => page.locator(`#entry-list [data-key="${key}"]`);
export const detail = page => page.locator('#detail');

// Save an ordinary copy of the open file into the folder the picker returns,
// past the warning. Resolves to where the copy was saved.
export async function saveCopy(page) {
  await detail(page).getByRole('button', {name:'Save a copy…', exact:true}).click();
  await detail(page).getByRole('button', {name:'Save copy', exact:true}).click();
  await expect(page.getByRole('status')).toHaveText('saved a copy ✧', {timeout:15000});
  return page.getByRole('status').getAttribute('title');
}

// The app redraws on its own as well as when pressed: letting a joiner in,
// for one, shows its vault's home in place of whatever was open. A control
// seen a moment ago can be gone before it is pressed, and a press waits for
// its control without end, so a helper that looks and then presses presses
// with this. It presses `control` if it is shown. A press that waits longer
// than PRESS_MS counts as done once the control has gone, and fails while
// it is still shown, so the retry around the helper runs again. A retry
// that gives up on an attempt leaves that attempt's press running, and the
// press lands on whatever page shows its control next, so a helper that
// presses runs only inside a retry that outlasts PRESS_MS.
const PRESS_MS = 10000;
async function pressIfShown(control) {
  if (!await control.isVisible()) return false;
  try {
    await control.click({timeout: PRESS_MS});
    return true;
  } catch (error) {
    if (await control.isVisible()) throw error;
    return false;
  }
}
// The vault in view's page, opened from ⋯ beside the switcher: Online and
// sync, Files and Advanced for a shared vault, and This home on every
// vault's page.
export async function vaultPage(page) {
  const home = page.locator('#detail #page-home');
  if (await home.isVisible()) return;
  if (!await pressIfShown(page.locator('#vault-page-open'))) return;
  await expect(home).toBeVisible();
}
// The shared vault's page, choosing that vault first when another is in view.
export async function sharedPage(page) {
  await expect(page.locator('#vault-page-open')).toBeVisible();
  if (!(await page.locator('#vault-switcher').getAttribute('data-vault'))?.startsWith('shared')) await showVault(page, 'shared');
  await vaultPage(page);
}
const pageButton = (page, item) => page.locator('#detail .vault-page').getByRole('button', {name: item, exact: true});
// The strip under the bar, shown while a shared vault is in view, with its
// network switch, Members, Share vault and Sync.
export const strip = page => page.locator('#vault-strip');
const stripItems = new Set(['Members', 'Share vault']);
const stripButton = (page, item) => strip(page).getByRole('button', {name: item, exact: true});
// The shared vault in view, choosing it first when another is.
export async function sharedInView(page) {
  await expect(page.locator('#vault-switcher')).toBeVisible();
  if (!(await page.locator('#vault-switcher').getAttribute('data-vault'))?.startsWith('shared')) await showVault(page, 'shared');
  await expect(strip(page)).toBeVisible();
}
// Press `item`: Members and Share vault in the strip of the shared vault,
// every other control on the vault page, a shared vault's page for a
// control only it has.
export async function more(page, item) {
  if (stripItems.has(item)) {
    await sharedInView(page);
    await stripButton(page, item).click();
    return;
  }
  await vaultPage(page);
  if (!await pageButton(page, item).isVisible()) await sharedPage(page);
  await pageButton(page, item).click();
}
// Whether `item` is offered now: in the strip for the vault in view, or on
// the vault page, which it opens, looks at, and goes back from when it
// opened it.
async function offers(page, item) {
  if (stripItems.has(item)) return stripButton(page, item).isVisible();
  if (!await page.locator('#vault-page-open').isVisible()) return false;
  const opened = !await page.locator('#detail #page-home').isVisible();
  await vaultPage(page);
  const shown = await pageButton(page, item).isVisible();
  const back = page.locator('#crumbs').getByRole('button', {name: 'Back', exact: true});
  if (opened) await pressIfShown(back);
  return shown;
}
export async function expectInMore(page, item, shown = true) {
  await expect(async () => expect(await offers(page, item)).toBe(shown)).toPass();
}

// A new home: its private vault, on this device only. Its password is
// typed, twice, in the secure window.
// Do `act`, then wait until the app has answered the `kind` request it
// sends. A request that stretches a password with Argon2id (create, open)
// takes as long as the machine needs for each stretching, seconds on a
// busy one, so it is waited out rather than given a deadline.
export async function answered(page, kind, act) {
  const before = await page.evaluate(kind => window.vorTestAnswered[kind] ?? 0, kind);
  await act();
  await page.waitForFunction(([kind, before]) => (window.vorTestAnswered[kind] ?? 0) > before, [kind, before], {timeout: 0});
}
export async function createHome(page, password) {
  homePasswords.set(page, password);
  await types(page, password);
  await answered(page, 'create', () => page.getByRole('button', {name:'Make my vault', exact:true}).click());
  await expect(page.getByRole('button', {name:'New entry', exact:true})).toBeVisible();
}
// A vault of a home, as the switcher names it: `private` for Personal,
// `shared` for a home's one shared vault, or `shared-N` for its shared
// vault number N.
const vaultKey = vault => vault === 'shared' ? 'shared-0' : vault;
// The switcher's menu of vaults, opened.
export async function vaultMenu(page) {
  const menu = page.getByRole('menu', {name: 'Vaults'});
  if (!await menu.isVisible()) await page.locator('#vault-switcher').click();
  await expect(menu).toBeVisible();
  return menu;
}
async function closeVaultMenu(page) {
  const menu = page.getByRole('menu', {name: 'Vaults'});
  if (await menu.isVisible()) await page.locator('#vault-switcher').click();
  await expect(menu).toBeHidden();
}
// The switcher's item for `vault`, while its menu is open.
export const vaultItem = (page, vault) => page.locator(`#vault-menu [data-vault="${vaultKey(vault)}"]`);
// What the switcher lists: each vault's name and where it stands.
export async function vaultsListed(page) {
  const menu = await vaultMenu(page);
  const listed = await menu.locator('.vault-item').evaluateAll(items => items.map(item => item.getAttribute('aria-label')));
  await closeVaultMenu(page);
  return listed;
}
// Choose `vault` in the switcher; the list shows the whole of it.
export async function showVault(page, vault) {
  const back = page.locator('#crumbs').getByRole('button', {name:'Back', exact:true});
  while (await pressIfShown(back));
  await vaultMenu(page);
  await vaultItem(page, vault).click();
  await expect(page.locator('#vault-switcher')).toHaveAttribute('data-vault', vaultKey(vault));
}
// One of the switcher's ways to add a shared vault: `Start a shared vault…`
// or `Join with an invitation…`.
export async function addShared(page, choice) {
  const menu = await vaultMenu(page);
  await menu.getByRole('menuitem', {name: choice, exact: true}).click();
}
// Start a shared vault; the switcher shows it once it is ready.
export async function startShared(page) {
  const before = await page.locator('#vault-switcher').getAttribute('data-vault');
  await answered(page, 'create_shared', () => addShared(page, 'Start a shared vault…'));
  await expect(page.locator('#vault-switcher')).not.toHaveAttribute('data-vault', before);
}
// An open home's join form, opened from the switcher.
export async function joinForm(page) {
  await addShared(page, 'Join with an invitation…');
  const form = page.locator('#detail form.join-shared');
  await expect(form).toBeVisible();
  return form;
}
// Ask to join with `invitation` from the open home's join form.
export async function joinFromHome(page, invitation) {
  const form = await joinForm(page);
  await form.getByLabel('Invitation', {exact:true}).fill(invitation);
  await form.getByRole('button', {name:'Request access', exact:true}).click();
}
// A new home whose shared vault this person starts at once and looks at,
// so what they add next is shared.
export async function createVault(page, password) {
  await createHome(page, password);
  await startShared(page);
  await expectInMore(page, 'Members');
}
// A new file entry at `key` in the vault being viewed: its title, and one
// attachment, the file the launch's picker gives, `source`. `before` fills
// anything else the form holds before it saves.
export async function addFile(page, key, source, {before} = {}) {
  const form = await newEntryIn(page, key, 'File');
  await form.getByLabel('Title', {exact:true}).fill(key.split('/').at(-1));
  await expect(form.getByLabel('Attached files', {exact:true})).toContainText(source.split('/').at(-1));
  await before?.(form);
  await form.getByRole('button', {name:'Save', exact:true}).click();
}

// The vault the panes show now.
const shownVault = page => page.locator('#vault-switcher').getAttribute('data-vault');
// Narrow All to the folder `folder` of the vault shown with the folder
// chip, or back to every folder with ''.
export async function openFolder(page, folder) {
  // At phone width an entry hides the list: Back first.
  const back = page.locator('#crumbs').getByRole('button', {name:'Back', exact:true});
  while (await pressIfShown(back));
  const chip = page.locator('#folder-filter');
  if (!folder && !await chip.isVisible()) return;
  await chip.click();
  await page.getByRole('menu', {name: 'Folders'}).getByRole('menuitemradio', {name: folder ? folder.split('/').join(' › ') : 'All folders', exact: true}).click();
  await expect(chip).toHaveText(folder ? `Folder: ${folder.split('/').join(' › ')}` : 'All folders');
}
// The new entry form of type `type`, its Folder `folder`.
export async function newEntryInFolder(page, folder, type = 'Blank') {
  const back = page.locator('#crumbs').getByRole('button', {name:'Back', exact:true});
  while (await pressIfShown(back));
  await page.getByRole('button', {name:'New entry', exact:true}).click();
  await startFrom(page, type);
  const form = page.locator('#detail form.editor');
  await expect(form).toBeVisible();
  const field = form.getByLabel('Folder', {exact:true});
  if (await field.inputValue() !== folder) await field.fill(folder);
  return form;
}
// The new entry form of type `type`, in the folder `key` sits in.
export const newEntryIn = (page, key, type) => newEntryInFolder(page, key.split('/').slice(0, -1).join('/'), type);
// New asks the type first: Login, Card, Note, File or Blank.
export const startFrom = (page, name) => page.getByRole('region', {name: 'What are you adding?'}).getByRole('button', {name, exact:true}).click();
// Fill in one field of the form, adding it with "+ add field" when the
// form lacks it.
const adds = {username: 'Add username', password: 'Add password', url: 'Add URL', notes: 'Add notes', totp: 'Add 2FA code'};
const labels = {username: 'Username', password: 'Password', url: 'URL', notes: 'Notes', totp: '2FA code', text: 'Note'};
// Type `value` into the editor's field `label` in the secure window, and
// wait until the form says it is typed. An empty value leaves it empty.
// A shown field is typed into its box in the page; a hidden one in Vor's
// secure window.
export async function typeField(form, label, value) {
  const box = form.getByRole('textbox', {name: label, exact: true});
  if (await box.count()) {
    await box.fill(value);
    return;
  }
  await types(form.page(), value);
  await form.getByRole('button', {name: `Type ${label}`, exact: true}).click();
  await expect(fieldState(form, label)).toHaveText(value ? 'typed ✓' : /^(empty|otpauth)/);
}
// What the editor's field `label` says it holds. `has` is matched inside
// each row, so the button it names is found page-wide.
export const fieldState = (form, label) => form.locator('.field-row.edit')
  .filter({has: form.page().getByRole('button', {name: `Type ${label}`, exact: true})})
  .locator('.field-state');
export async function fillField(form, name, value) {
  const present = label => form.getByRole('button', {name: `Type ${label}`, exact:true}).or(form.getByRole('textbox', {name: label, exact: true}));
  if (labels[name] && await present(labels[name]).count()) {
    await typeField(form, labels[name], value);
    return;
  }
  await form.getByRole('button', {name:'+ Add field', exact:true}).click();
  if (adds[name]) {
    await form.getByRole('button', {name: adds[name], exact:true}).click();
    await typeField(form, labels[name], value);
    return;
  }
  await form.getByRole('button', {name:'Add a field of your own', exact:true}).click();
  await form.getByLabel('Field name', {exact:true}).last().fill(name);
  await typeField(form, name, value);
}
export async function unlock(page, password) {
  homePasswords.set(page, password);
  await types(page, password);
  await answered(page, 'open', () => page.getByRole('button', {name:'Unlock', exact:true}).click());
}
export async function lock(page) {
  await page.getByRole('button', {name:'Lock', exact:true}).click();
  await expect(page.getByRole('button', {name:'Unlock', exact:true})).toBeVisible();
}

// A vault opens offline. A command that needs the network asks first; the
// person says yes.
const offline = async page => {
  await sharedInView(page);
  return page.locator('#network-toggle').filter({hasText: /^Go online$/}).isVisible();
};
async function agreeToGoOnline(page, question) {
  const prompt = page.getByRole('alertdialog', {name: question});
  await expect(prompt).toBeVisible();
  await prompt.getByRole('button', {name:'Go online', exact:true}).click();
  await expect(prompt).toBeHidden();
}
// The person presses Go online.
export async function goOnline(page) {
  await sharedInView(page);
  await stripButton(page, 'Go online').click();
  await expect(stripButton(page, 'Go offline')).toBeVisible();
}

// Each Sync ends one pace window before the next may dial, and each dial
// holds the next one to the same member one window. A Sync pressed sooner
// is banked: the line counts down "sync queued · starts in N s" and the
// Sync dials at zero. The bounds are read from the Rust constants the
// engine paces with.
let paceBounds;
function pacing() {
  paceBounds ??= {
    // A full vault's longest window, the longest any vault's pace draws.
    longest_wait_seconds:
      rustNumber('crates/vor-vault/src/pacing.rs', /pub const FULL_SHORTEST_SECONDS: u64 = (\d+);/)
      + rustNumber('crates/vor-vault/src/pacing.rs', /pub const SPREAD_SECONDS: u64 = (\d+);/),
  };
  return paceBounds;
}
// The longest a banked Sync waits before it dials.
export const paceMs = () => pacing().longest_wait_seconds * 1000;
// One pull, from its dial to its end: seconds between loopback devices; over
// real Tor (VOR_UAT_TOR=1) a first dial waits for onion publication too.
const PULL_SECONDS = process.env.VOR_UAT_TOR === '1' ? 600 : 30;
// The longest one Sync press takes to finish: its pace window, then its pull.
export const syncMs = () => paceMs() + PULL_SECONDS * 1000;
// The page polls its status each second, and the control is read on a
// poll too, so a finish is seen up to this late.
const SEEN_LATE_MS = 3000;
const queued = /^sync queued · starts in (\d+) s$/;

// Wait for this Sync, checking any queue the page actually reports. A page
// survives lock/reopen, but the engine's pacing state does not: a timestamp
// from an earlier unlock cannot tell us that this attempt must be queued.
export async function finishSync(page) {
  await sharedInView(page);
  const control = page.locator('#sync');
  const line = page.locator('#sync-status');
  const observed = await line.evaluate(node => ({
    text: node.textContent, disabled: document.getElementById('sync').getAttribute('aria-disabled') === 'true',
  }));
  const countdown = queued.exec(observed.text);
  if (countdown) {
    const startsIn = Number(countdown[1]);
    expect(startsIn).toBeGreaterThan(0);
    expect(startsIn).toBeLessThanOrEqual(pacing().longest_wait_seconds);
    expect(observed.disabled).toBe(true);
    await expect(line).not.toHaveText(queued, {timeout:(startsIn + 1) * 1000 + SEEN_LATE_MS});
  }
  await expect(control).toBeEnabled({timeout:syncMs()});
}

// One user-pulled sync. Pressing Sync disables it until that pull has
// finished; on an offline vault the person first agrees to go online.
export async function sync(page) {
  await sharedInView(page);
  const control = page.locator('#sync');
  await expect(control).toBeEnabled({timeout:syncMs()});
  const asks = await offline(page);
  await control.click();
  if (asks) await agreeToGoOnline(page, 'go online to sync?');
  await finishSync(page);
}

// Press Sync until `check` passes, for `pulls` presses at most. A press may
// wait out a pace window first.
export async function syncUntil(page, check, {pulls = 2} = {}) {
  await expect(async () => {
    await sync(page);
    await check();
  }).toPass({timeout:pulls * syncMs()});
}

// Save a login at `key` through the form, with `fields` filled in: its
// title is the last part of `key`, in the folders before it.
export async function saveEntry(page, key, fields) {
  const form = await newEntryIn(page, key);
  await form.getByLabel('Title', {exact:true}).fill(key.split('/').at(-1));
  for (const [name, value] of Object.entries(fields)) await fillField(form, name, value);
  await form.getByRole('button', {name:'Save', exact:true}).click();
  await expect(treeKey(page, key)).toBeAttached();
  await expect(page.locator('#detail .entry-head')).toHaveAttribute('data-key', key);
}
export const saveSecret = (page, key, password) => saveEntry(page, key, {password});

// Make `key`'s row show: the vault shown, whole, or else the other vault.
export async function findKey(page, key) {
  const seen = () => treeKey(page, key).waitFor({state: 'visible', timeout: 3000}).then(() => true, () => false);
  if (await seen()) return;
  const shown = await shownVault(page);
  for (const vault of [shown, shown === 'private' ? 'shared' : 'private']) {
    await vaultMenu(page);
    if (!await vaultItem(page, vault).count()) { await closeVaultMenu(page); continue; }
    await showVault(page, vault);
    if (await seen()) return;
  }
}
// Open `key`'s current version and show `field` in the secure window:
// resolves to the text the window showed.
export async function revealField(page, key, field='password') {
  await findKey(page, key);
  await treeKey(page, key).locator('.row-open').click();
  await expect(page.locator('#detail .entry-head')).toHaveAttribute('data-key', key);
  await reads(page);
  const show = detail(page).getByRole('button', {name:`Show ${field}`, exact:true});
  await show.click({timeout: PRESS_MS});
  await expect(show).toBeEnabled();
  return shownLast(page);
}

// Observe delivery even while an existing catch-up is checking other peers.
// An enabled Sync can start work; an active one need not finish before reading.
export async function seeSecret(page, key, value, field='password') {
  let needsSync = false;
  await expect(async () => {
    await showVault(page, 'shared');
    if (needsSync || !await treeKey(page, key).isVisible()) {
      await sharedPage(page);
      const control = page.getByRole('button', {name:'Sync', exact:true});
      if (await control.isEnabled()) {
        const asks = await offline(page);
        await control.click({timeout: PRESS_MS});
        if (asks) await agreeToGoOnline(page, 'go online to sync?');
      }
    }
    needsSync = true;
    await expect(treeKey(page, key)).toBeVisible({timeout:1000});
    expect(await revealField(page, key, field)).toBe(value);
  }).toPass({timeout:2 * syncMs()});
}

export async function invite(owner, access = 'Read and write') {
  const asks = await offline(owner);
  await stripButton(owner, 'Share vault').click();
  if (asks) await agreeToGoOnline(owner, 'go online to share?');
  await owner.getByRole('dialog').getByRole('radio', {name: access, exact: true}).check();
  await owner.getByRole('button', {name:'Create invitation', exact:true}).click();
  await expect(owner.locator('#share-result')).toBeVisible();
  const invitation = await owner.getByRole('dialog').getByLabel('Invitation', {exact:true}).inputValue();
  await owner.getByRole('button', {name:'Done', exact:true}).click();
  return invitation;
}
// A new device makes its home with `password`, then asks to join from it.
export async function requestAccess(page, invitation, password) {
  await createHome(page, password);
  await joinFromHome(page, invitation);
}
// Admission is a live goal while it waits for approval: start it without
// waiting for Sync to finish, since finishing requires the owner's action.
export async function startAdmission(page) {
  await sharedInView(page);
  const control = page.locator('#sync');
  if (!await control.isEnabled()) return;
  const asks = await offline(page);
  // Sync updates this page; it never navigates. In a burst of browser
  // contexts, waiting for navigation after an already delivered click can
  // time out before the owner gets to approve any of the requests.
  await control.click({timeout: PRESS_MS, noWaitAfter: true});
  if (asks) await agreeToGoOnline(page, 'go online to sync?');
}
// Start the joiner, let the owner compare its code, then wait for membership.
export async function awaitAdmission(page, owner) {
  // The join shows the shared vault it adds once its request is saved.
  await expect(page.locator('#vault-switcher')).toHaveAttribute('data-vault', /^shared-/, {timeout: syncMs()});
  await expect(async () => {
    if (await offers(page, 'Members')) return;
    await startAdmission(page);
    if (owner) await approveAdmission(owner, page);
    // `offers` presses (the vault page, then Back), so it runs only in the
    // retry around it, which outlasts its presses (see pressIfShown).
    expect(await offers(page, 'Members')).toBe(true);
  }).toPass({timeout:2 * (owner ? 2 : 1) * syncMs()});
}
// One owner compares one request. Separate from waiting so a burst can be
// approved serially in its one dialog while joiners finish concurrently.
export async function approveAdmission(owner, page) {
  // Admission can finish between awaitAdmission's menu check and this call.
  // Snapshot the code rather than waiting for a joining screen to return.
  const [code] = await page.locator('#joining-code:visible').allTextContents();
  if (!code) return false;
  await sharedPage(owner);
  await more(owner, 'Members');
  try {
    const waiting = owner.locator('#member-requests .card').filter({has: owner.locator('.join-code', {hasText: code})});
    const admitted = owner.locator('#member-list .join-code').filter({hasText: code});
    // The owner may have committed the previous approval while the joiner
    // still waits for its grant. Match this join code, never the member count.
    await expect.poll(async () => await waiting.count() === 1 || await admitted.count() === 1).toBe(true);
    if (await admitted.count() === 1) return false;
    await waiting.getByRole('button', {name: 'Codes match…', exact: true}).click();
    await approves(owner);
    await waiting.getByRole('button', {name: 'Let them in', exact: true}).click();
    return true;
  } finally {
    await owner.getByRole('button', {name: 'Close members', exact: true}).click();
  }
}
export async function join(owner, page, password) {
  const invitation = await invite(owner);
  await requestAccess(page, invitation, password);
  await awaitAdmission(page, owner);
}

// An entry's draft as set_value takes it, from a flat object of text: each
// field shown or hidden as the editor would make it, `totp` a 2FA code.
const shownByDefault = new Set(['username', 'email', 'url', 'website', 'cardholder', 'expiry']);
export function fields(flat, kinds = {}) {
  const kindOf = name => kinds[name] ?? (name === 'totp' ? 'totp' : shownByDefault.has(name) ? 'plain' : 'secret');
  return {fields: Object.entries(flat).map(([name, value]) => ({name, kind: kindOf(name), value})), files: []};
}
