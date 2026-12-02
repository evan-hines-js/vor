// One navigation stack: every place is a step, and Back, Escape and the
// system back gesture all take the same step back. The breadcrumb says
// where you are; the More menu holds the advanced places; the state icons
// always come with plain words, and move only while a state is live.
import { test, expect } from '@playwright/test';
import { contractEngine } from './contract-engine.mjs';
import { launch, createHome, createVault, goOnline, treeKey, detail, addShared, more, startFrom, typeField, fields, startShared, vaultPage } from './ui.mjs';

const BACKS = {
  'the Back button': page => page.getByRole('button', {name: 'Back', exact: true}).click(),
  'Escape': page => page.keyboard.press('Escape'),
  'the system back': page => page.goBack(),
};
const crumbs = page => page.getByRole('navigation', {name: 'You are here'}).getByRole('listitem');

for (const [way, back] of Object.entries(BACKS)) {
  test(`every place returns one step at a time by ${way}`, async ({context}) => {
    const engine = contractEngine();
    const page = await launch(context, engine);
    await createVault(page, 'pw');
    await engine.invoke({kind: 'set_value', vault: {shared: 0}, key: 'Work/Email', expected: [], value: fields({username: 'me'})});
    const edit = detail(page).getByRole('button', {name: 'Edit', exact: true});
    const home = page.getByRole('heading', {name: 'nothing picked yet', exact: true});
    // Vault → entry → versions, and back down again.
    await treeKey(page, 'Work/Email').locator('.row-open').click();
    await expect(crumbs(page)).toHaveText(['Shared', 'Work', 'Email']);
    await detail(page).getByRole('button', {name: /^History/}).click();
    await expect(crumbs(page)).toHaveText(['Shared', 'Work', 'Email', 'History']);
    await back(page);
    await expect(edit).toBeVisible();
    await back(page);
    await expect(home).toBeVisible();
    // Entry → editor → entry.
    await treeKey(page, 'Work/Email').locator('.row-open').click();
    await edit.click();
    await expect(page.getByRole('textbox', {name: 'Username', exact: true})).toBeVisible();
    await expect(crumbs(page)).toHaveText(['Shared', 'Work', 'Email', 'Edit']);
    await back(page);
    await expect(edit).toBeVisible();
    // A new entry is a place in its vault.
    await page.getByRole('button', {name: 'New entry', exact: true}).click();
    await expect(crumbs(page)).toHaveText(['Shared', 'New entry']);
    await back(page);
    await expect(home).toBeVisible();
    // The vault's page opens over an entry, and a dialog over the page
    // closes back onto it; a dialog's own back is its ✕. One more step back
    // returns to the entry.
    await treeKey(page, 'Work/Email').locator('.row-open').click();
    await more(page, 'Security');
    await expect(crumbs(page)).toHaveText(['Shared', 'Work', 'Email', 'This vault']);
    if (way === 'the Back button') await page.getByRole('dialog').getByRole('button', {name: 'Close', exact: true}).click();
    else await back(page);
    await expect(page.getByRole('dialog', {name: 'keeping this vault safe'})).toBeHidden();
    await expect(page.locator('#detail .vault-page')).toBeVisible();
    await back(page);
    await expect(edit).toBeVisible();
    expect(engine.violations).toEqual([]);
  });
}

test('going back from a draft asks first, and keeps the draft when the person stays', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  await page.getByRole('button', {name: 'New entry', exact: true}).click();
  await startFrom(page, 'Blank');
  await page.getByLabel('Title', {exact: true}).fill('Unsaved');
  for (const back of Object.values(BACKS)) {
    await back(page);
    await expect(page.getByText('You have an unsaved draft here. Leave and discard it?', {exact: true})).toBeVisible();
    await detail(page).getByRole('button', {name: 'Cancel', exact: true}).first().click();
    await expect(page.getByLabel('Title', {exact: true})).toHaveValue('Unsaved');
  }
  await page.goBack();
  await page.getByRole('button', {name: 'Discard draft', exact: true}).click();
  await expect(page.getByRole('heading', {name: 'nothing shared yet ✧', exact: true})).toBeVisible();
  expect(engine.calls.some(call => call.kind === 'set_value')).toBe(false);
});

// The welcome screen opens a home or makes one, nothing else: joining a
// shared vault happens from inside an open home.
test('the welcome screen offers unlock, creation and private backup restore', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  const welcome = page.locator('#connect');
  await expect(welcome.getByRole('button')).toHaveText(['Unlock', 'Make my vault', 'Restore a backup']);
  await expect(welcome.getByLabel('Invitation', {exact: true})).toHaveCount(0);
  await expect(welcome.getByText('Connect through bridges', {exact: true})).toHaveCount(0);
  expect(engine.violations).toEqual([]);
});

test('an open home\'s join form is a place of its own, and going back returns to the vault it came from', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createHome(page, 'pw');
  await addShared(page, 'Join with an invitation…');
  await expect(crumbs(page)).toHaveText(['Personal', 'Join a shared vault']);
  await detail(page).getByLabel('Invitation', {exact: true}).fill('{"half": ');
  await page.keyboard.press('Escape');
  await expect(page.getByRole('heading', {name: 'nothing tucked away yet ✧', exact: true})).toBeVisible();

  await expect(page.locator('#invite')).toHaveValue('');
});

test('a vault\'s page holds its settings, the strip under the bar its everyday actions, and the main window says one sentence', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createHome(page, 'pw');
  const open = page.getByRole('button', {name: 'Vault page', exact: true});
  const status = page.locator('#status-line');
  await expect(status).toHaveText('Saved on this computer · Personal never connects to anything');
  // Personal's page holds the home's own settings alone.
  await open.click();
  const vaultPage = page.getByRole('region', {name: 'Personal: this vault'});
  await expect(vaultPage.getByRole('heading', {level: 3})).toHaveText(['This home']);
  await expect(vaultPage.getByRole('heading', {level: 4})).toHaveText(['Keeping it safe', 'Data', 'Sharing files', 'Looks', 'About']);
  await expect(vaultPage.getByRole('button')).toHaveText(['Security', 'Security keys', 'This computer', 'Back up private vault', 'Import from KeePass', 'Offline computer', 'Clean files before sharing', 'About Vor', 'Forget this home']);
  // Each setting says where it stands in one line beside its name.
  await expect(vaultPage.getByRole('button', {name: 'Security', exact: true})).toHaveAccessibleDescription(/^Locks after \d+ minutes? idle/);
  await expect(vaultPage.getByRole('button', {name: 'Forget this home', exact: true})).toHaveAccessibleDescription(/can’t be undone/);
  await expect(page.getByRole('navigation', {name: 'You are here'}).getByRole('listitem')).toHaveText(['Personal', 'This vault']);
  await page.getByRole('button', {name: 'Back', exact: true}).click();
  await expect(page.getByRole('heading', {name: 'nothing tucked away yet ✧', exact: true})).toBeVisible();

  await startShared(page);
  // The strip under the bar holds the network, Members, Share vault and
  // Sync; the vault's page keeps the settings.
  const strip = page.getByRole('region', {name: 'This shared vault'});
  for (const name of ['Go online', 'Members', 'Share vault', 'Sync']) await expect(strip.getByRole('button', {name, exact: true})).toBeVisible();
  await expect(page.getByRole('button', {name: 'Bridges', exact: true})).toHaveCount(0);
  await expect(status).toHaveText('Offline · changes stay here until you go online');
  await open.click();
  const shared = page.getByRole('region', {name: 'Shared: this vault'});
  await expect(shared.getByRole('heading', {level: 3})).toHaveText(['Online and sync', 'Files', 'Advanced', 'This home']);
  await expect(page.locator('#people-summary')).toHaveText('2 devices in this vault');
  for (const name of ['Bridges', 'Catch-up window']) await expect(shared.getByRole('button', {name, exact: true})).toBeVisible();
  for (const name of ['Go online when I open this vault', 'Sync automatically', 'Download shared files automatically']) {
    await expect(shared.getByRole('switch', {name, exact: true})).not.toBeChecked();
  }
  await strip.getByRole('button', {name: 'Go online', exact: true}).click();
  await expect(strip.getByRole('button', {name: 'Go offline', exact: true})).toBeVisible();
  await expect(status).toHaveText('Online · not synced yet');
  await strip.getByRole('button', {name: 'Sync', exact: true}).click();
  await expect(page.locator('#sync-status')).toHaveText(/^checked selected peers ♡ \(2 devices\)/);
  await expect(status).toHaveText(/^Saved on this computer · synced .+ with 2 devices$/);
  await shared.getByRole('switch', {name: 'Sync automatically', exact: true}).click();
  await expect(shared.getByRole('switch', {name: 'Sync automatically', exact: true})).toBeChecked();
  expect(engine.calls.filter(call => call.kind === 'set_toggle')).toEqual([{kind: 'set_toggle', shared: 0, setting: 'auto_sync', on: true}]);
  // Turning on automatic downloads still asks first, plainly.
  await shared.getByRole('switch', {name: 'Download shared files automatically', exact: true}).click();
  await expect(page.getByRole('alertdialog', {name: 'heads up before you flip this on ✧'})).toBeVisible();
  await page.getByRole('button', {name: 'Keep it off', exact: true}).click();
  await expect(shared.getByRole('switch', {name: 'Download shared files automatically', exact: true})).not.toBeChecked();
  // About Vor names this build's version and commit.
  await shared.getByRole('button', {name: 'About Vor', exact: true}).click();
  const about = page.getByRole('dialog', {name: 'about vor'});
  await expect(about.locator('#about-version')).toHaveText(/^Version \d+\.\d+\.\d+$/);
  await expect(about.locator('#about-commit')).not.toBeEmpty();
  await page.keyboard.press('Escape');
  await expect(about).toBeHidden();
  await expect(shared).toBeVisible();
  // A press of Escape leaves the page for the vault.
  await page.keyboard.press('Escape');
  await expect(shared).toHaveCount(0);
  expect(engine.violations).toEqual([]);
});

// The vault switcher: Personal and each shared vault, then the two ways to
// add one, all from the keyboard.
test('the vault switcher lists every vault, and works from the keyboard', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  const opener = page.locator('#vault-switcher');
  const menu = page.getByRole('menu', {name: 'Vaults'});
  await expect(opener).toHaveAttribute('aria-haspopup', 'menu');
  await expect(opener).toHaveText('Shared');
  await opener.focus();
  await page.keyboard.press('ArrowDown');
  await expect(menu).toBeVisible();
  await expect(menu.getByRole('menuitemradio')).toHaveText([/^Personal/, /^Shared/]);
  await expect(menu.getByRole('menuitemradio', {name: /^Shared/})).toHaveAttribute('aria-checked', 'true');
  await expect(menu.getByRole('menuitemradio', {name: /^Personal/})).toBeFocused();
  // A background status update must not redirect the next keyboard press.
  await engine.invoke({kind: 'go_online', shared: 0});
  await expect(menu.getByRole('menuitemradio', {name: /^Shared/})).toContainText('online');
  await expect(menu.getByRole('menuitemradio', {name: /^Personal/})).toBeFocused();
  await page.keyboard.press('End');
  await expect(menu.getByRole('menuitem', {name: 'Join with an invitation…', exact: true})).toBeFocused();
  await engine.invoke({kind: 'go_offline', shared: 0});
  await expect(menu.getByRole('menuitemradio', {name: /^Shared/})).toContainText('offline');
  await expect(menu.getByRole('menuitem', {name: 'Join with an invitation…', exact: true})).toBeFocused();
  await page.keyboard.press('Home');
  await page.keyboard.press('Enter');
  await expect(menu).toBeHidden();
  await expect(opener).toHaveText('Personal');
  await expect(page.getByRole('heading', {name: 'nothing tucked away yet ✧', exact: true})).toBeVisible();
  await opener.click();
  await page.keyboard.press('Escape');
  await expect(menu).toBeHidden();
  await expect(opener).toBeFocused();
  expect(engine.violations).toEqual([]);
});

// The vault's page says the network in plain words, and its Online and
// sync section carries the state: offline, connecting, online, syncing.
test('the vault page says the network in plain words: offline, online, syncing', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  await vaultPage(page);
  const box = page.locator('#sync-box');
  await expect(box).toHaveAttribute('data-state', 'offline');
  await expect(page.locator('#network')).toHaveText('offline · changes wait here until you go online');
  await goOnline(page);
  await expect(box).toHaveAttribute('data-state', 'online');
  await expect(page.locator('#network')).toHaveText('online ✧');
  engine.peerSilent(30);
  await vaultPage(page);
  await page.locator('#sync').click();
  await expect(box).toHaveAttribute('data-state', 'syncing');
  await page.getByRole('button', {name: 'Cancel sync', exact: true}).click();
  await expect(box).toHaveAttribute('data-state', 'online');
  // No picture stands in for the words.
  await expect(box.getByRole('img')).toHaveCount(0);
});

test('two versions, something new, and a deletion by someone else each show their icon with words', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  // What arrives on a sync is new until the person opens it.
  await engine.invoke({kind: 'set_value', vault: {shared: 0}, key: 'Wifi', expected: [], value: fields({password: 'one'})});
  const heart = treeKey(page, 'Wifi').getByRole('img', {name: 'new since you last looked', exact: true});
  await expect(heart).toBeVisible();
  await expect(heart).toHaveAttribute('title', 'new since you last looked');
  await treeKey(page, 'Wifi').locator('.row-open').click();
  await expect(heart).toHaveCount(0);
  // What this device saves itself is not new to it.
  await page.getByRole('button', {name: 'New entry', exact: true}).click();
  await startFrom(page, 'Login');
  await page.getByLabel('Title', {exact: true}).fill('Mine');
  await typeField(detail(page).locator('form.editor'), 'Password', 'mine');
  await page.getByRole('button', {name: 'Save', exact: true}).click();
  await expect(treeKey(page, 'Mine')).toBeVisible();
  await expect(treeKey(page, 'Mine').getByRole('img')).toHaveCount(0);
  // Two versions.
  engine.concurrent({shared: 0}, 'Wifi', {password: 'two'});
  await expect(treeKey(page, 'Wifi').getByRole('img', {name: 'needs review', exact: true})).toBeVisible();
  await treeKey(page, 'Wifi').locator('.row-open').click();
  await expect(detail(page).getByRole('img', {name: 'two versions', exact: true})).toBeVisible();
  await expect(detail(page).getByText('This key has 2 versions saved separately. Look them over and keep one. Vor never picks for you.', {exact: true})).toBeVisible();
  // Deleted by someone else, while the person looks at it.
  await engine.invoke({kind: 'set_value', vault: {shared: 0}, key: 'Old email', expected: [], value: fields({username: 'old'})});
  await treeKey(page, 'Old email').locator('.row-open').click();
  engine.deletedByPeer({shared: 0}, 'Old email');
  await expect(detail(page).getByRole('img', {name: 'deleted', exact: true})).toBeVisible();
  await expect(detail(page).getByRole('heading', {name: 'Device 2 deleted this', exact: true})).toBeVisible();
  expect(await detail(page).locator('.state-icon.deleted .i-glow').evaluate(node => getComputedStyle(node).animationName)).toBe('glow');
  expect(engine.violations).toEqual([]);
});

const icon = (page, name) => page.getByRole('img', {name, exact: true});

test('with reduced motion asked for, no state icon moves', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await page.emulateMedia({reducedMotion: 'reduce'});
  await createVault(page, 'pw');
  await engine.invoke({kind: 'set_value', vault: {shared: 0}, key: 'Wifi', expected: [], value: fields({password: 'one'})});
  await expect(icon(page, 'new since you last looked')).toBeVisible();
  await engine.invoke({kind: 'set_value', vault: {shared: 0}, key: 'Old email', expected: [], value: fields({username: 'old'})});
  await treeKey(page, 'Old email').locator('.row-open').click();
  engine.deletedByPeer({shared: 0}, 'Old email');
  await expect(icon(page, 'deleted')).toBeVisible();
  const moving = await page.evaluate(() => [...document.querySelectorAll('.state-icon, .state-icon *, .mascot')]
    .map(node => getComputedStyle(node).animationName).filter(name => name !== 'none'));
  expect(moving).toEqual([]);
});

test('pressing ⋯ again keeps one vault page: one crumb, each section once', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  const open = page.locator('#vault-page-open');
  for (let press = 0; press < 3; press++) await open.click();
  await expect(page.locator('#detail #page-home')).toBeVisible();
  await expect(page.locator('#crumb-trail > li:visible', {hasText: 'This vault'})).toHaveCount(1);
  await expect(page.locator('#detail .vault-page')).toHaveCount(1);
  const sections = await page.locator('#detail .page-section').evaluateAll(all => all.map(section => section.id));
  expect(sections.length).toBeGreaterThan(0);
  expect(new Set(sections).size).toBe(sections.length);
  // Back from the page leaves it in one step.
  await page.getByRole('button', {name: 'Back', exact: true}).click();
  await expect(page.locator('#detail #page-home')).toBeHidden();
  expect(engine.violations).toEqual([]);
});
