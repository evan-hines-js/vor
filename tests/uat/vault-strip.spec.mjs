// The vault strip: while a shared vault is in view, its everyday actions
// sit under the bar, each once in the app: where its network stands with
// Go online or Go offline, Members with how many devices are in it, Share
// vault for the owner, and Sync with how it went. Personal shows none of
// them. Every state is said in words, not only drawn.
import { test, expect } from '@playwright/test';
import { contractEngine } from './contract-engine.mjs';
import { launch, createHome, createVault, startShared, showVault, vaultPage } from './ui.mjs';

const strip = page => page.getByRole('region', {name: 'This shared vault'});
const syncButton = page => page.locator('#sync');
const networkCalls = engine => engine.calls.filter(call => ['go_online', 'sync', 'share'].includes(call.kind));

test('a shared vault in view shows its strip under the bar; Personal shows none of it', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createHome(page, 'pw');
  await expect(strip(page)).toHaveCount(0);
  await startShared(page);
  await expect(strip(page)).toBeVisible();
  for (const name of ['Go online', 'Members', 'Share vault', 'Sync']) {
    await expect(strip(page).getByRole('button', {name, exact: true})).toBeVisible();
  }
  await expect(strip(page).locator('#network-word')).toHaveText('Offline');
  await expect(strip(page).getByRole('button', {name: 'Members', exact: true})).toHaveAccessibleDescription('2 devices in this vault');
  // The strip sits in the top bar's column, the bar itself one row.
  const bar = await page.locator('#topbar').boundingBox();
  const row = await strip(page).boundingBox();
  expect(row.y).toBeGreaterThanOrEqual(bar.y + bar.height - 1);

  await showVault(page, 'private');
  await expect(strip(page)).toHaveCount(0);
  for (const name of ['Sync', 'Go online', 'Share vault', 'Members']) {
    await expect(page.getByRole('button', {name, exact: true})).toHaveCount(0);
  }
  expect(networkCalls(engine)).toEqual([]);
  expect(engine.violations).toEqual([]);
});

test('each control is in the app once: the vault page keeps only its settings and status', async ({context}) => {
  const page = await launch(context, contractEngine());
  await createVault(page, 'pw');
  await vaultPage(page);
  const shared = page.getByRole('region', {name: 'Shared: this vault'});
  for (const name of ['Sync', 'Go online', 'Share vault', 'Members', 'Cancel sync']) {
    await expect(shared.getByRole('button', {name, exact: true})).toHaveCount(0);
    await expect(page.getByRole('button', {name, exact: true})).toHaveCount(name === 'Cancel sync' ? 0 : 1);
  }
  await expect(shared.locator('#network')).toHaveText('offline · changes wait here until you go online');
  await expect(shared.locator('#sync-status')).toHaveText('Go online when you want to sync.');
  for (const name of ['Go online when I open this vault', 'Sync automatically']) {
    await expect(shared.getByRole('switch', {name, exact: true})).toBeVisible();
  }
});

test('pressing Sync in the strip syncs, and afterwards it says when', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  const button = syncButton(page);
  await expect(button).toHaveAccessibleName('Sync');
  // Offline, Sync says so, and pressing it asks before going online.
  await expect(button).toHaveAccessibleDescription(/^offline/);
  await expect(strip(page).locator('#sync-when')).toHaveText('offline');
  await button.click();
  const prompt = page.getByRole('alertdialog', {name: 'go online to sync?'});
  await expect(prompt).toBeVisible();
  await prompt.getByRole('button', {name: 'Go online', exact: true}).click();
  await expect(strip(page).locator('#network-word')).toHaveText('Online');
  await expect(strip(page).getByRole('button', {name: 'Go offline', exact: true})).toBeVisible();
  await expect(page.locator('#sync-status')).toHaveText(/^checked selected peers ♡ \(2 devices\)/);
  await expect(strip(page).locator('#sync-when')).toHaveText(/^synced (just now|\d+ min ago|\d+ h ago|\d+ days? ago|on .+)$/);
  await expect(button).toHaveAccessibleName('Sync');
  await expect(button).toBeEnabled();
  expect(engine.calls.filter(call => call.kind === 'sync')).toHaveLength(2);
  expect(engine.violations).toEqual([]);
});

test('a running Sync says Syncing…, turns its icon, and can be stopped', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  await strip(page).getByRole('button', {name: 'Go online', exact: true}).click();
  await expect(strip(page).locator('#network-word')).toHaveText('Online');
  engine.peerSilent(30);
  const button = syncButton(page);
  await button.click();
  await expect(button).toHaveAccessibleName('Syncing…');
  await expect(button).toBeDisabled();
  await expect(button).toHaveAttribute('data-state', 'running');
  await expect(button).toHaveAccessibleDescription('Device 2 hasn’t answered · under a minute · not in touch with anyone yet');
  const stop = strip(page).getByRole('button', {name: 'Cancel sync', exact: true});
  await expect(stop).toBeVisible();
  await stop.click();
  await expect(stop).toBeHidden();
  await expect(button).toHaveAccessibleName('Sync');
  await expect(button).toBeEnabled();
  expect(engine.calls.filter(call => call.kind === 'cancel_sync')).toHaveLength(1);
});

test('a running Sync holds its icon still for people who ask for less motion', async ({browser}) => {
  const context = await browser.newContext({reducedMotion: 'reduce'});
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  await strip(page).getByRole('button', {name: 'Go online', exact: true}).click();
  engine.peerSilent(30);
  await syncButton(page).click();
  await expect(syncButton(page)).toHaveAttribute('data-state', 'running');
  const moving = await page.locator('#sync .sync-icon').evaluate(node => getComputedStyle(node).animationName);
  expect(moving).toBe('none');
  await context.close();
});

test('a vault only this device is in has Sync disabled, with its reason', async ({context}) => {
  const engine = contractEngine({alone: true});
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  const button = syncButton(page);
  await expect(button).toBeDisabled();
  await expect(button).toHaveAccessibleDescription('only you are in this vault so far. share it to sync with someone.');
  await expect(strip(page).locator('#sync-when')).toHaveText('just you so far');
  await button.focus();
  await expect(page.getByRole('tooltip')).toHaveText('only you are in this vault so far. share it to sync with someone.');
  await button.click({force: true});
  expect(engine.calls.filter(call => call.kind === 'sync')).toEqual([]);
});

test('a Sync nobody answered shows a quiet warning, with the plain words on focus and on the page', async ({context}) => {
  const page = await launch(context, unreachedEngine());
  await createVault(page, 'pw');
  const words = 'no other member answered, so this sync ended · not in touch with anyone yet · press sync to try again';
  const button = syncButton(page);
  await expect(button).toHaveAttribute('data-state', 'warn');
  await expect(strip(page).locator('#sync-when')).toHaveText('nobody answered');
  await expect(button).toHaveAccessibleDescription(words);
  await button.focus();
  await expect(page.getByRole('tooltip')).toHaveText(words);
  await vaultPage(page);
  await expect(page.locator('#sync-status')).toHaveText(words);
});

test('Members shows who waits; Share vault is the owner’s, and the page says why for everyone else', async ({context}) => {
  const owner = await launch(context, contractEngine({awaiting: [{kind: 'join', role: 'read_write', code: '0123 4567 8901 2345 6789 0123', device: 'ab'.repeat(32), returning: false}]}));
  await createVault(owner, 'pw');
  const members = strip(owner).getByRole('button', {name: 'Members', exact: true});
  await expect(members).toHaveAccessibleDescription('2 devices in this vault · 1 waiting for you');
  await expect(strip(owner).locator('#members-waiting')).toHaveText('1');
  await members.click();
  await expect(owner.getByRole('dialog', {name: /^people in/})).toBeVisible();

  const reader = await launch(context, contractEngine({role: 'read_only'}));
  await createVault(reader, 'pw');
  await expect(strip(reader).getByRole('button', {name: 'Members', exact: true})).toBeVisible();
  await expect(strip(reader).getByRole('button', {name: 'Share vault', exact: true})).toHaveCount(0);
  await vaultPage(reader);
  await expect(reader.locator('#share-not-owner')).toHaveText('Only the vault owner’s device invites people.');
});

// A vault online whose last Sync reached no one.
function unreachedEngine() {
  const engine = contractEngine();
  const answer = engine.invoke;
  engine.invoke = async request => {
    const reply = await answer(request);
    if (reply?.kind === 'directory') for (const part of reply.shared ?? []) {
      if (part.status !== 'unlocked') continue;
      part.connectivity = {kind: 'ready', address: 'reachable'};
      part.sync = {kind: 'unreached'};
    }
    return reply;
  };
  return engine;
}
