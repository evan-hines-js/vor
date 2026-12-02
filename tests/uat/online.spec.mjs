// Offline by default: an opened vault stays on this device until the person
// goes online. Commands that need the network ask first, and only a yes
// takes the vault online.
import { test, expect } from '@playwright/test';
import { contractEngine } from './contract-engine.mjs';
import { launch, createVault, createHome, joinForm, saveSecret, treeKey, unlock, vaultPage } from './ui.mjs';

const OFFLINE = 'offline · changes wait here until you go online';
const networkCalls = engine => engine.calls.filter(call => ['go_online', 'go_offline', 'sync', 'share'].includes(call.kind));

test('a new vault is offline and works there until the person goes online', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  await expect(page.locator('#network')).toHaveText(OFFLINE);
  await saveSecret(page, 'Logins/Router', 'hunter2');
  await expect(treeKey(page, 'Logins/Router')).toBeVisible();
  expect(networkCalls(engine)).toEqual([]);

  await vaultPage(page);
  await page.getByRole('button', {name: 'Go online', exact: true}).click();
  await expect(page.locator('#network')).toHaveText('online ✧');
  await expect(page.getByRole('status')).toHaveText('going online ✧ opening a private route for this vault.');
  await vaultPage(page);
  await page.getByRole('button', {name: 'Go offline', exact: true}).click();
  await expect(page.locator('#network')).toHaveText(OFFLINE);
  await expect(page.getByRole('status')).toHaveText('offline now. everything stays right here on this device.');
  expect(networkCalls(engine)).toEqual([{kind: 'go_online', shared: 0}, {kind: 'go_offline', shared: 0}]);
  expect(engine.violations).toEqual([]);
});

test('sync on an offline vault asks first, and stays offline on a no', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  const prompt = page.getByRole('alertdialog', {name: 'go online to sync?'});

  await vaultPage(page);
  await page.getByRole('button', {name: 'Sync', exact: true}).click();
  await expect(prompt).toBeVisible();
  await expect(prompt.getByText(/Going online opens a private route over Tor for this vault/)).toBeVisible();
  await prompt.getByRole('button', {name: 'Stay offline', exact: true}).click();
  await expect(prompt).toBeHidden();
  await expect(page.locator('#network')).toHaveText(OFFLINE);
  await vaultPage(page);
  await expect(page.getByRole('button', {name: 'Sync', exact: true})).toBeEnabled();
  expect(networkCalls(engine)).toEqual([{kind: 'sync', shared: 0}]);

  await vaultPage(page);
  await page.getByRole('button', {name: 'Sync', exact: true}).click();
  await vaultPage(prompt);
  await prompt.getByRole('button', {name: 'Go online', exact: true}).click();
  await expect(page.locator('#sync-status')).toHaveText(/^checked selected peers/);
  await expect(page.locator('#network')).toHaveText('online ✧');
  expect(networkCalls(engine)).toEqual([{kind: 'sync', shared: 0}, {kind: 'sync', shared: 0}, {kind: 'go_online', shared: 0}, {kind: 'sync', shared: 0}]);
  expect(engine.violations).toEqual([]);
});

test('sharing an offline vault asks to go online before the invitation form', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  await vaultPage(page);
  await page.getByRole('button', {name: 'Share vault', exact: true}).click();
  const prompt = page.getByRole('alertdialog', {name: 'go online to share?'});
  await prompt.getByRole('button', {name: 'Stay offline', exact: true}).click();
  await expect(page.getByRole('dialog', {name: 'Invite a friend'})).toBeHidden();
  expect(networkCalls(engine)).toEqual([]);

  await vaultPage(page);
  await page.getByRole('button', {name: 'Share vault', exact: true}).click();
  await vaultPage(prompt);
  await prompt.getByRole('button', {name: 'Go online', exact: true}).click();

  await page.getByRole('button', {name: 'Create invitation', exact: true}).click();
  await expect(page.locator('#share-result')).toBeVisible();
  expect(networkCalls(engine)).toEqual([{kind: 'go_online', shared: 0}, {kind: 'share', shared: 0, access: 'read_write'}]);
});

test('going online when the vault opens is off, kept per vault, and plain about it', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  await vaultPage(page);
  const dialog = page.locator('#detail .vault-page');
  const toggle = dialog.getByRole('switch', {name: 'Go online when I open this vault', exact: true});
  await expect(toggle).not.toBeChecked();
  await expect(dialog.getByText(/off, this vault opens offline/)).toBeVisible();
  await toggle.check();
  await expect(page.getByRole('status')).toHaveText('this vault now goes online whenever you open it.');
  expect(engine.calls.filter(call => call.kind === 'set_toggle').at(-1)).toEqual({kind: 'set_toggle', shared: 0, setting: 'online_on_open', on: true});
  await page.keyboard.press('Escape');
  await page.getByRole('button', {name: 'Lock', exact: true}).click();
  await unlock(page, 'pw');
  await expect(page.locator('#network')).toHaveText('online ✧');
  expect(networkCalls(engine)).toEqual([]);
});

test('the join form says joining goes online', async ({context}) => {
  const page = await launch(context, contractEngine(), {pickFile: async () => null, writeClipboard: () => {}});
  await createHome(page, 'pw');
  const form = await joinForm(page);
  await expect(form.locator('#join-fields')).toContainText('Joining goes online for the shared vault at once.');
});

test('a vault with only this device in it offers no Sync and says why', async ({context}) => {
  const engine = contractEngine({alone: true});
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  await vaultPage(page);
  await expect(page.locator('#sync')).toBeDisabled();
  await expect(page.locator('#sync-status')).toHaveText('only you are in this vault so far. share it to sync with someone.');
  expect(networkCalls(engine)).toEqual([]);
  expect(engine.violations).toEqual([]);
});
