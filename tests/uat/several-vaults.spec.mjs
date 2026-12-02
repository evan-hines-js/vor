// A home holds several shared vaults: the switcher lists each beside
// Personal, each keeps its own entries, the bar's
// Go online and Sync act on the shared vault in view and say which, and
// locking ends every vault's network at once. A home holds eight, and
// refuses a ninth. Each flow runs against the contract engine and the real
// app.
import { test, expect } from '@playwright/test';
import { contractEngine } from './contract-engine.mjs';
import { clients } from './backend.mjs';
import { launch, createHome, saveSecret, treeKey, showVault, lock, unlock, expectInMore, startShared, vaultsListed, vaultMenu, vaultPage } from './ui.mjs';

const FULL = 'This home already holds 8 shared vaults, the most one home keeps.';

async function twoVaultsKeepApart(page, engine) {
  await test.step('the home starts two shared vaults, each listed in the switcher', async () => {
    await createHome(page, 'several vaults password');
    await saveSecret(page, 'Diary', 'only mine');
    await startShared(page);
    await expectInMore(page, 'Members');
    await startShared(page);
    await expect(page.locator('#vault-switcher')).toHaveText('Shared 2');
    expect(await vaultsListed(page)).toEqual(['Personal, only on this computer', 'Shared 1, offline.', 'Shared 2, offline.']);
    const listing = await engine.invoke({kind: 'list'});
    expect(listing.shared.map(part => part.shared)).toEqual([0, 1]);
    expect(listing.shared[0].this_device).not.toBe(listing.shared[1].this_device);
  });
  await test.step('each shared vault keeps what is saved in it', async () => {
    await showVault(page, 'shared-0');
    await saveSecret(page, 'Family/Wifi', 'first vault');
    await showVault(page, 'shared-1');
    await saveSecret(page, 'Newsroom/Door', 'second vault');
    await expect(treeKey(page, 'Newsroom/Door')).toBeVisible();
    await expect(treeKey(page, 'Family/Wifi')).toHaveCount(0);
    await showVault(page, 'shared-0');
    await expect(treeKey(page, 'Family/Wifi')).toBeVisible();
    await expect(treeKey(page, 'Newsroom/Door')).toHaveCount(0);
    await showVault(page, 'private');
    await expect(treeKey(page, 'Diary')).toBeVisible();
    const listing = await engine.invoke({kind: 'list'});
    expect(listing.shared[0].entries.map(row => row.key)).toEqual(['Family/Wifi']);
    expect(listing.shared[1].entries.map(row => row.key)).toEqual(['Newsroom/Door']);
    const found = await engine.invoke({kind: 'search', query: 'o'});
    expect(found.sections).toEqual([
      {vault: 'private', keys: []},
      {vault: {shared: 0}, keys: []},
      {vault: {shared: 1}, keys: ['Newsroom/Door']},
    ]);
  });
  await test.step('Go online acts on the shared vault in view, and says which', async () => {
    await showVault(page, 'shared-1');
    await vaultPage(page);
    await page.getByRole('button', {name: 'Go online', exact: true}).click();
    await expect(page.locator('#network')).toContainText('Shared 2 · ');
    const listing = await engine.invoke({kind: 'list'});
    expect(listing.shared[0].connectivity).toEqual({kind: 'offline'});
    expect(listing.shared[1].connectivity.kind).not.toBe('offline');
    expect((await vaultsListed(page))[1]).toBe('Shared 1, offline.');
    await showVault(page, 'shared-0');
    await vaultPage(page);
    await expect(page.getByRole('button', {name: 'Go online', exact: true})).toBeVisible();
    await expect(page.locator('#network')).toContainText('Shared 1 · offline');
  });
  await test.step('locking ends every network, and opening starts none', async () => {
    await lock(page);
    expect((await engine.invoke({kind: 'list'})).status).toBe('locked');
    await unlock(page, 'several vaults password');
    expect(await vaultsListed(page)).toEqual(['Personal, only on this computer', 'Shared 1, offline.', 'Shared 2, offline.']);
    const listing = await engine.invoke({kind: 'list'});
    expect(listing.shared.map(part => part.connectivity)).toEqual([{kind: 'offline'}, {kind: 'offline'}]);
  });
}

async function aNinthIsRefused(page, engine) {
  await createHome(page, 'full home password');
  for (let started = 0; started < 7; started++) await engine.invoke({kind: 'create_shared'});
  await startShared(page);
  await expect(page.locator('#vault-switcher')).toHaveText('Shared 8');
  const menu = await vaultMenu(page);
  await expect(menu).toContainText(FULL);
  await expect(menu.getByRole('menuitem', {name: 'Start a shared vault…', exact: true})).toHaveCount(0);
  await page.keyboard.press('Escape');
  await expect(engine.invoke({kind: 'create_shared'})).rejects.toThrow(`${FULL} Nothing was added.`);
  const listing = await engine.invoke({kind: 'list'});
  expect(listing.shared.map(part => part.shared)).toEqual([0, 1, 2, 3, 4, 5, 6, 7]);
}

test('two shared vaults keep apart, each with its own network', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await twoVaultsKeepApart(page, engine);
  expect(engine.violations).toEqual([]);
});

test('real client: two shared vaults keep apart, each with its own network', async ({browser}) => {
  test.setTimeout(120000);
  const run = await clients(browser, ['several-vaults']);
  const [engine] = run.engines, [context] = run.contexts;
  try {
    await twoVaultsKeepApart(await launch(context, engine), engine);
  } finally {
    await run.close();
  }
});

test('a home holds eight shared vaults and refuses a ninth', async ({context}) => {
  const engine = contractEngine();
  await aNinthIsRefused(await launch(context, engine), engine);
  expect(engine.violations).toEqual([]);
});

test('real client: a home holds eight shared vaults and refuses a ninth', async ({browser}) => {
  test.setTimeout(120000);
  const run = await clients(browser, ['full-home']);
  const [engine] = run.engines, [context] = run.contexts;
  try {
    await aNinthIsRefused(await launch(context, engine), engine);
  } finally {
    await run.close();
  }
});
