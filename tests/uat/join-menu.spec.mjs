// Joining a shared vault is always findable in the vault switcher: the
// join form, on a home with no shared vault yet and on one that already
// holds some, until the home holds as many as it keeps.
import { test, expect } from '@playwright/test';
import { contractEngine } from './contract-engine.mjs';
import { launch, createHome, createVault, addShared, vaultMenu } from './ui.mjs';

test('the switcher opens the join form on a home with no shared vault yet', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createHome(page, 'join');
  await addShared(page, 'Join with an invitation…');
  await expect(page.locator('#detail').getByRole('heading', {name: 'join a shared vault'})).toBeVisible();
  await expect(page.locator('#detail').getByLabel('Invitation', {exact: true})).toBeVisible();
  await expect(page.getByRole('button', {name: 'Request access', exact: true})).toBeVisible();
  expect(engine.violations).toEqual([]);
});

test('with a shared vault already, the switcher still opens the join form for another', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'join');
  await addShared(page, 'Join with an invitation…');
  const detail = page.locator('#detail');
  await expect(detail.getByRole('heading', {name: 'join a shared vault'})).toBeVisible();
  await expect(detail.getByText('It joins this home beside your other vaults, with its own members and its own private route. Your private vault and your other shared vaults stay as they are.', {exact: true})).toBeVisible();
  await expect(detail.getByLabel('Invitation', {exact: true})).toBeVisible();
  // The switcher keeps offering the same two ways in.
  const menu = await vaultMenu(page);
  await expect(menu.getByRole('menuitem')).toHaveText(['Start a shared vault…', 'Join with an invitation…']);
  await expect(menu.getByRole('menuitemradio')).toHaveText([/^Personal/, /^Shared/]);
  expect(engine.violations).toEqual([]);
});
