// Sync automatically: a plain toggle on the vault's page, off for a new vault, that
// says it uses the network and is kept for this device and vault.
import { test, expect } from '@playwright/test';
import { contractEngine } from './contract-engine.mjs';
import { launch, createVault, unlock, vaultPage, showVault } from './ui.mjs';

const EXPLANATION = 'while online, vor starts a sync over the network 5–10 seconds after the last one ends, a little longer in a big vault.';

test('sync automatically starts off, says what it does, and is kept', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  await vaultPage(page);
  const dialog = page.locator('#detail .vault-page');
  const toggle = dialog.getByRole('switch', {name: 'Sync automatically', exact: true});
  await expect(toggle).not.toBeChecked();
  await expect(dialog.getByText(EXPLANATION, {exact: true})).toBeVisible();

  await toggle.check();
  await expect(page.getByRole('status')).toHaveText('while this vault is online, vor now starts a sync 5–10 seconds after the last one ends, a little longer in a big vault.');
  expect(engine.calls.filter(call => call.kind === 'set_toggle').at(-1)).toEqual({kind: 'set_toggle', shared: 0, setting: 'auto_sync', on: true});
  await page.keyboard.press('Escape');
  await page.getByRole('button', {name: 'Lock', exact: true}).click();
  await unlock(page, 'pw');
  // A home opens on Personal; the shared vault's page holds its toggles.
  await showVault(page, 'shared');
  await vaultPage(page);
  await expect(toggle).toBeChecked();

  await toggle.uncheck();
  await expect(page.getByRole('status')).toHaveText('vor now syncs only when you press Sync.');
  expect(engine.calls.filter(call => call.kind === 'set_toggle').at(-1)).toEqual({kind: 'set_toggle', shared: 0, setting: 'auto_sync', on: false});
  expect(engine.violations).toEqual([]);
});

test('a refused change leaves the toggle as the vault has it', async ({context}) => {
  const engine = contractEngine();
  const refusing = {
    invoke: request => engine.invoke(request),
    person: action => engine.person(action),
    page: async command => {
      const request = command.command === 'execute' ? JSON.parse(Buffer.from(command.request).toString('utf8')) : null;
      if (request?.kind === 'set_toggle' && request.setting === 'auto_sync') throw new Error('vault is locked');
      return engine.page(command);
    },
  };
  const page = await launch(context, refusing, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  await vaultPage(page);
  const toggle = page.getByRole('switch', {name: 'Sync automatically', exact: true});
  await toggle.click();
  await expect(page.getByRole('status')).toHaveText('vault is locked');
  await expect(toggle).not.toBeChecked();
});
