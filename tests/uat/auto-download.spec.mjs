// Download shared files automatically: a toggle on the vault's page, off for a new
// vault. Turning it on asks first, plainly, with "Keep it off" as the
// default; turning it off needs no question.
import { test, expect } from '@playwright/test';
import { contractEngine } from './contract-engine.mjs';
import { launch, createVault, unlock, vaultPage, showVault } from './ui.mjs';

async function openToggle(page) {
  await vaultPage(page);
  const dialog = page.locator('#detail .vault-page');
  return dialog.getByRole('switch', {name: 'Download shared files automatically', exact: true});
}

test('automatic downloads start off, and turning them on asks first', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  const toggle = await openToggle(page);
  await expect(toggle).not.toBeChecked();

  await toggle.click();
  const warning = page.getByRole('alertdialog', {name: 'heads up before you flip this on ✧'});
  await expect(warning).toBeVisible();
  await expect(warning).toContainText('Files anyone in this vault shares are saved to your private vault and stay there, even if they delete them.');
  await expect(warning).toContainText('If someone shares something illegal, it lands on your device, and you could be the one answering for it.');
  await expect(warning).toContainText('Friend. No. ✧');
  const keep = warning.getByRole('button', {name: 'Keep it off', exact: true});
  await expect(keep).toBeFocused();
  await expect(keep).toHaveClass(/primary/);
  await expect(warning.getByRole('button', {name: 'Turn on automatic downloads', exact: true})).toBeVisible();

  await keep.click();
  await expect(warning).toBeHidden();
  await expect(toggle).not.toBeChecked();
  expect(engine.calls.some(call => call.kind === 'set_toggle' && call.setting === 'auto_download')).toBe(false);

  // Escape is the same as "Keep it off".
  await toggle.click();
  await expect(warning).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(warning).toBeHidden();
  await expect(toggle).not.toBeChecked();
  expect(engine.calls.some(call => call.kind === 'set_toggle' && call.setting === 'auto_download')).toBe(false);

  await toggle.click();
  await warning.getByRole('button', {name: 'Turn on automatic downloads', exact: true}).click();
  await expect(warning).toBeHidden();
  await expect(toggle).toBeChecked();
  expect(engine.calls.filter(call => call.kind === 'set_toggle').at(-1)).toEqual({kind: 'set_toggle', shared: 0, setting: 'auto_download', on: true});
  await expect(page.getByRole('status')).toHaveText('vor now downloads every file shared with this device after each sync.');
  expect(engine.violations).toEqual([]);
});

test('automatic downloads are kept across a lock and turn off without a question', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  let toggle = await openToggle(page);
  await toggle.click();
  await page.getByRole('button', {name: 'Turn on automatic downloads', exact: true}).click();
  await expect(toggle).toBeChecked();
  await page.keyboard.press('Escape');
  await page.getByRole('button', {name: 'Lock', exact: true}).click();
  await unlock(page, 'pw');
  // A home opens on Personal; the shared vault's page holds its toggles.
  await showVault(page, 'shared');
  toggle = await openToggle(page);
  await expect(toggle).toBeChecked();

  await toggle.click();
  await expect(page.getByRole('alertdialog')).toHaveCount(0);
  await expect(toggle).not.toBeChecked();
  expect(engine.calls.filter(call => call.kind === 'set_toggle').at(-1)).toEqual({kind: 'set_toggle', shared: 0, setting: 'auto_download', on: false});
  await expect(page.getByRole('status')).toHaveText('vor now downloads a shared file only when you press Download.');
  expect(engine.violations).toEqual([]);
});
