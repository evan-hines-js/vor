import {test, expect} from '@playwright/test';
import {contractEngine} from './contract-engine.mjs';
import {launch, createHome, startShared, vaultPage, showVault} from './ui.mjs';

test('offline shared status does not describe shared entries as private or start the network', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createHome(page, 'fixture password');
  await expect(page.locator('#vault-strip')).toBeHidden();
  await startShared(page);
  await vaultPage(page);
  await expect(page.locator('#detail')).toContainText('changes wait here until you go online');
  await expect(page.locator('#detail')).not.toContainText('on this device only');
  await expect(page.locator('#detail')).toContainText('Go online when you want to sync.');
  await showVault(page, 'private');
  await expect(page.locator('#vault-strip')).toBeHidden();
  expect(engine.calls.some(call => call.kind === 'go_online' || call.kind === 'sync')).toBe(false);
});

test('forgetting from a shared vault clearly names the whole home and defaults to keeping it', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createHome(page, 'fixture password');
  await startShared(page);
  await startShared(page);
  await vaultPage(page);
  await page.getByRole('button', {name: 'Forget this home', exact: true}).click();
  const dialog = page.getByRole('alertdialog', {name: 'forget this home on this device?'});
  await expect(dialog).toContainText('Personal, every shared vault in this home, and all their locally stored files');
  const keep = dialog.getByRole('button', {name: 'Keep this home', exact: true});
  await expect(keep).toBeFocused();
  await keep.click();
  await expect(dialog).toBeHidden();
  expect(engine.calls.some(call => call.kind === 'forget_home')).toBe(false);
});
