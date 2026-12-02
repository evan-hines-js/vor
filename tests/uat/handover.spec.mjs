import { test, expect } from '@playwright/test';
import { contractEngine } from './contract-engine.mjs';
import { launch, createVault, goOnline, vaultPage } from './ui.mjs';

test('every invitation requires code approval without a bypass choice', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  await goOnline(page);
  await vaultPage(page);
  await page.getByRole('button', {name:'Share vault', exact:true}).click();
  const dialog = page.getByRole('dialog', {name:'Invite a friend'});
  await expect(dialog.locator('input[name=share-hold]')).toHaveCount(0);
  await expect(dialog).toContainText('until you compare join codes and approve');
  await dialog.getByRole('button', {name:'Create invitation', exact:true}).click();
  await expect(page.locator('#share-result')).toBeVisible();
  expect(engine.calls.filter(call => call.kind === 'share')).toEqual([{kind:'share', shared: 0,access:'read_write'}]);
});

test('a joiner is told to send its code back another way', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await expect(page.locator('#joining-code-card')).toContainText('Send this code back a different way than the invitation reached you');
});
