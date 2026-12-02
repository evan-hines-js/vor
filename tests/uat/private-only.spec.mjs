// UI projection of the private-only build. Rust offline::tests cover the actual
// command exclusion, shared-store isolation and portable archive restoration.
import {test, expect} from '@playwright/test';
import {contractEngine} from './contract-engine.mjs';
import { launch, createHome, saveSecret, detail, lock, unlock, vaultsListed, vaultMenu, vaultPage, more } from './ui.mjs';

function privateEngine(retained) {
  const engine = contractEngine();
  return {
    calls: engine.calls,
    async invoke(request) {
      if (['create_shared', 'join', 'go_online', 'go_offline', 'sync', 'members', 'bridges', 'set_toggle'].includes(request.kind)
          || typeof request.vault === 'object') throw new Error('Private-only build has no shared commands');
      const reply = await engine.invoke(request);
      if (reply.kind !== 'directory') return reply;
      // The private-only build's open home names no shared vault at all.
      const {shared, ...privateReply} = reply;
      if (privateReply.status === 'open') privateReply.retained_shared_access = retained;
      return privateReply;
    },
  };
}

for (const retained of [false, true]) {
  test(`private-only UI keeps entries usable and exposes no shared actions (checkpoint ${retained})`, async ({context}) => {
    const engine = privateEngine(retained);
    const page = await launch(context, engine);
    await createHome(page, 'pw');
    // The switcher lists Personal alone, and offers no shared vault to start or join.
    expect(await vaultsListed(page)).toEqual(['Personal, only on this computer']);
    await vaultMenu(page);
    await expect(page.getByRole('menuitem', {name: 'Start a shared vault…', exact: true})).toHaveCount(0);
    await expect(page.getByRole('menuitem', {name: 'Join with an invitation…', exact: true})).toHaveCount(0);
    await page.keyboard.press('Escape');
    await expect(page.locator('#vault-audience')).toHaveText('Personal · this version stays offline.');
    await expect(page.locator('#sync-box')).toBeHidden();
    await saveSecret(page, 'Offline note', 'stays local');
    await expect(detail(page).getByRole('button', {name: 'Copy to shared vault…'})).toHaveCount(0);
    await vaultPage(page);
    await expect(page.locator('#members')).toBeHidden();
    await expect(page.locator('#bridges')).toBeHidden();
    await page.locator('#backup-private').click();
    const checkbox = page.locator('#backup-dialog input[type=checkbox]');
    if (retained) {
      await expect(checkbox).toBeEnabled();
      await expect(checkbox).toBeChecked();
      await expect(page.locator('#backup-dialog')).toContainText('credentials travel with this backup');
    } else {
      await expect(checkbox).toBeDisabled();
      await expect(checkbox).not.toBeChecked();
    }
    await page.locator('#backup-dialog').getByRole('button', {name: 'Cancel', exact: true}).click();
    await lock(page);
    await unlock(page, 'pw');
    expect(await vaultsListed(page)).toEqual(['Personal, only on this computer']);
    expect(engine.calls.some(call => typeof call.vault === 'object' || call.kind === 'go_online')).toBe(false);
  });
}


test('the private-only pairing guide speaks from the offline computer', async ({context}) => {
  const engine = privateEngine(false);
  const page = await launch(context, engine);
  await createHome(page, 'pw');
  await more(page, 'Offline computer');
  const dialog = page.getByRole('dialog', {name: 'offline computer'});
  await expect(dialog.locator('.lead')).toHaveText('This computer stays offline. Pair it with your other computer to carry selected entries between them.');
  await expect(dialog.getByRole('list', {name: 'How it goes'}).getByRole('listitem').first())
    .toHaveText('On your other computer, choose the entry you want to bring here.');
  await expect(dialog.getByRole('button', {name: 'Pair another computer', exact: true})).toBeVisible();
  await expect(dialog.getByRole('button', {name: 'Start a vault for just you', exact: true})).toHaveCount(0);
  await dialog.getByRole('button', {name: 'Pair another computer', exact: true}).click();
  await expect(dialog.getByRole('heading', {name: 'step 1 of 3 · carry the offer', exact: true})).toBeVisible();
  expect(engine.calls.some(call => call.kind === 'go_online' || call.kind === 'create_shared')).toBe(false);
});
