import { test, expect } from '@playwright/test';
import { clients } from './backend.mjs';
import { launch, createVault, createHome, joinFromHome, goOnline, saveSecret, seeSecret, awaitAdmission, vaultPage } from './ui.mjs';

test('copy an invitation, retry a clipboard failure, and request access on another laptop', async ({browser}) => {
  test.setTimeout(120000);
  const run = await clients(browser, ['owner', 'visitor']);
  const {engines, contexts} = run;
  let copied, attempts = 0;
  try {
    const owner = await launch(contexts[0], engines[0], {writeClipboard: text => {
      if (++attempts === 1) throw new Error('synthetic clipboard failure');
      copied = text;
    }});
    const visitor = await launch(contexts[1], engines[1]);
    await createVault(owner, 'owner password');
    await goOnline(owner);
    await saveSecret(owner, 'A shared treasure', 'via a little link');
    await vaultPage(owner);
    await owner.getByRole('button', {name:'Share vault', exact:true}).click();

    await owner.getByRole('button', {name:'Create invitation', exact:true}).click();
    await expect(owner.locator('#share-result')).toBeVisible();
    const dialog = owner.getByRole('dialog');
    const text = await dialog.getByLabel('Invitation', {exact:true}).inputValue();
    await dialog.getByRole('button', {name:'Copy invitation', exact:true}).click({timeout:3000});
    await expect(dialog.getByText('Could not copy. Select the invitation text and copy it yourself.', {exact:true})).toBeVisible();
    expect(copied).toBeUndefined();
    await dialog.getByRole('button', {name:'Copy invitation', exact:true}).click();
    await expect(dialog.getByText('invitation copied ✧ share it privately. i’ll clear it in 30 seconds.', {exact:true})).toBeVisible();
    expect(copied === text, 'copied invitation differs from the displayed signed invitation').toBe(true);
    expect(() => JSON.parse(copied)).not.toThrow();
    await dialog.getByRole('button', {name:'Done', exact:true}).click();
    await createHome(visitor, 'visitor password');
    await joinFromHome(visitor, 'not an invitation');
    await expect(visitor.getByRole('status')).toHaveText('That invitation is incomplete. Paste the whole invitation text, or read its QR image.');
    expect((await engines[1].invoke({kind:'list'})).status).toBe('open');
    await visitor.getByRole('button', {name:'Back', exact:true}).click();
    await joinFromHome(visitor, copied);
    await awaitAdmission(visitor, owner);
    await seeSecret(visitor, 'A shared treasure', 'via a little link');
    await vaultPage(owner);
    await owner.getByRole('button', {name:'Share vault', exact:true}).click();
    await expect(owner.locator('#share-invite')).toHaveValue('');
    await expect(owner.locator('#share-copy-status')).toHaveText('');
  } finally {
    await run.close();
  }
});
