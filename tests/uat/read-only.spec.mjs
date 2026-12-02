import {test, expect} from '@playwright/test';
import {clients} from './backend.mjs';
import {launch, createVault, invite, requestAccess, awaitAdmission, saveSecret, seeSecret, detail, showVault, treeKey} from './ui.mjs';

test('read-only access offers reading and a personal copy, without shared write controls', async ({browser}) => {
  test.setTimeout(180000);
  const run = await clients(browser, ['reader-owner', 'reader-view']);
  try {
    const [owner, reader] = await Promise.all(run.contexts.map((context, i) => launch(context, run.engines[i])));
    await createVault(owner, 'owner password');
    await requestAccess(reader, await invite(owner, 'Read-only'), 'reader password');
    await awaitAdmission(reader, owner);
    await expect(reader.locator('#vault-audience')).toContainText('Read-only');
    await expect(reader.locator('#list-empty')).toContainText('You have read-only access.');
    await expect(reader.getByRole('button', {name: 'New entry', exact: true})).toBeHidden();
    await expect(reader.getByRole('button', {name: 'Add your first entry', exact: true})).toBeHidden();
    await saveSecret(owner, 'Shared login', 'readable password');
    await seeSecret(reader, 'Shared login', 'readable password');
    await expect(detail(reader).getByRole('button', {name: 'Edit', exact: true})).toBeHidden();
    await expect(detail(reader).getByRole('button', {name: 'Delete…', exact: true})).toBeHidden();
    await expect(detail(reader).getByRole('button', {name: 'Copy to private vault…', exact: true})).toBeVisible();
    await showVault(reader, 'private');
    await saveSecret(reader, 'Personal login', 'personal password');
    await treeKey(reader, 'Personal login').locator('.row-open').click();
    await expect(detail(reader).getByRole('button', {name: 'Edit', exact: true})).toBeVisible();
    await expect(detail(reader).getByRole('button', {name: 'Copy to shared vault…', exact: true})).toBeHidden();
  } finally {
    await run.close();
  }
});
