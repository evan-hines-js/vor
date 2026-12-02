// The desktop's home: a private vault that never connects to anything, and
// a shared vault the person starts or joins. An entry crosses only when the
// person copies it, and copying into the shared vault says first, plainly,
// that everyone there can read it and that it can't be taken back.
import { test, expect } from '@playwright/test';
import { contractEngine } from './contract-engine.mjs';
import { clients } from './backend.mjs';
import { launch, createHome, saveSecret, treeKey, detail, revealField, invite, requestAccess, awaitAdmission, seeSecret, sync, lock, unlock, expectInMore, reads, fields, showVault, startShared, vaultsListed, vaultMenu, startFrom, vaultPage } from './ui.mjs';

const COPY_WARNING = 'Everyone in your shared vault will be able to read this copy, and so will anyone who joins it later. You can’t take it back from them: once a member has synced it, they keep it, even if you delete it later. Your private entry stays private and doesn’t change.';

// Open the entry at `key` and copy it into the home's other vault.
async function copyAcross(page, key, to) {
  await showVault(page, to === 'shared' ? 'private' : 'shared');
  await treeKey(page, key).locator('.row-open').click();
  const label = to === 'shared' ? 'Copy to shared vault' : 'Copy to private vault';
  await detail(page).getByRole('button', {name: `${label}…`, exact: true}).click();
  return detail(page).getByRole('form', {name: 'Copy'});
}

test('a new home keeps its entries private, and the shared vault starts only when asked', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createHome(page, 'pw');
  // A new home lists Personal alone in the switcher, and offers sharing below it.
  expect(await vaultsListed(page)).toEqual(['Personal, only on this computer']);
  await expect((await vaultMenu(page)).getByRole('menuitem', {name: 'Start a shared vault…', exact: true})).toBeVisible();
  await expect(page.getByRole('menuitem', {name: 'Join with an invitation…', exact: true})).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.getByText('nothing tucked away yet ✧', {exact: true})).toBeVisible();
  // Nothing of the network shows before there is a shared vault.
  await expect(page.getByRole('button', {name: 'Sync', exact: true})).toBeHidden();
  await expect(page.getByRole('button', {name: 'Share vault', exact: true})).toBeHidden();
  await expectInMore(page, 'Security');
  await page.getByRole('button', {name: 'New entry', exact: true}).click();
  await startFrom(page, 'Blank');
  await expect(detail(page).getByText('private · only on this device', {exact: true})).toBeVisible();
  await page.getByRole('button', {name: 'Cancel', exact: true}).click();
  await saveSecret(page, 'Bank', 'only mine');
  expect(engine.calls.find(call => call.kind === 'set_value')).toMatchObject({vault: 'private', key: 'Bank'});
  await expect(treeKey(page, 'Bank')).toHaveAttribute('data-vault', 'private');
  // A private entry has nowhere to be copied to until there is a shared vault.
  await expect(detail(page).getByRole('button', {name: 'Copy to shared vault…', exact: true})).toHaveCount(0);

  await startShared(page);
  expect(await vaultsListed(page)).toEqual(['Personal, only on this computer', 'Shared, offline.']);
  await expect(page.locator('#vault-switcher')).toHaveText('Shared');
  await vaultPage(page);
  await expect(page.getByRole('button', {name: 'Sync', exact: true})).toBeVisible();

  await vaultPage(page);
  await expect(page.getByRole('button', {name: 'Go online', exact: true})).toBeVisible();
  expect((await engine.invoke({kind: 'list'})).shared[0].connectivity).toEqual({kind: 'offline'});
  expect((await engine.invoke({kind: 'list'})).shared[0].entries).toEqual([]);
  expect(engine.violations).toEqual([]);
});

test('copying to the shared vault warns plainly first, and Keep it private copies nothing', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createHome(page, 'pw');
  await saveSecret(page, 'Home/Wifi', 'hunter2');
  await startShared(page);
  await expectInMore(page, 'Members');

  const step = await copyAcross(page, 'Home/Wifi', 'shared');
  await expect(step.getByText(COPY_WARNING, {exact: true})).toBeVisible();
  await step.getByRole('button', {name: 'Keep it private', exact: true}).click();
  expect(engine.calls.some(call => call.kind === 'copy_entry')).toBe(false);
  expect((await engine.invoke({kind: 'list'})).shared[0].entries).toEqual([]);

  const again = await copyAcross(page, 'Home/Wifi', 'shared');
  await again.getByLabel('Title in your shared vault', {exact: true}).fill('Family Wifi');
  await again.getByRole('button', {name: 'Copy to shared vault', exact: true}).click();
  await expect(page.getByRole('status')).toHaveText('copied to Shared ✧ Home/Family Wifi syncs with everyone there.');
  await expect(detail(page).locator('.entry-head')).toHaveAttribute('data-vault', 'shared');
  const shared = (await engine.invoke({kind: 'list'})).shared[0].entries;
  expect(shared.map(row => row.key)).toEqual(['Home/Family Wifi']);
  expect(engine.calls.find(call => call.kind === 'copy_entry')).toMatchObject({to: {shared: 0}, key: 'Home/Family Wifi', expected: []});
  expect(await revealField(page, 'Home/Family Wifi')).toBe('hunter2');
  // The copy is its own entry: the private one stays where it was.
  await showVault(page, 'private');
  await expect(treeKey(page, 'Home/Wifi')).toHaveAttribute('data-vault', 'private');

  // A shared entry copies back without a warning: the copy is the person's own.
  const back = await copyAcross(page, 'Home/Family Wifi', 'private');
  await expect(back.getByText('The copy is yours alone, on this device. Changes to either one stay separate.', {exact: true})).toBeVisible();
  await back.getByLabel('Title in your private vault', {exact: true}).fill('Kept Wifi');
  await back.getByRole('button', {name: 'Copy to private vault', exact: true}).click();
  await expect(page.getByRole('status')).toHaveText('kept a private copy ✧ Home/Kept Wifi is in your private vault.');
  await expect(treeKey(page, 'Home/Kept Wifi')).toHaveAttribute('data-vault', 'private');
  expect(engine.violations).toEqual([]);
});

test('re-sharing reviews the destination and preserves the copy form when it changes', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createHome(page, 'pw');
  await saveSecret(page, 'Wifi', 'updated private');
  await startShared(page);
  await saveSecret(page, 'Wifi', 'old shared');
  const step = await copyAcross(page, 'Wifi', 'shared');
  await step.getByRole('button', {name: 'Copy to shared vault', exact: true}).click();
  await expect(step.getByRole('button', {name: 'Reveal saved version', exact: true})).toBeVisible();
  expect(engine.calls.filter(call => call.kind === 'copy_entry')).toHaveLength(0);
  await step.getByRole('button', {name: 'Reveal saved version', exact: true}).click();
  await expect(step.getByLabel('Saved password, hidden', {exact: true})).toHaveText('••••••••');
  expect(await reads(page)).toEqual([]);
  const showSaved = step.getByRole('button', {name: 'Show Saved password', exact: true});
  await showSaved.click();
  await expect(showSaved).toBeEnabled();
  expect(await reads(page)).toEqual([{label: 'password', value: 'old shared'}]);
  const original = (await engine.invoke({kind: 'list'})).shared[0].entries.find(row => row.key === 'Wifi');
  await engine.invoke({kind: 'set_value', vault: {shared: 0}, key: 'Wifi',
    expected: original.revisions, value: fields({password: 'changed elsewhere'})});
  // Refresh exposes the concurrent change without replacing the private entry's form.
  await page.evaluate(() => refreshNow());
  await step.getByRole('button', {name: 'Update the shared copy', exact: true}).click();
  await expect(step.getByText('The saved copy changed. Review it again before updating.', {exact: true})).toBeVisible();
  await expect(step.getByLabel('Title in your shared vault', {exact: true})).toHaveValue('Wifi');
  expect(engine.calls.filter(call => call.kind === 'copy_entry')).toHaveLength(0);
  const reviewed = (await engine.invoke({kind: 'list'})).shared[0].entries.find(row => row.key === 'Wifi');
  await step.getByRole('button', {name: 'Update the shared copy', exact: true}).click();
  await expect(page.getByRole('status')).toContainText('copied to Shared');
  expect(engine.calls.find(call => call.kind === 'copy_entry').expected).toEqual(reviewed.revisions);
  expect(await revealField(page, 'Wifi')).toBe('updated private');
  expect(engine.violations).toEqual([]);
});

test('locking clears both vaults, and the home opens them together again', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createHome(page, 'pw');
  await saveSecret(page, 'Bank', 'only mine');
  await startShared(page);
  await expectInMore(page, 'Members');
  await saveSecret(page, 'Wifi', 'for everyone');
  await showVault(page, 'private');
  expect(await revealField(page, 'Bank')).toBe('only mine');
  await lock(page);
  await expect(page.locator('#entry-list [data-key]')).toHaveCount(0);
  await expect(page.locator('#detail')).toBeEmpty();
  await unlock(page, 'pw');
  await expect(treeKey(page, 'Bank')).toHaveAttribute('data-vault', 'private');
  await showVault(page, 'shared');
  await expect(treeKey(page, 'Wifi')).toHaveAttribute('data-vault', 'shared-0');
  expect(engine.violations).toEqual([]);
});

test('real clients: a private entry stays home, its copy reaches the invited device', async ({browser}) => {
  test.setTimeout(240000);
  const run = await clients(browser, ['home-owner', 'home-joiner']);
  const [engineA, engineB] = run.engines, [contextA, contextB] = run.contexts;
  try {
    const owner = await launch(contextA, engineA), joiner = await launch(contextB, engineB);
    await test.step('the owner keeps two private entries and copies one to a new shared vault', async () => {
      await createHome(owner, 'owner home password');
      await saveSecret(owner, 'Diary', 'never shared');
      await saveSecret(owner, 'Wifi', 'hunter2');
      await startShared(owner);
      await expectInMore(owner, 'Members');
      const step = await copyAcross(owner, 'Wifi', 'shared');
      await expect(step.getByText(COPY_WARNING, {exact: true})).toBeVisible();
      await step.getByRole('button', {name: 'Copy to shared vault', exact: true}).click();
      await expect(owner.getByRole('status')).toHaveText('copied to Shared ✧ Wifi syncs with everyone there.');
      const listing = await engineA.invoke({kind: 'list'});
      expect(listing.shared[0].entries.map(row => row.key)).toEqual(['Wifi']);
      expect(listing.private.entries.map(row => row.key).sort()).toEqual(['Diary', 'Wifi']);
    });
    await test.step('the owner invites a device to the shared vault, which joins from a new home', async () => {
      const invitation = await invite(owner);
      await requestAccess(joiner, invitation, 'joiner home password');
      await awaitAdmission(joiner, owner);
    });
    await test.step('the joiner holds only the copy, in its shared vault', async () => {
      await seeSecret(joiner, 'Wifi', 'hunter2');
      await expect(treeKey(joiner, 'Wifi')).toHaveAttribute('data-vault', 'shared-0');
      await expect(treeKey(joiner, 'Diary')).toHaveCount(0);
      const listing = await engineB.invoke({kind: 'list'});
      expect(listing.shared[0].entries.map(row => row.key)).toEqual(['Wifi']);
      expect(listing.private.entries).toEqual([]);
    });
    await test.step('a later private edit stays private after another sync', async () => {
      const own = (await engineA.invoke({kind: 'list'})).private.entries.find(row => row.key === 'Wifi');
      await engineA.invoke({kind: 'set_value', vault: 'private', key: 'Wifi', value: fields({password: 'changed privately'}), expected: own.revisions});
      await sync(owner);
      await sync(joiner);
      const row = (await engineB.invoke({kind: 'list'})).shared[0].entries.find(entry => entry.key === 'Wifi');
      const revealed = await engineB.invoke({kind: 'reveal', vault: {shared: 0}, revision: row.versions[0].revision, field: 'password'});
      expect(revealed.value).toBe('hunter2');
    });
  } finally {
    await run.close();
  }
});
