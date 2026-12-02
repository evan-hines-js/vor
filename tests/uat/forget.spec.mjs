// "Forget this home on this device", against the real engine: it lives in
// the More menu, says plainly what it does, and afterwards the vault's
// password finds nothing, exactly as a wrong password.
import { test, expect } from '@playwright/test';
import { readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { clients } from './backend.mjs';
import { launch, createHome, unlock, more, types, typeField, startFrom, treeKey, detail, pastes, renewedWindow, saveEntry, startShared, vaultPage, answered } from './ui.mjs';

const noVault = 'No vault on this computer or its drives opens with this password.';

test('forgetting one shared vault clears native copies and keeps Personal usable', async ({browser}) => {
  test.setTimeout(120000);
  const run = await clients(browser, ['forget-shared-native']);
  const [engine] = run.engines, [context] = run.contexts;
  try {
    const page = await launch(context, engine, {writeClipboard: () => {}});
    await createHome(page, 'shared forget password');
    await saveEntry(page, 'Personal note', {notes: 'keep this'});
    await startShared(page);
    await saveEntry(page, 'Shared login', {password: 'retire this copy'});
    await detail(page).getByRole('button', {name: 'Copy password', exact: true}).click();
    await expect.poll(() => pastes(page)).toEqual({pasted: 'retire this copy'});
    await vaultPage(page);
    await page.getByRole('button', {name: 'Forget this shared vault', exact: true}).click();
    const dialog = page.getByRole('alertdialog');
    await types(page, 'shared forget password');
    await answered(page, 'forget_shared', () => dialog.getByRole('button', {name: 'Forget this shared vault on this device', exact: true}).click());
    await expect(dialog).toBeHidden();
    await expect(page.locator('#vault-switcher')).toHaveAttribute('data-vault', 'private');
    await expect(treeKey(page, 'Personal note')).toBeVisible();
    expect(await pastes(page)).toEqual({pasted: null});
    const listed = await engine.invoke({kind: 'list'});
    expect(listed.status).toBe('open');
    expect(listed.shared).toEqual([]);
    await expect(engine.invoke({kind: 'summaries', vault: {shared: 0}})).rejects.toThrow();
    await startShared(page);
    await expect(page.locator('#vault-switcher')).toHaveAttribute('data-vault', 'shared-1');
  } finally {
    await run.close();
  }
});

// The home folders Vor keeps, which an erasure removes in the background.
const homes = async home => {
  try { return await readdir(join(home, '.vor')); } catch { return []; }
};

// Each dialog is plain: no native <select> and no text that hides behind a
// disclosure.
async function plain(dialog) {
  await expect(dialog.locator('select')).toHaveCount(0);
  await expect(dialog.locator('details')).toHaveCount(0);
}

test('forgetting the vault asks plainly, keeps it by default and needs the password', async ({browser}) => {
  test.setTimeout(120000);
  const run = await clients(browser, ['forget']);
  const [home] = run.homes, [engine] = run.engines, [context] = run.contexts;
  try {
    const page = await launch(context, engine);
    await createHome(page, 'a cheerful test password');
    const open = async () => {
      await more(page, 'Forget this home');
      return page.getByRole('alertdialog', {name: 'forget this home on this device?'});
    };
    let dialog = await open();
    await plain(dialog);
    await expect(dialog.getByText('This erases this home from this device for good', {exact: false})).toBeVisible();
    await expect(dialog.getByRole('button', {name: 'Keep this home', exact: true})).toBeFocused();
    await dialog.getByRole('button', {name: 'Keep this home', exact: true}).click();
    await expect(dialog).toBeHidden();
    await expect(page.getByRole('button', {name: 'New entry', exact: true})).toBeVisible();

    dialog = await open();
    await types(page, '');
    await dialog.getByRole('button', {name: 'Forget this home on this device', exact: true}).click();
    await expect(dialog.locator('#forget-error')).toHaveText('type this home’s current password to forget it.');
    await types(page, 'not it');
    await dialog.getByRole('button', {name: 'Forget this home on this device', exact: true}).click();
    await expect(dialog.locator('#forget-error')).toHaveText('That is not this vault\'s current password. Nothing was changed.');
    await types(page, 'a cheerful test password');
    await dialog.getByRole('button', {name: 'Forget this home on this device', exact: true}).click();
    await expect(dialog).toBeHidden();
    await expect(page.getByRole('status')).toHaveText('this home and its vaults are gone from this device.');
    await expect(page.getByRole('button', {name: 'Make my vault', exact: true})).toBeVisible();
    // Forgetting locks the home, so the desktop replaces the window: the
    // fresh page still says the vault is gone, on the start screen.
    await renewedWindow(page);
    await expect(page.getByRole('status')).toHaveText('this home and its vaults are gone from this device.');
    await expect(page.getByRole('button', {name: 'Make my vault', exact: true})).toBeVisible();
    await expect.poll(() => homes(home)).toEqual([]);
    await unlock(page, 'a cheerful test password');
    await expect(page.getByRole('status')).toHaveText(noVault);
  } finally {
    await run.close();
  }
});

// Forgetting locks the vault inside the app, and the desktop's one lock
// path runs for it as for Lock: a password copied from the vault leaves the
// clipboard with it.
test('forgetting the vault takes a copied password off the clipboard, as every lock does', async ({browser}) => {
  test.setTimeout(120000);
  const run = await clients(browser, ['forget-clipboard']);
  const [engine] = run.engines, [context] = run.contexts;
  try {
    const page = await launch(context, engine, {writeClipboard: () => {}});
    await createHome(page, 'a cheerful test password');
    await page.getByRole('button', {name: 'New entry', exact: true}).click();
    await startFrom(page, 'Login');
    const form = page.locator('#detail form.editor');
    await page.getByLabel('Title', {exact: true}).fill('Mail');
    await typeField(form, 'Password', 'a copied secret');
    await page.getByRole('button', {name: 'Save', exact: true}).click();
    await expect(treeKey(page, 'Mail')).toBeVisible();
    await detail(page).getByRole('button', {name: 'Copy password', exact: true}).click();
    await expect.poll(() => pastes(page)).toEqual({pasted: 'a copied secret'});

    await more(page, 'Forget this home');
    const dialog = page.getByRole('alertdialog', {name: 'forget this home on this device?'});
    await types(page, 'a cheerful test password');
    await dialog.getByRole('button', {name: 'Forget this home on this device', exact: true}).click();
    await expect(page.getByRole('status')).toHaveText('this home and its vaults are gone from this device.');
    expect(await pastes(page)).toEqual({pasted: null});
  } finally {
    await run.close();
  }
});
