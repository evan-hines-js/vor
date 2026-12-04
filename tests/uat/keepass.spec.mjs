// Moving in from KeePass with a real client: the fixture database written by
// scripts/keepass-fixtures.py arrives as folders in the tree, its 2FA field
// shows codes, the summary says plainly what was renamed and skipped, and the
// typed password never reaches the page.
import { test, expect } from '@playwright/test';
import { copyFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { clients } from './backend.mjs';
import { contractViolation } from './contract-engine.mjs';
import { launch, createHome, nativeLock, treeKey, detail, more, types, reads, looks } from './ui.mjs';

// The app request a page command carries.
const requestOf = command => JSON.parse(Buffer.from(command.request).toString('utf8'));

const DATABASE = resolve('crates/vor-app/tests/fixtures/keepass/vault.kdbx');
const PASSWORD = 'a friendly KeePass password';
const SECRETS = [PASSWORD, 'gmail-secret-1', 'GEZDGNBVGY3TQOJQ', 'a grey cat', 'ada@example.org'];

test('real client: a KeePass database moves in as folders, entries, a file and working 2FA codes', async ({browser}) => {
  test.setTimeout(120000);
  const run = await clients(browser, ['keepass']);
  const [engine] = run.engines, [context] = run.contexts;
  const sent = [];
  const checked = {
    invoke: request => engine.invoke(request),
    page: command => {
      if (command.command === 'execute') sent.push(requestOf(command));
      return engine.page(command);
    },
    person: action => engine.person(action),
  };
  try {
    const database = join(run.homes[0], 'vault.kdbx');
    await copyFile(DATABASE, database);
    const page = await launch(context, checked, {pickFile: async command => command === 'choose_file' ? database : null});
    await createHome(page, 'a cheerful test password');
    await more(page, 'Import from KeePass');
    const dialog = page.getByRole('dialog', {name:'moving in from KeePass'});
    await expect(dialog).toBeVisible();
    await dialog.getByRole('button', {name:'Choose KeePass file…', exact:true}).click();
    await expect(dialog.getByText('vault.kdbx', {exact:true})).toBeVisible();
    // After unlocking, the private vault is the one in view, and the dialog says so.
    await expect(dialog).toContainText('Bring your KeePass entries along, into your private vault.');

    await types(page, 'not the password');
    await dialog.getByRole('button', {name:'Import', exact:true}).click();
    await expect(dialog.getByRole('alert')).toHaveText('That password does not open this KeePass database. If it also uses a key file, choose that too.');

    await types(page, PASSWORD);
    await dialog.getByRole('button', {name:'Import', exact:true}).click();
    const summary = dialog.getByLabel('Import summary', {exact:true});
    await expect(summary).toContainText('Imported 7 entries in 2 folders.', {timeout:30000});
    await expect(summary).toContainText('1 attachment is being added to its entry.');
    await expect(summary).toContainText('1 key was already taken, so these were saved under new names:');
    await expect(summary).toContainText('Work/Email/Gmail → Work/Email/Gmail (from KeePass)');
    await expect(summary).toContainText('Skipped 1 entry too large for one vault entry:');
    await expect(summary).toContainText('Huge notes');
    await expect(summary).toContainText('Left 1 attachment of those entries behind with them.');
    await expect(summary).toContainText('Left 1 entry in the KeePass recycle bin behind.');
    await expect(summary).toContainText('1 entry has older versions in KeePass; only the current version came along.');
    await expect(dialog.getByRole('alert')).toBeHidden();
    for (const secret of SECRETS) await expect(summary).not.toContainText(secret);
    await dialog.getByRole('button', {name:'Done', exact:true}).click();
    await expect(dialog).toBeHidden();

    for (const key of ['Bank', 'Router', 'Wi-Fi', 'Work/Untitled', 'Work/VPN-Office', 'Work/Email/Gmail', 'Work/Email/Gmail (from KeePass)']) {
      await expect(treeKey(page, key)).toBeVisible();
    }
    await treeKey(page, 'Work/VPN-Office').locator('.row-open').click();
    await expect(detail(page).getByText('office.ovpn', {exact:true})).toBeVisible({timeout:30000});
    await expect(treeKey(page, 'Recycle Bin/Old account')).toHaveCount(0);
    await expect(treeKey(page, 'Huge notes')).toHaveCount(0);

    await treeKey(page, 'Work/Email/Gmail').locator('.row-open').click();
    const area = detail(page).getByLabel('2FA code', {exact:true});
    const show = area.getByRole('button', {name:'Show 2FA code', exact:true});
    await reads(page);
    await show.click();
    await expect(show).toBeEnabled();
    const [code] = await reads(page);
    expect(code).toMatchObject({label: '2FA code', value: expect.stringMatching(/^\d{6}$/)});
    await expect(area).not.toContainText(code.value);

    // A lock while the dialog is open (sleep, the screen lock, auto-lock)
    // closes it.
    await more(page, 'Import from KeePass');
    await nativeLock(page, checked, 1);
    await expect(page.getByRole('button', {name:'Unlock', exact:true})).toBeVisible();
    await expect(dialog).toBeHidden();

    const imports = sent.filter(request => request.kind === 'import_keepass');
    expect(imports).toEqual([
      {kind:'import_keepass', vault: 'private', database, password: {entered: expect.any(String)}},
      {kind:'import_keepass', vault: 'private', database, password: {entered: expect.any(String)}},
    ]);
    expect((await looks(page)).filter(label => label === 'KeePass password')).toHaveLength(2);
    for (const secret of [PASSWORD, 'not the password']) expect(JSON.stringify(sent)).not.toContain(secret);
    expect(sent.map(contractViolation).filter(Boolean)).toEqual([]);
  } finally {
    await run.close();
  }
});
