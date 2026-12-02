// Clean files before sharing: off by default, so a file chosen for a shared
// vault says plainly that it goes as it is; turned on in This home with the
// program and its arguments, tested on a built-in sample, and then used for
// every file shared with the vault's members.
import { test, expect } from '@playwright/test';
import { chmod, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { backend } from './backend.mjs';
import { contractEngine } from './contract-engine.mjs';
import { launch, createVault, vaultPage, newEntryIn, saveCopy, detail } from './ui.mjs';

const EXIFTOOL = '/usr/bin/exiftool';
const AS_IT_IS = 'This file goes as it is, including hidden details like a photo’s location. Remove them first if they matter.';
const cleanerRow = page => page.locator('#cleaner-state');
const dialog = page => page.getByRole('dialog', {name: 'clean files before sharing'});

async function openCleaner(page) {
  await vaultPage(page);
  await page.getByRole('button', {name: 'Clean files before sharing', exact: true}).click();
  await expect(dialog(page)).toBeVisible();
}

test('turning cleaning on suggests exiftool from PATH, shows its arguments, tests it and keeps it', async ({browser}) => {
  const context = await browser.newContext();
  const engine = contractEngine({exiftool: EXIFTOOL});
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  await vaultPage(page);
  await expect(cleanerRow(page)).toHaveText('Off. Files go as they are, hidden details included.');
  await openCleaner(page);
  await expect(dialog(page).getByLabel('Cleaner program')).toBeHidden();
  await dialog(page).getByRole('switch', {name: 'Clean files before sharing'}).check();
  await expect(dialog(page).getByLabel('Cleaner program')).toHaveValue(EXIFTOOL);
  await expect(dialog(page).getByLabel('Arguments, one per line')).toHaveValue('-all=\n-o\n-\n-');
  await dialog(page).getByRole('button', {name: 'Test cleaner', exact: true}).click();
  await expect(dialog(page).locator('#cleaner-test')).toHaveText('It works: the cleaner removed the sample photo’s hidden details.');
  await dialog(page).getByRole('button', {name: 'Save', exact: true}).click();
  await expect(dialog(page)).toBeHidden();
  await expect(cleanerRow(page)).toHaveText('On. exiftool cleans each file before it’s shared.');
  expect(engine.calls.filter(call => call.kind === 'set_cleaner').map(call => call.cleaner))
    .toEqual([{program: EXIFTOOL, arguments: ['-all=', '-o', '-', '-']}]);
  await openCleaner(page);
  await dialog(page).getByRole('switch', {name: 'Clean files before sharing'}).uncheck();
  await dialog(page).getByRole('button', {name: 'Save', exact: true}).click();
  await expect(cleanerRow(page)).toHaveText('Off. Files go as they are, hidden details included.');
  expect(engine.calls.filter(call => call.kind === 'set_cleaner').at(-1).cleaner).toBeNull();
  await context.close();
});

test('without exiftool on PATH turning cleaning on asks for the program, and a test that leaves the details says so', async ({browser}) => {
  const context = await browser.newContext();
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  await openCleaner(page);
  await dialog(page).getByRole('switch', {name: 'Clean files before sharing'}).check();
  await expect(dialog(page).locator('#cleaner-test')).toHaveText('exiftool isn’t on this computer’s PATH. Type the full path of the cleaner you use.');
  await expect(dialog(page).getByLabel('Cleaner program')).toHaveValue('');
  await dialog(page).getByLabel('Cleaner program').fill('/opt/cleaner');
  await dialog(page).getByRole('button', {name: 'Test cleaner', exact: true}).click();
  await expect(dialog(page).locator('#cleaner-test')).toHaveText('The cleaner ran, but the sample photo still has its hidden details. Check the program and its arguments.');
  await dialog(page).getByLabel('Cleaner program').fill('cleaner');
  await dialog(page).getByRole('button', {name: 'Save', exact: true}).click();
  await expect(dialog(page).getByRole('alert')).toHaveText('Give the cleaner program’s full path, such as /usr/bin/exiftool.');
  await context.close();
});

test('with cleaning off, a file chosen for a shared vault says plainly that it goes as it is', async ({browser}) => {
  const context = await browser.newContext();
  const page = await launch(context, contractEngine(), {pickFile: async () => '/home/ada/photo.jpg'});
  await createVault(page, 'pw');
  const form = await newEntryIn(page, 'Trip/Photo', 'File');
  await expect(form.getByLabel('Attached files', {exact: true})).toContainText('photo.jpg');
  await expect(form.locator('.attachment-cleaning')).toHaveText(AS_IT_IS);
  await expect(form.locator('.attachment-cleaning')).toHaveClass(/warn/);
  await context.close();
});

test('with cleaning on, a file chosen for a shared vault says it is cleaned first', async ({browser}) => {
  const context = await browser.newContext();
  const page = await launch(context, contractEngine({exiftool: EXIFTOOL}), {pickFile: async () => '/home/ada/photo.jpg'});
  await createVault(page, 'pw');
  await openCleaner(page);
  await dialog(page).getByRole('switch', {name: 'Clean files before sharing'}).check();
  await expect(dialog(page).getByLabel('Cleaner program')).toHaveValue(EXIFTOOL);
  await dialog(page).getByRole('button', {name: 'Save', exact: true}).click();
  await expect(dialog(page)).toBeHidden();
  const form = await newEntryIn(page, 'Trip/Photo', 'File');
  await expect(form.locator('.attachment-cleaning')).toHaveText('Vor cleans this file’s hidden details before sharing it.');
  await context.close();
});

test('with a real client, a shared file goes as the cleaner gave it back', async ({browser}) => {
  test.setTimeout(120000);
  const home = await mkdtemp(join(tmpdir(), 'vor-cleaner-'));
  const outside = await mkdtemp(join(tmpdir(), 'vor-cleaner-files-'));
  const cleaner = join(outside, 'upper');
  await writeFile(cleaner, "#!/bin/sh\nexec tr '[:lower:]' '[:upper:]'\n");
  await chmod(cleaner, 0o755);
  const source = join(outside, 'photo.jpg');
  await writeFile(source, 'a photo taken at home, lat 59.33 lon 18.06');
  const engine = backend(home), context = await browser.newContext();
  try {
    const page = await launch(context, engine, {pickFile: async command => command === 'choose_file' ? source : outside});
    await createVault(page, 'cleaner vault password');
    await openCleaner(page);
    await dialog(page).getByRole('switch', {name: 'Clean files before sharing'}).check();
    await dialog(page).getByLabel('Cleaner program').fill(cleaner);
    await dialog(page).getByLabel('Arguments, one per line').fill('');
    await dialog(page).getByRole('button', {name: 'Test cleaner', exact: true}).click();
    await expect(dialog(page).locator('#cleaner-test')).toHaveText('It works: the cleaner removed the sample photo’s hidden details.');
    await dialog(page).getByRole('button', {name: 'Save', exact: true}).click();
    await expect(cleanerRow(page)).toHaveText('On. upper cleans each file before it’s shared.');
    const form = await newEntryIn(page, 'Trip/Photo', 'File');
    await form.getByLabel('Title', {exact: true}).fill('Photo');
    await expect(form.locator('.attachment-cleaning')).toHaveText('Vor cleans this file’s hidden details before sharing it.');
    await form.getByRole('button', {name: 'Save', exact: true}).click();
    await expect(page.getByRole('status')).toHaveText('saved Trip/Photo ✧', {timeout: 15000});
    await expect(detail(page).getByText('photo.jpg', {exact: true})).toBeVisible();
    const saved = await saveCopy(page);
    expect(await readFile(saved, 'utf8')).toBe('A PHOTO TAKEN AT HOME, LAT 59.33 LON 18.06');
  } finally {
    await context.close(); await engine.stop();
    await rm(home, {recursive: true, force: true});
    await rm(outside, {recursive: true, force: true});
  }
});
