// A file being added shows at its key at once, with its encryption progress,
// and becomes the entry when it is written. Canceling or failing removes it
// with a plain message. Its page is never "no longer in the vault".
import { test, expect } from '@playwright/test';
import { contractEngine } from './contract-engine.mjs';
import { launch, createVault, treeKey, detail, addFile } from './ui.mjs';

const gone = 'This entry is no longer in the vault.';

// Records whether the page ever showed `text`, however briefly.
async function watchFor(page, text) {
  await page.evaluate(text => {
    window.vorSawText = false;
    new MutationObserver(() => { if (document.body.textContent.includes(text)) window.vorSawText = true; })
      .observe(document.body, {childList: true, subtree: true, characterData: true});
  }, text);
  return () => page.evaluate(() => window.vorSawText);
}

test('a file being added is listed at once with its progress, then becomes the entry', async ({context}) => {
  const engine = contractEngine({shares: 'held'});
  const page = await launch(context, engine, {pickFile: async () => '/home/me/holiday.mov'});
  await createVault(page, 'pw');
  const sawGone = await watchFor(page, gone);
  await addFile(page, 'Media/Holiday', '/home/me/holiday.mov');
  await expect(treeKey(page, 'Media/Holiday')).toHaveAttribute('aria-label', 'Holiday, file, adding, 0%');
  await expect(detail(page).locator('.entry-head')).toHaveAttribute('data-key', 'Media/Holiday');
  await expect(detail(page).getByText('holiday.mov', {exact:true})).toBeVisible();
  await expect(detail(page).getByText(new RegExp(`^encrypting · 0%( · .+/s)?$`))).toBeVisible();
  engine.progress('Media/Holiday', 51852);
  await expect(detail(page).getByText(new RegExp(`^encrypting · 42%( · .+/s)?$`))).toBeVisible();
  await expect(treeKey(page, 'Media/Holiday')).toHaveAttribute('aria-label', 'Holiday, file, adding, 42%');
  await expect(page.locator('#file-jobs')).toContainText(/Media\/Holiday: encrypting · 42%( · .+\/s)?/);
  expect((await engine.invoke({kind:'list'})).shared[0].entries).toEqual([]);
  engine.finishShare('Media/Holiday');
  await expect(detail(page).getByRole('button', {name: /^History/})).toBeVisible();
  await expect(detail(page).getByRole('button', {name:'Edit', exact:true})).toBeVisible();
  await expect(treeKey(page, 'Media/Holiday')).toHaveAttribute('aria-label', 'Holiday, file');
  await expect(page.getByRole('status')).toHaveText('saved Media/Holiday ✧');
  expect(await sawGone()).toBe(false);
});

test('canceling a file being added removes it from the tree with a plain message', async ({context}) => {
  const engine = contractEngine({shares: 'held'});
  const page = await launch(context, engine, {pickFile: async () => '/home/me/holiday.mov'});
  await createVault(page, 'pw');
  const sawGone = await watchFor(page, gone);
  await addFile(page, 'Media/Holiday', '/home/me/holiday.mov');
  await expect(detail(page).getByText(new RegExp(`^encrypting · 0%( · .+/s)?$`))).toBeVisible();
  await detail(page).getByRole('button', {name:'Cancel', exact:true}).click();
  await expect(treeKey(page, 'Media/Holiday')).toHaveCount(0);
  await expect(page.getByRole('status')).toHaveText('Stopped adding holiday.mov. Nothing was saved at Media/Holiday.');
  await expect(page.locator('.list-pane').getByText('nothing shared yet ✧', {exact:true})).toBeVisible();
  expect((await engine.invoke({kind:'list'})).shared[0].entries).toEqual([]);
  expect(await sawGone()).toBe(false);
});

test('a file that cannot be added disappears with the reason', async ({context}) => {
  const engine = contractEngine({shares: 'held'});
  const page = await launch(context, engine, {pickFile: async () => '/home/me/holiday.mov'});
  await createVault(page, 'pw');
  const sawGone = await watchFor(page, gone);
  await addFile(page, 'Media/Holiday', '/home/me/holiday.mov');
  await expect(detail(page).getByText(new RegExp(`^encrypting · 0%( · .+/s)?$`))).toBeVisible();
  engine.failShare('Media/Holiday', 'The disk is full.');
  await expect(treeKey(page, 'Media/Holiday')).toHaveCount(0);
  await expect(page.getByRole('status')).toHaveText('Could not add holiday.mov at Media/Holiday. The disk is full.');
  expect(await sawGone()).toBe(false);
});

test('replacing a file keeps the saved file in view with the replacement’s progress', async ({context}) => {
  const engine = contractEngine({shares: 'held'});
  let choice = '/home/me/first.bin';
  const page = await launch(context, engine, {pickFile: async () => choice});
  await createVault(page, 'pw');
  await addFile(page, 'Work/Archive', '/home/me/first.bin');
  engine.finishShare('Work/Archive');
  await expect(detail(page).getByText('first.bin', {exact:true})).toBeVisible();
  const sawGone = await watchFor(page, gone);
  choice = '/home/me/second.bin';
  // Replacing a file: Edit, take the old one off, attach the new one.
  await detail(page).getByRole('button', {name:'Edit', exact:true}).click();
  const form = page.locator('#detail form.editor');
  await form.getByRole('button', {name:'Remove first.bin', exact:true}).click();
  await form.getByRole('button', {name:'+ Add field', exact:true}).click();
  await form.getByRole('button', {name:'Attach a file', exact:true}).click();
  await expect(form.getByLabel('Attached files', {exact:true})).toContainText('second.bin');
  await form.getByRole('button', {name:'Save', exact:true}).click();
  engine.progress('Work/Archive', 61728);
  await expect(detail(page).getByText(new RegExp(`^encrypting · 50%( · .+/s)?$`))).toBeVisible();
  await expect(detail(page).getByText('first.bin', {exact:true})).toBeVisible();
  await expect(treeKey(page, 'Work/Archive')).toHaveAttribute('aria-label', 'Archive, file, replacing, 50%');
  engine.finishShare('Work/Archive');
  await expect(detail(page).getByText('second.bin', {exact:true})).toBeVisible();
  await expect(treeKey(page, 'Work/Archive')).toHaveAttribute('aria-label', 'Archive, file');
  expect(await sawGone()).toBe(false);
});
