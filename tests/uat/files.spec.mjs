import { test, expect } from '@playwright/test';
import { mkdtemp, writeFile, unlink, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { backend } from './backend.mjs';
import { launch, createVault, unlock, lock, treeKey, detail, newEntryIn, showVault, startFrom } from './ui.mjs';

test('a file is an attachment: store it, see it listed as a file, restart, and replace it by editing', async ({browser}) => {
  test.setTimeout(120000);
  const home = await mkdtemp(join(tmpdir(), 'vor-files-'));
  const source = join(home, 'opaque.bin');
  const bytes = Buffer.from(Array.from({length:131091}, (_, i) => i % 256));
  await writeFile(source, bytes);
  let engine = backend(home), context = await browser.newContext();
  let choice = null;
  const picker = {pickFile: async command => {
    expect(command).toBe('choose_file');
    return typeof choice === 'function' ? choice(command) : choice;
  }};
  const key = 'Travel/Archive';
  try {
    let page = await launch(context, engine, picker);
    await test.step('Create a vault and store an opaque file as a new entry', async () => {
      await createVault(page, 'file vault password');
      // A chooser closed without a file attaches nothing.
      const form = await newEntryIn(page, key, 'File');
      await form.getByLabel('Title', {exact:true}).fill('Archive');
      await expect(form.getByRole('button', {name:'Type Password', exact:true})).toHaveCount(0);
      await expect(form.getByLabel('Attached files', {exact:true})).toBeEmpty();
      choice = source;
      await form.getByRole('button', {name:'+ Add field', exact:true}).click();
      await form.getByRole('button', {name:'Attach a file', exact:true}).click();
      await expect(form.getByLabel('Attached files', {exact:true})).toContainText('opaque.bin');
      // The page never says the new entry is gone while its file encrypts.
      await page.evaluate(() => {
        window.vorSawGone = false;
        new MutationObserver(() => { if (document.body.textContent.includes('no longer in the vault')) window.vorSawGone = true; })
          .observe(document.body, {childList:true, subtree:true, characterData:true});
      });
      await page.getByRole('button', {name:'Save', exact:true}).click();
      await expect(detail(page).locator('.entry-head')).toHaveAttribute('data-key', key);
      await expect(treeKey(page, key)).toHaveAttribute('aria-label', 'Archive, file', {timeout:15000});
      await expect(page.getByRole('status')).toHaveText(`saved ${key} ✧`, {timeout:15000});
      expect(await page.evaluate(() => window.vorSawGone)).toBe(false);
      await expect(detail(page).getByText('opaque.bin', {exact:true})).toBeVisible();
      await expect(detail(page).getByText('131 KB (131,091 bytes)', {exact:true})).toBeVisible();
      await expect(detail(page).getByRole('button', {name:/^Show/})).toHaveCount(0);
      await expect(page.locator('#detail iframe, #detail img, #detail video, #detail object, #detail embed')).toHaveCount(0);
      const entry = (await engine.invoke({kind:'list'})).shared[0].entries.find(row => row.key === key);
      expect(entry.versions).toHaveLength(1);
      expect(entry.versions[0]).toMatchObject({kind:'value', files:[{name:'opaque.bin', size:bytes.length}]});
      await expect(engine.invoke({kind:'reveal', vault: {shared: 0}, revision:entry.versions[0].revision})).rejects.toThrow();
      await unlink(source);
    });
    await test.step('Lock, restart, and unlock; the file is still listed', async () => {
      await lock(page);
      await expect(page.getByRole('region', {name:'File tasks'})).toBeHidden();
      await context.close(); await engine.stop();
      engine = backend(home); context = await browser.newContext(); page = await launch(context, engine, picker);
      await unlock(page, 'file vault password');
      await showVault(page, 'shared');
      await expect(treeKey(page, key)).toHaveAttribute('aria-label', 'Archive, file');
    });
    await test.step('Replacing a file is an edit: take the old one off, attach the new one, save', async () => {
      await treeKey(page, key).locator('.row-open').click();
      const replacement = join(home, 'replacement.bin');
      await writeFile(replacement, 'a different opaque file');
      choice = replacement;
      await detail(page).getByRole('button', {name:'Edit', exact:true}).click();
      const form = page.locator('#detail form.editor');
      await form.getByRole('button', {name:'Remove opaque.bin', exact:true}).click();
      await form.getByRole('button', {name:'+ Add field', exact:true}).click();
      await form.getByRole('button', {name:'Attach a file', exact:true}).click();
      await expect(form.getByLabel('Attached files', {exact:true})).toContainText('replacement.bin');
      expect((await engine.invoke({kind:'list'})).shared[0].entries.find(row => row.key === key).versions[0].files[0].name).toBe('opaque.bin');
      await form.getByRole('button', {name:'Save', exact:true}).click();
      await expect(detail(page).getByText('replacement.bin', {exact:true})).toBeVisible({timeout:15000});
      await expect.poll(async () => (await engine.invoke({kind:'list'})).shared[0].entries.find(row => row.key === key).versions, {timeout:15000})
        .toMatchObject([{kind:'value', files:[{name:'replacement.bin'}]}]);
    });
    await test.step('Finished tasks clear themselves', async () => {
      await expect(page.getByRole('status')).toHaveText(`saved ${key} ✧`, {timeout:15000});
      await expect(page.locator('#file-jobs')).toBeHidden();
      await expect(detail(page).getByRole('button', {name:'Dismiss', exact:true})).toHaveCount(0);
    });
    await test.step('A chooser completed after lock cannot fill a path or start work', async () => {
      let release;
      choice = () => new Promise(resolve => { release = resolve; });
      const form = await newEntryIn(page, 'Late/File', 'File');
      await form.getByLabel('Title', {exact:true}).fill('File');
      await expect.poll(() => typeof release).toBe('function');
      await lock(page);
      release(join(home, 'replacement.bin'));
      await unlock(page, 'file vault password');
      await page.getByRole('button', {name:'New entry', exact:true}).click();
      await startFrom(page, 'Blank');
      await expect(page.locator('#detail form.editor').getByLabel('Attached files', {exact:true})).toBeEmpty();
      expect((await engine.invoke({kind:'list'})).shared[0].entries.map(row => row.key)).not.toContain('Late/File');
    });
    if (process.env.PWDEBUG === '1') await page.pause();
  } finally {
    await context.close(); await engine.stop(); await rm(home, {recursive:true, force:true});
  }
});
