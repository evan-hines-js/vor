import { test, expect } from '@playwright/test';
import { mkdir, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { clients } from './backend.mjs';
import { launch, createHome, more, saveSecret, detail, treeKey, revealField } from './ui.mjs';

const offlineDialog = page => page.getByRole('dialog', {name: 'offline computer'});
const bundlesDialog = page => page.getByRole('dialog', {name: 'bundles'});
const stepHeading = (page, name) => offlineDialog(page).getByRole('heading', {name, exact: true});

// Two desktops, two homes, one USB stick between them. One offers to pair
// and the other answers, each following three steps that say what to do on
// each computer; the answering side's step survives closing the dialog.
// Both screens show the same code before the person names the other
// computer. Then an entry goes across: sent, carried, read and kept.
test('two desktops pair through the offline computer steps, then carry an entry across and keep it', async ({browser}) => {
  test.setTimeout(180000);
  const run = await clients(browser, ['pairing-a', 'pairing-b']);
  const {session, engines, contexts} = run;
  try {
    const drive = join(session, 'drive');
    await mkdir(drive, {recursive: true});
    // Each desk's folder picker gives the stick; its file picker gives the
    // bundle the test last put in front of it.
    const next = [null, null];
    const pages = await Promise.all(contexts.map((context, i) => launch(context, engines[i], {
      pickFile: command => command === 'choose_folder' ? drive : next[i],
    })));
    const [a, b] = pages;
    await createHome(a, 'desk a password');
    await createHome(b, 'desk b password');
    const onDrive = async () => (await readdir(drive)).filter(name => !name.endsWith('.partial')).map(name => join(drive, name));
    // Save what `scope` offers on the stick, and hand it to desk `to`'s picker.
    const carry = async (scope, to) => {
      const before = new Set(await onDrive());
      await scope.getByRole('button', {name: 'Save to a USB stick…', exact: true}).click();
      await expect(scope.getByText(/^Saved as /)).toBeVisible();
      next[to] = (await onDrive()).find(path => !before.has(path));
      expect(next[to]).toBeTruthy();
    };

    await test.step('desk a makes the offer and carries it', async () => {
      await more(a, 'Offline computer');
      await offlineDialog(a).getByRole('button', {name: 'pair an offline computer', exact: true}).click();
      await expect(stepHeading(a, 'step 1 of 3 · carry the offer')).toBeVisible();
      await expect(a.locator('#tray')).toHaveText('1 to carry');
      await carry(offlineDialog(a), 1);
      await offlineDialog(a).getByRole('button', {name: 'Next step', exact: true}).click();
      await expect(stepHeading(a, 'step 2 of 3 · bring the answer back')).toBeVisible();
    });

    await test.step('desk b reads the offer, and its step survives closing the dialog', async () => {
      await more(b, 'Offline computer');
      await offlineDialog(b).getByRole('button', {name: 'I have an offer from my other computer', exact: true}).click();
      await expect(stepHeading(b, 'step 1 of 3 · read the offer')).toBeVisible();
      await offlineDialog(b).getByRole('button', {name: 'Read from a USB stick…', exact: true}).click();
      await expect(stepHeading(b, 'step 2 of 3 · carry the answer back')).toBeVisible();
      await b.getByRole('button', {name: 'Close offline computer', exact: true}).click();
      await expect(offlineDialog(b)).toBeHidden();
      await more(b, 'Offline computer');
      await expect(stepHeading(b, 'step 2 of 3 · carry the answer back')).toBeVisible();
      await carry(offlineDialog(b), 0);
      await offlineDialog(b).getByRole('button', {name: 'Next step', exact: true}).click();
      await expect(stepHeading(b, 'step 3 of 3 · compare codes')).toBeVisible();
    });

    await test.step('desk a reads the answer, and both compare one code', async () => {
      await offlineDialog(a).getByRole('button', {name: 'Read from a USB stick…', exact: true}).click();
      await expect(stepHeading(a, 'step 3 of 3 · compare codes')).toBeVisible();
      const codes = await Promise.all(pages.map(page => offlineDialog(page).locator('.big-code').textContent()));
      expect(codes[0]).toMatch(/^\d{4}( \d{4}){5}$/);
      expect(codes[1]).toBe(codes[0]);
      for (const [page, name] of [[a, 'desk b'], [b, 'desk a']]) {
        const dialog = offlineDialog(page);
        await expect(dialog.getByText('Press the same button on the other computer too.', {exact: true})).toBeVisible();
        await dialog.getByLabel('what do you call that computer?', {exact: true}).fill(name);
        await dialog.getByRole('button', {name: 'The codes are the same', exact: true}).click();
        await expect(dialog.getByRole('heading', {name: 'what now?', exact: true})).toBeVisible();
        await expect(dialog.getByRole('list', {name: 'Paired computers'}).getByRole('heading', {name, exact: true})).toBeVisible();
        await expect(page.locator('#tray')).toBeHidden();
        await page.getByRole('button', {name: 'Close offline computer', exact: true}).click();
      }
      for (const engine of engines) {
        const {computers} = await engine.invoke({kind: 'computers'});
        expect(computers.map(computer => computer.status)).toEqual(['paired']);
      }
    });

    await test.step('desk a sends an entry and carries it from the tray', async () => {
      await saveSecret(a, 'Wifi', 'hunter2');
      await detail(a).getByRole('button', {name: 'Send to desk b…', exact: true}).click();
      const dialog = bundlesDialog(a);
      await expect(dialog.getByRole('heading', {name: 'to carry to desk b', exact: true})).toBeVisible();
      await expect(a.locator('#tray')).toHaveText('1 to carry');
      const row = dialog.getByRole('listitem').filter({hasText: 'A copy of “Wifi”, for desk b.'});
      await carry(row, 1);
      await a.getByRole('button', {name: 'Close bundles', exact: true}).click();
    });

    await test.step('desk b reads what desk a sent and keeps it', async () => {
      await more(b, 'Offline computer');
      const card = offlineDialog(b).getByRole('list', {name: 'Paired computers'}).getByRole('listitem').filter({hasText: 'desk a'});
      await card.getByRole('button', {name: 'Read what it sent…', exact: true}).click();
      const dialog = bundlesDialog(b);
      await expect(dialog.getByRole('heading', {name: 'came in from desk a', exact: true})).toBeVisible();
      await dialog.getByRole('button', {name: 'Read from a USB stick…', exact: true}).click();
      const row = dialog.getByRole('listitem').filter({hasText: 'A copy of “Wifi”, from desk a.'});
      await expect(b.locator('#tray')).toHaveText('1 came in');
      await row.getByRole('button', {name: 'Keep a copy…', exact: true}).click();
      await row.getByRole('button', {name: 'Keep this copy', exact: true}).click();
      await expect(b.getByRole('status')).toHaveText('kept ✧ Wifi is in your private vault.');
      await expect(row).toHaveCount(0);
      await expect(b.locator('#tray')).toBeHidden();
      await b.getByRole('button', {name: 'Close bundles', exact: true}).click();
      await expect(treeKey(b, 'Wifi')).toBeAttached();
      expect(await revealField(b, 'Wifi')).toBe('hunter2');
    });
  } finally {
    await run.close();
  }
});
