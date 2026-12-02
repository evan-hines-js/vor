// "This computer": each time a vault opens, Vor checks what this computer
// may write of its memory to disk. A computer that can write it
// unencrypted, or one that slept before Vor finished locking, gets a plain
// banner until the vault locks; More › This computer lists each finding.
import { test, expect } from '@playwright/test';
import { contractEngine } from './contract-engine.mjs';
import { launch, createVault, more } from './ui.mjs';

const EXPOSED = 'This computer can write Vor\'s memory to its disk unencrypted. Use zram, or swap encrypted with a new random key at each boot, and turn off hibernation.';
const SLEPT = 'Your computer went to sleep before Vor finished locking.';

test('a safe computer opens quietly and lists what was checked', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  await expect.poll(() => engine.calls.filter(call => call.kind === 'computer_check').length).toBe(1);
  await expect(page.locator('#computer-note')).toBeHidden();
  await more(page, 'This computer');
  const dialog = page.getByRole('dialog', {name: 'this computer'});
  await expect(dialog.getByText('Vor\'s memory stays out of swap on this computer.', {exact: true})).toBeVisible();
  await expect(dialog.getByRole('listitem')).toHaveText(['Vor and its window run in a group the system never swaps.', 'This computer has no swap.', 'Hibernation is off.']);
  await dialog.getByRole('button', {name: 'Done', exact: true}).click();
  await expect(dialog).toBeHidden();
  expect(engine.violations).toEqual([]);
});

test('an exposed computer, and sleep before the lock finished, show a banner until the vault locks', async ({context}) => {
  const engine = contractEngine();
  const exposed = {invoke: async request => {
    if (request.kind === 'computer_check') {
      await engine.invoke(request);
      return {kind: 'computer', exposed: true, summary: EXPOSED, findings: ['/swap.img: swap written to the disk unencrypted.'], sleep: SLEPT};
    }
    return engine.invoke(request);
  }};
  const page = await launch(context, exposed, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  await expect(page.locator('#computer-note')).toHaveText(`${SLEPT} ${EXPOSED}`);
  await page.getByRole('button', {name: 'Lock', exact: true}).click();
  await expect(page.locator('#computer-note')).toBeHidden();
  expect(engine.violations).toEqual([]);
});
