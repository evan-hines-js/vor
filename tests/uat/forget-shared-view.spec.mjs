// Removing one shared identity must retire its view, even while the home stays open.
import { test, expect } from '@playwright/test';
import { contractEngine } from './contract-engine.mjs';
import { launch, createVault, startFrom, detail, showVault, vaultPage, types, startShared } from './ui.mjs';

test('a removed shared vault wipes its draft before Personal is shown', async ({context}) => {
  const engine = contractEngine();
  const answer = engine.invoke;
  let removed = false;
  engine.invoke = async request => {
    const reply = await answer(request);
    if (removed && reply?.kind === 'directory') reply.shared = [];
    return reply;
  };
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  await page.getByRole('button', {name: 'New entry', exact: true}).click();
  await startFrom(page, 'Blank');
  const title = page.getByLabel('Title', {exact: true});
  await title.fill('Retired vault draft');
  // Keep the detached node so removing the editor without wiping it fails too.
  const entered = await title.elementHandle();
  removed = true;
  await expect(title).toBeHidden();
  expect(await entered.evaluate(node => node.value)).toBe('');
  await expect(page.getByRole('heading', {name: 'nothing tucked away yet ✧', exact: true})).toBeVisible();
  await expect(detail(page).getByRole('button', {name: 'Save', exact: true})).toHaveCount(0);
  expect(engine.calls.filter(call => call.kind === 'set_value')).toEqual([]);
  expect(engine.violations).toEqual([]);
});

test('removing another vault preserves the Personal draft', async ({context}) => {
  const engine = contractEngine();
  const answer = engine.invoke;
  let removed = false;
  engine.invoke = async request => {
    const reply = await answer(request);
    if (removed && reply?.kind === 'directory') reply.shared = [];
    return reply;
  };
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  await showVault(page, 'private');
  await page.getByRole('button', {name: 'New entry', exact: true}).click();
  await startFrom(page, 'Blank');
  const title = page.getByLabel('Title', {exact: true});
  await title.fill('Keep my Personal draft');
  removed = true;
  await expect.poll(() => page.evaluate(() => sharedVaults().length)).toBe(0);
  await expect(title).toBeVisible();
  await expect(title).toHaveValue('Keep my Personal draft');
  expect(engine.calls.filter(call => call.kind === 'set_value')).toEqual([]);
  expect(engine.violations).toEqual([]);
});

test('removing a vault closes and clears its Members dialog', async ({context}) => {
  const engine = contractEngine();
  const answer = engine.invoke;
  let removed = false;
  engine.invoke = async request => {
    const reply = await answer(request);
    if (removed && reply?.kind === 'directory') reply.shared = [];
    return reply;
  };
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  await page.getByRole('button', {name: 'Members', exact: true}).click();
  const dialog = page.getByRole('dialog', {name: /^people in/});
  await expect(dialog).toBeVisible();
  await expect(page.locator('#member-list > li')).toHaveCount(2);
  removed = true;
  await expect(dialog).toBeHidden();
  await expect(page.locator('#member-list')).toBeEmpty();
  expect(engine.violations).toEqual([]);
});

test('forgetting one offline shared vault keeps Personal and frees its slot', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  await vaultPage(page);
  await page.getByRole('button', {name: 'Forget this shared vault', exact: true}).click();
  const dialog = page.getByRole('alertdialog');
  await expect(dialog).toContainText('Old backups can still hold membership until removal is approved');
  await expect(dialog.getByRole('button', {name: 'Keep this shared vault', exact: true})).toBeFocused();
  await types(page, 'pw');
  await dialog.getByRole('button', {name: 'Forget this shared vault on this device', exact: true}).click();
  await expect(dialog).toBeHidden();
  await expect.poll(() => page.evaluate(() => sharedVaults().length)).toBe(0);
  await expect(page.getByRole('status')).toContainText('Membership removal is not confirmed');
  await startShared(page);
  await expect.poll(() => page.evaluate(() => sharedVaults().map(sharedNumber))).toEqual([1]);
  engine.incoming({shared: 1}, 'Replacement file', 'new.txt');
  const listed = await engine.invoke({kind: 'list'});
  expect(listed.shared[0].entries.map(entry => entry.key)).toContain('Replacement file');
  expect(() => engine.incoming({shared: 0}, 'Stale file', 'old.txt')).toThrow();
  expect(engine.calls.some(call => call.kind === 'forget_home' || call.kind === 'go_online')).toBe(false);
  expect(engine.violations).toEqual([]);
});
