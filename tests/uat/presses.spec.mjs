// A press is one click: a directory update landing between pressing a
// control and letting go of it never swallows that click.
import { test, expect } from '@playwright/test';
import { contractEngine } from './contract-engine.mjs';
import { launch, createVault, treeKey, detail, saveEntry, fields, vaultPage, more } from './ui.mjs';

// Press `target` down, let the page apply `polls` directory refreshes that
// carry `change`, then let go.
async function pressThrough(page, engine, target, change, polls = 2) {
  const box = await target.boundingBox();
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  await page.mouse.down();
  await change();
  const lists = engine.calls.filter(call => call.kind === 'list').length;
  await expect.poll(() => engine.calls.filter(call => call.kind === 'list').length, {timeout: 10000}).toBeGreaterThanOrEqual(lists + polls);
  await page.mouse.up();
}

const entryHead = page => page.locator('#detail .entry-head');

test('late history preserves a deletion confirmation, but a new revision retires it', async ({context}) => {
  const engine = contractEngine();
  const answer = engine.invoke;
  let release, hold = false;
  const history = new Promise(resolve => { release = resolve; });
  engine.invoke = async request => {
    const reply = await answer(request);
    if (hold && request.kind === 'history' && request.key === 'Mail') await history;
    return reply;
  };
  const page = await launch(context, engine);
  await createVault(page, 'press');
  await saveEntry(page, 'Mail', {username: 'ada'});
  await saveEntry(page, 'Bank', {username: 'grace'});
  hold = true;
  await treeKey(page, 'Mail').locator('.row-open').click();
  await detail(page).getByRole('button', {name: 'Delete…', exact: true}).click();
  const confirm = detail(page).getByRole('button', {name: 'Delete entry', exact: true});
  const original = await confirm.elementHandle();
  release();
  await expect(detail(page).getByRole('button', {name: /^History/})).toContainText('no earlier versions');
  expect(await original.evaluate(node => node.isConnected)).toBe(true);
  const entry = (await engine.invoke({kind: 'list'})).shared[0].entries.find(entry => entry.key === 'Mail');
  await engine.invoke({kind: 'set_value', vault: {shared: 0}, key: 'Mail', expected: entry.revisions, value: fields({username: 'changed elsewhere'})});
  await expect(confirm).toBeHidden();
  expect(engine.calls.filter(call => call.kind === 'delete')).toEqual([]);
  await detail(page).getByRole('button', {name: 'Delete…', exact: true}).click();
  await confirm.click();
  await expect(treeKey(page, 'Mail')).toHaveCount(0);
  expect(engine.violations).toEqual([]);
});

test('a list row opens on one press while syncs bring new entries', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'press');
  await saveEntry(page, 'Mail', {username: 'ada', password: 'secret'});
  await saveEntry(page, 'Bank', {username: 'ada', password: 'other'});
  await expect(entryHead(page)).toHaveAttribute('data-key', 'Bank');
  let count = 0;
  await pressThrough(page, engine, treeKey(page, 'Mail'), async () => { engine.incoming({shared: 0}, `arrived ${++count}`, 'a.bin'); });
  await expect(entryHead(page)).toHaveAttribute('data-key', 'Mail');
  expect(engine.violations).toEqual([]);
});

test('Edit opens on one press while the entry changes on another device', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'press');
  await saveEntry(page, 'Mail', {username: 'ada', password: 'secret'});
  const edit = detail(page).getByRole('button', {name: 'Edit', exact: true});
  const reads = () => engine.calls.filter(call => call.kind === 'entry').length;
  const before = reads();
  await pressThrough(page, engine, edit, async () => {
    const entry = (await engine.invoke({kind: 'list'})).shared[0].entries.find(other => other.key === 'Mail');
    await engine.invoke({kind: 'set_value', vault: {shared: 0}, key: 'Mail', value: fields({username: 'grace'}), expected: entry.revisions});
  });
  // The press opened the editor for the version it was pressed on.
  await expect.poll(reads).toBeGreaterThan(before);
});

test('Close members works on one press while the members list refreshes', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'press');
  await more(page, 'Members');
  const dialog = page.getByRole('dialog', {name: 'people in this vault'});
  await expect(dialog).toBeVisible();
  const members = engine.calls.filter(call => call.kind === 'members').length;
  await pressThrough(page, engine, dialog.getByRole('button', {name: 'Close members', exact: true}), async () => {});
  expect(engine.calls.filter(call => call.kind === 'members').length).toBeGreaterThan(members);
  await expect(dialog).toBeHidden();
  expect(engine.violations).toEqual([]);
});

// Native window activation is covered by acceptFirstMouse in the desktop
// configuration. Here a delayed background read must not swallow Sync.
test('Sync is sent once when a background refresh arrives during its first press', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createVault(page, 'press');
  await vaultPage(page);
  await page.getByRole('button', {name: 'Go online', exact: true}).click();
  const syncs = () => engine.calls.filter(call => call.kind === 'sync').length;
  const before = syncs();
  await pressThrough(page, engine, page.locator('#sync'), async () => {
    engine.incoming({shared: 0}, 'arrived while away', 'a.bin');
  });
  await expect.poll(syncs).toBe(before + 1);
  await expect(page.locator('#sync')).toBeEnabled();
  expect(engine.violations).toEqual([]);
});
