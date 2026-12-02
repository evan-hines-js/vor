// The everyday password manager: a tree of vaults and folders, a sortable
// list of entries, and the picked entry beside it, each pane filling the
// window to its bottom. New entries are forms with labeled fields, never a
// document or a key path to type. Files are one
// type: opaque attachments alongside protected text fields.
import { test, expect } from '@playwright/test';
import { contractEngine } from './contract-engine.mjs';
import { clients } from './backend.mjs';
import { launch, createHome, createVault, treeKey, detail, more, typeField, fields, showVault, openFolder, newEntryInFolder, lock, unlock, startFrom } from './ui.mjs';

const list = page => page.locator('#entry-list');
const editor = page => page.locator('#detail form.editor');

async function newLogin(page, title, {username, password, folder}) {
  await page.getByRole('button', {name: 'New entry', exact: true}).click();
  await startFrom(page, 'Login');
  const form = editor(page);
  if (folder !== undefined) await form.getByLabel('Folder', {exact: true}).fill(folder);
  await form.getByLabel('Title', {exact: true}).fill(title);
  if (username !== undefined) await typeField(form, 'Username', username);
  if (password !== undefined) await typeField(form, 'Password', password);
  await form.getByRole('button', {name: 'Save', exact: true}).click();
}

// Pins sit above All; Recent is a separate view that never shifts All.
// Each row shows its username and its main action.
test('the list keeps pins above All and offers Recent without shifting All', async ({context}) => {
  const engine = contractEngine();
  const copied = [];
  let pick = '/Users/me/Desktop';
  const page = await launch(context, engine, {pickFile: async () => pick, writeClipboard: text => { copied.push(text); }});
  await createHome(page, 'pw');
  await engine.invoke({kind: 'set_value', vault: 'private', key: 'Bank', expected: [], value: fields({username: 'ada', password: 'bank secret', totp: 'JBSWY3DPEHPK3PXP'})});
  await engine.invoke({kind: 'set_value', vault: 'private', key: 'Work/Mail', expected: [], value: fields({email: 'ada@work', password: 'mail secret'})});
  await engine.invoke({kind: 'set_value', vault: 'private', key: 'Docs/Passport', expected: [], value: fields({}), attach: [{field: 'file', source: '/tmp/passport.pdf'}]});
  await expect(list(page).locator('.cell-title')).toHaveText(['Bank', 'Mail', 'Passport']);
  await expect(page.locator('#pinned-section')).toBeHidden();
  await expect(page.locator('#recent-section')).toBeHidden();
  // Each row: its shown username or email, and what it does at once.
  await expect(treeKey(page, 'Bank').locator('.row-sub')).toHaveText('ada');
  await expect(treeKey(page, 'Work/Mail').locator('.row-sub')).toHaveText('ada@work · Work');
  await expect(treeKey(page, 'Bank').locator('.row-action')).toHaveText(['Copy password', /^Copy code\d+s$/]);
  await expect(treeKey(page, 'Docs/Passport').locator('.row-action')).toHaveText(['Save a copy…']);
  engine.totp('246810', 30);
  const rowPositions = () => list(page).locator('.cell-title').evaluateAll(titles => titles.map(title => {
    const {x, y} = title.getBoundingClientRect();
    return {title: title.textContent, x, y};
  }));
  const beforeRecent = await rowPositions();
  await treeKey(page, 'Bank').getByRole('button', {name: 'Copy 2FA code of Bank', exact: true}).click();
  await expect.poll(() => copied).toEqual(['246810']);
  await treeKey(page, 'Work/Mail').getByRole('button', {name: 'Copy password of Mail', exact: true}).click();
  await expect.poll(() => copied).toEqual(['246810', 'mail secret']);
  await expect(page.locator('body')).not.toContainText('mail secret');
  // Recent never inserts a section above the list after a copy.
  await expect(page.locator('#recent-section')).toBeHidden();
  await expect.poll(rowPositions).toEqual(beforeRecent);
  await page.getByRole('button', {name: 'Recent', exact: true}).click();
  await expect(page.locator('#recent-section')).toBeVisible();
  await expect(page.locator('#all-section')).toBeHidden();
  // Copying and opening make an entry recent, the latest first.
  const recent = page.locator('#recent-list');
  await expect(recent.locator('.cell-title')).toHaveText(['Mail', 'Bank']);
  await page.getByRole('button', {name: 'All', exact: true}).click();
  await expect.poll(rowPositions).toEqual(beforeRecent);
  // A star pins an entry above All; it also remains in Recent.
  await treeKey(page, 'Work/Mail').getByRole('button', {name: 'Pin Mail', exact: true}).click();
  await expect(page.locator('#pinned-list .cell-title')).toHaveText(['Mail']);
  await expect(page.locator('#pinned-list').getByRole('button', {name: 'Pin Mail', exact: true})).toHaveAttribute('aria-pressed', 'true');
  await expect(recent.locator('.cell-title')).toHaveText(['Mail', 'Bank']);
  // Keyboard navigation follows visible rows across Pinned and All.
  const pinnedMail = page.locator('#pinned-list .row-open');
  await pinnedMail.focus();
  await page.keyboard.press('ArrowDown');
  await expect(list(page).getByRole('button', {name: 'Open Bank', exact: true})).toBeFocused();
  await page.keyboard.press('ArrowUp');
  await expect(pinnedMail).toBeFocused();
  await page.keyboard.press('End');
  await expect(list(page).getByRole('button', {name: 'Open Passport, file', exact: true})).toBeFocused();
  await page.keyboard.press('Home');
  await expect(pinnedMail).toBeFocused();
  // Save a copy opens the file's entry and asks past its warning.
  await treeKey(page, 'Docs/Passport').getByRole('button', {name: 'Save a copy of Passport', exact: true}).click();
  await expect(detail(page).getByText('save a copy of passport.pdf in /Users/me/Desktop?', {exact: true})).toBeVisible();
  await detail(page).getByRole('button', {name: 'Save copy', exact: true}).click();
  await expect(page.getByRole('status')).toHaveText('saved a copy ✧');
  await expect(recent.locator('.cell-title')).toHaveText(['Passport', 'Mail', 'Bank']);
  // Pins and recent entries are this device's own, and stay after a lock.
  await lock(page);
  await unlock(page, 'pw');
  await expect(page.locator('#pinned-list .cell-title')).toHaveText(['Mail']);
  await expect(recent.locator('.cell-title')).toHaveText(['Passport', 'Mail', 'Bank']);
  await page.locator('#pinned-list').getByRole('button', {name: 'Pin Mail', exact: true}).click();
  await expect(page.locator('#pinned-section')).toBeHidden();
  await expect(treeKey(page, 'Work/Mail').getByRole('button', {name: 'Pin Mail', exact: true})).toBeFocused();
  expect(engine.calls.filter(call => call.kind === 'set_pinned').map(call => call.pinned)).toEqual([true, false]);
  expect(engine.violations).toEqual([]);
});

test('a list refresh preserves the focused control when quick actions change', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createHome(page, 'pw');
  await engine.invoke({kind: 'set_value', vault: 'private', key: 'Bank', expected: [], value: fields({username: 'ada'})});
  const row = treeKey(page, 'Bank');
  const pin = row.getByRole('button', {name: 'Pin Bank', exact: true});
  await pin.focus();
  const current = (await engine.invoke({kind: 'list'})).private.entries.find(entry => entry.key === 'Bank');
  await engine.invoke({kind: 'set_value', vault: 'private', key: 'Bank',
    expected: current.versions.map(version => version.revision), value: fields({username: 'ada', password: 'new password'})});
  await expect(row.getByRole('button', {name: 'Copy password of Bank', exact: true})).toBeVisible();
  await expect(pin).toBeFocused();
  await page.keyboard.press('Space');
  await expect(pin).toHaveAttribute('aria-pressed', 'true');
  expect(engine.violations).toEqual([]);
});

test('a new home adds a login through the form and lists only its title and metadata', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createHome(page, 'pw');
  // Nothing asks for a document or a key path.
  await page.getByRole('button', {name: 'New entry', exact: true}).click();
  // New asks one question first: what kind of entry it is.
  const types = page.getByRole('region', {name: 'What are you adding?'});
  await expect(types.getByRole('button')).toHaveText([/^Login/, /^Card/, /^Note/, /^File/, /^Data/, /^Blank/]);
  await expect(types.getByRole('button', {name: 'Login', exact: true})).toBeFocused();
  await expect(page.locator('textarea.json, select, details')).toHaveCount(0);
  await startFrom(page, 'Blank');
  const form = editor(page);
  await expect(form.getByLabel('Key path', {exact: true})).toHaveCount(0);
  await expect(form.locator('.field-row')).toHaveCount(0);
  await expect(form.getByLabel('Title', {exact: true})).toBeFocused();
  await form.getByRole('button', {name: 'Cancel', exact: true}).click();
  await page.getByRole('button', {name: 'New entry', exact: true}).click();
  await startFrom(page, 'Login');
  await expect(form.getByLabel('Title', {exact: true})).toBeFocused();
  // A username is typed in the page; a password in the secure window.
  await expect(form.getByRole('textbox', {name: 'Username', exact: true})).toBeVisible();
  await expect(form.getByRole('button', {name: 'Type Username', exact: true})).toBeHidden();
  await expect(form.getByRole('button', {name: 'Type Password', exact: true})).toBeVisible();
  await expect(form.locator('.field-row .field-state').filter({visible: true})).toHaveText(['empty']);
  await form.getByRole('button', {name: 'Cancel', exact: true}).click();

  await newLogin(page, 'GitHub', {username: 'ada', password: 'hunter2'});
  const row = treeKey(page, 'GitHub');
  await expect(row).toBeVisible();
  await expect(row.locator('.cell-title')).toHaveText('GitHub');
  // The row shows its shown username under its title, and its main action.
  await expect(row.locator('.row-sub')).toHaveText('ada');
  await expect(row.getByRole('button', {name: 'Copy password of GitHub', exact: true})).toBeVisible();
  await expect(row).not.toContainText('hunter2');
  expect(engine.calls.filter(call => call.kind === 'set_value').at(-1)).toMatchObject({vault: 'private', key: 'GitHub', expected: []});
  expect(engine.savedFields('private', (await engine.invoke({kind: 'list'})).private.entries[0].versions[0].revision))
    .toEqual([{name: 'username', kind: 'plain', value: 'ada'}, {name: 'password', kind: 'secret', value: 'hunter2'}]);
  // The password never comes back to the page unless someone shows it.
  await expect(detail(page).getByLabel('password, hidden', {exact: true})).toBeVisible();
  await expect(detail(page)).not.toContainText('hunter2');

  // A new entry's folder is typed in its form; the folder chip narrows All to it.
  await newLogin(page, 'Mail', {username: 'ada@work', folder: 'Work'});
  await expect(treeKey(page, 'Work/Mail')).toBeVisible();
  expect(engine.calls.find(call => call.kind === 'entry_key' && call.title === 'Mail')).toMatchObject({folder: 'Work'});
  // The vault itself lists every entry in it, folders and all.
  await showVault(page, 'private');
  await expect(list(page).locator('[data-key]')).toHaveCount(2);
  await openFolder(page, 'Work');
  await expect(list(page).locator('[data-key]')).toHaveCount(1);
  await openFolder(page, '');
  await expect(list(page).locator('[data-key]')).toHaveCount(2);
  expect(engine.violations).toEqual([]);
});

test('copy the password, edit the entry and find it by search', async ({context}) => {
  const engine = contractEngine();
  const copied = [];
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: text => { copied.push(text); }});
  await createHome(page, 'pw');
  await newLogin(page, 'Bank', {username: 'ada', password: 'hunter2'});
  await treeKey(page, 'Bank').locator('.row-open').click();
  await detail(page).getByRole('button', {name: 'Copy password', exact: true}).click();
  await expect(page.getByRole('status')).toHaveText('copied ✧ i’ll clear it in 30 seconds');
  expect(copied).toEqual(['hunter2']);
  await expect(page.locator('body')).not.toContainText('hunter2');
  // Every field copies only through its own explicit control.
  await detail(page).getByRole('button', {name: 'Copy username', exact: true}).click();
  await expect.poll(() => copied.at(-1)).toBe('ada');
  await page.keyboard.press('ControlOrMeta+B');
  await page.keyboard.press('ControlOrMeta+C');
  expect(copied).toEqual(['hunter2', 'ada']);

  await detail(page).getByRole('button', {name: 'Edit', exact: true}).click();
  await typeField(editor(page), 'Username', 'ada.lovelace');
  await editor(page).getByRole('button', {name: 'Save', exact: true}).click();
  await expect(treeKey(page, 'Bank').locator('.row-sub')).toHaveText('ada.lovelace');
  // An unchanged password is kept by the app without reaching the page.
  expect(engine.calls.filter(call => call.kind === 'set_value').at(-1).value.fields).toEqual([
    {name: 'username', kind: 'plain', value: 'ada.lovelace'}, {name: 'password', kind: 'secret', kept: 'password'}]);

  await newLogin(page, 'Garden shed', {username: 'fern'});
  await page.keyboard.press('ControlOrMeta+F');
  await expect(page.getByLabel('Search entries', {exact: true})).toBeFocused();
  await page.keyboard.type('Bank');
  await expect(treeKey(page, 'Bank')).toBeVisible();
  await expect(treeKey(page, 'Garden shed')).toHaveCount(0);
  await page.getByLabel('Search entries', {exact: true}).fill('');
  await expect(treeKey(page, 'Garden shed')).toBeVisible();

  // All lists every entry by title.
  await expect(list(page).locator('.cell-title')).toHaveText(['Bank', 'Garden shed']);

  // Ctrl/Cmd+N starts a new entry, and Esc goes back.
  await page.keyboard.press('ControlOrMeta+N');
  await expect(page.getByRole('region', {name: 'What are you adding?'})).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.getByRole('region', {name: 'What are you adding?'})).toHaveCount(0);
  expect(engine.violations).toEqual([]);
});

test('a file entry is a title and one attached file, and any entry can attach more', async ({context}) => {
  const engine = contractEngine();
  let pick = '/home/me/notes.pdf';
  const page = await launch(context, engine, {pickFile: async () => pick, writeClipboard: () => {}});
  await createVault(page, 'pw');
  await page.getByRole('button', {name: 'New entry', exact: true}).click();
  await startFrom(page, 'File');
  await editor(page).getByLabel('Title', {exact: true}).fill('Notes');
  await expect(editor(page).getByLabel('Attached files', {exact: true})).toContainText('notes.pdf');
  await editor(page).getByRole('button', {name: 'Save', exact: true}).click();
  await expect(treeKey(page, 'Notes')).toBeVisible();
  expect(engine.calls.find(call => call.kind === 'set_value' && call.key === 'Notes')).toEqual({kind: 'set_value', vault: {shared: 0}, key: 'Notes', value: {fields: [], files: []}, attach: [{field: 'file', source: '/home/me/notes.pdf'}], expected: []});

  // A login takes a file of its own through + add field.
  pick = '/home/me/recovery.txt';
  await page.getByRole('button', {name: 'New entry', exact: true}).click();
  await startFrom(page, 'Login');
  await editor(page).getByLabel('Title', {exact: true}).fill('Mail');
  await typeField(editor(page), 'Username', 'ada');
  await editor(page).getByRole('button', {name: '+ Add field', exact: true}).click();
  await editor(page).getByRole('button', {name: 'Attach a file', exact: true}).click();
  await editor(page).getByRole('button', {name: 'Save', exact: true}).click();
  await expect(treeKey(page, 'Mail')).toBeVisible();
  await expect(detail(page).getByLabel('File: recovery.txt', {exact: true})).toBeVisible();
  // Editing the text keeps the file as it is.
  await detail(page).getByRole('button', {name: 'Edit', exact: true}).click();
  await typeField(editor(page), 'Username', 'lovelace');
  await editor(page).getByRole('button', {name: 'Save', exact: true}).click();
  const saved = engine.calls.filter(call => call.kind === 'set_value' && call.key === 'Mail').at(-1);
  expect(saved.value.files).toEqual([{kept: 'file'}]);
  expect(saved.attach).toBeUndefined();
  await expect(detail(page).getByLabel('File: recovery.txt', {exact: true})).toBeVisible();
  expect(engine.violations).toEqual([]);
});

// The panes fill the window: at a desktop window three side by side, each
// reaching the bottom; at phone width one at a time, with Back.
for (const [width, height] of [[1280, 800], [360, 740]]) {
  test(`the panes fill a ${width}x${height} window`, async ({context}) => {
    const engine = contractEngine();
    const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
    await page.setViewportSize({width, height});
    await createHome(page, 'pw');
    // An empty vault says so, kindly, in the middle of the list.
    await expect(page.locator('.list-pane .empty-state')).toContainText('nothing tucked away yet');
    for (let i = 0; i < 40; i++) {
      await engine.invoke({kind: 'set_value', vault: 'private', key: `Entry ${String(i).padStart(2, '0')}`, expected: [], value: fields({username: `user${i}`, password: 'pw'})});
    }
    await page.evaluate(() => refreshNow());
    await expect(treeKey(page, 'Entry 39')).toBeAttached();
    const bottom = (await page.locator('main').boundingBox()).y + (await page.locator('main').boundingBox()).height;
    const scrolls = await page.evaluate(() => document.scrollingElement.scrollHeight > innerHeight + 1 || document.scrollingElement.scrollWidth > innerWidth + 1);
    expect(scrolls).toBe(false);
    if (width > 700) {
      const panes = ['.list-pane', '.pane'];
      const boxes = await Promise.all(panes.map(pane => page.locator(pane).boundingBox()));
      for (const box of boxes) expect(Math.abs(box.y + box.height - bottom)).toBeLessThanOrEqual(24);
      expect(boxes[0].x + boxes[0].width).toBeLessThanOrEqual(boxes[1].x);
      // The list scrolls inside itself; nothing else moves.
      expect(await page.locator('.list-scroll').evaluate(node => node.scrollHeight > node.clientHeight)).toBe(true);
      await expect(detail(page).locator('.empty-state')).toContainText('nothing picked yet');
      await treeKey(page, 'Entry 03').locator('.row-open').click();
      await expect(detail(page).locator('.entry-head')).toHaveAttribute('data-key', 'Entry 03');
      await expect(page.locator('.list-pane')).toBeVisible();
    } else {
      await expect(page.locator('.list-pane')).toBeVisible();
      await expect(page.locator('.pane')).toBeHidden();
      await treeKey(page, 'Entry 03').locator('.row-open').click();
      await expect(detail(page).locator('.entry-head')).toHaveAttribute('data-key', 'Entry 03');
      await expect(page.locator('.list-pane')).toBeHidden();
      const crumbs = page.getByRole('navigation', {name: 'You are here'});
      await expect(crumbs.getByRole('button', {name: 'Back', exact: true})).toBeVisible();
      const pane = await page.locator('.pane').boundingBox();
      expect(pane.width).toBeGreaterThan(width - 40);
      await crumbs.getByRole('button', {name: 'Back', exact: true}).click();
      await expect(page.locator('.list-pane')).toBeVisible();
    }
    expect(engine.violations).toEqual([]);
  });
}

test('a real client adds a login through the form, lists it, and finds it by search', async ({browser}) => {
  const run = await clients(browser, ['ada']);
  try {
    const page = await launch(run.contexts[0], run.engines[0], {pickFile: async () => null, writeClipboard: () => {}});
    await createHome(page, 'correct horse');
    await newLogin(page, 'GitHub', {username: 'ada', password: 'hunter2'});
    // A shown field is found by search; a hidden one never is.
    await page.getByLabel('Search entries', {exact: true}).fill('hunter2');
    await expect(treeKey(page, 'GitHub')).toHaveCount(0);
    await page.getByLabel('Search entries', {exact: true}).fill('ada');
    await expect(treeKey(page, 'GitHub')).toBeVisible();
    await page.getByLabel('Search entries', {exact: true}).fill('github');
    await expect(treeKey(page, 'GitHub')).toBeVisible();
    await page.getByLabel('Search entries', {exact: true}).fill('nobody');
    await expect(treeKey(page, 'GitHub')).toHaveCount(0);
  } finally {
    await run.close();
  }
});

test('the advanced places stay in the More menu', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  for (const name of ['Members', 'Bridges', 'Security keys', 'Import from KeePass', 'Forget this home']) {
    await expect(page.locator('#vault-screen').getByRole('button', {name, exact: true})).toHaveCount(0);
  }
  await more(page, 'Security keys');
  await expect(page.getByRole('dialog', {name: 'security keys'})).toBeVisible();
});

test('folder names reach the Rust byte boundary without UTF-16 truncation', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createHome(page, 'pw');
  const form = await newEntryInFolder(page, 'é'.repeat(129));
  const field = form.getByLabel('Folder', {exact:true});
  const tooManyBytes = 'é'.repeat(129);
  await expect(field).toHaveValue(tooManyBytes);
  await form.getByLabel('Title', {exact:true}).fill('x');
  await form.getByRole('button', {name:'+ Add field', exact:true}).click();
  await form.getByRole('button', {name:'Add notes', exact:true}).click();
  await typeField(form, 'Notes', 'hello');
  await form.getByRole('button', {name:'Save', exact:true}).click();
  await expect(form.locator('.field-error').first()).toHaveText('Keep the folder and title together to 256 bytes or fewer.');
  expect(engine.calls.filter(call => call.kind === 'entry_key').at(-1).folder).toBe(tooManyBytes);
  const fits = 'f'.repeat(129);
  await field.fill(fits);
  await form.getByRole('button', {name:'Save', exact:true}).click();
  await expect(treeKey(page, `${fits}/x`)).toBeVisible();
});
