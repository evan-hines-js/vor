// The entry editor and view: secret fields masked until shown, names of the
// person's own fields editable, the key path shown once, and a tree drawn
// without emoji.
import { test, expect } from '@playwright/test';
import { contractEngine } from './contract-engine.mjs';
import { launch, createVault, treeKey, detail, startFrom, typeField, reads, shownLast, fieldState, fields, newEntryInFolder, showVault, approves } from './ui.mjs';

const versionsTab = page => detail(page).getByRole('button', {name: /^History/});
const versionList = page => detail(page).getByRole('listbox', {name: 'Versions'});
const editor = page => detail(page).locator('form.editor');
// The state an editor field row says it is in: empty, typed ✓ or unchanged.
// Press the Show button `name` in `scope`: resolves to what the secure window showed.
async function shows(scope, name) {
  const show = scope.getByRole('button', {name, exact: true});
  await reads(scope.page());
  await show.click();
  await expect(show).toBeEnabled();
  return shownLast(scope.page());
}

// A refused save says its own reason and that the draft is still here; only
// a save refused because the entry changed since it was reviewed asks to
// review its current versions.
test('a refused save says only its own reason, and asks for a review only when the entry changed', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  await page.getByRole('button', {name:'New entry', exact:true}).click();
  await startFrom(page, 'Login');
  await page.getByLabel('Title', {exact:true}).fill('Work/Email');
  await typeField(editor(page), 'Password', 'hunter2');
  await page.getByRole('button', {name:'Save', exact:true}).click();
  await expect(detail(page).locator('.field-error').first()).toHaveText('A name can’t contain “/”. Type its folder in the Folder field.');
  await expect(fieldState(editor(page), 'Password')).toHaveText('typed ✓');
  expect(await shows(editor(page), 'Show Password')).toBe('hunter2');
  expect(engine.calls.filter(call => call.kind === 'set_value')).toEqual([]);

  await engine.invoke({kind:'set_value', vault:{shared: 0}, key:'Mail', expected:[], value:fields({username:'ada'})});
  await treeKey(page, 'Mail').locator('.row-open').click();
  await page.getByRole('button', {name:'Discard draft', exact:true}).click();
  await detail(page).getByRole('button', {name:'Edit', exact:true}).click();
  await typeField(editor(page), 'Username', 'ada lovelace');
  // The other version arrives as the save does, after the page last looked:
  // a change the page already saw keeps Save off until the person reviews
  // it, so only the vault can refuse this save.
  const invoke = engine.invoke;
  engine.invoke = request => {
    if (request.kind === 'set_value' && request.key === 'Mail') {
      engine.invoke = invoke;
      engine.concurrent({shared: 0}, 'Mail', {username:'someone else'});
    }
    return invoke(request);
  };
  await page.getByRole('button', {name:'Save', exact:true}).click();
  await expect(page.locator('#message')).toHaveText(/ Your draft is still here\. Review the current versions before saving again\.$/);
  expect(engine.violations).toEqual([]);
});

test('a shown field is typed in the page, a hidden one in the secure window, and a field of your own is named by you', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  await newEntryInFolder(page, 'Home/Bank', 'Login');
  // A username is shown: its box is in the page. A password is hidden: it
  // is typed in the secure window, and nothing typed shows here.
  await expect(editor(page).getByRole('textbox', {name:'Username', exact:true})).toHaveValue('');
  await expect(editor(page).getByRole('checkbox', {name:'Hide Username', exact:true})).not.toBeChecked();
  await expect(fieldState(editor(page), 'Password')).toHaveText('empty');
  await expect(editor(page).getByRole('button', {name:'Show Password', exact:true})).toBeDisabled();
  await expect(editor(page).getByRole('checkbox', {name:'Hide Password', exact:true})).toBeChecked();
  await expect(editor(page).getByRole('textbox', {name:'Password', exact:true})).toHaveCount(0);
  await typeField(editor(page), 'Username', 'me');
  await expect(editor(page).getByRole('textbox', {name:'Username', exact:true})).toHaveValue('me');
  await expect(editor(page).getByRole('button', {name:'Show Password', exact:true})).toBeDisabled();

  await page.getByRole('button', {name:'+ Add field', exact:true}).click();
  await page.getByRole('button', {name:'Add a field of your own', exact:true}).click();
  const names = page.getByLabel('Field name', {exact:true});
  await expect(names).toHaveCount(1);
  await expect(names).toHaveAttribute('placeholder', 'field name');
  await expect(names).toBeFocused();
  await names.fill('pin');
  // A field of your own starts hidden.
  await expect(editor(page).getByRole('checkbox', {name:'Hide pin', exact:true})).toBeChecked();
  await typeField(editor(page), 'pin', '1234');
  await expect(editor(page)).not.toContainText('1234');
  await page.getByLabel('Title', {exact:true}).fill('Card');
  await page.getByRole('button', {name:'Save', exact:true}).click();
  await expect(treeKey(page, 'Home/Bank/Card')).toBeVisible();
  const saved = (await engine.invoke({kind:'list'})).shared[0].entries.find(entry => entry.key === 'Home/Bank/Card');
  expect(engine.savedFields({shared: 0}, saved.versions[0].revision)).toEqual([
    {name:'username', kind:'plain', value:'me'}, {name:'pin', kind:'secret', value:'1234'}]);
  const save = engine.calls.filter(call => call.kind === 'set_value').at(-1);
  expect(save.value.fields.map(field => [field.name, field.kind, field.value])).toEqual([['username', 'plain', 'me'], ['pin', 'secret', '1234']]);

  const head = detail(page).locator('.entry-head');
  await expect(head).toHaveAttribute('data-key', 'Home/Bank/Card');
  await expect(page.getByRole('navigation', {name: 'You are here'}).getByRole('listitem')).toHaveText(['Shared', 'Home', 'Bank', 'Card']);
  await expect(head.getByRole('heading')).toHaveText('Card');
  await expect(detail(page).locator('.key-path')).toHaveCount(0);

  // The shown field reads in full with Copy; the hidden one is dots, with
  // Show and Copy, and its text never reaches the page.
  await expect(detail(page).getByLabel('username', {exact:true})).toHaveText('me');
  await expect(detail(page).getByRole('button', {name:'Show username', exact:true})).toHaveCount(0);
  await expect(detail(page).getByRole('button', {name:'Copy username', exact:true})).toBeVisible();
  await expect(detail(page).getByLabel('pin, hidden', {exact:true})).toBeVisible();
  expect(await shows(detail(page), 'Show pin')).toBe('1234');
  await expect(detail(page)).not.toContainText('1234');
  await expect(detail(page).getByRole('button', {name:'Copy pin', exact:true})).toBeVisible();

  const treeText = await page.locator('.list-pane').innerText();
  expect(treeText).not.toMatch(/[📁🗂📄🔑▾▸]/u);
  expect(engine.violations).toEqual([]);
});

test('an entry shows its fields in their saved order, shown ones in full and hidden ones by name', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  await engine.invoke({kind:'set_value', vault: {shared: 0}, key:'Mail', expected:[], value: {fields: [
    {name:'Website', kind:'plain', value:'https://mail.example'},
    {name:'Password', kind:'secret', value:'hunter2'},
    {name:'Username', kind:'plain', value:'ada'},
    {name:'Recovery', kind:'secret', value:'four words go here'},
  ], files: []}});
  await treeKey(page, 'Mail').locator('.row-open').click();
  await expect(detail(page).locator('.field-row.view .field-name')).toHaveText(['Website', 'Password', 'Username', 'Recovery']);
  await expect(detail(page).getByLabel('Website', {exact:true})).toHaveText('https://mail.example');
  await expect(detail(page).getByLabel('Username', {exact:true})).toHaveText('ada');
  for (const name of ['Password', 'Recovery']) await expect(detail(page).getByLabel(`${name}, hidden`, {exact:true})).toHaveText('••••••••');
  for (const text of ['hunter2', 'four words go here']) await expect(page.locator('body')).not.toContainText(text);
  expect(engine.calls.filter(call => call.kind === 'reveal')).toEqual([]);
  expect(engine.violations).toEqual([]);
});

test('a secret field reaches the page only while shown, one field at a time', async ({context}) => {
  const engine = contractEngine();
  let copied = null;
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: text => { copied = text; }});
  await createVault(page, 'pw');
  await engine.invoke({kind:'set_value', vault: {shared: 0}, key:'Mail', expected:[], value:fields({username:'ada', password:'hunter2', notes:'pin 1234'})});
  await treeKey(page, 'Mail').locator('.row-open').click();
  await expect(detail(page).getByLabel('username', {exact:true})).toHaveText('ada');
  for (const name of ['password', 'notes']) await expect(detail(page).getByLabel(`${name}, hidden`, {exact:true})).toBeVisible();
  expect(engine.calls.filter(call => call.kind === 'reveal')).toEqual([]);
  const show = detail(page).getByRole('button', {name:'Show password', exact:true});
  await show.click();
  await expect(show).toBeEnabled();
  expect(await reads(page)).toEqual([{label: 'password', value: 'hunter2'}]);
  expect(engine.calls.filter(call => call.kind === 'reveal').map(call => call.field)).toEqual(['password']);
  for (const text of ['hunter2', 'pin 1234']) await expect(detail(page)).not.toContainText(text);
  // Copy goes from the vault to the clipboard for either kind.
  await detail(page).getByRole('button', {name:'Copy username', exact:true}).click();
  await expect.poll(() => copied).toBe('ada');
  await detail(page).getByRole('button', {name:'Copy notes', exact:true}).click();
  await expect.poll(() => copied).toBe('pin 1234');
  await expect(detail(page)).not.toContainText('pin 1234');
});

test('an edit keeps every field it never changed as the saved version holds it', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  await engine.invoke({kind:'set_value', vault: {shared: 0}, key:'Mail', expected:[], value:fields({username:'ada', password:'hunter2', notes:'pin 1234'})});
  const first = (await engine.invoke({kind:'list'})).shared[0].entries.find(entry => entry.key === 'Mail').versions[0].revision;
  await treeKey(page, 'Mail').locator('.row-open').click();
  await detail(page).getByRole('button', {name:'Edit', exact:true}).click();
  await expect(editor(page).getByRole('textbox', {name:'Username', exact:true})).toHaveValue('ada');
  for (const name of ['Password', 'Notes']) await expect(fieldState(editor(page), name)).toHaveText('unchanged');
  await typeField(editor(page), 'Notes', 'pin 9876');
  await page.getByRole('button', {name:'Save', exact:true}).click();
  await expect(detail(page).locator('.entry-head')).toHaveAttribute('data-key', 'Mail');
  const save = engine.calls.filter(call => call.kind === 'set_value').at(-1);
  expect(save.keep).toEqual({from: first});
  expect(save.value.files).toEqual([]);
  expect(save.value.fields.map(({value, ...field}) => ({...field, ...(value === undefined ? {} : {typed: typeof value === 'string' ? value : 'slot'})}))).toEqual([
    {name: 'username', kind: 'plain', kept: 'username'},
    {name: 'password', kind: 'secret', kept: 'password'},
    {name: 'notes', kind: 'secret', typed: 'pin 9876'},
  ]);
  const row = (await engine.invoke({kind:'list'})).shared[0].entries.find(entry => entry.key === 'Mail');
  expect(engine.savedFields({shared: 0}, row.versions[0].revision)).toEqual([
    {name: 'username', kind: 'plain', value: 'ada'}, {name: 'password', kind: 'secret', value: 'hunter2'}, {name: 'notes', kind: 'secret', value: 'pin 9876'}]);
  expect(engine.calls.filter(call => call.kind === 'reveal').map(call => call.field)).toEqual(['notes']);
  expect(engine.violations).toEqual([]);
});

// Hiding a field or showing one is part of the version: the field keeps its
// saved text under its new kind, with nothing typed again.
// The editor opens each field as the saved entry holds it: a shown field
// as a text box with hidden unticked, and saving it untouched keeps it shown.
test('the editor opens each field with the kind the entry saved it with', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  await engine.invoke({kind:'set_value', vault: {shared: 0}, key:'Fastmail', expected:[], value: {fields: [
    {name:'Username', kind:'plain', value:'ada@fastmail.example'},
    {name:'Password', kind:'secret', value:'hunter2'},
    {name:'Website', kind:'plain', value:'https://www.fastmail.com'},
    {name:'2FA', kind:'totp', value:'JBSWY3DPEHPK3PXP'},
  ], files: []}});
  await treeKey(page, 'Fastmail').locator('.row-open').click();
  await detail(page).getByRole('button', {name:'Edit', exact:true}).click();
  for (const [name, value] of [['Username', 'ada@fastmail.example'], ['Website', 'https://www.fastmail.com']]) {
    await expect(editor(page).getByRole('textbox', {name, exact:true})).toHaveValue(value);
    await expect(editor(page).getByRole('checkbox', {name:`Hide ${name}`, exact:true})).not.toBeChecked();
    await expect(editor(page).getByRole('button', {name:`Show ${name}`, exact:true})).toBeHidden();
  }
  await expect(editor(page).getByRole('checkbox', {name:'Hide Password', exact:true})).toBeChecked();
  await expect(fieldState(editor(page), 'Password')).toHaveText('unchanged');
  await typeField(editor(page), 'Password', 'hunter3');
  await page.getByRole('button', {name:'Save', exact:true}).click();
  await expect(detail(page).locator('form.editor')).toHaveCount(0);
  const row = (await engine.invoke({kind:'list'})).shared[0].entries.find(entry => entry.key === 'Fastmail');
  expect(engine.savedFields({shared: 0}, row.versions[0].revision).map(({name, kind}) => [name, kind])).toEqual([
    ['Username', 'plain'], ['Password', 'secret'], ['Website', 'plain'], ['2FA', 'totp']]);
  await expect(detail(page).getByLabel('Website', {exact:true})).toHaveText('https://www.fastmail.com');
  expect(engine.violations).toEqual([]);
});

test('the hidden checkbox moves a field between shown and hidden without retyping it', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  await engine.invoke({kind:'set_value', vault: {shared: 0}, key:'Mail', expected:[], value:fields({username:'ada', password:'hunter2'})});
  await treeKey(page, 'Mail').locator('.row-open').click();
  await detail(page).getByRole('button', {name:'Edit', exact:true}).click();
  await editor(page).getByRole('checkbox', {name:'Hide Username', exact:true}).check();
  // Hidden now, the field's text leaves the page and stays as saved.
  await expect(editor(page).getByRole('textbox', {name:'Username', exact:true})).toHaveCount(0);
  await expect(fieldState(editor(page), 'Username')).toHaveText('unchanged');
  await editor(page).getByRole('checkbox', {name:'Hide Password', exact:true}).uncheck();
  await expect(fieldState(editor(page), 'Password')).toHaveCount(0);
  await page.getByRole('button', {name:'Save', exact:true}).click();
  await expect(detail(page).locator('form.editor')).toHaveCount(0);
  const save = engine.calls.filter(call => call.kind === 'set_value').at(-1);
  expect(save.value.fields).toEqual([
    {name: 'username', kind: 'secret', kept: 'username'},
    {name: 'password', kind: 'plain', kept: 'password'},
  ]);
  const row = (await engine.invoke({kind:'list'})).shared[0].entries.find(entry => entry.key === 'Mail');
  expect(engine.savedFields({shared: 0}, row.versions[0].revision)).toEqual([
    {name: 'username', kind: 'secret', value: 'ada'}, {name: 'password', kind: 'plain', value: 'hunter2'}]);
  await expect(detail(page).getByLabel('username, hidden', {exact:true})).toBeVisible();
  await expect(detail(page).getByLabel('password', {exact:true})).toHaveText('hunter2');
  await expect(detail(page)).not.toContainText('ada');
  expect(engine.calls.filter(call => call.kind === 'reveal')).toEqual([]);
  expect(engine.violations).toEqual([]);
});

test('the refresh names the generation it shows, and only an opened entry fetches its history', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  await engine.invoke({kind: 'set_value', vault: {shared: 0}, key: 'Work/Email', expected: [], value: fields({username: 'me'})});
  await engine.invoke({kind: 'set_value', vault: {shared: 0}, key: 'Work/Bank', expected: [], value: fields({username: 'me'})});
  await expect(treeKey(page, 'Work/Bank')).toBeVisible();
  // An unchanged vault answers the refresh with `unchanged`, and the tree stays.
  await expect.poll(() => engine.calls.filter(call => call.kind === 'list' && call.since).length).toBeGreaterThan(1);
  await expect(treeKey(page, 'Work/Email')).toBeVisible();
  expect(engine.calls.filter(call => call.kind === 'history')).toEqual([]);
  await treeKey(page, 'Work/Email').locator('.row-open').click();
  await expect(versionsTab(page)).toContainText('no earlier versions');
  expect(engine.calls.filter(call => call.kind === 'history').map(call => call.key)).toEqual(['Work/Email']);
});

// Versions open as a tab inside the entry: the entry's header stays, and
// Back, Escape and the system back all return to its details.

test('an entry\'s versions open in a tab inside it, stay open while the person reads them, and every way back returns to its details', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  await engine.invoke({kind: 'set_value', vault: {shared: 0}, key: 'Work/Email', expected: [], value: fields({username: 'me'})});
  await engine.invoke({kind: 'set_value', vault: {shared: 0}, key: 'Work/Bank', expected: [], value: fields({username: 'me'})});
  await treeKey(page, 'Work/Email').locator('.row-open').click();
  const edit = detail(page).getByRole('button', {name: 'Edit', exact: true});
  await expect(versionList(page)).toBeHidden();
  for (const back of [
    () => page.getByRole('button', {name: 'Back', exact: true}).click(),
    () => page.keyboard.press('Escape'),
    () => page.goBack(),
  ]) {
    await versionsTab(page).click();
    await expect(versionList(page)).toBeVisible();
    await expect(detail(page).getByRole('region', {name: 'History'})).toBeVisible();
    await expect(detail(page).locator('.entry-head')).toHaveAttribute('data-key', 'Work/Email');
    await expect(edit).toBeHidden();
    await expect(page.getByRole('navigation', {name: 'You are here'}).getByRole('listitem')).toHaveText(['Shared', 'Work', 'Email', 'History']);
    await back();
    await expect(edit).toBeVisible();
    await expect(versionList(page)).toBeHidden();
  }
  // A change arriving while the person reads the versions leaves them open.
  await versionsTab(page).click();
  await engine.invoke({kind: 'set_value', vault: {shared: 0}, key: 'Work/Other', expected: [], value: fields({username: 'them'})});
  await expect(treeKey(page, 'Work/Other')).toBeVisible();
  await expect(versionList(page)).toBeVisible();
  // Another entry opens on its details.
  await treeKey(page, 'Work/Bank').locator('.row-open').click();
  await expect(detail(page).locator('.entry-head')).toHaveAttribute('data-key', 'Work/Bank');
  await expect(versionList(page)).toBeHidden();
  // Back from an entry is its vault.
  await page.getByRole('button', {name: 'Back', exact: true}).click();
  await expect(page.getByRole('heading', {name: 'nothing picked yet', exact: true})).toBeVisible();
  await expect(page.getByRole('navigation', {name: 'You are here'})).toBeHidden();
  expect(engine.violations).toEqual([]);
});

// Under an entry's fields, one line each: its history, opening it, and
// where it lives with who can read it there. Versions saved separately
// show a calm notice at the top.
test('an entry has one line each for its history and where it lives, and a calm notice for versions saved separately', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  await engine.invoke({kind: 'set_value', vault: {shared: 0}, key: 'Mail', expected: [], value: fields({username: 'me'})});
  engine.olderVersions({shared: 0}, 'Mail', 2);
  await treeKey(page, 'Mail').locator('.row-open').click();
  const lines = detail(page).locator('.info-line');
  await expect(lines.nth(0)).toHaveText(/^History(changed .+ · )?2 earlier versions$/);
  await expect(lines.nth(1)).toHaveText('Sharedeveryone in it can read this · 2 devices');
  await versionsTab(page).click();
  await expect(detail(page).getByRole('region', {name: 'History'})).toBeVisible();
  await expect(versionList(page).getByRole('option')).toHaveCount(3);
  await page.getByRole('button', {name: 'Back', exact: true}).click();
  await expect(detail(page).getByRole('button', {name: 'Edit', exact: true})).toBeVisible();
  engine.concurrent({shared: 0}, 'Mail', {username: 'someone else'});
  const notice = detail(page).locator('.notice').filter({hasText: /^This key has 2 versions saved separately\./});
  await expect(notice).toBeVisible();
  await expect(notice).not.toHaveClass(/warn/);
  await showVault(page, 'private');
  await engine.invoke({kind: 'set_value', vault: 'private', key: 'Diary', expected: [], value: fields({notes: 'mine'})});
  await treeKey(page, 'Diary').locator('.row-open').click();
  await expect(detail(page).locator('.info-line').nth(1)).toHaveText('Personalonly on this computer');
  expect(engine.violations).toEqual([]);
});

// A version's number is its place in the entry's history as it stands now.
// A version arriving can move the numbers of the others, so until the
// history that counts it has arrived, no version is titled by a number.
test('versions saved separately are numbered only by the history that counts them all', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  await engine.invoke({kind: 'set_value', vault: {shared: 0}, key: 'Mail', expected: [], value: fields({username: 'me'})});
  engine.olderVersions({shared: 0}, 'Mail', 1);
  engine.concurrent({shared: 0}, 'Mail', {username: 'someone else'});
  await treeKey(page, 'Mail').locator('.row-open').click();
  const titles = detail(page).locator('article.version .version-title');
  await expect(titles).toHaveText(['Version 2 · Entry', 'Version 3 · Entry']);
  // Hold every history read until the third version has been drawn.
  let release;
  const held = new Promise(resolve => { release = resolve; });
  const invoke = engine.invoke;
  engine.invoke = async request => {
    if (request.kind === 'history') await held;
    return invoke(request);
  };
  engine.concurrentEarlier({shared: 0}, 'Mail', {username: 'from before'});
  await expect(titles).toHaveCount(3);
  await expect(titles).toHaveText(['This version · Entry', 'This version · Entry', 'This version · Entry']);
  release();
  await expect(titles).toHaveText(['Version 2 · Entry', 'Version 3 · Entry', 'Version 4 · Entry']);
  expect(engine.violations).toEqual([]);
});

test('versions are one quiet row each, newest first, with details only for the one picked', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  await engine.invoke({kind: 'set_value', vault: {shared: 0}, key: 'Work/Email', expected: [], value: fields({username: 'me'})});
  engine.olderVersions({shared: 0}, 'Work/Email', 2);
  await treeKey(page, 'Work/Email').locator('.row-open').click();
  await expect(versionsTab(page)).toContainText('2 earlier versions');
  await versionsTab(page).click();
  const rows = versionList(page).getByRole('option');
  await expect(rows).toHaveCount(3);
  await expect(rows.nth(0)).toHaveAttribute('aria-label', /^Version 3 · edit · .* · This device · current$/);
  await expect(rows.nth(1)).toHaveAttribute('aria-label', /^Version 2 · edit · /);
  await expect(rows.nth(2)).toHaveAttribute('aria-label', /^Version 1 · added · /);
  // Nothing more shows until a version is picked.
  const opened = detail(page).locator('.version-detail-card');
  await expect(opened).toHaveCount(0);
  await rows.nth(1).click();
  await expect(rows.nth(1)).toHaveAttribute('aria-selected', 'true');
  await expect(opened.getByRole('heading')).toHaveText('Version 2 · Entry');
  await expect(opened.getByRole('button', {name: 'Reveal version 2', exact: true})).toBeVisible();
  // The arrow keys move through the list, picking as they go.
  await page.keyboard.press('ArrowDown');
  await expect(opened.getByRole('heading')).toHaveText('Version 1 · Entry');
  await expect(rows.nth(2)).toBeFocused();
  await page.keyboard.press('Home');
  await expect(opened.getByRole('heading')).toHaveText('Version 3 · Entry');
  // Picking it again folds its details away.
  await rows.nth(0).click();
  await expect(opened).toHaveCount(0);
  expect(engine.violations).toEqual([]);
});

test('a removed device\'s version that arrived after its removal says so plainly', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  await engine.invoke({kind: 'set_value', vault: {shared: 0}, key: 'Work/Bank', expected: [], value: fields({password: 'mine'})});
  engine.afterRemoval({shared: 0}, 'Work/Bank', {password: 'relayed'});
  await treeKey(page, 'Work/Bank').locator('.row-open').click();
  await versionsTab(page).click();
  const rows = versionList(page).getByRole('option');
  const opened = detail(page).locator('.version-detail-card');
  const line = 'Arrived after a former member device was removed — anyone still in the vault could have sent it in their name.';
  await expect(rows.nth(0)).toHaveAttribute('aria-label', /^Version 2 · conflict · .* · A former member device · current$/);
  await rows.nth(0).click();
  await expect(opened.getByText(line, {exact: true})).toBeVisible();
  await rows.nth(1).click();
  await expect(opened.getByRole('heading')).toHaveText('Version 1 · Entry');
  await expect(opened.getByText(line, {exact: true})).toHaveCount(0);
  expect(engine.violations).toEqual([]);
});

// Tidying history is the owner's, in a small dialog of its own.
test('the owner tidies an entry\'s history from a small dialog, and the versions come back', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  await engine.invoke({kind: 'set_value', vault: {shared: 0}, key: 'Work/Email', expected: [], value: fields({username: 'me'})});
  engine.olderVersions({shared: 0}, 'Work/Email', 2);
  await treeKey(page, 'Work/Email').locator('.row-open').click();
  await versionsTab(page).click();
  await detail(page).getByRole('button', {name: 'Tidy history…', exact: true}).click();
  const dialog = page.getByRole('dialog', {name: 'tidy this entry’s history'});
  await expect(dialog.getByText('This vault keeps every version of each entry.', {exact: true})).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(dialog).toBeHidden();
  await expect(versionList(page)).toBeVisible();
  await detail(page).getByRole('button', {name: 'Tidy history…', exact: true}).click();
  await dialog.getByRole('button', {name: 'Remove old versions…', exact: true}).click();
  await expect(dialog.getByText('Remove 2 old versions of “Work/Email” from every device? The current version stays. Removed versions can\'t be brought back.', {exact: true})).toBeVisible();
  // The removal is approved in Vor's secure window, and the versions go.
  await approves(page);
  await dialog.getByRole('button', {name: 'Remove old versions', exact: true}).click();
  await expect(dialog).toBeHidden();
  expect(engine.calls.filter(call => call.kind === 'remove_versions')).toHaveLength(1);
  await expect.poll(async () => (await engine.invoke({kind: 'history', vault: {shared: 0}, key: 'Work/Email'})).versions).toHaveLength(1);
  await expect(versionList(page)).toBeVisible();
  expect(engine.violations).toEqual([]);
});

// A save whose reply a later command overtook, such as Sync pressed while
// the entry was being tucked away, is still a save: the editor closes on
// the saved entry, nothing says it failed, and nothing invites saving it
// a second time.
test('a save stays saved when Sync overtakes its reply', async ({context}) => {
  const engine = contractEngine();
  const answer = engine.invoke;
  let release, saving = false, synced = false;
  const held = new Promise(resolve => { release = resolve; });
  engine.invoke = async request => {
    if (request.kind === 'set_value') {
      saving = true;
      const reply = await answer(request);
      await held;
      return reply;
    }
    // Sync answers with the directory, as an online vault's does.
    if (request.kind === 'sync') { synced = true; return answer({kind: 'list'}); }
    return answer(request);
  };
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  await page.getByRole('button', {name:'New entry', exact:true}).click();
  await startFrom(page, 'Login');
  await page.getByLabel('Title', {exact:true}).fill('Router');
  await typeField(editor(page), 'Password', 'hunter2');
  await page.getByRole('button', {name:'Save', exact:true}).click();
  await expect.poll(() => saving).toBe(true);
  // Sync, in the strip under the bar, sends a command that overtakes the save's reply
  // just as an automatic Sync would.
  await page.locator('#sync').dispatchEvent('click');
  await expect.poll(() => synced).toBe(true);
  release();
  await expect(editor(page)).toHaveCount(0);
  await expect(treeKey(page, 'Router')).toBeVisible();
  await expect(page.locator('#message')).not.toContainText('Could not save');
  expect(engine.calls.filter(call => call.kind === 'set_value')).toHaveLength(1);
  expect(engine.violations).toEqual([]);
});

