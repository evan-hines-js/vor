// The everyday password-manager pieces: a generated password, entry types,
// search that never reads a secret, and 2FA codes that copy through the one
// clipboard path.
import { test, expect } from '@playwright/test';
import { clients } from './backend.mjs';
import { contractEngine } from './contract-engine.mjs';
import { launch, createHome, createVault, lock, treeKey, detail, startFrom, typeField, reads, shownLast, fields, showVault, newEntryInFolder, fieldState } from './ui.mjs';

// The fields the form holds now, by their labels.
const fieldNames = page => page.locator('#detail form.editor .field-row .field-name').evaluateAll(labels => labels.map(label => label.textContent));
const form = page => page.locator('#detail form.editor');
const saved = async (engine, key) => {
  const entry = (await engine.invoke({kind:'list'})).shared[0].entries.find(other => other.key === key);
  return engine.saved({shared: 0}, entry.versions[0].revision);
};
const search = page => page.getByRole('searchbox', {name:'Search entries', exact:true});
const RFC_SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

test('a generated password fills the password field, at the length and kinds chosen', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  await page.getByRole('button', {name:'New entry', exact:true}).click();
  await startFrom(page, 'Login');
  const generate = detail(page).getByRole('button', {name:'Generate password', exact:true});
  await expect(generate).toHaveCount(1);
  const generator = detail(page).locator('.generator:visible');
  await expect(generator).toHaveCount(0);
  const passwordRow = form(page).locator('.field-row.password');
  const showPassword = form(page).getByRole('button', {name:'Show Password', exact:true});
  await generate.click();
  await expect(passwordRow.locator('.field-state')).toHaveText('typed ✓');
  await showPassword.click();
  await expect(showPassword).toBeEnabled();
  expect(await shownLast(page)).toMatch(/^.{20}$/);
  await expect(generator.getByLabel('Length', {exact:true})).toHaveValue('20');
  for (const kind of ['Letters', 'Digits', 'Symbols']) await expect(generator.getByLabel(kind, {exact:true})).toBeChecked();
  await generator.getByLabel('Length', {exact:true}).fill('12');
  await generator.getByLabel('Symbols', {exact:true}).uncheck();
  await generate.click();
  await expect(generate).toBeEnabled();
  await showPassword.click();
  await expect(showPassword).toBeEnabled();
  const generated = await shownLast(page);
  expect(generated).toMatch(/^[A-Za-z0-9]{12}$/);
  expect(engine.calls.filter(call => call.kind === 'generate_password')).toEqual([
    {kind:'generate_password', length:20, characters:['letters', 'digits', 'symbols']},
    {kind:'generate_password', length:12, characters:['letters', 'digits']},
  ]);

  await generator.getByLabel('Letters', {exact:true}).uncheck();
  await generator.getByLabel('Digits', {exact:true}).uncheck();
  await generate.click();
  await expect(passwordRow.locator('.field-error')).toHaveText('Choose at least one kind of character: letters, digits or symbols.');
  await showPassword.click();
  await expect(showPassword).toBeEnabled();
  expect(await shownLast(page)).toBe(generated);

  await page.getByLabel('Title', {exact:true}).fill('Mail');
  await page.getByRole('button', {name:'Save', exact:true}).click();
  await expect(treeKey(page, 'Mail')).toBeVisible();
  expect((await saved(engine, 'Mail')).password).toBe(generated);
  expect(engine.violations).toEqual([]);
});

// A new login asks only for a username and a password; Add field offers
// the rest, each once, and a field left empty is not saved.
test('a login starts small, and Add field offers the rest', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  await page.getByRole('button', {name:'New entry', exact:true}).click();
  await startFrom(page, 'Login');
  expect(await fieldNames(page)).toEqual(['Username', 'Password']);
  const choices = detail(page).getByRole('group', {name:'Add a field'});
  await expect(choices).toBeHidden();
  await page.getByRole('button', {name:'+ Add field', exact:true}).click();
  await expect(choices.getByRole('button')).toHaveText(['Username', 'Password', 'URL', 'Notes', '2FA code', 'Card', 'Custom field', 'Attach file']);
  await choices.getByRole('button', {name:'Add URL', exact:true}).click();
  await expect(choices).toBeHidden();
  // A website is shown, so it is typed right here.
  await expect(form(page).getByRole('textbox', {name:'URL', exact:true})).toBeFocused();
  await page.getByRole('button', {name:'+ Add field', exact:true}).click();
  await choices.getByRole('button', {name:'Add notes', exact:true}).click();
  expect(await fieldNames(page)).toEqual(['Username', 'Password', 'URL', 'Notes']);
  // Every field can go, and every kind can be added again: a second
  // password is numbered, and brings its own generator.
  await page.getByRole('button', {name:'Remove Notes', exact:true}).click();
  await page.getByRole('button', {name:'Remove Username', exact:true}).click();
  await page.getByRole('button', {name:'+ Add field', exact:true}).click();
  await expect(choices.getByRole('button')).toHaveText(['Username', 'Password', 'URL', 'Notes', '2FA code', 'Card', 'Custom field', 'Attach file']);
  await choices.getByRole('button', {name:'Add password', exact:true}).click();
  expect(await fieldNames(page)).toEqual(['Password', 'URL', 'Password 2']);
  await expect(detail(page).getByRole('button', {name:'Generate password', exact:true})).toHaveCount(2);
  await page.getByRole('button', {name:'Remove Password 2', exact:true}).click();
  await page.getByRole('button', {name:'+ Add field', exact:true}).click();
  await page.keyboard.press('Escape');
  await expect(choices).toBeHidden();
  await expect(form(page)).toBeVisible();
  await typeField(form(page), 'Password', 'only this');
  await typeField(form(page), 'URL', 'https://mail.example');
  await page.getByLabel('Title', {exact:true}).fill('Mail');
  await page.getByRole('button', {name:'Save', exact:true}).click();
  await expect(treeKey(page, 'Mail')).toBeVisible();
  expect(await saved(engine, 'Mail')).toEqual({password:'only this', url:'https://mail.example'});
  const sent = engine.calls.filter(call => call.kind === 'set_value').at(-1).value;
  expect(sent.fields.map(field => [field.name, field.kind, typeof field.value === 'string' ? field.value : 'slot'])).toEqual([['password', 'secret', 'only this'], ['url', 'plain', 'https://mail.example']]);
  expect(sent.files).toEqual([]);
  expect(engine.violations).toEqual([]);
});

test('New asks the type first, and each type starts with its usual fields, a card as one group', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  await newEntryInFolder(page, '', 'Blank');
  expect(await fieldNames(page)).toEqual([]);
  await expect(form(page).getByText('no fields yet. add the ones this entry needs, or start from a login, a note or a card.', {exact:true})).toBeVisible();
  await page.getByRole('button', {name:'Cancel', exact:true}).click();
  const form1 = await newEntryInFolder(page, 'Notes', 'Note');
  expect(await fieldNames(page)).toEqual(['Notes']);
  await typeField(form1, 'Notes', 'the spare key is under the fern');
  await page.getByLabel('Title', {exact:true}).fill('Spare key');
  await page.getByRole('button', {name:'Save', exact:true}).click();
  await expect(treeKey(page, 'Notes/Spare key')).toBeVisible();
  expect(await saved(engine, 'Notes/Spare key')).toEqual({notes:'the spare key is under the fern'});

  await newEntryInFolder(page, 'Cards', 'Card');
  const card = form(page).getByRole('group', {name:'Card', exact:true});
  await expect(card.locator('.field-name')).toHaveText(['Cardholder', 'Card number', 'Expiry', 'CVC', 'PIN']);
  // The cardholder is typed here and the expiry chosen as a month; the
  // number, CVC and PIN are hidden, typed in the secure window.
  await expect(card.getByRole('textbox', {name:'Cardholder', exact:true})).toBeVisible();
  await expect(card.getByRole('button', {name:'Expiry: none chosen', exact:true})).toBeVisible();
  for (const name of ['Card number', 'CVC', 'PIN']) {
    await expect(card.getByRole('button', {name:`Type ${name}`, exact:true})).toBeVisible();
    await expect(card.getByRole('button', {name:`Show ${name}`, exact:true})).toBeDisabled();
  }
  await expect(detail(page).getByRole('button', {name:'Generate password', exact:true})).toHaveCount(0);
  // Any field joins a card, a second card included; a password brings its generator.
  await page.getByRole('button', {name:'+ Add field', exact:true}).click();
  await page.getByRole('button', {name:'Add card', exact:true}).click();
  await expect(form(page).getByRole('group', {name:'Card', exact:true}).nth(1).locator('.field-name')).toHaveText(['Cardholder 2', 'Card number 2', 'Expiry 2', 'CVC 2', 'PIN 2']);
  await form(page).getByRole('button', {name:'Remove card', exact:true}).nth(1).click();
  await page.getByRole('button', {name:'+ Add field', exact:true}).click();
  await page.getByRole('button', {name:'Add password', exact:true}).click();
  await expect(detail(page).getByRole('button', {name:'Generate password', exact:true})).toBeVisible();
  await typeField(form(page), 'Cardholder', 'Ada Lovelace');
  await typeField(form(page), 'Card number', '4111111111111111');
  // The expiry is a month and a year from the calendar, kept as MM/YYYY.
  await card.getByRole('button', {name:'Expiry: none chosen', exact:true}).click();
  const months = card.getByRole('group', {name:'Expiry month', exact:true});
  const year = Number(await months.locator('.month-year').textContent());
  await months.getByRole('button', {name:'Later year', exact:true}).click();
  await months.getByRole('button', {name:'Later year', exact:true}).click();
  await months.getByRole('button', {name:`December ${year + 2}`, exact:true}).click();
  await expect(months).toBeHidden();
  await expect(card.getByRole('button', {name:`Expiry: 12/${year + 2}`, exact:true})).toBeFocused();
  await typeField(form(page), 'CVC', '737');
  await typeField(form(page), 'PIN', '0042');
  await typeField(form(page), 'Password', 'online banking');
  await page.getByLabel('Title', {exact:true}).fill('Visa');
  await page.getByRole('button', {name:'Save', exact:true}).click();
  await expect(treeKey(page, 'Cards/Visa')).toBeVisible();
  const row = (await engine.invoke({kind:'list'})).shared[0].entries.find(entry => entry.key === 'Cards/Visa');
  expect(engine.savedFields({shared: 0}, row.versions[0].revision)).toEqual([
    {name:'cardholder', kind:'plain', value:'Ada Lovelace'}, {name:'number', kind:'secret', value:'4111111111111111'},
    {name:'expiry', kind:'plain', value:`12/${year + 2}`}, {name:'cvc', kind:'secret', value:'737'}, {name:'pin', kind:'secret', value:'0042'},
    {name:'password', kind:'secret', value:'online banking'}]);
  for (const secret of ['4111111111111111', '737', '0042']) await expect(page.locator('body')).not.toContainText(secret);
  // Editing it keeps the card together, its expiry chosen; the card can go as one.
  await detail(page).getByRole('button', {name:'Edit', exact:true}).click();
  await expect(form(page).getByRole('group', {name:'Card', exact:true}).locator('.field-name')).toHaveText(['Cardholder', 'Card number', 'Expiry', 'CVC', 'PIN']);
  await expect(form(page).getByRole('button', {name:`Expiry: 12/${year + 2}`, exact:true})).toBeVisible();
  await page.getByRole('button', {name:'Remove card', exact:true}).click();
  expect(await fieldNames(page)).toEqual(['Password']);
  await page.getByRole('button', {name:'Cancel', exact:true}).click();
  await page.getByRole('button', {name:'Discard draft', exact:true}).click();
  // No type asks for a document.
  await page.getByRole('button', {name:'New entry', exact:true}).click();
  await expect(page.getByRole('button', {name:'Edit raw JSON', exact:true})).toHaveCount(0);
  await expect(page.locator('textarea.json')).toHaveCount(0);
  expect(engine.violations).toEqual([]);
});

// Data is one JSON field, for a script's settings: hidden like a secret,
// typed in the secure window, saved only when it is JSON, and shown laid
// out for reading.
test('a Data entry holds one JSON field, saved only when it is JSON and shown laid out', async ({context}) => {
  const engine = contractEngine();
  const copied = [];
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: text => { copied.push(text); }});
  await createVault(page, 'pw');
  const editor = await newEntryInFolder(page, 'Scripts', 'Data');
  expect(await fieldNames(page)).toEqual(['Data']);
  await expect(fieldState(editor, 'Data')).toHaveText('JSON, checked as it saves');
  await expect(editor.getByRole('checkbox', {name: 'Hide Data', exact: true})).toBeHidden();
  await expect(editor.getByRole('textbox', {name: 'Data', exact: true})).toHaveCount(0);
  await editor.getByLabel('Title', {exact: true}).fill('Backup job');
  await typeField(editor, 'Data', '{"bucket": "photos", "retries": 3');
  await editor.getByRole('button', {name: 'Save', exact: true}).click();
  await expect(page.locator('#message')).toHaveText('Could not save. A JSON field holds text that isn’t valid JSON. Check its brackets, commas and quotes, then save again. Your draft is still here.');
  await expect(fieldState(editor, 'Data')).toHaveText('typed ✓');
  await typeField(editor, 'Data', '{"bucket": "photos", "retries": 3}');
  await editor.getByRole('button', {name: 'Save', exact: true}).click();
  await expect(treeKey(page, 'Scripts/Backup job')).toBeVisible();
  const row = (await engine.invoke({kind: 'list'})).shared[0].entries.find(entry => entry.key === 'Scripts/Backup job');
  expect(engine.savedFields({shared: 0}, row.versions[0].revision)).toEqual([{name: 'data', kind: 'json', value: '{"bucket": "photos", "retries": 3}'}]);
  // Its text never reaches the page; Show lays it out in the secure window.
  await expect(page.locator('body')).not.toContainText('photos');
  await expect(detail(page).getByLabel('data, hidden', {exact: true})).toHaveText('••••••••');
  await reads(page);
  const show = detail(page).getByRole('button', {name: 'Show data', exact: true});
  await show.click();
  await expect(show).toBeEnabled();
  expect(await shownLast(page)).toBe('{\n  "bucket": "photos",\n  "retries": 3\n}');
  await detail(page).getByRole('button', {name: 'Copy data', exact: true}).click();
  await expect.poll(() => copied.at(-1)).toBe('{\n  "bucket": "photos",\n  "retries": 3\n}');
  await expect(page.locator('body')).not.toContainText('photos');
  expect(engine.violations).toEqual([]);
});

test('the 2FA field says plainly that the vault then holds both factors', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  await page.getByRole('button', {name:'New entry', exact:true}).click();
  await startFrom(page, 'Login');
  await expect(detail(page).locator('.field-hint:visible')).toHaveCount(0);
  await page.getByRole('button', {name:'+ Add field', exact:true}).click();
  await page.getByRole('button', {name:'Add 2FA code', exact:true}).click();
  const typeTotp = form(page).getByRole('button', {name:'Type 2FA code', exact:true});
  await expect(typeTotp).toBeFocused();
  expect(await fieldNames(page)).toEqual(['Username', 'Password', '2FA code']);
  const totpRow = detail(page).locator('.field-row').filter({has: page.getByRole('button', {name:'Type 2FA code', exact:true})});
  const hint = totpRow.locator('.field-hint');
  await expect(hint).toBeVisible();
  await expect(hint).toHaveText('handy, right? just so you know, codes kept here live right next to your passwords, so whoever opens this vault gets both. adding a security key to the vault keeps that door extra shut ✧');
  await expect(totpRow.locator('.field-state')).toHaveText('otpauth:// link or setup key');
  await expect(detail(page).locator('.field-hint:visible')).toHaveCount(1);
  await page.getByRole('button', {name:'Remove 2FA code', exact:true}).click();
  await expect(detail(page).locator('.field-hint:visible')).toHaveCount(0);
});

test('an entry with a 2FA secret shows its code in the secure window, turns over, and copies through the clipboard path', async ({context}) => {
  const engine = contractEngine();
  const copied = [];
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: text => { copied.push(text); }});
  await createVault(page, 'pw');
  await engine.invoke({kind:'set_value', vault: {shared: 0}, key:'Bank', value:fields({username:'ada', password:'hunter2', totp:RFC_SECRET}), expected:[]});
  await engine.invoke({kind:'set_value', vault: {shared: 0}, key:'Mail', value:fields({username:'ada', password:'hunter3', totp:''}), expected:[]});
  await engine.invoke({kind:'set_value', vault: {shared: 0}, key:'Broken', value:fields({totp:'not a secret!'}), expected:[]});
  engine.totp('111222', 2);
  await treeKey(page, 'Bank').locator('.row-open').click();
  const area = detail(page).getByLabel('2FA code', {exact:true});
  const show = area.getByRole('button', {name:'Show 2FA code', exact:true});
  await expect(area).not.toContainText('111222');
  expect(engine.calls.filter(call => call.kind === 'totp')).toEqual([]);
  await show.click();
  await expect(show).toBeEnabled();
  expect(await reads(page)).toEqual([{label:'2FA code', value:'111222'}]);
  engine.totp('333444', 30);
  await show.click();
  await expect(show).toBeEnabled();
  expect(await reads(page)).toEqual([{label:'2FA code', value:'333444'}]);
  await area.getByRole('button', {name:'Copy 2FA code', exact:true}).click();
  await expect(page.locator('#message')).toHaveText('copied ✧ i’ll clear it in 30 seconds');
  expect(copied).toEqual(['333444']);
  expect(await reads(page)).toEqual([]);
  await expect(area).not.toContainText('333444');

  const callsBefore = engine.calls.filter(call => call.kind === 'totp').length;
  await treeKey(page, 'Mail').locator('.row-open').click();
  await expect(detail(page).locator('.entry-head')).toHaveAttribute('data-key', 'Mail');
  // Empty fields are omitted on save; an absent TOTP field has no code control.
  await expect(detail(page).getByLabel('2FA code', {exact:true})).toHaveCount(0);
  expect(engine.calls.filter(call => call.kind === 'totp')).toHaveLength(callsBefore);

  await treeKey(page, 'Broken').locator('.row-open').click();
  await area.getByRole('button', {name:'Show 2FA code', exact:true}).click();
  await expect(detail(page).getByLabel('2FA code', {exact:true})).toContainText('The 2FA secret in this entry isn’t one Vor can read. Paste the otpauth:// link or the setup key the site showed.');
  expect(await reads(page)).toEqual([]);

  await treeKey(page, 'Bank').locator('.row-open').click();
  await show.click();
  await expect(show).toBeEnabled();
  expect(await shownLast(page)).toBe('333444');
  await lock(page);
  await expect(page.getByLabel('2FA code', {exact:true})).toHaveCount(0);
  expect(engine.violations).toEqual([]);
});

// The bar's one search box covers every vault, each under its name; Enter
// copies the top match's password from the vault, and Escape clears it.
test('one search covers every vault, Enter copies the top match\'s password, and Escape clears it', async ({context}) => {
  const engine = contractEngine();
  const copied = [];
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: text => { copied.push(text); }});
  await createVault(page, 'pw');
  await engine.invoke({kind:'set_value', vault: 'private', key:'Bank', value:fields({username:'ada', password:'personal secret'}), expected:[]});
  await engine.invoke({kind:'set_value', vault: {shared: 0}, key:'Bank of us', value:fields({username:'family', password:'shared secret'}), expected:[]});
  await engine.invoke({kind:'set_value', vault: {shared: 0}, key:'Garden', value:fields({notes:'bank holiday'}), expected:[]});
  await expect(treeKey(page, 'Bank of us')).toBeVisible();
  await search(page).fill('bank');
  // Personal comes first, then the shared vault, each under its name.
  await expect(page.locator('#entry-list').locator('.vault-heading, .cell-title')).toHaveText(['Personal', 'Bank', 'Shared', 'Bank of us']);
  await search(page).press('Enter');
  await expect(page.locator('#message')).toHaveText('copied ✧ i’ll clear it in 30 seconds');
  expect(copied).toEqual(['personal secret']);
  await expect(page.locator('body')).not.toContainText('personal secret');
  // A shown field matches too; a match without a password says so.
  await search(page).fill('family');
  await expect(page.locator('#entry-list').locator('.vault-heading, .cell-title')).toHaveText(['Shared', 'Bank of us']);
  await search(page).press('Enter');
  await expect.poll(() => copied.at(-1)).toBe('shared secret');
  await treeKey(page, 'Bank of us').locator('.row-open').click();
  await expect(detail(page).locator('.entry-head')).toHaveAttribute('data-key', 'Bank of us');
  await search(page).fill('garden');
  await search(page).press('Enter');
  await expect(page.locator('#message')).toHaveText('“Garden” has no password to copy.');
  await search(page).press('Escape');
  await expect(search(page)).toHaveValue('');
  await expect(treeKey(page, 'Garden')).toBeVisible();
  // Escape cleared the search and nothing else: the entry is still open.
  await expect(detail(page).locator('.entry-head')).toHaveAttribute('data-key', 'Bank of us');
  expect(engine.calls.filter(call => call.kind === 'reveal').map(call => call.field)).toEqual(['password', 'password']);
  expect(engine.violations).toEqual([]);
});

test('lists and search use natural title order, and Enter copies the first displayed result', async ({context}) => {
  const engine = contractEngine();
  const copied = [];
  const page = await launch(context, engine, {writeClipboard: text => copied.push(text)});
  await createHome(page, 'pw');
  for (const [key, password] of [['A folder/Zulu', 'zulu password'], ['B folder/Account 10', 'tenth password'], ['Z folder/Account 2', 'second password']]) {
    await engine.invoke({kind: 'set_value', vault: 'private', key,
      value: fields({username: 'matching user', password}), expected: []});
  }
  await expect(page.locator('#entry-list .cell-title')).toHaveText(['Account 2', 'Account 10', 'Zulu']);
  await search(page).fill('matching');
  await expect(page.locator('#entry-list .cell-title')).toHaveText(['Account 2', 'Account 10', 'Zulu']);
  await search(page).press('Enter');
  await expect.poll(() => copied).toEqual(['second password']);
  expect(engine.violations).toEqual([]);
});

test('search distinguishes pending and failed results without showing the previous query', async ({context}) => {
  const engine = contractEngine();
  const invoke = engine.invoke;
  let release;
  const waiting = new Promise(resolve => { release = resolve; });
  let fail = true;
  engine.invoke = async request => {
    if (request.kind === 'search' && request.query === 'missing') {
      await waiting;
      if (fail) throw new Error('Search temporarily unavailable');
    }
    return invoke(request);
  };
  const page = await launch(context, engine);
  await createHome(page, 'pw');
  await engine.invoke({kind: 'set_value', vault: 'private', key: 'Bank', value: fields({username: 'ada'}), expected: []});
  await search(page).fill('Bank');
  await expect(page.locator('#entry-list .cell-title')).toHaveText(['Bank']);
  await search(page).fill('missing');
  await expect(page.locator('#list-empty')).toHaveText('Searching…');
  await expect(page.locator('#entry-list')).toBeHidden();
  release();
  await expect(page.locator('#list-empty')).toContainText('Search could not finish. Try again.');
  fail = false;
  await page.getByRole('button', {name: 'Try search again', exact: true}).click();
  await expect(page.locator('#list-empty')).toHaveText('no entries match your search.');
  await expect(search(page)).toBeFocused();
  expect(engine.violations).toEqual([]);
});

test('search finds entry names and shown fields, and never a hidden one', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  await engine.invoke({kind:'set_value', vault: {shared: 0}, key:'Work/Mail', value:fields({username:'ada@example.org', password:'hunter2', url:'https://mail.example'}), expected:[]});
  await engine.invoke({kind:'set_value', vault: {shared: 0}, key:'Cards/Visa', value:fields({cardholder:'Grace H', number:'4111111111111111', cvc:'737'}), expected:[]});
  await expect(treeKey(page, 'Work/Mail')).toBeVisible();
  await search(page).fill('visa');
  await expect(treeKey(page, 'Cards/Visa')).toBeVisible();
  for (const [shown, key] of [['ada@', 'Work/Mail'], ['grace', 'Cards/Visa'], ['mail.example', 'Work/Mail']]) {
    await search(page).fill(shown);
    await expect(treeKey(page, key)).toBeVisible();
  }
  for (const secret of ['hunter2', '4111', '737']) {
    await search(page).fill(secret);
    await expect(page.locator('.list-pane')).toContainText('no entries match your search.');
  }
  await search(page).fill('');
  await expect(treeKey(page, 'Work/Mail')).toBeVisible();
  await expect(treeKey(page, 'Cards/Visa')).toBeVisible();
  // One search answers every vault, a section each, so it names none.
  const searches = engine.calls.filter(call => call.kind === 'search');
  expect(searches.map(call => call.query)).toEqual(['visa', 'ada@', 'grace', 'mail.example', 'hunter2', '4111', '737']);
  expect(searches.filter(call => 'vault' in call)).toEqual([]);
  expect(engine.violations).toEqual([]);
});

test('real client, private vault: generate a password, keep a 2FA secret, see its code, and search without reading secrets', async ({browser}) => {
  test.setTimeout(120000);
  const run = await clients(browser, ['password-manager']);
  const [engine] = run.engines, [context] = run.contexts;
  const copied = [];
  try {
    const page = await launch(context, engine, {writeClipboard: text => { copied.push(text); }});
    await createHome(page, 'a cheerful test password');
    await newEntryInFolder(page, 'Work', 'Login');
    await expect(detail(page).getByText('private · only on this device', {exact:true})).toBeVisible();
    await page.getByLabel('Title', {exact:true}).fill('Mail');
    await typeField(form(page), 'Username', 'ada@example.org');
    await detail(page).getByRole('button', {name:'Generate password', exact:true}).click();
    await expect(form(page).locator('.field-row.password .field-state')).toHaveText('typed ✓');
    const showPassword = form(page).getByRole('button', {name:'Show Password', exact:true});
    await showPassword.click();
    await expect(showPassword).toBeEnabled();
    const generated = await shownLast(page);
    expect(generated).toMatch(/^.{20}$/);
    expect(generated).toMatch(/[A-Za-z]/);
    expect(generated).toMatch(/[0-9]/);
    expect(generated).toMatch(/[^A-Za-z0-9]/);
    await page.getByRole('button', {name:'+ Add field', exact:true}).click();
    await page.getByRole('button', {name:'Add 2FA code', exact:true}).click();
    await typeField(form(page), '2FA code', `otpauth://totp/Example:ada?secret=${RFC_SECRET}&issuer=Example`);
    await page.getByRole('button', {name:'Save', exact:true}).click();
    await expect(treeKey(page, 'Work/Mail')).toBeVisible();

    const area = detail(page).getByLabel('2FA code', {exact:true});
    const show = area.getByRole('button', {name:'Show 2FA code', exact:true});
    await reads(page);
    await show.click();
    await expect(show).toBeEnabled();
    const [shown] = await reads(page);
    expect(shown.label).toBe('2FA code');
    expect(shown.value).toMatch(/^\d{6}$/);
    await area.getByRole('button', {name:'Copy 2FA code', exact:true}).click();
    await expect.poll(() => copied.length).toBe(1);
    expect(copied[0]).toMatch(/^\d{6}$/);

    await newEntryInFolder(page, 'Cards', 'Card');
    await page.getByLabel('Title', {exact:true}).fill('Visa');
    await typeField(form(page), 'Cardholder', 'Grace H');
    await typeField(form(page), 'Card number', '4111111111111111');
    await page.getByRole('button', {name:'Save', exact:true}).click();
    await expect(treeKey(page, 'Cards/Visa')).toBeVisible();

    await showVault(page, 'private');
    await search(page).fill('mail');
    await expect(treeKey(page, 'Work/Mail')).toBeVisible();
    await expect(treeKey(page, 'Cards/Visa')).toBeHidden();
    await search(page).fill('visa');
    await expect(treeKey(page, 'Cards/Visa')).toBeVisible();
    await expect(treeKey(page, 'Work/Mail')).toBeHidden();
    // A shown username or cardholder is found; a hidden field never is.
    await search(page).fill('example.org');
    await expect(treeKey(page, 'Work/Mail')).toBeVisible();
    await search(page).fill('grace');
    await expect(treeKey(page, 'Cards/Visa')).toBeVisible();
    for (const secret of [generated, '4111', RFC_SECRET.slice(0, 8)]) {
      await search(page).fill(secret);
      await expect(page.locator('.list-pane')).toContainText('no entries match your search.');
    }
  } finally {
    await run.close();
  }
});
