import { test, expect } from '@playwright/test';
import { clients } from './backend.mjs';
import { launch, createHome, unlock, lock, treeKey, detail, revealField, saveSecret, startFrom, typeField, reads, shownLast, fieldState, fields, newEntryInFolder } from './ui.mjs';

const editor = page => page.locator('#detail form.editor');
// The state an editor field row says it is in: empty, typed ✓ or unchanged.
// Press the Show button `name` in `scope`: resolves to what the secure window showed.
async function shows(scope, name) {
  const show = scope.getByRole('button', {name, exact: true});
  await reads(scope.page());
  await show.click();
  await expect(show).toBeEnabled();
  return shownLast(scope.page());
}
const commandOf = command => JSON.parse(Buffer.from(command.request).toString('utf8'));

test('private vault: create, add a login, lock, restart, unlock, edit through a concurrent change', async ({browser}) => {
  test.setTimeout(120000);
  const run = await clients(browser, ['local-vault']);
  let [engine] = run.engines, beforeWrite = null, copied;
  const [context] = run.contexts;
  const adapter = {
    invoke: request => engine.invoke(request),
    page: async command => {
      if (command.command === 'execute' && beforeWrite && commandOf(command).kind === 'set_value') { const inject = beforeWrite; beforeWrite = null; await inject(); }
      return engine.page(command);
    },
    person: action => engine.person(action),
  };
  try {
    let page = await launch(context, adapter, {writeClipboard: text => { copied = text; }});
    await test.step('Create a vault and meet the empty greeting', async () => {
      await createHome(page, 'a cheerful test password');
      await expect(page.getByText('nothing tucked away yet ✧', {exact:true})).toBeVisible();
      // A private vault has no network, so nothing here syncs.
      await expect(page.locator('#sync-status')).toHaveText('');
      await expect(page.getByRole('button', {name:'Sync', exact:true})).toBeHidden();
    });
    await test.step('The app says why a title cannot be saved, and keeps the draft', async () => {
      await newEntryInFolder(page, 'Work', 'Login');
      const title = page.getByLabel('Title', {exact:true});
      const save = page.getByRole('button', {name:'Save', exact:true});
      await typeField(editor(page), 'Password', 'private UAT credential');
      for (const [typed, problem] of [['', 'Type a name first.'], ['Work/Email', 'A name can’t contain “/”. Type its folder in the Folder field.'], ['..', '“.” and “..” cannot be used as names.'], ['x'.repeat(257), 'Keep the folder and title together to 256 bytes or fewer.'], ['Git\u200bHub', 'Remove characters that do not show, such as tabs, line breaks or direction marks, and type each accented letter as one character.']]) {
        await title.fill(typed);
        await save.click();
        await expect(page.locator('#detail .field-error').first()).toHaveText(problem);
        await expect(title).toHaveValue(typed);
      }
      await title.fill('Email');
      await expect(page.locator('#detail .field-error').first()).toHaveText('');
      await expect(save).toBeEnabled();
    });
    await test.step('Fill the login form and save', async () => {
      await expect(fieldState(editor(page), 'Password')).toHaveText('typed ✓');
      await typeField(editor(page), 'Username', 'me@example.com');
      await page.getByRole('button', {name:'+ Add field', exact:true}).click();
      await page.getByRole('button', {name:'Add URL', exact:true}).click();
      await typeField(editor(page), 'URL', 'https://mail.example');
      await expect(page.getByLabel('Choose concurrent versions automatically')).toHaveCount(0);
      await page.getByRole('button', {name:'Save', exact:true}).click();
      await expect(treeKey(page, 'Work/Email')).toBeVisible();
      await expect(treeKey(page, 'Work/Email').locator('.row-sub')).toHaveText('me@example.com · Work');
      const row = (await engine.invoke({kind:'list'})).private.entries.find(entry => entry.key === 'Work/Email');
      expect(row.versions).toHaveLength(1);
      expect(row.versions[0]).toMatchObject({kind:'value'});
    });
    await test.step('Shown fields read in full, a hidden one stays masked until Show, and copies go through the app', async () => {
      await expect(detail(page).getByLabel('username', {exact:true})).toHaveText('me@example.com');
      await expect(detail(page).getByLabel('url', {exact:true})).toHaveText('https://mail.example');
      await expect(detail(page).getByRole('button', {name:'Show password', exact:true})).toBeVisible();
      await expect(detail(page)).not.toContainText('private UAT credential');
      expect(await reads(page)).toEqual([]);
      expect(await shows(detail(page), 'Show password')).toBe('private UAT credential');
      await expect(detail(page)).not.toContainText('private UAT credential');
      await detail(page).getByRole('button', {name:'Copy password', exact:true}).click();
      await expect(page.getByRole('status')).toHaveText('copied ✧ i’ll clear it in 30 seconds');
      expect(copied).toBe('private UAT credential');
      await lock(page);
      await expect(page.getByRole('button', {name:'Show password', exact:true})).toHaveCount(0);
    });
    await test.step('Restart, refuse a wrong password, unlock, and reveal again', async () => {
      await context.pages()[0].close();
      engine = await run.restart(0);
      page = await launch(context, adapter);
      await unlock(page, 'wrong password');
      await expect(page.getByRole('status')).toHaveText('No vault on this computer or its drives opens with this password.');
      await expect(page.getByRole('button', {name:'New entry', exact:true})).toBeHidden();
      await unlock(page, 'a cheerful test password');
      expect(await revealField(page, 'Work/Email')).toBe('private UAT credential');
    });
    await test.step('A change saved elsewhere keeps the draft and requires review', async () => {
      await detail(page).getByRole('button', {name:'Edit', exact:true}).click();
      await expect(editor(page).getByRole('textbox', {name:'Username', exact:true})).toHaveValue('me@example.com');
      await expect(fieldState(editor(page), 'Password')).toHaveText('unchanged');
      // Another real API operation changes the revision while this editor is open.
      const current = await engine.invoke({kind:'list'});
      const expected = current.private.entries.find(row => row.key === 'Work/Email').versions.map(v => v.revision);
      beforeWrite = () => engine.invoke({kind:'set_value', vault: 'private', key:'Work/Email', value:fields({username:'me@example.com', password:'newly arrived value'}), expected});
      await typeField(editor(page), 'Password', 'stale choice');
      await page.getByRole('button', {name:'Save', exact:true}).click();
      await expect(page.getByRole('status')).toContainText('Review');
      await expect(page.getByText('This entry changed while you were editing. Your draft is only on this device.', {exact:true})).toBeVisible();
      await expect(fieldState(editor(page), 'Password')).toHaveText('typed ✓');
      await expect(page.getByRole('button', {name:'Save', exact:true})).toBeDisabled();
      await page.getByRole('button', {name:'Review saved changes', exact:true}).click();
      await page.getByRole('button', {name:'Reveal saved version', exact:true}).click();
      await expect(page.getByRole('button', {name:'Show Saved password', exact:true})).toHaveCount(1);
      expect(await shows(detail(page), 'Show Saved password')).toBe('newly arrived value');
      expect(await shows(editor(page), 'Show Password')).toBe('stale choice');
      await page.getByRole('button', {name:'Save', exact:true}).click();
      expect(await revealField(page, 'Work/Email')).toBe('stale choice');
      const row = (await engine.invoke({kind:'list'})).private.entries.find(entry => entry.key === 'Work/Email');
      expect(row.versions).toHaveLength(1);
    });
    await test.step('A value that is not text fields is refused, and nothing is saved', async () => {
      await expect(engine.invoke({kind:'set_value', vault:'private', key:'Notes/Plain', value:'hunter2', expected:[]})).rejects.toThrow('Each field of an entry holds text.');
      expect((await engine.invoke({kind:'list'})).private.entries.map(entry => entry.key)).not.toContain('Notes/Plain');
      await engine.invoke({kind:'set_value', vault:'private', key:'Notes/Plain', value:fields({notes:'hunter2'}), expected:[]});
      await page.evaluate(() => refreshNow());
    });
    await test.step('Lock drops an open draft', async () => {
      await page.getByRole('button', {name:'New entry', exact:true}).click();
      await startFrom(page, 'Login');
      await page.getByLabel('Title', {exact:true}).fill('Unsaved');
      await typeField(editor(page), 'Password', 'never saved');
      await lock(page);
      await unlock(page, 'a cheerful test password');
      await expect(page.getByRole('button', {name:'New entry', exact:true})).toBeVisible();
      await expect(page.locator('#detail form.editor')).toHaveCount(0);
      expect((await engine.invoke({kind:'list'})).private.entries.map(entry => entry.key)).not.toContain('Unsaved');
    });
    await test.step('Deleting needs a confirmation', async () => {
      await treeKey(page, 'Notes/Plain').locator('.row-open').click();
      await detail(page).getByRole('button', {name:'Delete…', exact:true}).click();
      await expect(page.getByText('Delete “Plain”? Its earlier versions stay in its history until you remove them.', {exact:true})).toBeVisible();
      await detail(page).getByRole('button', {name:'Cancel', exact:true}).click();
      await expect(treeKey(page, 'Notes/Plain')).toBeVisible();
      await detail(page).getByRole('button', {name:'Delete…', exact:true}).click();
      await detail(page).getByRole('button', {name:'Delete entry', exact:true}).click();
      await expect(treeKey(page, 'Notes/Plain')).toHaveCount(0);
    });
    await test.step('Search, the folder chip and the list reach an entry by keyboard', async () => {
      await saveSecret(page, 'Home/Wi-Fi', 'little-vault-big-password');
      await page.getByLabel('Search entries').fill('mail');
      await expect(treeKey(page, 'Work/Email')).toBeVisible();
      await expect(treeKey(page, 'Home/Wi-Fi')).toHaveCount(0);
      await page.getByLabel('Search entries').fill('');
      await page.locator('#folder-filter').focus();
      await page.keyboard.press('ArrowDown');
      await expect(page.getByRole('menuitemradio', {name: 'All folders', exact: true})).toBeFocused();
      await page.keyboard.press('End');
      await expect(page.getByRole('menuitemradio', {name: 'Work', exact: true})).toBeFocused();
      await page.keyboard.press('Enter');
      await expect(treeKey(page, 'Home/Wi-Fi')).toHaveCount(0);
      await treeKey(page, 'Work/Email').locator('.row-open').focus();
      await page.keyboard.press('Enter');
      await expect(page.locator('#detail .entry-head')).toHaveAttribute('data-key', 'Work/Email');
    });
  } finally { await run.close(); }
});
