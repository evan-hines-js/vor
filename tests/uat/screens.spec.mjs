// Screenshots of every screen, for people to look at: VOR_SCREENS=1 npx
// playwright test tests/uat/screens.spec.mjs. Each screen is shot at a
// desktop window and a smaller one, light and dark, into
// test-results/screens/. Vor's own secure window is native and is not here.
import { test, expect } from '@playwright/test';
import { mkdir } from 'node:fs/promises';
import { contractEngine } from './contract-engine.mjs';
import { launch, createHome, startShared, showVault, treeKey, detail, startFrom, typeField, vaultPage, more, types, lock, vaultMenu, fields, addFile, joinForm, requestAccess } from './ui.mjs';

const sizes = [[1280, 800], [900, 700], [360, 740]];
const schemes = ['light', 'dark'];
const folders = ['Banking', 'Email', 'Shopping', 'Travel', 'Work/Servers', 'Work/Accounts', 'Home'];

// A third member, so the shared vault's people are a small group.
function withThirdMember(engine) {
  const answer = engine.invoke;
  const third = 'c'.repeat(64);
  engine.invoke = async request => {
    const reply = await answer(request);
    if (reply?.kind === 'directory') for (const part of reply.shared ?? []) if (part.member_devices) part.member_devices = [...part.member_devices, third];
    if (reply?.kind === 'members') reply.membership.members.push({device: third, role: 'read_only'});
    return reply;
  };
  return engine;
}

async function seed(engine) {
  const set = (vault, key, value, attach) => engine.invoke({kind: 'set_value', vault, key, expected: [], value, ...(attach ? {attach} : {})});
  await set('private', 'Email/Fastmail', {fields: [
    {name: 'Username', kind: 'plain', value: 'ada@fastmail.example'},
    {name: 'Password', kind: 'secret', value: 'correct horse battery staple'},
    {name: 'Website', kind: 'plain', value: 'https://www.fastmail.com'},
    {name: '2FA', kind: 'totp', value: 'JBSWY3DPEHPK3PXP'},
  ], files: []});
  await set('private', 'Banking/Visa', {fields: [
    {name: 'cardholder', kind: 'plain', value: 'Ada Lovelace'},
    {name: 'number', kind: 'secret', value: '4111111111111111'},
    {name: 'expiry', kind: 'plain', value: '12/2029'},
    {name: 'cvc', kind: 'secret', value: '737'},
    {name: 'pin', kind: 'secret', value: '0042'},
  ], files: []});
  await set('private', 'Home/Spare key', fields({notes: 'Under the third flowerpot from the left.'}));
  await set('private', 'Work/Servers/Backup job', {fields: [{name: 'data', kind: 'json', value: '{"bucket":"photos","retries":3}'}], files: []});
  await set('private', 'Travel/Passport scan', fields({}), [{field: 'file', source: '/home/ada/passport-scan.pdf'}]);
  let index = 0;
  for (const folder of folders) for (const name of ['Account', 'Portal', 'Admin', 'Billing', 'Support']) {
    index++;
    await set('private', `${folder}/${name} ${index}`, fields({username: `ada${index}@example.org`, password: `pw-${index}`}));
  }
}

// An engine whose shared vault reads as `look.part` says, over what the
// contract engine answers, so the strip can be shot in each state.
function looking(engine, look) {
  const answer = engine.invoke;
  engine.invoke = async request => {
    const reply = await answer(request);
    if (reply?.kind === 'directory') for (const part of reply.shared ?? []) if (part.status === 'unlocked') Object.assign(part, look.part);
    return reply;
  };
  return engine;
}
const now = () => Math.floor(Date.now() / 1000);
const stripStates = [
  ['offline', {}],
  ['connecting', {connectivity: {kind: 'connecting', step: 'tor'}}],
  ['online-synced', {connectivity: {kind: 'ready', address: 'reachable'}, sync: {kind: 'synced', devices: 2, joined: false}, last_reached: now() - 120}],
  ['running', {connectivity: {kind: 'ready', address: 'reachable'}, sync: {kind: 'running', joined_seconds: null, members: [{member: 2, state: 'syncing'}]}}],
  ['nobody-answered', {connectivity: {kind: 'ready', address: 'reachable'}, sync: {kind: 'unreached'}, last_reached: now() - 86400 * 3}],
  ['alone', {connectivity: {kind: 'ready', address: 'alone'}, member_devices: ['a'.repeat(64)]}],
];

test.describe('vault strip screens @screens', () => {
  test.skip(process.env.VOR_SCREENS !== '1', 'Screenshots run only with VOR_SCREENS=1.');
  test.setTimeout(120000);
  for (const [width, height] of sizes) for (const scheme of schemes) {
    test(`the strip in each state at ${width}x${height}, ${scheme}`, async ({browser}) => {
      const context = await browser.newContext({colorScheme: scheme, viewport: {width, height}});
      const look = {part: {}};
      const join = {kind: 'join', role: 'read_write', code: '0123 4567 8901 2345 6789 0123', device: 'ab'.repeat(32), returning: false};
      const engine = looking(withThirdMember(contractEngine({awaiting: [join]})), look);
      const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
      const dir = `${process.env.VOR_SCREEN_DIR ?? 'test-results'}/screens-sync`;
      await mkdir(dir, {recursive: true});
      const snap = async name => {
        await page.waitForTimeout(250);
        await page.screenshot({path: `${dir}/strip-${name}-${width}x${height}-${scheme}.png`});
      };
      await createHome(page, 'pw');
      await startShared(page);
      await engine.invoke({kind: 'set_value', vault: {shared: 0}, key: 'Family/Wifi', expected: [], value: fields({password: 'pumpkin pie'})});
      await expect(page.locator('#vault-strip')).toBeVisible();
      for (const [name, part] of stripStates) {
        look.part = part;
        await page.evaluate(() => refreshNow());
        await page.waitForTimeout(1200);
        await page.mouse.move(0, height - 1);
        await snap(name);
        if (name === 'nobody-answered' || name === 'alone') {
          await page.locator('#sync').focus();
          await snap(`${name}-focused`);
          await page.locator('#sync').blur();
        }
      }
      look.part = stripStates[2][1];
      await page.evaluate(() => refreshNow());
      await vaultPage(page);
      await snap('vault-page');
      await page.locator('#detail').evaluate(node => { node.scrollTop = node.scrollHeight; });
      await snap('vault-page-end');
      // The other look than the computer's, chosen on the page.
      await page.getByRole('radiogroup', {name: 'Appearance'}).getByRole('radio', {name: scheme === 'light' ? 'Dark' : 'Light', exact: true}).check();
      await snap('appearance-other');
      await page.getByRole('radiogroup', {name: 'Appearance'}).getByRole('radio', {name: 'System', exact: true}).check();
      await showVault(page, 'private');
      await snap('personal');
      await context.close();
    });
  }
});

test.describe('screens @screens', () => {
  test.skip(process.env.VOR_SCREENS !== '1', 'Screenshots run only with VOR_SCREENS=1.');
  test.setTimeout(180000);
  for (const [width, height] of sizes) for (const scheme of schemes) {
    test(`every screen at ${width}x${height}, ${scheme}`, async ({browser}) => {
      const context = await browser.newContext({colorScheme: scheme, viewport: {width, height}});
      // Files stay in progress until the engine finishes them, so file
      // tasks can be shot while they run.
      const engine = withThirdMember(contractEngine({shares: 'held'}));
      const page = await launch(context, engine, {pickFile: async command => command === 'choose_folder' ? '/Users/ada/Desktop' : '/home/ada/notes.pdf', writeClipboard: () => {}});
      const dir = `${process.env.VOR_SCREEN_DIR ?? 'test-results'}/screens`;
      await mkdir(dir, {recursive: true});
      let shot = 0;
      const snap = async name => {
        await page.waitForTimeout(150);
        await page.screenshot({path: `${dir}/${String(++shot).padStart(2, '0')}-${name}-${width}x${height}-${scheme}.png`});
      };
      const back = async () => {
        const button = page.locator('#crumbs').getByRole('button', {name: 'Back', exact: true});
        while (await button.isVisible()) await button.click();
        await page.locator('.list-scroll').evaluate(node => { node.scrollTop = 0; });
      };
      const open = async key => {
        await back();
        await treeKey(page, key).locator('.row-open').click();
        await expect(detail(page).locator('.entry-head')).toHaveAttribute('data-key', key);
      };

      await expect(page.getByRole('button', {name: 'Unlock', exact: true})).toBeVisible();
      await snap('start');
      await createHome(page, 'pw');
      await snap('empty-vault');
      await seed(engine);
      engine.finishShare('Travel/Passport scan');
      await page.evaluate(() => refreshNow());
      await expect(treeKey(page, 'Email/Fastmail')).toBeVisible();
      await open('Email/Fastmail');
      await open('Banking/Visa');
      await back();
      await treeKey(page, 'Email/Fastmail').getByRole('button', {name: 'Pin Fastmail', exact: true}).click();
      await back();
      await snap('list');
      for (const [key, name] of [['Email/Fastmail', 'login'], ['Banking/Visa', 'card'], ['Home/Spare key', 'note'], ['Work/Servers/Backup job', 'data'], ['Travel/Passport scan', 'file']]) {
        await open(key);
        await snap(`entry-${name}`);
      }
      await open('Email/Fastmail');
      await detail(page).getByRole('button', {name: 'Delete…', exact: true}).click();
      await snap('delete-question');
      await detail(page).getByRole('button', {name: 'Cancel', exact: true}).click();
      engine.olderVersions('private', 'Email/Fastmail', 4);
      await open('Email/Fastmail');
      await detail(page).getByRole('button', {name: /^History/}).click();
      await detail(page).getByRole('listbox', {name: 'Versions'}).getByRole('option').nth(2).click();
      await snap('history-version-picked');
      await open('Email/Fastmail');
      await detail(page).getByRole('button', {name: 'Edit', exact: true}).click();
      // Its password and 2FA are hidden as saved; its username and website shown.
      await snap('editor-login-existing');
      await page.getByRole('button', {name: 'Cancel', exact: true}).click();
      for (const type of ['Login', 'Card', 'Note', 'File', 'Data', 'Blank']) {
        await back();
        await page.getByRole('button', {name: 'New entry', exact: true}).click();
        if (type === 'Login') await snap('new-what-are-you-adding');
        await startFrom(page, type);
        if (type === 'Login') {
          await page.getByLabel('Title', {exact: true}).fill('GitHub');
          await typeField(detail(page), 'Username', 'ada');
        }
        if (type === 'Card') {
          await detail(page).getByRole('button', {name: /^Expiry/}).click();
          await snap('editor-card-expiry-picker');
          await page.keyboard.press('Escape');
        }
        await snap(`editor-new-${type.toLowerCase()}`);
        await page.getByRole('button', {name: 'Cancel', exact: true}).click();
        const discard = page.getByRole('button', {name: 'Discard draft', exact: true});
        if (await discard.isVisible()) await discard.click();
      }
      await addFile(page, 'Media/Holiday', '/home/ada/notes.pdf');
      engine.progress('Media/Holiday', 51852);
      await snap('file-adding');
      // At phone width the list, with its file tasks, waits behind Back.
      if (width < 640) await back();
      await expect(page.locator('#file-jobs')).toBeVisible();
      await snap('file-task-running');
      await back();
      await page.getByLabel('Search entries', {exact: true}).fill('ada');
      await snap('search');
      await page.getByLabel('Search entries', {exact: true}).press('Escape');
      await startShared(page);
      await engine.invoke({kind: 'set_value', vault: {shared: 0}, key: 'Family/Wifi', expected: [], value: fields({password: 'pumpkin pie'})});
      await vaultMenu(page);
      await snap('vault-switcher');
      await page.keyboard.press('Escape');
      await vaultPage(page);
      await snap('shared-vault-page');
      await page.locator('#detail').evaluate(node => { node.scrollTop = node.scrollHeight; });
      await snap('shared-vault-page-end');
      await page.getByRole('button', {name: 'Share vault', exact: true}).click();
      await snap('go-online-question');
      await page.getByRole('alertdialog', {name: 'go online to share?'}).getByRole('button', {name: 'Go online', exact: true}).click();
      await snap('share');
      await page.getByRole('button', {name: 'Create invitation', exact: true}).click();
      await expect(page.locator('#share-result')).toBeVisible();
      await snap('share-invitation');
      const invitation = await page.getByRole('dialog').getByLabel('Invitation', {exact: true}).inputValue();
      await page.keyboard.press('Escape');
      await more(page, 'Members');
      await snap('members');
      await page.keyboard.press('Escape');
      await more(page, 'Bridges');
      await snap('bridges');
      await page.keyboard.press('Escape');
      await more(page, 'Catch-up window');
      await snap('catch-up-window');
      await page.getByRole('dialog', {name: 'catching up after time away'}).getByRole('button', {name: 'Back', exact: true}).click();
      await vaultPage(page);
      await page.getByRole('switch', {name: 'Download shared files automatically', exact: true}).click();
      await snap('automatic-download-warning');
      await page.getByRole('button', {name: 'Keep it off', exact: true}).click();
      await more(page, 'Security');
      await snap('security');
      await page.keyboard.press('Escape');
      await more(page, 'About Vor');
      await snap('about');
      await page.keyboard.press('Escape');
      await more(page, 'Security keys');
      await snap('security-keys');
      await page.keyboard.press('Escape');
      await more(page, 'This computer');
      await snap('this-computer');
      await page.keyboard.press('Escape');
      await more(page, 'Back up private vault');
      await snap('backup');
      await page.keyboard.press('Escape');
      await more(page, 'Import from KeePass');
      await snap('keepass-import');
      await page.keyboard.press('Escape');
      await more(page, 'Offline computer');
      await snap('offline-computer');
      await page.keyboard.press('Escape');
      await more(page, 'Forget this home');
      await snap('forget');
      await page.keyboard.press('Escape');
      await showVault(page, 'private');
      await vaultPage(page);
      await snap('personal-page');
      await page.locator('#detail').evaluate(node => { node.scrollTop = node.scrollHeight; });
      await snap('personal-page-end');
      await joinForm(page);
      await snap('join-form');
      await back();
      await page.getByRole('button', {name: 'New entry', exact: true}).click();
      await startFrom(page, 'Blank');
      await page.getByLabel('Title', {exact: true}).fill('Work/Email');
      await page.getByRole('button', {name: 'Save', exact: true}).click();
      await snap('refusal');
      await page.getByRole('button', {name: 'Cancel', exact: true}).click();
      const discard = page.getByRole('button', {name: 'Discard draft', exact: true});
      if (await discard.isVisible()) await discard.click();
      await lock(page);
      await snap('locked');
      await types(page, 'pw');
      // A second device that asked to join and waits for the owner.
      const joiner = await launch(context, contractEngine());
      await requestAccess(joiner, invitation, 'pw2');
      await expect(joiner.getByRole('heading', {name: 'Waiting for approval'})).toBeVisible();
      await joiner.waitForTimeout(150);
      await joiner.screenshot({path: `${dir}/${String(++shot).padStart(2, '0')}-joining-${width}x${height}-${scheme}.png`});
      await context.close();
    });
  }
});
