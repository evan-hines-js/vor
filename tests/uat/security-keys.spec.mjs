// Security keys with the software authenticator: adding keys and a
// recovery code in the Security dialog says plainly what they protect and
// what losing them costs; once the vault has a second way in, the password
// finds it and a key or the recovery code unlocks it.
import { test, expect } from '@playwright/test';
import { clients } from './backend.mjs';
import { contractEngine } from './contract-engine.mjs';
import { launch, createVault, unlock, lock, more, types, reads, looks } from './ui.mjs';

// The keys dialog, opened from the More menu.
async function openSecurity(page) {
  await more(page, 'Security keys');
  return page.getByRole('dialog', {name: 'security keys'});
}

async function addKey(dialog, name, {password = 'pw', pin = ''} = {}) {
  const page = dialog.page();
  await types(page, password);
  await types(page, pin);
  await dialog.getByLabel('Name for a new key', {exact: true}).fill(name);
  await dialog.getByRole('button', {name: 'Add a security key', exact: true}).click();
}

async function createRecoveryCode(page, dialog, password = 'pw') {
  await reads(page);
  await types(page, password);
  await dialog.getByRole('button', {name: 'Create a recovery code', exact: true}).click();
  await expect(dialog.locator('#protection-summary')).toContainText('your password + your recovery code');
  const shown = await reads(page);
  expect(shown.map(({label}) => label)).toEqual(['your recovery code']);
  return shown[0].value;
}

test('the security dialog says what a key protects and what losing it costs', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  const dialog = await openSecurity(page);
  await expect(dialog.locator('#protection-summary')).toHaveText('Unlocks with: your password alone.');
  await expect(dialog.getByText('it does not protect against someone forcing you to unlock, or against a device that is already unlocked or taken over.', {exact: false})).toBeVisible();
  await expect(dialog.getByText('losing every key and the recovery code loses this vault for good.', {exact: false})).toBeVisible();
  await expect(dialog.getByText('it never replaces your password, and a forgotten password cannot be recovered.', {exact: false})).toBeVisible();

  engine.plugKey('blue');
  await addKey(dialog, 'blue key', {password: 'wrong'});
  await expect(dialog.locator('#keys-error')).toHaveText('That is not this vault\'s current password. Nothing was changed.');
  await addKey(dialog, 'blue key');
  await expect(page.locator('#message')).toHaveText('blue key added ✧ add a second key or a recovery code to turn it on.');
  await expect(dialog.locator('#protection-pending')).toBeVisible();
  await expect(dialog.locator('#protection-summary')).toHaveText('Unlocks with: your password alone.');

  engine.plugKey('green');
  await addKey(dialog, 'green key');
  await expect(dialog.locator('#protection-summary')).toHaveText('Unlocks with: your password + a security key.');
  await expect(dialog.locator('#protection-pending')).toBeHidden();
  await expect(dialog.getByRole('button', {name: 'Remove blue key', exact: true})).toBeVisible();

  // Removing one of two keys without a recovery code would leave one lost
  // key away from a lost vault.
  await types(page, 'pw');
  await dialog.getByRole('button', {name: 'Remove blue key', exact: true}).click();
  await expect.poll(() => engine.refusals.at(-1)).toMatch(/^This vault would be left with a single security key/);
  await expect(dialog.locator('#keys-error')).toHaveText(engine.refusals.at(-1));

  await createRecoveryCode(page, dialog);
  await expect(dialog.locator('#protection-summary')).toHaveText('Unlocks with: your password + a security key, or your password + your recovery code.');
  await types(page, 'pw');
  await dialog.getByRole('button', {name: 'Remove blue key', exact: true}).click();
  await expect(dialog.getByRole('button', {name: 'Remove blue key', exact: true})).toHaveCount(0);
  expect(engine.calls.filter(call => call.kind === 'remove_security_key').at(-1)).toEqual({kind: 'remove_security_key', key: 'blue', password: 'pw'});
  expect(engine.violations).toEqual([]);
});

test('a keyed vault asks for the key after its password, and takes the recovery code instead', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  const dialog = await openSecurity(page);
  engine.plugKey('blue', {pin: '2468'});
  await addKey(dialog, 'blue key', {pin: '2468'});
  const code = await createRecoveryCode(page, dialog);
  await page.keyboard.press('Escape');
  await lock(page);

  await unlock(page, 'pw');
  const factor = page.locator('#factor-screen');
  await expect(factor.getByText('one more step: your security key', {exact: true})).toBeVisible();
  await expect(factor.getByText('blue key (asks for its PIN)', {exact: true})).toBeVisible();
  await types(page, '');
  await factor.getByRole('button', {name: 'Unlock with key', exact: true}).click();
  await expect.poll(() => engine.refusals.at(-1)).toBe('This security key needs its PIN.');
  await expect(page.locator('#message')).toHaveText(engine.refusals.at(-1));
  await types(page, '1111');
  await factor.getByRole('button', {name: 'Unlock with key', exact: true}).click();
  await expect.poll(() => engine.refusals.at(-1)).toBe('That PIN is wrong.');
  await expect(page.locator('#message')).toHaveText(engine.refusals.at(-1));

  engine.unplugKey();
  await types(page, 'wrong');
  await factor.getByRole('button', {name: 'Use my recovery code', exact: true}).click();
  await expect.poll(() => engine.refusals.at(-1)).toMatch(/recovery code does not unlock/);
  await expect(page.locator('#message')).toHaveText(engine.refusals.at(-1));
  await types(page, code.toLowerCase());
  await factor.getByRole('button', {name: 'Use my recovery code', exact: true}).click();
  await expect(page.getByRole('button', {name: 'New entry', exact: true})).toBeVisible();

  await lock(page);
  await unlock(page, 'pw');
  engine.plugKey('blue', {pin: '2468'});
  await types(page, '2468');
  await factor.getByRole('button', {name: 'Unlock with key', exact: true}).click();
  await expect(page.getByRole('button', {name: 'New entry', exact: true})).toBeVisible();
  expect((await looks(page)).slice(-2)).toEqual(['Password', 'Security key PIN']);
  expect(engine.violations).toEqual([]);
});

test('going back from the key step forgets the found vault', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  const dialog = await openSecurity(page);
  engine.plugKey('blue');
  await addKey(dialog, 'blue key');
  await expect(page.locator('#message')).toHaveText('blue key added ✧ add a second key or a recovery code to turn it on.');
  engine.plugKey('green');
  await addKey(dialog, 'green key');
  await expect(dialog.locator('#protection-summary')).toHaveText('Unlocks with: your password + a security key.');
  await page.keyboard.press('Escape');
  await lock(page);
  await unlock(page, 'pw');
  await page.locator('#factor-screen').getByRole('button', {name: 'Back', exact: true}).click();
  await expect(page.getByRole('button', {name: 'Unlock', exact: true})).toBeVisible();
  expect(engine.calls.filter(call => call.kind !== 'drives' && call.kind !== 'list').at(-1)).toEqual({kind: 'lock'});
  expect(engine.violations).toEqual([]);
});

test('real client: password + key, then password + recovery code after the key is gone', async ({browser}) => {
  test.setTimeout(120000);
  const run = await clients(browser, ['security-keys'], {securityKey: 'blue'});
  let [engine] = run.engines;
  const [context] = run.contexts;
  const adapter = {invoke: request => engine.invoke(request), page: command => engine.page(command), person: action => engine.person(action)};
  try {
    let page = await launch(context, adapter, {pickFile: async () => null, writeClipboard: () => {}});
    await createVault(page, 'pw');
    const dialog = await openSecurity(page);
    for (const name of ['k'.repeat(33), 'é'.repeat(17)]) {
      await addKey(dialog, name);
      await expect(dialog.getByLabel('Name for a new key', {exact:true})).toHaveValue(name);
      await expect(dialog.locator('#keys-error')).toContainText("a security key's name is 1 to 32 bytes of printable text");
      await expect(dialog.getByRole('button', {name: /^Remove /})).toHaveCount(0);
    }
    await addKey(dialog, 'blue key');
    await expect(dialog.locator('#protection-pending')).toBeVisible();
    const code = await createRecoveryCode(page, dialog);
    expect(code.split('-')).toHaveLength(10);
    await expect(dialog.locator('#protection-summary')).toHaveText('Unlocks with: your password + a security key, or your password + your recovery code.');
    await page.keyboard.press('Escape');
    await lock(page);
    await unlock(page, 'pw');
    await page.locator('#factor-screen').getByRole('button', {name: 'Unlock with key', exact: true}).click();
    await expect(page.getByRole('button', {name: 'New entry', exact: true})).toBeVisible();
    await lock(page);

    // The key is lost: the next run has none plugged in.
    await page.close();
    engine = await run.restart(0);
    page = await launch(context, adapter, {pickFile: async () => null, writeClipboard: () => {}});
    await unlock(page, 'pw');
    const factor = page.locator('#factor-screen');
    await factor.getByRole('button', {name: 'Unlock with key', exact: true}).click();
    await expect(page.locator('#message')).toHaveText('No security key is plugged in. Plug it in and try again.');
    await types(page, code);
    await factor.getByRole('button', {name: 'Use my recovery code', exact: true}).click();
    await expect(page.getByRole('button', {name: 'New entry', exact: true})).toBeVisible();
  } finally {
    await run.close();
  }
});
