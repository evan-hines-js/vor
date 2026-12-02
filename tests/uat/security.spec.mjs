// Keeping an unlocked vault safe: copies say when they leave the clipboard,
// the window reports that someone is using it so Vor can lock when no one is,
// the auto-lock setting is plain, and changing the password says what it
// cannot undo.
import { test, expect } from '@playwright/test';
import { contractEngine } from './contract-engine.mjs';
import { launch, createHome, createVault, requestAccess, treeKey, detail, nativeLock, more, types, typesTwice, cancels, looks, unlock, revealField, typeField, fields, showVault, vaultPage, approves, approvesWithKey, approvesWithRecoveryCode, approvesWithWrongPassword } from './ui.mjs';

test('copying a secret says the clipboard is cleared in 30 seconds', async ({context}) => {
  const engine = contractEngine();
  let copied;
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: text => { copied = text; }});
  await createVault(page, 'pw');
  await engine.invoke({kind: 'set_value', vault: {shared: 0}, key: 'Wifi', value: fields({password: 'hunter2'}), expected: []});
  await treeKey(page, 'Wifi').locator('.row-open').click();
  await detail(page).getByRole('button', {name: 'Copy password', exact: true}).click();
  await expect(page.getByRole('status')).toHaveText('copied ✧ i’ll clear it in 30 seconds');
  expect(copied).toBe('hunter2');
  expect(engine.violations).toEqual([]);
});

test('using the window tells Vor someone is here, a few times a minute at most', async ({context}) => {
  const page = await launch(context, contractEngine(), {pickFile: async () => null, writeClipboard: () => {}});
  await expect.poll(() => page.evaluate(() => window.vorActivity ?? 0)).toBe(0);
  await createHome(page, 'pw');
  const before = await page.evaluate(() => window.vorActivity ?? 0);
  for (let i = 0; i < 20; i++) await page.keyboard.press('Shift');
  const after = await page.evaluate(() => window.vorActivity ?? 0);
  expect(after - before).toBe(1);
});

test('a joining device holds its key too, so using the window keeps it from locking', async ({context}) => {
  const page = await launch(context, contractEngine(), {pickFile: async () => null, writeClipboard: () => {}});
  await requestAccess(page, JSON.stringify({vault: 'contract'}), 'pw');
  await expect(page.locator('#joining-screen')).toBeVisible();
  // Making the home just now was activity too, so the next report waits
  // out the few seconds between reports.
  const before = await page.evaluate(() => window.vorActivity ?? 0);
  await expect.poll(async () => {
    await page.keyboard.press('Shift');
    return page.evaluate(() => window.vorActivity ?? 0);
  }, {timeout: 10000}).toBe(before + 1);
});

test('the auto-lock choice is kept for this device and shown back', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  await more(page, 'Security');
  const dialog = page.getByRole('dialog', {name: 'keeping this vault safe'});
  const choice = dialog.getByRole('radiogroup', {name: 'Lock when idle for'});
  await expect(choice.getByRole('radio', {name: '10 minutes', exact: true})).toBeChecked();
  expect(await choice.locator('label').allTextContents()).toEqual(['1 minute', '5 minutes', '10 minutes', '30 minutes']);
  // A row of choices: the arrow keys move between them, as with any radio group.
  await choice.getByRole('radio', {name: '10 minutes', exact: true}).focus();
  await page.keyboard.press('ArrowLeft');
  await expect(page.getByRole('status')).toHaveText('i’ll lock after 5 minutes on my own ✧');
  expect(engine.calls.filter(call => call.kind === 'set_auto_lock').at(-1)).toEqual({kind: 'set_auto_lock', minutes: 5});
  await page.keyboard.press('Escape');
  await more(page, 'Security');
  await expect(choice.getByRole('radio', {name: '5 minutes', exact: true})).toBeChecked();
  expect(engine.violations).toEqual([]);
});

test('changing the password needs the current one and says what it cannot undo', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'old pw');
  await more(page, 'Security');
  const dialog = page.getByRole('dialog', {name: 'keeping this vault safe'});
  await expect(dialog.getByText('if you forget the new one, there’s no way back in.', {exact: false})).toBeVisible();
  await expect(dialog.getByText('someone who already has a copy of this vault’s files and knows the old password can still open that old copy.', {exact: false})).toBeVisible();
  const change = async (current, next, again = next) => {
    await types(page, current);
    await (again === next ? types(page, next) : typesTwice(page, next, again));
    await dialog.getByRole('button', {name: 'Change password', exact: true}).click();
  };
  await change('old pw', 'new pw', 'new pq');
  await expect(dialog.locator('#password-error')).toHaveText('The two passwords are not the same. Type the same one twice.');
  expect(engine.calls.some(call => call.kind === 'change_password')).toBe(false);
  await change('wrong', 'new pw');
  await expect(dialog.locator('#password-error')).toHaveText('That is not this vault\'s current password. Nothing was changed.');
  await change('old pw', 'new pw');
  await expect(dialog).toBeHidden();
  await expect(page.getByRole('status')).toHaveText('password changed ✧ use the new one next time.');
  expect(engine.calls.filter(call => call.kind === 'change_password').at(-1)).toEqual({kind: 'change_password', password: 'old pw', new_password: 'new pw'});
  expect(await looks(page)).toEqual(['New password', ...Array(3).fill(['Password', 'New password']).flat()]);
  expect(engine.violations).toEqual([]);
});

test('locking closes the security dialog and drops what was typed', async ({context}) => {
  const page = await launch(context, contractEngine(), {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  await more(page, 'Security');
  const dialog = page.getByRole('dialog', {name: 'keeping this vault safe'});
  await types(page, 'pw');
  await cancels(page);
  await dialog.getByRole('button', {name: 'Change password', exact: true}).click();
  await expect.poll(async () => (await looks(page)).slice(-2)).toEqual(['Password', 'New password']);
  await page.evaluate(() => window.__TAURI__.core.invoke('execute', new TextEncoder().encode(JSON.stringify({kind: 'lock'}))));
  await expect(page.getByRole('button', {name: 'Unlock', exact: true})).toBeVisible();
  await expect(dialog).toBeHidden();
});

// Every secret the page holds, wherever it sits in the DOM.
const pageSecrets = (page, secrets) => page.evaluate(secrets => {
  const values = [...document.querySelectorAll('input, textarea')].map(field => field.value);
  const text = document.documentElement.outerHTML + ' ' + values.join(' ');
  return secrets.filter(secret => text.includes(secret));
}, secrets);

test('a native lock clears every revealed value and draft before the window returns', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  await engine.invoke({kind: 'set_value', vault: {shared: 0}, key: 'Wifi', value: fields({password: 'hunter2'}), expected: []});
  await showVault(page, 'shared');
  await expect(treeKey(page, 'Wifi')).toBeVisible();
  expect(await revealField(page, 'Wifi')).toBe('hunter2');
  await nativeLock(page, engine, 1);
  await expect.poll(() => page.evaluate(() => window.vorLocksCleared)).toEqual([1]);
  expect(await pageSecrets(page, ['hunter2'])).toEqual([]);
  await expect(page.getByRole('button', {name: 'Unlock', exact: true})).toBeVisible();

  await unlock(page, 'pw');
  await showVault(page, 'shared');
  await treeKey(page, 'Wifi').locator('.row-open').click();
  await detail(page).getByRole('button', {name: 'Edit', exact: true}).click();
  await typeField(detail(page), 'Password', 'draft secret');
  await nativeLock(page, engine, 2);
  await expect.poll(() => page.evaluate(() => window.vorLocksCleared)).toEqual([1, 2]);
  expect(await pageSecrets(page, ['hunter2', 'draft secret'])).toEqual([]);
  expect(engine.violations).toEqual([]);
});

test('after a native lock the page closes the secure window once, not again at the next refresh', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  let closes = 0;
  const answer = engine.page.bind(engine);
  engine.page = command => {
    if (command.command === 'close_secrets') closes++;
    return answer(command);
  };
  await createVault(page, 'pw');
  await nativeLock(page, engine, 1);
  await expect.poll(() => page.evaluate(() => window.vorLocksCleared)).toEqual([1]);
  await expect(page.getByRole('button', {name: 'Unlock', exact: true})).toBeVisible();
  const atLock = closes;
  // A secure sheet opened now, as a person unlocks, stays open through
  // the page's refreshes.
  await page.waitForTimeout(3500);
  expect(closes).toBe(atLock);
  expect(engine.violations).toEqual([]);
});

test('a reply started before a native lock is never shown', async ({context}) => {
  const engine = contractEngine();
  let release = null, locked = false;
  // Once locked, directory refreshes never answer, so only the held reply
  // could put the vault back on screen.
  const held = {
    invoke: request => engine.invoke(request),
    person: action => engine.person(action),
    page: async command => {
      const request = command.command === 'execute' ? JSON.parse(Buffer.from(command.request).toString('utf8')) : null;
      if (locked && request?.kind === 'list') return new Promise(() => {});
      const reply = await engine.page(command);
      if (request?.kind === 'sync') await new Promise(resolve => { release = resolve; });
      return reply;
    },
  };
  const page = await launch(context, held, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  await engine.invoke({kind: 'set_value', vault: {shared: 0}, key: 'Wifi', value: fields({password: 'hunter2'}), expected: []});
  await expect(treeKey(page, 'Wifi')).toBeVisible();
  await vaultPage(page);
  await page.getByRole('button', {name: 'Sync', exact: true}).click();
  await expect.poll(() => release).not.toBeNull();
  locked = true;
  await nativeLock(page, engine, 1);
  await expect.poll(() => page.evaluate(() => window.vorLocksCleared)).toEqual([1]);
  release();
  await page.evaluate(() => new Promise(resolve => setTimeout(resolve, 300)));
  await expect(page.getByRole('button', {name: 'Unlock', exact: true})).toBeVisible();
  await expect(treeKey(page, 'Wifi')).toHaveCount(0);
  await expect(page.getByRole('button', {name: 'New entry', exact: true})).toBeHidden();
});

// This checks the exact mutable buffer owned by Vor, separately from the
// renderer-wide residue tests (which cannot prove allocation ownership).
test('IPC command buffers are wiped after success, refusal, and a lock-stale reply', async ({context}) => {
  const page = await launch(context, contractEngine());
  const results = await page.evaluate(async () => {
    const original = window.__TAURI__.core.invoke;
    const results = [];
    try {
      for (const command of ['execute', 'copy']) {
        for (const outcome of ['success', 'refusal', 'locked']) {
          let held;
          let received = false;
          window.__TAURI__.core.invoke = (name, bytes) => {
            if (name !== command) return original(name, bytes);
            held = bytes;
            received = new TextDecoder().decode(bytes).includes('buffer-canary');
            if (outcome === 'refusal') return Promise.reject(new Error('test refusal'));
            if (outcome === 'locked') app.locks++;
            return Promise.resolve({kind: 'test'});
          };
          let rejected = false;
          const request = {kind: 'test', password: 'buffer-canary'};
          try { await invoke(command, command === 'execute' ? {request} : commandBytes(request)); }
          catch (_) { rejected = true; }
          results.push({command, outcome, received, rejected,
            wiped: held instanceof Uint8Array && held.length > 0 && held.every(byte => byte === 0)});
          window.__TAURI__.core.invoke = original;
        }
      }
    } finally {
      window.__TAURI__.core.invoke = original;
    }
    return results;
  });
  expect(results).toHaveLength(6);
  for (const result of results) {
    expect(result.received, `${result.command} ${result.outcome}`).toBe(true);
    expect(result.wiped, `${result.command} ${result.outcome}`).toBe(true);
    expect(result.rejected).toBe(result.outcome !== 'success');
  }
});

test('the owner can set and turn off the old-address catch-up window', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  await more(page, 'Catch-up window');
  const enabled = page.getByLabel('Set a catch-up window');
  const days = page.getByLabel('Days to catch up');
  await expect(enabled).not.toBeChecked();
  await enabled.check();
  await days.fill('7');
  await approves(page);
  await page.getByRole('button', {name: 'Save catch-up window'}).click();
  await expect(page.getByRole('status')).toHaveText('catch-up window saved.');
  const asked = () => engine.calls.filter(call => call.kind === 'set_onion_retention').at(-1);
  expect(asked()).toEqual({kind: 'set_onion_retention', shared: 0, retention: {kind: 'days', days: 7}});
  expect(engine.calls.at(-1)).toMatchObject({kind: 'approve', password: 'pw'});
  await page.keyboard.press('Escape');
  await page.getByRole('button', {name: 'Catch-up window', exact: true}).click();
  await expect(enabled).toBeChecked();
  await expect(days).toHaveValue('7');
  await enabled.uncheck();
  await approves(page);
  await page.getByRole('button', {name: 'Save catch-up window'}).click();
  await expect.poll(asked).toEqual({kind: 'set_onion_retention', shared: 0, retention: {kind: 'indefinite'}});
  await expect.poll(() => engine.calls.at(-1)?.kind).toBe('approve');
  expect(engine.violations).toEqual([]);
});

// What needs the vault's authority is approved only in Vor's secure window,
// with a fresh proof each time: the page alone, a wrong password and a
// cancel approve nothing, and the setting stays as it was.
test('an approval is refused without the secure window’s fresh proof', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  const kept = async () => (await engine.invoke({kind: 'list'})).shared[0].onion_retention;
  const status = page.getByRole('status');
  await more(page, 'Catch-up window');
  await page.getByLabel('Set a catch-up window').check();
  await page.getByLabel('Days to catch up').fill('7');
  const save = page.getByRole('button', {name: 'Save catch-up window'});
  // The page names a plan it was shown and sends the password itself.
  const {approval} = await engine.invoke({kind: 'set_onion_retention', shared: 0, retention: {kind: 'days', days: 7}});
  const refused = await page.evaluate(async plan => {
    const sent = new TextEncoder().encode(JSON.stringify({kind: 'approve', plan, password: {entered: 'password'}}));
    try { await window.__TAURI__.core.invoke('execute', sent); return null; } catch (error) { return String(error?.message ?? error); }
  }, approval.plan);
  expect(refused).toContain('Vor asks for approvals only in its secure window.');
  expect(await kept()).toEqual({kind: 'indefinite'});
  await approvesWithWrongPassword(page);
  await save.click();
  await expect(status).toHaveText('That is not your password. Nothing was approved.');
  expect(await kept()).toEqual({kind: 'indefinite'});
  await cancels(page);
  await save.click();
  await expect(status).toHaveText('Nothing was approved.');
  expect(await kept()).toEqual({kind: 'indefinite'});
  await approves(page);
  await save.click();
  await expect(status).toHaveText('catch-up window saved.');
  expect(await kept()).toEqual({kind: 'days', days: 7});
  expect(engine.violations).toEqual([]);
});

// A home with security keys approves with the password and a key's touch,
// or with the password and its recovery code instead.
test('a home with security keys approves with a key or its recovery code', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  engine.plugKey('first key');
  await engine.invoke({kind: 'add_security_key', password: 'pw', name: 'first'});
  const {recovery_code: code} = await engine.invoke({kind: 'create_recovery_code', password: 'pw'});
  const approval = () => engine.calls.filter(call => call.kind.startsWith('approve')).at(-1);
  const kept = async () => (await engine.invoke({kind: 'list'})).shared[0].onion_retention;
  const status = page.getByRole('status');
  await more(page, 'Catch-up window');
  await page.getByLabel('Set a catch-up window').check();
  const days = page.getByLabel('Days to catch up');
  const save = page.getByRole('button', {name: 'Save catch-up window'});
  await days.fill('7');
  await approves(page);
  await cancels(page);
  await cancels(page);
  await save.click();
  await expect(status).toHaveText('Nothing was approved.');
  expect(await kept()).toEqual({kind: 'indefinite'});
  await approvesWithKey(page);
  await save.click();
  await expect(status).toHaveText('catch-up window saved.');
  expect(await kept()).toEqual({kind: 'days', days: 7});
  expect(approval()).toMatchObject({kind: 'approve_with_key'});
  await days.fill('9');
  await approvesWithRecoveryCode(page, code);
  await save.click();
  await expect.poll(kept).toEqual({kind: 'days', days: 9});
  expect(approval()).toMatchObject({kind: 'approve_with_recovery_code'});
  await days.fill('11');
  await approves(page);
  await types(page, '');
  engine.unplugKey();
  await save.click();
  await expect(status).toHaveText('No security key is plugged in. Plug it in and try again.');
  expect(await kept()).toEqual({kind: 'days', days: 9});
  expect(engine.violations).toEqual([]);
});
