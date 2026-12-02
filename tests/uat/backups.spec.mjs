import { test, expect } from '@playwright/test';
import { mkdtemp, rename, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { clients } from './backend.mjs';
import { contractEngine, contractViolation } from './contract-engine.mjs';
import { launch, createHome, createVault, more, saveSecret, revealField, nativeLock, lock, unlock, showVault, types } from './ui.mjs';

// The app request a page command carries.
const requestOf = command => JSON.parse(Buffer.from(command.request).toString('utf8'));

test('private backup restores from a moved file into a fresh home and clears password on lock', async ({browser}) => {
  const run = await clients(browser, ['backup-source', 'backup-restored']);
  const output = await mkdtemp(join(tmpdir(), 'vor-backup-uat-'));
  const password = 'private backup password';
  try {
    const page = await launch(run.contexts[0], run.engines[0], {pickFile: async () => output});
    await createHome(page, password);
    await saveSecret(page, 'My private entry', 'only in my private backup');
    await more(page, 'Back up private vault');
    const dialog = page.getByRole('dialog', {name:'back up your private vault'});
    await expect(dialog.getByRole('checkbox')).toBeDisabled();
    await types(page, password);
    await dialog.getByRole('button', {name:'Choose where to save…'}).click();
    await expect(dialog).toBeHidden();
    await expect(page.locator('#message')).toHaveText('saved a copy ✧');
    const original = await page.locator('#message').getAttribute('title');
    const moved = join(output, 'renamed-backup.vor');
    await rename(original, moved);
    const restored = await launch(run.contexts[1], run.engines[1], {pickFile: async () => moved});
    await types(restored, password);
    await restored.getByRole('button', {name:'Restore a backup'}).click();
    expect(await revealField(restored, 'My private entry')).toBe('only in my private backup');
    expect((await run.engines[1].invoke({kind:'list'})).status).toBe('open');
    await more(page, 'Back up private vault');
    await nativeLock(page, run.engines[0], 1);
    await expect(dialog).toBeHidden();
  } finally {
    await run.close();
    await rm(output, {recursive:true, force:true});
  }
});

test('a protected backup requires its factor on restore and on the next unlock', async ({browser}) => {
  const run = await clients(browser, ['keyed-source', 'keyed-restored'], {securityKey: 'backup-key'});
  const output = await mkdtemp(join(tmpdir(), 'vor-keyed-backup-'));
  const password = 'protected backup password';
  try {
    const page = await launch(run.contexts[0], run.engines[0], {pickFile: async () => output});
    await createHome(page, password);
    await saveSecret(page, 'Protected entry', 'factor protected content');
    await run.engines[0].invoke({kind:'add_security_key', password, name:'Backup key'});
    const recovery = await run.engines[0].invoke({kind:'create_recovery_code', password});
    await more(page, 'Back up private vault');
    const dialog = page.locator('#backup-dialog');
    await types(page, password);
    await dialog.getByRole('button', {name:'Choose where to save…'}).click();
    await expect(page.locator('#message')).toHaveText('saved a copy ✧');
    const source = await page.locator('#message').getAttribute('title');
    const restored = await launch(run.contexts[1], run.engines[1], {pickFile: async () => source});
    await types(restored, password);
    await restored.getByRole('button', {name:'Restore a backup'}).click();
    const factor = restored.locator('#factor-screen');
    await expect(factor).toBeVisible();
    expect((await run.engines[1].invoke({kind:'list'})).status).toBe('needs_factor');
    await types(restored, 'wrong');
    await factor.getByRole('button', {name:'Use my recovery code', exact:true}).click();
    await expect(restored.locator('#message')).toHaveText('A recovery code is ten groups of five letters and digits.');
    await expect(factor).toBeVisible();
    await types(restored, recovery.recovery_code);
    await factor.getByRole('button', {name:'Use my recovery code', exact:true}).click();
    expect(await revealField(restored, 'Protected entry')).toBe('factor protected content');
    await lock(restored);
    await unlock(restored, password);
    await expect(factor).toBeVisible();
    await factor.getByRole('button', {name:'Unlock with key', exact:true}).click();
    expect(await revealField(restored, 'Protected entry')).toBe('factor protected content');
  } finally {
    await run.close();
    await rm(output, {recursive:true, force:true});
  }
});

test('a native lock invalidates a pending backup picker before any export command', async ({browser}) => {
  const run = await clients(browser, ['picker-lock']);
  let finishPicker;
  const picker = new Promise(resolve => { finishPicker = resolve; });
  let opened = false;
  const commands = [];
  const engine = {
    invoke: request => { commands.push(request.kind); return run.engines[0].invoke(request); },
    page: command => {
      if (command.command === 'execute') commands.push(requestOf(command).kind);
      return run.engines[0].page(command);
    },
    person: action => run.engines[0].person(action),
  };
  try {
    const page = await launch(run.contexts[0], engine, {pickFile: async () => { opened = true; return picker; }});
    await page.evaluate(() => {
      const invoke = window.__TAURI__.core.invoke;
      window.__TAURI__.core.invoke = async (command, args) => {
        const reply = await invoke(command, args);
        if (command === 'choose_folder') window.backupPickerReturned = true;
        return reply;
      };
    });
    await createHome(page, 'picker password');
    await more(page, 'Back up private vault');
    await types(page, 'picker password');
    await page.getByRole('button', {name:'Choose where to save…'}).click();
    await expect.poll(() => opened).toBe(true);
    await nativeLock(page, engine, 1);
    finishPicker('/must-not-be-used');
    await page.waitForFunction(() => window.backupPickerReturned && app.pending === 0 && document.getElementById('backup-dialog').open === false);
    expect(commands).not.toContain('backup');
    expect((await run.engines[0].invoke({kind:'list'})).status).toBe('locked');
  } finally {
    finishPicker(null);
    await run.close();
  }
});

test('task cancellation targets its own vault even when job IDs collide', async ({context}) => {
  const engine = contractEngine();
  const canceled = [];
  let showTasks = false;
  const states = {private: 'starting', shared: 'starting'};
  const answer = engine.invoke;
  engine.invoke = async request => {
    expect(contractViolation(request)).toBeNull();
    if (request.kind === 'cancel_file_job') {
      canceled.push(request);
      states[request.vault === 'private' ? 'private' : 'shared'] = 'canceled';
      return {kind:'file_job', job:request.job, status:{kind:'canceled'}};
    }
    const reply = await answer(request);
    if (showTasks && reply.kind === 'directory' && reply.status === 'open') {
      for (const vault of ['private', 'shared']) {
        const part = vault === 'private' ? reply.private : reply.shared[0];
        part.file_jobs = [{job:'save-1', name:'', file:'private-vault.vor', direction:'saving', status:{kind:states[vault]}}];
      }
    }
    return reply;
  };
  const page = await launch(context, engine);
  await createVault(page, 'pw'); // Shared is selected; the backup belongs to Private.
  await expect(page.locator('#vault-audience')).toHaveText('Shared vault · members can read what you add here.');
  await expect(page.locator('#vault-audience')).toHaveAttribute('data-vault', 'shared');
  await showVault(page, 'private');
  await expect(page.locator('#vault-audience')).toHaveText('Personal · what you add here stays on this device.');
  await expect(page.locator('#vault-audience')).toHaveAttribute('data-vault', 'private');
  await showVault(page, 'shared');
  showTasks = true;
  await page.evaluate(() => refreshNow());
  const tasks = page.locator('#file-jobs');
  await expect(tasks).toContainText('Personal · private-vault.vor');
  await expect(tasks).toContainText('Shared · private-vault.vor');
  await tasks.getByRole('button', {name:'Stop Personal task: private-vault.vor', exact:true}).click();
  await expect(tasks).toContainText('Personal · private-vault.vor: stopped.');
  await expect(tasks.getByRole('button', {name:'Stop Shared task: private-vault.vor', exact:true})).toBeEnabled();
  expect(canceled).toEqual([{kind:'cancel_file_job', vault:'private', job:'save-1'}]);
});

test('members can include catch-up credentials or choose a private-only backup', async ({context}) => {
  const engine = contractEngine({role:'read_write'});
  const exports = [];
  const answer = engine.invoke;
  engine.invoke = request => {
    expect(contractViolation(request)).toBeNull();
    if (request.kind === 'backup') {
      exports.push(request);
      return Promise.resolve({kind:'file_job', job:'save-1', status:{kind:'starting'}});
    }
    return answer(request);
  };
  const page = await launch(context, engine, {pickFile: async () => '/chosen-backup-folder'});
  await createVault(page, 'pw');
  for (const include of [true, false]) {
    await more(page, 'Back up private vault');
    const dialog = page.locator('#backup-dialog');
    await expect(dialog.getByRole('checkbox')).toBeEnabled();
    await expect(dialog.getByRole('checkbox')).toBeChecked();
    await expect(dialog).toContainText('Shared entries and shared history stay out.');
    await dialog.getByRole('checkbox').setChecked(include);
    await types(page, 'pw');
    await dialog.getByRole('button', {name:'Choose where to save…'}).click();
    await expect(dialog).toBeHidden();
  }
  expect(exports.map(request => request.scope)).toEqual([{include_vault_access: 0}, 'private_only']);
  expect(exports.every(request => request.directory === '/chosen-backup-folder')).toBe(true);
});
