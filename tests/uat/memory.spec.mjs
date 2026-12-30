// The webview's memory: secrets typed and read in Vor's secure window, then
// looked for in the renderer after each step. Every check forces garbage
// collection and takes a V8 heap snapshot over CDP, and reads the renderer
// processes' whole memory with vor-memory-scan, since input values live in
// Blink's own heap, which the snapshot does not show. It runs on Linux as
// root with CAP_SYS_PTRACE (scripts/memory-world.sh --webview).
//
// The page holds no secret at any step: the password that makes or unlocks
// the vault, every field typed into the editor, a shown field, a 2FA code,
// a generated password, a new recovery code, a changed password and a
// copied field all go between the app and its secure window, which the
// scripted person drives from outside the browser. A canary left in a plain
// input proves the scan sees the renderer.
import { test, expect } from '@playwright/test';
import { readdir, readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { spawn } from 'node:child_process';
import { clients } from './backend.mjs';
import { launch, createVault, lock, unlock, treeKey, detail, uiUrl, startFrom, fillField, more, types, reads, shownLast, fieldState, fields } from './ui.mjs';

// Playwright's trace snapshots copy every input's value into a cache on the
// element, which would put the secrets in the page itself.
test.use({trace: 'off', screenshot: 'off'});
// A V8 heap snapshot holds no input's value, so without the renderer's
// raw memory this check would see nothing a page shows: it runs only where
// it can read that memory, when VOR_MEMORY=1 asks for it, and refuses to run
// anywhere else rather than pass.
const asked = process.env.VOR_MEMORY === '1';
if (asked && (process.platform !== 'linux' || process.getuid() !== 0)) {
  throw new Error('the memory spec reads renderer memory, which needs Linux and root with CAP_SYS_PTRACE: run scripts/memory-world.sh --webview');
}
test.skip(!asked, 'reads renderer memory: run scripts/memory-world.sh --webview');

const ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
// 28 random characters with a quote in the middle, so the JSON form differs.
const canary = () => {
  const text = Array.from({length: 28}, () => ALPHABET[Math.floor(Math.random() * ALPHABET.length)]);
  text.splice(14, 0, '"');
  return text.join('');
};

// Each way a page may hold a secret's text.
function forms(text) {
  const bytes = Buffer.from(text, 'utf8');
  const all = [['raw', text], ['hex', bytes.toString('hex')], ['HEX', bytes.toString('hex').toUpperCase()]];
  for (let shift = 0; shift < 3; shift++) {
    const tail = bytes.subarray(shift, shift + Math.floor((bytes.length - shift) / 3) * 3);
    all.push([`base64+${shift}`, tail.toString('base64')], [`base64url+${shift}`, tail.toString('base64url')]);
  }
  all.push(['json', JSON.stringify(text).slice(1, -1)]);
  return all.filter(([, form], index) => all.findIndex(([, other]) => other === form) === index);
}

// Every string a V8 heap snapshot of the page holds, after a full GC.
async function heapStrings(page) {
  const cdp = await page.context().newCDPSession(page);
  const chunks = [];
  cdp.on('HeapProfiler.addHeapSnapshotChunk', ({chunk}) => chunks.push(chunk));
  await cdp.send('HeapProfiler.enable');
  await cdp.send('HeapProfiler.collectGarbage');
  await cdp.send('HeapProfiler.collectGarbage');
  await cdp.send('HeapProfiler.takeHeapSnapshot', {reportProgress: false, captureNumericValue: false});
  await cdp.detach();
  return JSON.parse(chunks.join('')).strings.join('\n');
}

// The renderer processes of this test's browser: descendants of this
// worker whose command line says so.
async function rendererPids() {
  const parents = new Map(), renderers = [];
  for (const name of await readdir('/proc')) {
    if (!/^\d+$/.test(name)) continue;
    try {
      const stat = await readFile(`/proc/${name}/stat`, 'utf8');
      parents.set(Number(name), Number(stat.slice(stat.lastIndexOf(')') + 2).split(' ')[1]));
      if ((await readFile(`/proc/${name}/cmdline`, 'utf8')).includes('--type=renderer')) renderers.push(Number(name));
    } catch { /* the process ended */ }
  }
  const ours = pid => { for (let at = pid; at > 1; at = parents.get(at) ?? 0) if (at === process.pid) return true; return false; };
  return renderers.filter(ours);
}

// Run vor-memory-scan over the renderers for `secrets`.
async function rendererHits(secrets) {
  const pids = await rendererPids();
  if (!pids.length) throw new Error('no renderer process of this browser was found');
  const scanner = process.env.VOR_MEMORY_SCAN ?? resolve('target/release/vor-memory-scan');
  const child = spawn(scanner, [], {stdio: ['pipe', 'pipe', 'pipe']});
  let out = '', err = '';
  child.stdout.on('data', data => { out += data; });
  child.stderr.on('data', data => { err += data; });
  child.stdin.end(JSON.stringify({pids, canaries: Object.entries(secrets).map(([name, text]) => ({name, hex: Buffer.from(text).toString('hex')}))}));
  const code = await new Promise(done => child.on('close', done));
  if (code !== 0) throw new Error(`vor-memory-scan failed: ${err}`);
  return out.split('\n').filter(Boolean).map(line => JSON.parse(line)).map(hit => `${hit.canary} as ${hit.encoding} in renderer ${hit.pid} ${hit.place}`);
}

// Where each of `secrets` is in the page now: in the heap snapshot and in
// the renderers' raw memory.
async function found(page, secrets) {
  const strings = await heapStrings(page);
  const hits = [];
  for (const [name, text] of Object.entries(secrets)) {
    for (const [encoding, form] of forms(text)) if (strings.includes(form)) hits.push(`${name} as ${encoding} in the V8 heap`);
  }
  hits.push(...await rendererHits(secrets));
  return hits;
}

// The real client of the running test, closed after it whatever its
// outcome: an open defect's test ends at its failing check.
let running;
test.afterEach(async () => { await running?.close(); running = null; });
async function client(browser) {
  running = await clients(browser, ['memory']);
  return {engine: running.engines[0], context: running.contexts[0]};
}

// A vault with one login saved through the editor, every field typed in
// Vor's secure window, and a plain entry to move to. Returns the page, the
// secrets typed, and the lengths of what was copied.
async function vaultWithLogin(browser) {
  const {engine, context} = await client(browser);
  const copied = [];
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: text => { copied.push(text.length); }});
  const secrets = {'vault password': canary(), 'entry password': canary(), notes: canary(), username: canary(), url: canary()};
  await createVault(page, secrets['vault password']);
  await page.getByRole('button', {name:'New entry', exact:true}).click();
  const form = detail(page).locator('form.editor');
  await startFrom(page, 'Login');
  await form.getByLabel('Title', {exact:true}).fill('Mail');
  // Login starts with these fields visible. Mark them hidden before any
  // canary is typed: visible text intentionally belongs to the renderer.
  await form.getByRole('checkbox', {name: 'Hide Username', exact: true}).check();
  await form.getByRole('button', {name: '+ Add field', exact: true}).click();
  await form.getByRole('button', {name: 'Add URL', exact: true}).click();
  await form.getByRole('checkbox', {name: 'Hide URL', exact: true}).check();
  await fillField(form, 'username', secrets.username);
  await fillField(form, 'url', secrets.url);
  await fillField(form, 'password', secrets['entry password']);
  await fillField(form, 'notes', secrets.notes);
  await form.getByRole('button', {name:'Save', exact:true}).click();
  await expect(treeKey(page, 'Mail')).toBeVisible();
  await page.getByRole('button', {name:'New entry', exact:true}).click();
  await startFrom(page, 'Login');
  await fillField(form, 'username', 'bob');
  await form.getByLabel('Title', {exact:true}).fill('Other');
  await form.getByRole('button', {name:'Save', exact:true}).click();
  await expect(treeKey(page, 'Other')).toBeVisible();
  await treeKey(page, 'Mail').locator('.row-open').click();
  return {page, engine, secrets, copied};
}

// A vault holding a login another device saved: its secrets reach this
// device through the app alone.
async function vaultWithSavedLogin(browser) {
  const {engine, context} = await client(browser);
  const copied = [];
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: text => { copied.push(text.length); }});
  await createVault(page, canary());
  const secrets = {'entry password': canary(), notes: canary(), username: canary(), url: canary()};
  await engine.invoke({kind: 'set_value', vault: {shared: 0}, key: 'Mail', expected: [],
    value: fields({username: secrets.username, url: secrets.url, password: secrets['entry password'], notes: secrets.notes}, {username: 'secret', url: 'secret'})});
  await expect(treeKey(page, 'Mail')).toBeVisible({timeout: 15000});
  await treeKey(page, 'Mail').locator('.row-open').click();
  return {page, engine, secrets, copied};
}

const only = (secrets, ...names) => Object.fromEntries(names.map(name => [name, secrets[name]]));
// An opened entry shows its fields at once, each by name alone.
const opened = page => expect(detail(page).getByRole('button', {name:'Show password', exact:true})).toBeVisible();
// Show `field` in the secure window: it must show the field's own text.
async function show(page, field, text) {
  await reads(page);
  await detail(page).getByRole('button', {name:`Show ${field}`, exact:true}).click();
  await expect.poll(async () => (await reads(page)).map(shown => shown.value)).toEqual([text]);
}

// The check sees the renderer: a canary in a plain input, still there, is
// found in its raw memory, as one of the two forms Blink keeps text in, one
// byte or two a character. Its JSON form proves nothing: that is the browser
// being told to type it.
test('a canary in a plain input is found in the renderer, which proves the check sees the page', async ({browser}) => {
  const context = await browser.newContext();
  try {
    const page = await context.newPage();
    await page.setContent('<input aria-label="Control">');
    const value = canary();
    await page.getByLabel('Control').fill(value);
    expect(await found(page, {control: value})).toContainEqual(expect.stringMatching(/^control as (Raw|Utf16Le) in renderer /));
  } finally { await context.close(); }
});

test('the password that made the vault and a saved entry nobody opened are not in the page', async ({browser}) => {
  const {page, secrets} = await vaultWithLogin(browser);
  expect(await found(page, secrets)).toEqual([]);
});

test('a shown field opens in the secure window and never reaches the page', async ({browser}) => {
  const {page, secrets} = await vaultWithLogin(browser);
  await opened(page);
  await show(page, 'password', secrets['entry password']);
  await show(page, 'notes', secrets.notes);
  expect(await found(page, secrets)).toEqual([]);
});

test('a copied field never reaches the page', async ({browser}) => {
  const {page, secrets, copied} = await vaultWithLogin(browser);
  await opened(page);
  await detail(page).getByRole('button', {name:'Copy notes', exact:true}).click();
  await expect.poll(() => copied).toEqual([secrets.notes.length]);
  expect(await found(page, secrets)).toEqual([]);
});

test('editing a saved field and generating a password stay in the secure window', async ({browser}) => {
  const {page, secrets} = await vaultWithLogin(browser);
  const changed = {...secrets, 'new note': canary()};
  await detail(page).getByRole('button', {name:'Edit', exact:true}).click();
  const form = detail(page).locator('form.editor');
  await expect(form).toBeVisible();
  await types(page, changed['new note']);
  await form.getByRole('button', {name:'Type Notes', exact:true}).click();
  await expect(fieldState(form, 'Notes')).toHaveText('typed ✓');
  // The scanner looks for 24 bytes or more, so the password is made longer
  // than the generator's first length.
  await form.getByRole('button', {name:'Generate password', exact:true}).click();
  await form.locator('.field-row.password').getByLabel('Length', {exact:true}).fill('32');
  await form.getByRole('button', {name:'Generate password', exact:true}).click();
  await reads(page);
  await form.getByRole('button', {name:'Show Password', exact:true}).click();
  const generated = await shownLast(page);
  await form.getByRole('button', {name:'Save', exact:true}).click();
  await expect(detail(page).locator('.entry-head')).toHaveAttribute('data-key', 'Mail');
  expect(await found(page, {...changed, generated})).toEqual([]);
});

test('every secret stays out of the page after lock, unlock, a new recovery code and a changed password', async ({browser}) => {
  const {page, secrets} = await vaultWithLogin(browser);
  const steps = [];
  await opened(page);
  await show(page, 'password', secrets['entry password']);
  await lock(page);
  steps.push(['after lock', await found(page, secrets)]);
  await unlock(page, secrets['vault password']);
  await expect(page.getByRole('button', {name:'New entry', exact:true})).toBeVisible();
  steps.push(['after unlock', await found(page, secrets)]);
  await more(page, 'Security keys');
  await types(page, secrets['vault password']);
  await page.getByRole('button', {name:'Create a recovery code', exact:true}).click();
  const shown = [];
  await expect.poll(async () => {
    shown.push(...await reads(page));
    return shown.map(item => item.label);
  }).toContain('your recovery code');
  const recovery = shown.find(item => item.label === 'your recovery code').value;
  await page.getByRole('button', {name:'Close security keys', exact:true}).click();
  const chosen = canary();
  await more(page, 'Security');
  await types(page, secrets['vault password']);
  await types(page, chosen);
  await page.getByRole('button', {name:'Change password', exact:true}).click();
  await expect(page.getByRole('status')).toHaveText('password changed ✧ use the new one next time.');
  const every = {...secrets, 'recovery code': recovery, 'new password': chosen};
  steps.push(['after a new recovery code and a changed password', await found(page, every)]);
  await page.goto(uiUrl());
  steps.push(['after navigating away', await found(page, every)]);
  expect(steps.filter(([, hits]) => hits.length)).toEqual([]);
});

// The same checks for a login saved elsewhere, whose secrets the page never
// typed.
test('a saved login\'s secret fields stay out of the page when it opens', async ({browser}) => {
  const {page, secrets} = await vaultWithSavedLogin(browser);
  await opened(page);
  expect(await found(page, secrets)).toEqual([]);
});

test('a saved login\'s field copied from the vault never reaches the page', async ({browser}) => {
  const {page, secrets, copied} = await vaultWithSavedLogin(browser);
  await opened(page);
  await detail(page).getByRole('button', {name:'Copy notes', exact:true}).click();
  await expect.poll(() => copied).toEqual([secrets.notes.length]);
  expect(await found(page, secrets)).toEqual([]);
});

test('a saved login\'s shown fields never reach the page, before or after lock', async ({browser}) => {
  const {page, secrets} = await vaultWithSavedLogin(browser);
  await opened(page);
  await show(page, 'password', secrets['entry password']);
  await show(page, 'notes', secrets.notes);
  const steps = [['after Show', await found(page, secrets)]];
  await lock(page);
  steps.push(['after lock', await found(page, secrets)]);
  expect(steps.filter(([, hits]) => hits.length)).toEqual([]);
});
