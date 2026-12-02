// Vor keeps its own vault folder, so the welcome screen asks only for a
// password. Bridges are pasted by the person, refused plainly when they cannot
// be used, and the startup line says when Vor is connecting through them.
import { test, expect } from '@playwright/test';
import { contractEngine } from './contract-engine.mjs';
import { launch, createVault, createHome, requestAccess, joinForm, addShared, detail, more, expectInMore, unlock, looks, startShared } from './ui.mjs';

const OBFS4 = 'obfs4 192.0.2.55:38114 316E643333645F6D79216558614D3931657A5F5F cert=YXJlIGZyZXF1ZW50bHkgZnVsbCBvZiBsaXR0bGUgbWVzc2FnZXMgeW91IGNhbiBmaW5kLg iat-mode=0';
const PROGRAMS = 'obfs4 /Applications/Tor Browser.app/Contents/MacOS/Tor/PluggableTransports/lyrebird';
// The page of an app that answers `invoke` alone: each command arrives as
// the bytes of its JSON, and none of its directories asks for a secret.
const answering = invoke => ({invoke, person: async () => [], page: async ({command, request}) => {
  if (command === 'close_secrets') return null;
  if (command !== 'execute') throw new Error(`unexpected ${command}`);
  return invoke(JSON.parse(Buffer.from(request).toString('utf8')));
}});

test('the welcome screen asks only for a password and never for a place or a name', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await expect(page.getByRole('button', {name: 'Unlock', exact: true})).toBeVisible();
  await expect(page.locator('#connect input:not([type=file]), #connect textarea').filter({visible: true})).toHaveCount(0);
  await expect(page.locator('#password-note')).toBeVisible();
  await createVault(page, 'pw');
  expect(await looks(page)).toEqual(['New password']);
  expect(engine.calls.find(call => call.kind === 'create')).toEqual({kind: 'create', password: 'pw'});
  expect(engine.violations).toEqual([]);
});

test('bridge lines are refused plainly, saved, and shown again', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  await more(page, 'Bridges');
  const dialog = page.getByRole('dialog', {name: 'bridges'});
  await expect(dialog.getByLabel('Bridge lines', {exact: true})).toHaveValue('');
  await dialog.getByLabel('Bridge lines', {exact: true}).fill(`${OBFS4}\nnot a bridge`);
  await dialog.getByRole('button', {name: 'Save bridges', exact: true}).click();
  // The page shows the refusal as the app words it, naming the bad line.
  await expect.poll(() => engine.refusals.at(-1)).toMatch(/^Bridge line 2 /);
  await expect(page.locator('#bridges-error')).toHaveText(engine.refusals.at(-1));
  await expect(dialog).toBeVisible();

  await dialog.getByLabel('Bridge lines', {exact: true}).fill(OBFS4);
  await dialog.getByLabel('Bridge programs', {exact: true}).fill(PROGRAMS);
  await dialog.getByRole('button', {name: 'Save bridges', exact: true}).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByRole('status')).toHaveText('bridges saved ✧');
  expect(engine.calls.filter(call => call.kind === 'set_bridges').at(-1)).toEqual({kind: 'set_bridges', shared: 0, bridges: OBFS4, programs: PROGRAMS});

  await more(page, 'Bridges');
  await expect(dialog.getByLabel('Bridge lines', {exact: true})).toHaveValue(OBFS4);
  await expect(dialog.getByLabel('Bridge programs', {exact: true})).toHaveValue(PROGRAMS);
  await page.keyboard.press('Escape');
  await page.getByRole('button', {name: 'Lock', exact: true}).click();
  await expectInMore(page, 'Bridges', false);
  expect(engine.violations).toEqual([]);
});

test('a joining device can set bridges before it is let in', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await requestAccess(page, JSON.stringify({vault: 'contract'}), 'pw');
  await expect(page.locator('#joining-screen')).toBeVisible();
  await more(page, 'Bridges');
  const dialog = page.getByRole('dialog', {name: 'bridges'});
  await dialog.getByLabel('Bridge lines', {exact: true}).fill(OBFS4);
  await dialog.getByLabel('Bridge programs', {exact: true}).fill(PROGRAMS);
  await dialog.getByRole('button', {name: 'Save bridges', exact: true}).click();
  await expect(dialog).toBeHidden();
  expect(engine.violations).toEqual([]);
});

// Opening and making a vault start no network, so neither asks for bridges;
// joining goes online at once, so its form does, behind a switch.
test('bridges are offered on the join form only, never to unlock or create, and leaving clears them', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  const welcome = page.locator('#connect');
  await expect(page.getByRole('button', {name: 'Unlock', exact: true})).toBeVisible();
  await expect(welcome.getByText('Connect through bridges', {exact: true})).toHaveCount(0);

  await createHome(page, 'pw');
  let form = await joinForm(page);
  const toggle = form.getByRole('switch', {name: 'Connect through bridges', exact: true});
  await expect(toggle).not.toBeChecked();
  await expect(form.getByLabel('Bridge lines', {exact: true})).toBeHidden();
  await toggle.check();
  await form.getByLabel('Bridge lines', {exact: true}).fill(OBFS4);
  // Back leaves the join form, and what it held.
  await page.getByRole('button', {name: 'Back', exact: true}).click();
  await expect(detail(page).getByText('Connect through bridges', {exact: true})).toHaveCount(0);
  form = await joinForm(page);
  await expect(toggle).not.toBeChecked();
  await toggle.check();
  await expect(form.getByLabel('Bridge lines', {exact: true})).toHaveValue('');
  await page.keyboard.press('Escape');

  await startShared(page);
  await expectInMore(page, 'Members');
  expect(engine.calls.filter(call => call.kind === 'create').at(-1)).toEqual({kind: 'create', password: 'pw'});
  expect(engine.calls.filter(call => call.kind === 'create_shared').at(-1)).toEqual({kind: 'create_shared'});
  await page.getByRole('button', {name: 'Lock', exact: true}).click();
  await expect(welcome.getByText('Connect through bridges', {exact: true})).toHaveCount(0);
  await unlock(page, 'pw');
  await expect(page.getByRole('button', {name: 'New entry', exact: true})).toBeVisible();
  expect(engine.calls.filter(call => call.kind === 'open').at(-1)).toEqual({kind: 'open', password: 'pw'});
  expect(engine.violations).toEqual([]);
});

// An open home joins from its shared vault's page with the same form, and a
// bridge line Vor can't use is refused plainly before anything changes.
test('an open home joins through the same form, bridges and all, and a bad bridge line is refused plainly', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createHome(page, 'pw');
  await addShared(page, 'Join with an invitation…');
  const form = detail(page).locator('#join-fields');
  await expect(page.getByRole('navigation', {name: 'You are here'})).toContainText('Join a shared vault');
  await form.getByLabel('Invitation', {exact: true}).fill(JSON.stringify({vault: 'contract'}));
  await form.getByRole('switch', {name: 'Connect through bridges', exact: true}).check();
  await form.getByLabel('Bridge lines', {exact: true}).fill('not a bridge');
  await detail(page).getByRole('button', {name: 'Request access', exact: true}).click();
  await expect.poll(() => engine.refusals.at(-1)).toMatch(/^Bridge line 1 /);
  await expect(page.getByRole('status')).toHaveText(engine.refusals.at(-1));
  await expect(form.getByLabel('Invitation', {exact: true})).toHaveValue(JSON.stringify({vault: 'contract'}));
  await form.getByLabel('Bridge lines', {exact: true}).fill(OBFS4);
  await detail(page).getByRole('button', {name: 'Request access', exact: true}).click();
  await expect(page.locator('#joining-screen')).toBeVisible();
  expect(engine.calls.filter(call => call.kind === 'join').at(-1)).toEqual({kind: 'join', invitation: JSON.stringify({vault: 'contract'}), bridges: OBFS4, programs: ''});
  // The form left the page, empty.
  await expect(detail(page).locator('#join-fields')).toHaveCount(0);
  await expect(page.locator('#invite')).toHaveValue('');
  expect(engine.violations).toEqual([]);
});

test('a joining device can give its bridges with the access request', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createHome(page, 'pw');
  const form = await joinForm(page);
  await form.getByText('Connect through bridges', {exact: true}).click();
  await form.getByLabel('Bridge lines', {exact: true}).fill(OBFS4);
  await form.getByLabel('Bridge programs', {exact: true}).fill(PROGRAMS);
  await form.getByLabel('Invitation', {exact: true}).fill(JSON.stringify({vault: 'contract'}));
  await form.getByRole('button', {name: 'Request access', exact: true}).click();
  await expect(page.locator('#joining-screen')).toBeVisible();
  // The home comes first; its shared vault then joins with the bridges.
  expect(engine.calls.find(call => call.kind === 'create')).toEqual({kind: 'create', password: 'pw'});
  expect(engine.calls.find(call => call.kind === 'join')).toEqual({kind: 'join', invitation: JSON.stringify({vault: 'contract'}), bridges: OBFS4, programs: PROGRAMS});
  expect(engine.violations).toEqual([]);
});

test('the startup line says when vor connects through a bridge, and when none answered', async ({context}) => {
  let connectivity = {kind: 'connecting', step: 'bridge'};
  const directory = () => ({kind: 'directory', status: 'open', storage: 'private',
    protection: {unlock: 'password', keys: [], recovery_code: false}, auto_lock_minutes: 10,
    private: {file_jobs: [], generation: {vault: 1, files: 0}, entries: []},
    shared: [{shared: 0, status: 'unlocked', connectivity, sync: {kind: 'idle'}, entries: [], file_jobs: [],
      generation: {vault: 1, files: 0}, file_hosting: 'offline'}]});
  const page = await launch(context, answering(async request => {
    if (request.kind === 'list') return directory();
    if (request.kind === 'members') return {kind: 'members', membership: {local: 'a', members: [{device: 'a', role: 'admin'}], pending: []}};
    throw new Error(`unexpected ${request.kind}`);
  }));
  await expect(page.locator('#network')).toHaveText(/^connecting · connecting through your bridge · [0-9]+s$/);
  connectivity = {kind: 'retrying', failure: {kind: 'bridges'}};
  await expect(page.locator('#network')).toHaveText('couldn’t connect: none of your bridges answered. trying again soon.');
});
