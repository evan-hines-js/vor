// Status stays quiet: everyday messages fade, finished file tasks clear
// themselves, errors stay put, and Sync waits for the network.
import { test, expect } from '@playwright/test';
import { contractEngine } from './contract-engine.mjs';
import { launch, createVault, goOnline, treeKey, detail, addFile, unlock, showVault, sharedPage, vaultPage } from './ui.mjs';

// The directory of an open home whose one shared vault reads as `part`.
const homeWith = part => ({kind: 'directory', status: 'open', storage: 'private',
  protection: {unlock: 'password', keys: [], recovery_code: false}, auto_lock_minutes: 10,
  private: {file_jobs: [], generation: {vault: 1, files: 0}, entries: []},
  // An unlocked vault's reply names its members, as the app's always does:
  // this device and one other.
  shared: [{shared: 0, file_hosting: 'offline', generation: {vault: 1, files: 0},
    ...(part.status === 'unlocked' ? {this_device: 'a'.repeat(64), member_devices: ['a'.repeat(64), 'b'.repeat(64)]} : {}), ...part}]});
// The page of an app that answers `invoke` alone: each command arrives as
// the bytes of its JSON, and none of these directories asks for a secret.
const answering = invoke => ({invoke, person: async () => [], page: async ({command, request}) => {
  if (command === 'close_secrets') return null;
  if (command !== 'execute') throw new Error(`unexpected ${command}`);
  return invoke(JSON.parse(Buffer.from(request).toString('utf8')));
}});

test('finished file tasks clear themselves with one short message that fades', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => '/tmp/report.pdf', writeClipboard: () => {}});
  await createVault(page, 'pw');
  await addFile(page, 'Docs/Report', '/tmp/report.pdf');
  const status = page.getByRole('status');
  await expect(status).toHaveText('saved Docs/Report ✧');
  await expect.poll(() => engine.calls.filter(call => call.kind === 'forget_file_job').length).toBe(1);
  await expect(page.locator('#file-jobs')).toBeHidden();
  await expect(treeKey(page, 'Docs/Report')).toBeVisible();
  await expect(detail(page)).not.toContainText('Storing and sharing');
  await expect(detail(page).getByRole('button', {name: 'Dismiss task'})).toHaveCount(0);

  await detail(page).getByRole('button', {name: 'Save a copy…', exact: true}).click();
  await detail(page).getByRole('button', {name: 'Save copy', exact: true}).click();
  await expect(status).toHaveText('saved a copy ✧');
  await expect.poll(() => engine.calls.filter(call => call.kind === 'forget_file_job').length).toBe(2);
  await expect(page.locator('#file-jobs')).toBeHidden();
  await expect(detail(page).getByRole('button', {name: 'Save a copy…', exact: true})).toBeVisible();
  await expect(status).toHaveText('', {timeout: 10000});
  expect(engine.violations).toEqual([]);
});

test('an error stays until the next action', async ({context}) => {
  const engine = contractEngine();
  const answer = engine.invoke;
  engine.invoke = async request => {
    if (request.kind === 'open') throw new Error('That password does not open this vault.');
    return answer(request);
  };
  const page = await launch(context, engine);
  await unlock(page, 'nope');
  const status = page.getByRole('status');
  await expect(status).toHaveText('That password does not open this vault.');
  await page.waitForTimeout(6000);
  await expect(status).toHaveText('That password does not open this vault.');
});

test('sync pressed while connecting waits for the network first', async ({context}) => {
  let sync = {kind: 'idle'}, connectivity = {kind: 'connecting', step: 'tor'};
  const directory = () => homeWith({status: 'unlocked', connectivity, sync, entries: [], file_jobs: [],
    file_hosting: 'offline'});
  const page = await launch(context, answering(async request => {
    if (request.kind === 'sync') { sync = {kind: 'waiting'}; return directory(); }
    if (request.kind === 'list') return directory();
    if (request.kind === 'members') return {kind: 'members', membership: {local: 'a', members: [{device: 'a', role: 'admin'}], pending: []}};
    throw new Error(`unexpected ${request.kind}`);
  }));
  await sharedPage(page);
  const button = page.locator('#sync');
  await expect(button).toBeEnabled();
  await button.click();
  await expect(page.locator('#sync-status')).toHaveText('waiting for the network, then i’ll sync');
  await expect(button).toBeDisabled();
  connectivity = {kind: 'ready', address: 'reachable'};
  sync = {kind: 'synced', devices: 1, joined: false};
  await expect(button).toBeEnabled();
  await expect(page.locator('#sync-status')).toHaveText(/^checked selected peers/);
});

// A file another member attached to Docs/Report, not downloaded here yet.
const reportFile = {id: 'f'.repeat(64), name: 'report.pdf', size: 10, here: 'absent', price: null, from: 'b'.repeat(64)};

test('a requested download waiting for its sharer says so plainly, and a try now clears it', async ({context}) => {
  const id = `download-${'ab'.repeat(32)}`;
  let jobs = [{job: id, name: 'Docs/Report', file: 'report.pdf', direction: 'receiving', status: {kind: 'waiting', error: 'This file can no longer be downloaded.'}}];
  const forgotten = [];
  const directory = () => homeWith({status: 'unlocked', connectivity: {kind: 'ready', address: 'reachable'}, sync: {kind: 'idle'},
    entries: [{key: 'Docs/Report', selection: {kind: 'single', revision: 'r1'}, versions: [{revision: 'r1', kind: 'value', files: [reportFile]}]}],
    file_jobs: jobs, file_hosting: 'offline'});
  const page = await launch(context, answering(async request => {
    if (request.kind === 'list') return directory();
    if (request.kind === 'members') return {kind: 'members', membership: {local: 'a', members: [{device: 'a', role: 'read_write'}], pending: []}};
    if (request.kind === 'entry') return {kind: 'entry', shape: 'fields', fields: [], files: [{name: 'file', file: reportFile}]};
    // A try now runs the same requested download, under its own job.
    if (request.kind === 'download') { jobs = [{...jobs[0], status: {kind: 'downloaded'}}]; return {kind: 'file_job', ...jobs[0]}; }
    if (request.kind === 'forget_file_job') { forgotten.push(request.job); jobs = jobs.filter(job => job.job !== request.job); return directory(); }
    throw new Error(`unexpected ${request.kind}`);
  }));
  await expect(page.locator('#file-jobs')).toContainText('Docs/Report: waiting for the sharing device. i’ll try again after the next sync...');
  await showVault(page, 'shared');
  await treeKey(page, 'Docs/Report').locator('.row-open').click();
  await expect(detail(page).getByRole('button', {name: 'Retry download', exact: true})).toHaveCount(0);
  await detail(page).getByRole('button', {name: 'Download now', exact: true}).click();
  await expect(page.getByRole('status')).toHaveText('Saved to your private vault (Downloads): Docs/Report.');
  await expect.poll(() => [...forgotten]).toEqual([id]);
  await expect(page.locator('#file-jobs')).toBeHidden();
});

test('a download waiting its turn can be canceled or started now', async ({context}) => {
  let jobs = [{job: `download-${'cd'.repeat(32)}`, name: 'Docs/Report', file: 'report.pdf', direction: 'receiving', status: {kind: 'queued'}}];
  const requests = [];
  const directory = () => homeWith({status: 'unlocked', connectivity: {kind: 'ready', address: 'reachable'}, sync: {kind: 'idle'},
    entries: [{key: 'Docs/Report', selection: {kind: 'single', revision: 'r1'}, versions: [{revision: 'r1', kind: 'value', files: [reportFile]}]}],
    file_jobs: jobs, file_hosting: 'offline'});
  const page = await launch(context, answering(async request => {
    if (request.kind === 'list') return directory();
    if (request.kind === 'members') return {kind: 'members', membership: {local: 'a', members: [{device: 'a', role: 'read_write'}], pending: []}};
    if (request.kind === 'entry') return {kind: 'entry', shape: 'fields', fields: [], files: [{name: 'file', file: reportFile}]};
    if (request.kind === 'download') { requests.push(request); jobs = [{...jobs[0], status: {kind: 'running', done: 4, total: 10}}]; return {kind: 'file_job', ...jobs[0]}; }
    throw new Error(`unexpected ${request.kind}`);
  }));
  await expect(page.locator('#file-jobs')).toContainText('Docs/Report: waiting its turn...');
  await showVault(page, 'shared');
  await treeKey(page, 'Docs/Report').locator('.row-open').click();
  await expect(detail(page).getByText('Downloading: waiting its turn...', {exact: true})).toBeVisible();
  await expect(detail(page).getByRole('button', {name: 'Cancel task', exact: true})).toBeVisible();
  await detail(page).getByRole('button', {name: 'Download now', exact: true}).click();
  await expect(detail(page).getByText(/^downloading · 40%( · .+\/s)?$/)).toBeVisible();
  await expect(detail(page).getByRole('button', {name: 'Download now', exact: true})).toBeHidden();
  expect(requests).toEqual([{kind: 'download', shared: 0, revision: 'r1', file: reportFile.id}]);
});

test('a running download shows how fast it moves beside its percentage', async ({context}) => {
  const total = 100_000_000;
  let done = 0;
  const job = () => ({job: `download-${'cd'.repeat(32)}`, name: 'Docs/Report', file: 'report.pdf', direction: 'receiving', status: {kind: 'running', done, total}});
  const page = await launch(context, answering(async request => {
    if (request.kind === 'list') {
      // About 250 kB arrive between the page's once-a-second polls.
      done = Math.min(total, done + 250_000);
      return homeWith({status: 'unlocked', connectivity: {kind: 'ready', address: 'reachable'}, sync: {kind: 'idle'},
        entries: [{key: 'Docs/Report', selection: {kind: 'single', revision: 'r1'}, versions: [{revision: 'r1', kind: 'value', files: [reportFile]}]}],
        file_jobs: [job()], file_hosting: 'offline'});
    }
    if (request.kind === 'entry') return {kind: 'entry', shape: 'fields', fields: [], files: [{name: 'file', file: reportFile}]};
    throw new Error(`unexpected ${request.kind}`);
  }));
  const jobs = page.locator('#file-jobs');
  // Until two polls are in, the speed is unknown and not shown.
  await expect(jobs.getByText(/^Shared · Docs\/Report: downloading · \d+%$/)).toBeVisible();
  const line = jobs.getByText(/^Shared · Docs\/Report: downloading · \d+% · \d+ kB\/s$/);
  await expect(line).toBeVisible({timeout: 10000});
  const speed = Number((await line.textContent()).match(/(\d+) kB\/s/)[1]);
  expect(speed).toBeGreaterThan(150);
  expect(speed).toBeLessThan(350);
});

test('the network line shows the exact startup state, step by step, with how long it has taken', async ({context}) => {
  let connectivity = {kind: 'offline'};
  const directory = () => homeWith({status: 'unlocked', role: 'admin', connectivity, sync: {kind: 'idle'}, entries: [], file_jobs: [],
    file_hosting: 'offline'});
  const page = await launch(context, answering(async request => {
    if (request.kind === 'list') return directory();
    throw new Error('Unexpected command');
  }));
  const line = page.locator('#network');
  await expect(line).toHaveText('offline · changes wait here until you go online');
  for (const [step, text] of [['tor', 'connecting · opening a private route'], ['bridge', 'connecting · connecting through your bridge']]) {
    connectivity = {kind: 'connecting', step};
    await expect(line).toHaveText(new RegExp(`^${text} · \\d+s$`));
  }
  await expect(line).toHaveText(/^connecting · connecting through your bridge · [2-9]s$/, {timeout: 5000});
  // An online vault shares while it still connects.
  await sharedPage(page);
  await expect(page.getByRole('button', {name: 'Share vault', exact: true})).toBeEnabled();
  // Bootstrap alone is not online: publication keeps the vault connecting.
  connectivity = {kind: 'ready', address: 'publishing'};
  // Publishing concerns only others reaching this device, never its own Syncs.
  await expect(line).toHaveText(/^Publishing your address… · \d+s$/);
  await expect(line).toHaveText(/^Publishing your address… · [2-9]s$/, {timeout: 5000});
  await sharedPage(page);
  await expect(page.getByRole('button', {name: 'Share vault', exact: true})).toBeEnabled();
  connectivity = {kind: 'retrying', failure: {kind: 'tor'}};
  await expect(line).toHaveText('couldn’t connect: the private route would not open. trying again soon.');
  connectivity = {kind: 'retrying', failure: {kind: 'lost'}};
  await expect(line).toHaveText('the connection dropped. reconnecting soon.');
  connectivity = {kind: 'ready', address: 'reachable'};
  await expect(line).toHaveText('online ✧');
  await sharedPage(page);
  await expect(page.getByRole('button', {name: 'Share vault', exact: true})).toBeEnabled();
  connectivity = {kind: 'ready', address: 'unavailable'};
  await expect(line).toHaveText('The Tor network is slow right now; Vor keeps trying.');
  await sharedPage(page);
  await expect(page.getByRole('button', {name: 'Share vault', exact: true})).toBeEnabled();
});

test('a sync goal says plainly what it is waiting for, and can be stopped', async ({context}) => {
  let sync = {kind: 'idle'}, status = 'joining';
  const calls = [];
  const directory = () => homeWith({status, connectivity: {kind: 'connecting', step: 'tor'}, sync, entries: [], file_jobs: [],
    file_hosting: 'offline'});
  const page = await launch(context, answering(async request => {
    calls.push(request.kind);
    if (request.kind === 'sync') { sync = {kind: 'waiting'}; return directory(); }
    if (request.kind === 'cancel_sync') { sync = {kind: 'idle'}; return directory(); }
    if (request.kind === 'list') return directory();
    if (request.kind === 'members') return {kind: 'members', membership: {local: 'a', members: [{device: 'a', role: 'admin'}], pending: []}};
    throw new Error(`unexpected ${request.kind}`);
  }));
  const line = page.locator('#sync-status');
  await sharedPage(page);
  const button = page.locator('#sync');
  const stop = page.getByRole('button', {name: 'Cancel sync', exact: true});
  await expect(stop).toBeHidden();
  await button.click();
  await expect(line).toHaveText('waiting for the network, then i’ll ask the owner’s device');
  await expect(button).toBeDisabled();
  await expect(stop).toBeVisible();
  sync = {kind: 'asking', seconds: 30};
  await expect(line).toHaveText('asking the owner’s device · under a minute');
  sync = {kind: 'awaiting_verification', seconds: 180};
  await expect(line).toHaveText('waiting for the owner to check your code · 3 min');
  status = 'unlocked';
  sync = {kind: 'running', joined_seconds: 70, members: [{member: 1, state: 'syncing'}]};
  await expect(line).toHaveText('you’re in! bringing over the vault · 1 min');
  sync = {kind: 'running', joined_seconds: null, members: [{member: 1, state: 'syncing'}, {member: 2, state: 'synced'}]};
  await expect(line).toHaveText('syncing...');
  sync = {kind: 'running', joined_seconds: null, members: [{member: 1, state: 'unanswered', seconds: 130}, {member: 2, state: 'synced'}]};
  await expect(line).toHaveText('some selected peers checked · Device 1 hasn’t answered · 2 min');
  sync = {kind: 'running', joined_seconds: null, members: [{member: 3, state: 'unanswered', seconds: 60}, {member: 2, state: 'unanswered', seconds: 720}, {member: 4, state: 'syncing'}]};
  await expect(line).toHaveText('exchanging with selected peers · Device 2 and Device 3 haven’t answered · 12 min');
  // Let in, the vault shows afresh; its page opens again.
  await vaultPage(page);
  await expect(button).toBeDisabled();
  await stop.click();
  await expect(line).toHaveText('Press Sync to check for changes.');
  await expect(button).toBeEnabled();
  await expect(stop).toBeHidden();
  expect(calls.filter(kind => kind === 'cancel_sync')).toHaveLength(1);
  sync = {kind: 'checked', members: [{member: 2, outcome: 'received_changes'}]};
  await expect(line).toHaveText('Device 2: changes received; exchange unfinished');
  await expect(button).toBeEnabled();
  await expect(stop).toBeHidden();
  sync = {kind: 'checked', members: [{member: 2, outcome: 'work_limit'}]};
  await expect(line).toHaveText('Device 2: paused at its work limit');
  await expect(button).toBeEnabled();
  await expect(stop).toBeHidden();
  sync = {kind: 'checked', members: [{member: 2, outcome: 'state_changed'}]};
  await expect(line).toHaveText('Device 2: vault changed during the exchange');
  sync = {kind: 'unreached'};
  await expect(line).toHaveText(/^no other member answered, so this sync ended( · .*)? · press sync to try again$/);
  await expect(button).toBeEnabled();
  await expect(stop).toBeHidden();
  sync = {kind: 'synced', devices: 1, joined: true};
  await expect(line).toHaveText(/^you’re in! checked selected peers ♡ \(1 device\)$/);
  sync = {kind: 'running', joined_seconds: null, members: [{member: 2, state: 'syncing'}]};
  await expect(button).toBeDisabled();
  sync = {kind: 'failed', error: 'Sync stopped unexpectedly on this device. Press Sync to try again.'};
  await expect(line).toHaveText(sync.error);
  await expect(button).toBeEnabled();
  await expect(stop).toBeHidden();
  await button.click();
  await expect(line).toHaveText('waiting for the network, then i’ll sync');
  expect(calls.filter(kind => kind === 'sync')).toHaveLength(2);
});

test('a sync pressed again too soon shows its countdown, then dials once', async ({context}) => {
  let sync = {kind: 'idle'};
  const calls = [];
  const directory = () => homeWith({status: 'unlocked', connectivity: {kind: 'ready', address: 'reachable'}, sync, entries: [], file_jobs: [],
    file_hosting: 'offline', last_reached: null, default_path: '/test/vault.vor'});
  const page = await launch(context, answering(async request => {
    calls.push(request.kind);
    if (request.kind === 'sync') {
      sync = calls.filter(kind => kind === 'sync').length === 1 ? {kind: 'synced', devices: 1, joined: false} : {kind: 'queued', starts_in_seconds: 12};
      return directory();
    }
    if (request.kind === 'list') return directory();
    if (request.kind === 'members') return {kind: 'members', membership: {local: 'a', members: [{device: 'a', role: 'admin'}, {device: 'b', role: 'read_write'}], pending: []}};
    throw new Error(`unexpected ${request.kind}`);
  }));
  const line = page.locator('#sync-status');
  await sharedPage(page);
  const button = page.locator('#sync');
  await button.click();
  await expect(line).toHaveText(/^checked selected peers ♡ \(1 device\)/);
  await button.click();
  await expect(line).toHaveText('sync queued · starts in 12 s');
  await expect(button).toBeDisabled();
  sync = {kind: 'queued', starts_in_seconds: 11};
  await expect(line).toHaveText('sync queued · starts in 11 s');
  sync = {kind: 'running', joined_seconds: null, members: [{member: 2, state: 'syncing'}]};
  await expect(line).toHaveText('syncing...');
  sync = {kind: 'synced', devices: 1, joined: false};
  await expect(line).toHaveText(/^checked selected peers ♡ \(1 device\)/);
  expect(calls.filter(kind => kind === 'sync')).toHaveLength(2);
});

test('a sync nobody answers says when this device was last in touch with anyone', async ({context}) => {
  let lastReached = null;
  const sync = {kind: 'running', joined_seconds: null, members: [{member: 1, state: 'unanswered', seconds: 300}]};
  const directory = () => homeWith({status: 'unlocked', connectivity: {kind: 'ready', address: 'reachable'}, sync, entries: [], file_jobs: [],
    file_hosting: 'offline', last_reached: lastReached, default_path: '/test/vault.vor'});
  const page = await launch(context, answering(async request => {
    if (request.kind === 'list') return directory();
    if (request.kind === 'members') return {kind: 'members', membership: {local: 'a', members: [{device: 'b', role: 'admin'}, {device: 'a', role: 'read_write'}], pending: []}};
    throw new Error(`unexpected ${request.kind}`);
  }));
  const line = page.locator('#sync-status');
  await expect(line).toHaveText('Device 1 hasn’t answered · 5 min · not in touch with anyone yet');
  lastReached = Date.UTC(2026, 10, 3, 12) / 1000;
  const date = new Date(lastReached * 1000).toLocaleDateString([], {month: 'short', day: 'numeric'});
  await expect(line).toHaveText(`Device 1 hasn’t answered · 5 min · last in touch ${date}`);
});

test('an address still publishing keeps the turnip spinning, and a silent member is named', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  await goOnline(page);
  engine.addressReach('publishing');
  await expect(page.locator('#sync-box')).toHaveAttribute('data-state', 'connecting');
  await expect(page.locator('#network')).toHaveText(/^Publishing your address… · \d+s$/);
  engine.peerSilent(130);
  await sharedPage(page);
  await page.getByRole('button', {name: 'Sync', exact: true}).click();
  await expect(page.locator('#sync-status')).toHaveText('Device 2 hasn’t answered · 2 min · not in touch with anyone yet');
  engine.addressReach('reachable');
  await expect(page.locator('#sync-box')).toHaveAttribute('data-state', 'syncing');
  await expect(page.locator('#network')).toHaveText('online ✧');
  expect(engine.violations).toEqual([]);
});

test('an address that will not publish says so at each retry, then settles', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  await goOnline(page);
  const line = page.locator('#network');
  await expect(line).toHaveText('online ✧');
  engine.network({kind: 'ready', address: 'publishing'});
  await expect(line).toHaveText(/^Publishing your address… · \d+s$/);
  engine.network({kind: 'ready', address: 'relaunched'});
  await expect(line).toHaveText(/^Publishing your address… · trying again with a fresh launch · \d+s$/);
  await sharedPage(page);
  await expect(page.getByRole('button', {name: 'Share vault', exact: true})).toBeEnabled();
  engine.network({kind: 'ready', address: 'reachable'});
  await expect(line).toHaveText('online ✧');
  expect(engine.violations).toEqual([]);
});

test('address crossover explains the working previous address and keeps spinning', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  await goOnline(page);
  engine.addressReach('updating');
  await expect(page.locator('#network')).toHaveText(/^Updating your address… · your previous address still works · \d+s$/);
  await expect(page.locator('#sync-box')).toHaveAttribute('data-state', 'connecting');
  engine.addressReach('publishing');
  await expect(page.locator('#network')).toHaveText(/^Publishing your address… · \d+s$/);
  engine.addressReach('reachable');
  await expect(page.locator('#network')).toHaveText('online ✧');
  await expect(page.locator('#sync-box')).toHaveAttribute('data-state', 'online');
  expect(engine.violations).toEqual([]);
});

test('an ended Sync stays ended: no stop button and no background claim', async ({context}) => {
  let sync = {kind: 'synced', devices: 2, joined: false};
  const directory = () => homeWith({status: 'unlocked',
    connectivity: {kind: 'ready', address: 'reachable'}, sync,
    entries: [], file_jobs: [], file_hosting: 'offline'});
  const page = await launch(context, answering(async request => {
    if (request.kind === 'list') return directory();
    if (request.kind === 'members') return {kind: 'members', membership: {local: 'a',
      members: [{device: 'a', role: 'admin'}], pending: []}};
    throw new Error(`unexpected ${request.kind}`);
  }));
  await expect(page.locator('#sync-status')).toHaveText(/^checked selected peers ♡ \(2 devices\)/);
  await expect(page.locator('#cancel-sync')).toBeHidden();
  sync = {kind: 'running', joined_seconds: null, members: [{member: 2, state: 'syncing'}]};
  await sharedPage(page);
  await expect(page.getByRole('button', {name: 'Cancel sync', exact: true})).toBeVisible();
});

test('a Sync that tried every member lists every attempt', async ({context}) => {
  const sync = {kind: 'checked', members: [{member: 2, outcome: 'unfinished'},
    {member: 3, outcome: 'matched'}, {member: 4, outcome: 'received_changes'}]};
  const page = await launch(context, answering(async request => {
    if (request.kind === 'list') return homeWith({status: 'unlocked',
      connectivity: {kind: 'ready', address: 'reachable'}, sync,
      entries: [], file_jobs: [], file_hosting: 'offline'});
    if (request.kind === 'members') return {kind: 'members', membership: {local: 'a',
      members: [{device: 'a', role: 'admin'}], pending: []}};
    throw new Error(`unexpected ${request.kind}`);
  }));
  await expect(page.locator('#sync-status')).toHaveText(
    'Device 2: exchange unfinished · Device 3: checked · Device 4: changes received; exchange unfinished');
  await expect(page.locator('#cancel-sync')).toBeHidden();
});
