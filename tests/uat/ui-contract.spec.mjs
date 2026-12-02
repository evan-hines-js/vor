// Fast UI coverage against the in-memory command contract (no Rust build).
// Every request the page sends is checked against docs/APP_API.md fields.
import { test, expect } from '@playwright/test';
import { contractEngine } from './contract-engine.mjs';
import { launch, createVault, treeKey, detail, revealField, lock, sync, invite, requestAccess, awaitAdmission, more, addFile, typeField, reads, shownLast, fieldState, fields, showVault, newEntryInFolder } from './ui.mjs';

const SAVE_WARNING = 'just so you know: the copy you save is an ordinary file, outside vor’s protection. anyone who can open that folder can read it, even while your vault is locked.';

// The state an editor's field row shows: empty, typed or unchanged.
// Press a Show button and read what the secure window showed.
async function shows(page, show) {
  await reads(page);
  await show.click();
  await expect(show).toBeEnabled();
  return shownLast(page);
}

function watch(page) {
  const errors = [];
  page.on('pageerror', error => errors.push(String(error)));
  page.on('console', entry => { if (entry.type() === 'error') errors.push(entry.text()); });
  return errors;
}

test('the whole desktop flow speaks only the documented command contract', async ({context}) => {
  const engine = contractEngine();
  let pick = null, copied;
  const page = await launch(context, engine, {pickFile: async () => pick, writeClipboard: text => { copied = text; }});
  const errors = watch(page);
  const key = 'Work/Email/GitHub';
  await test.step('first run greets and creates a vault', async () => {
    await expect(page.getByRole('heading', {name:'hi! i’ll keep your secrets safe (｡•ᴗ•｡)'})).toBeVisible();
    await createVault(page, 'pw');
    await expect(page.getByText('nothing shared yet ✧', {exact:true})).toBeVisible();
  });
  await test.step('a login saved through the form', async () => {
    await newEntryInFolder(page, 'Work/Email', 'Login');
    await page.getByLabel('Title', {exact:true}).fill('Git/Hub');
    await page.getByRole('button', {name:'Save', exact:true}).click();
    await expect(page.locator('#detail .field-error').first()).toHaveText('A name can’t contain “/”. Type its folder in the Folder field.');
    await page.getByLabel('Title', {exact:true}).fill('GitHub');
    await expect(page.locator('#detail .field-error').first()).toHaveText('');
    await typeField(detail(page), 'Username', 'me');
    await typeField(detail(page), 'Password', 's3cret');
    await page.getByRole('button', {name:'Save', exact:true}).click();
    await expect(page.getByRole('status')).toHaveText('tucked away ✧ saved GitHub.');
    await expect(treeKey(page, key)).toHaveAttribute('aria-label', 'GitHub');
    expect(await revealField(page, key)).toBe('s3cret');
    await detail(page).getByRole('button', {name:'Copy password', exact:true}).click();
    expect(copied).toBe('s3cret');
  });
  await test.step('an edit draft survives a newer saved version until reviewed', async () => {
    await detail(page).getByRole('button', {name:'Edit', exact:true}).click();
    await typeField(detail(page), 'Password', 'draft');
    const revision = (await engine.invoke({kind:'list'})).shared[0].entries[0].versions[0].revision;
    await engine.invoke({kind:'set_value', vault: {shared: 0}, key, value:fields({password:'remote'}), expected:[revision]});
    await expect(page.getByText('This entry changed while you were editing. Your draft is only on this device.', {exact:true})).toBeVisible();
    await expect(page.getByRole('button', {name:'Save', exact:true})).toBeDisabled();
    await expect(fieldState(detail(page), 'Password')).toHaveText('typed ✓');
    expect(await shows(page, detail(page).getByRole('button', {name:'Show Password', exact:true}))).toBe('draft');
    await page.getByRole('button', {name:'Review saved changes', exact:true}).click();
    await page.getByRole('button', {name:'Reveal saved version', exact:true}).click();
    expect(await shows(page, page.getByRole('button', {name:'Show Saved password', exact:true}))).toBe('remote');
    await page.getByRole('button', {name:'Save', exact:true}).click();
    expect(await revealField(page, key)).toBe('draft');
  });
  await test.step('concurrent versions wait for an explicit, confirmed choice', async () => {
    engine.concurrent({shared: 0}, key, {password:'other'});
    await expect(treeKey(page, key)).toHaveAttribute('aria-label', 'GitHub, needs review');
    await treeKey(page, key).locator('.row-open').click();
    const cards = page.locator('#detail article.version');
    await expect(cards).toHaveCount(2);
    expect(await shows(page, cards.nth(1).getByRole('button', {name:'Show password', exact:true}))).toBe('other');
    await cards.nth(1).getByRole('button', {name:'Keep this version', exact:true}).click();
    expect(engine.calls.filter(call => call.kind === 'resolve')).toHaveLength(0);
    await cards.nth(1).getByRole('button', {name:'Confirm keep', exact:true}).click();
    expect(await revealField(page, key)).toBe('other');
  });
  await test.step('a stored file saves a copy only when asked, after a plain warning', async () => {
    pick = '/tmp/report.pdf';
    await addFile(page, 'Docs/Report', pick);
    await expect(treeKey(page, 'Docs/Report')).toHaveAttribute('aria-label', 'Report, file');
    await expect(detail(page).getByText('report.pdf', {exact:true})).toBeVisible();
    await expect(detail(page).getByRole('button', {name:'Download', exact:true})).toHaveCount(0);
    const saves = () => engine.calls.filter(call => call.kind === 'save_copy');
    pick = null;
    await detail(page).getByRole('button', {name:'Save a copy…', exact:true}).click();
    await expect(detail(page).getByRole('button', {name:'Save a copy…', exact:true})).toBeEnabled();
    await expect(detail(page).getByRole('button', {name:'Save copy', exact:true})).toHaveCount(0);
    pick = '/Users/me/Desktop';
    await detail(page).getByRole('button', {name:'Save a copy…', exact:true}).click();
    await expect(detail(page).getByText('save a copy of report.pdf in /Users/me/Desktop?', {exact:true})).toBeVisible();
    await expect(detail(page).getByText(SAVE_WARNING, {exact:true})).toBeVisible();
    await expect(detail(page).getByRole('button', {name:'Save a copy…', exact:true})).toBeHidden();
    await detail(page).getByRole('button', {name:'Cancel', exact:true}).click();
    await expect(detail(page).getByText(SAVE_WARNING, {exact:true})).toHaveCount(0);
    await expect(detail(page).getByRole('button', {name:'Save a copy…', exact:true})).toBeVisible();
    expect(saves()).toHaveLength(0);
    await detail(page).getByRole('button', {name:'Save a copy…', exact:true}).click();
    await detail(page).getByRole('button', {name:'Save copy', exact:true}).click();
    await expect(page.getByRole('status')).toHaveText('saved a copy ✧');
    await expect(page.getByRole('status')).toHaveAttribute('title', '/Users/me/Desktop/report.pdf');
    const version = (await engine.invoke({kind:'list'})).shared[0].entries.find(row => row.key === 'Docs/Report').versions[0];
    expect(saves()).toEqual([{kind:'save_copy', vault: {shared: 0}, revision: version.revision, file: version.files[0].id, directory:'/Users/me/Desktop'}]);
  });
  await test.step('a file shared by someone else downloads into the vault, then saves a copy', async () => {
    engine.incoming({shared: 0}, 'Docs/Shared', 'shared.pdf');
    await treeKey(page, 'Docs/Shared').locator('.row-open').click();
    await expect(detail(page).getByRole('button', {name:'Save a copy…', exact:true})).toHaveCount(0);
    await detail(page).getByRole('button', {name:'Download', exact:true}).click();
    await expect(page.getByRole('status')).toHaveText('Saved to your private vault (Downloads): Docs/Shared.');
    await expect(detail(page).getByRole('button', {name:'Download', exact:true})).toHaveCount(0);
    await detail(page).getByRole('button', {name:'Open Downloads', exact:true}).click();
    await treeKey(page, 'Downloads/shared.pdf').locator('.row-open').click();
    pick = '/Users/me/Documents';
    await detail(page).getByRole('button', {name:'Save a copy…', exact:true}).click();
    await expect(detail(page).getByText(SAVE_WARNING, {exact:true})).toBeVisible();
    await detail(page).getByRole('button', {name:'Save copy', exact:true}).click();
    await expect(page.getByRole('status')).toHaveText('saved a copy ✧');
    await expect(page.getByRole('status')).toHaveAttribute('title', '/Users/me/Documents/shared.pdf');
  });
  await test.step('a file is replaced by editing the entry and saving', async () => {
    await showVault(page, 'shared');
    await treeKey(page, 'Docs/Report').locator('.row-open').click();
    pick = '/tmp/new.pdf';
    await detail(page).getByRole('button', {name:'Edit', exact:true}).click();
    const form = page.locator('#detail form.editor');
    await form.getByRole('button', {name:'Remove report.pdf', exact:true}).click();
    await form.getByRole('button', {name:'+ Add field', exact:true}).click();
    await form.getByRole('button', {name:'Attach a file', exact:true}).click();
    await form.getByRole('button', {name:'Save', exact:true}).click();
    await expect(detail(page).getByText('new.pdf', {exact:true})).toBeVisible();
  });
  await test.step('sync, invite, removal confirmation, and lock', async () => {
    await sync(page);
    await expect(page.locator('#sync-status')).toHaveText(/^checked selected peers ♡ \(2 devices\)/);
    const invitation = await invite(page);
    expect(JSON.parse(invitation).vault).toBe('contract');
    await more(page, 'Members');
    await page.getByRole('button', {name:'Request removal', exact:true}).click();
    await expect(page.getByText('Ask the owner to remove Device 2? Once approved, it stops receiving this vault’s changes. Anything it already saw stays with it.', {exact:true})).toBeVisible();
    await page.getByRole('button', {name:'Send removal request', exact:true}).click();
    await expect(page.getByRole('button', {name:'Approve removal', exact:true})).toBeVisible();
    await page.getByRole('button', {name:'Close members', exact:true}).click();
    await lock(page);
    await expect(page.getByRole('status')).toHaveText('locked tight. see you soon. revealed values were cleared.');
    await expect(page.getByRole('button', {name:'Show password', exact:true})).toHaveCount(0);
    const joiner = contractEngine();
    const other = await launch(context, joiner);
    const otherErrors = watch(other);
    await requestAccess(other, invitation, 'pw2');
    await expect(other.getByRole('heading', {name:'Waiting for approval'})).toBeVisible();
    joiner.approveJoin();
    await awaitAdmission(other);
    expect(joiner.violations).toEqual([]);
    expect(otherErrors).toEqual([]);
  });
  expect(engine.violations).toEqual([]);
  expect(errors).toEqual([]);
});

test('no protocol words appear anywhere in the page text', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  await more(page, 'Bridges');
  await expect(page.getByRole('dialog', {name: 'bridges'})).toBeVisible();
  const text = await page.evaluate(() => document.documentElement.innerText + ' ' + [...document.querySelectorAll('[aria-label],[placeholder]')].map(e => `${e.getAttribute('aria-label') ?? ''} ${e.getAttribute('placeholder') ?? ''}`).join(' '));
  for (const word of [/\bMLS\b/i, /\bNym\b/i, /\bTor\b/i, /onion/i, /mixnet/i, /epoch/i, /\bRPC\b/i, /\bTLS\b/i, /\buwu\b/i, /handshake/i, /\bhello\b/i, /skew/i, /timestamp/i]) expect(text).not.toMatch(word);
});

// The members list polls once a second. A confirmation the person opened
// stays open while the requests around it change, and the list catches up
// once it is answered or cancelled.
test('an open confirmation survives the members list changing under it', async ({context}) => {
  const join = {kind: 'join', role: 'read_write', returning: false};
  const awaiting = [{...join, device: 'ab'.repeat(32), code: '0123 4567 8901 2345 6789 0123'}];
  const engine = contractEngine({awaiting});
  const page = await launch(context, engine);
  const errors = watch(page);
  await createVault(page, 'pw');
  await more(page, 'Members');
  const first = page.locator('#member-requests .card').filter({hasText: '0123 4567 8901 2345 6789 0123'});
  await first.getByRole('button', {name: 'Codes match…', exact: true}).click();
  await expect(first.getByRole('button', {name: 'Let them in', exact: true})).toBeVisible();
  awaiting.push({...join, device: 'cd'.repeat(32), code: '9876 5432 1098 7654 3210 9876'});
  const polled = engine.calls.filter(call => call.kind === 'members').length;
  await expect.poll(() => engine.calls.filter(call => call.kind === 'members').length).toBeGreaterThan(polled + 1);
  await expect(first.getByRole('button', {name: 'Let them in', exact: true})).toBeVisible();
  await first.getByRole('button', {name: 'Cancel', exact: true}).click();
  await expect(page.locator('#member-requests .card')).toHaveCount(2);
  expect(engine.violations).toEqual([]);
  expect(errors).toEqual([]);
});

test('a join from a device removed before says so plainly before it is let back in', async ({context}) => {
  const warning = 'This device was removed from the vault before. Letting it back in gives it everything the vault holds.';
  const join = {kind: 'join', role: 'read_write', code: '0123 4567 8901 2345 6789 0123'};
  const engine = contractEngine({awaiting: [
    {...join, device: 'ab'.repeat(32), returning: true},
    {...join, device: 'cd'.repeat(32), code: '9876 5432 1098 7654 3210 9876', returning: false},
  ]});
  const page = await launch(context, engine);
  const errors = watch(page);
  await createVault(page, 'pw');
  await more(page, 'Members');
  await expect(page.getByText(warning, {exact: true})).toHaveCount(1);
  const returning = page.locator('#member-requests .card').filter({hasText: warning});
  await expect(returning.getByText('0123 4567 8901 2345 6789 0123', {exact: true})).toBeVisible();
  await returning.getByRole('button', {name: 'Codes match…', exact: true}).click();
  await expect(returning.getByText(/^Let this device back in\? This device was removed from the vault before\. Letting it back in gives it everything the vault holds\./)).toBeVisible();
  expect(engine.violations).toEqual([]);
  expect(errors).toEqual([]);
});
