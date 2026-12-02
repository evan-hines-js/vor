// More › Offline computer: what it is for when nothing is paired, the
// pairing steps resuming after the dialog closes, the send button in an
// entry's actions, and the tray chip counting what waits.
import { test, expect } from '@playwright/test';
import { contractEngine } from './contract-engine.mjs';
import { launch, createHome, createVault, more, expectInMore, saveSecret, detail, treeKey, showVault } from './ui.mjs';

const offlineDialog = page => page.getByRole('dialog', {name: 'offline computer'});

test('the offline computer screen leads with moving arrivals offline, and sends two online computers to a vault of their own', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async () => null});
  await createHome(page, 'pw');
  await more(page, 'Offline computer');
  const dialog = offlineDialog(page);
  await expect(dialog.locator('.lead')).toHaveText('Move what arrives in a shared vault onto a computer that never goes online.');
  await expect(dialog.getByRole('list', {name: 'How it goes'}).getByRole('listitem')).toHaveText([
    'Something arrives in your shared vault on this computer.',
    'Download it, then press “send to” with your offline computer’s name.',
    'Carry the stick over and keep it there.',
    'Back here, open its versions and choose “erase my copy”. The others in the vault keep theirs.',
  ]);
  for (const line of [
    'Keep entries that never touch a networked computer. Bring things over from your laptop when you need them; nothing goes back unless you send it there yourself.',
    'It can also keep the approvals for a shared vault offline, for people with a lot to protect.',
    'Both computers go online? Share a vault with just yourself instead.',
    'Nothing goes over the network. Entries are added only when you apply them there. Each computer keeps its own password.',
    'about two minutes, with Vor open on both',
  ]) await expect(dialog.getByText(line, {exact: true})).toBeVisible();
  await expect(dialog.getByRole('button', {name: 'pair an offline computer', exact: true})).toBeVisible();
  await expect(dialog.getByRole('button', {name: 'I have an offer from my other computer', exact: true})).toBeVisible();
  await expect(page.locator('#tray')).toBeHidden();

  await dialog.getByRole('button', {name: 'Start a vault for just you', exact: true}).click();
  await expect(dialog).toBeHidden();
  await expectInMore(page, 'Members');
  await expect(page.getByRole('status')).toHaveText('your own vault is ready ✧ press share vault, then join it from your other computer.');
  // Step 4's words name the entry's own local erase: it is there, under Versions.
  await saveSecret(page, 'Wifi', 'hunter2');
  await detail(page).getByRole('button', {name: /^History/}).click();
  await expect(detail(page).getByRole('button', {name: 'Erase my copy…', exact: true})).toBeVisible();
  expect(engine.violations).toEqual([]);
});

test('the offering steps resume where they were after the dialog closes, and stopping clears the tray', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine, {pickFile: async command => command === 'choose_folder' ? '/Volumes/STICK' : null});
  await createHome(page, 'pw');
  const dialog = offlineDialog(page);
  const heading = name => dialog.getByRole('heading', {name, exact: true});
  const reopen = async () => {
    await page.getByRole('button', {name: 'Close offline computer', exact: true}).click();
    await expect(dialog).toBeHidden();
    await more(page, 'Offline computer');
  };

  await more(page, 'Offline computer');
  await dialog.getByRole('button', {name: 'pair an offline computer', exact: true}).click();
  await expect(heading('step 1 of 3 · carry the offer')).toBeVisible();
  await expect(dialog.getByRole('list', {name: 'Pairing steps'}).getByRole('listitem')).toHaveText(['carry the offer', 'bring the answer back', 'compare codes']);
  await expect(dialog.getByRole('list', {name: 'Pairing steps'}).getByRole('listitem').first()).toHaveAttribute('aria-current', 'step');
  await expect(dialog.getByRole('heading', {name: 'on this computer', exact: true})).toBeVisible();
  await expect(dialog.getByRole('heading', {name: 'on the other computer', exact: true})).toBeVisible();
  await expect(page.locator('#tray')).toHaveText('1 to carry');
  await dialog.getByRole('button', {name: 'Save to a USB stick…', exact: true}).click();
  await expect(dialog.getByText(/^Saved as \/Volumes\/STICK\//)).toBeVisible();

  await reopen();
  await expect(heading('step 1 of 3 · carry the offer')).toBeVisible();
  await dialog.getByRole('button', {name: 'Next step', exact: true}).click();
  await expect(heading('step 2 of 3 · bring the answer back')).toBeVisible();
  await expect(dialog.getByRole('button', {name: 'Read from a USB stick…', exact: true})).toBeVisible();

  await reopen();
  await expect(heading('step 2 of 3 · bring the answer back')).toBeVisible();
  await dialog.getByRole('button', {name: 'Stop pairing', exact: true}).click();
  await expect(dialog.locator('.lead')).toBeVisible();
  await expect(page.locator('#tray')).toBeHidden();
  expect(engine.calls.filter(call => call.kind === 'pair_computer')).toHaveLength(1);
  expect(engine.calls.some(call => call.kind === 'discard_bundle')).toBe(true);
  expect(engine.violations).toEqual([]);
});

// A home paired with one computer, "attic": the contract engine's vaults,
// with this desk's computers and bundles in front of them.
function pairedDesk() {
  const engine = contractEngine();
  const attic = {computer: 'a'.repeat(64), name: 'attic', code: '0123 4567 8901 2345 6789 0123', status: 'paired'};
  const state = {computers: [], inbox: [], outbox: [], sent: []};
  const bundles = () => ({kind: 'bundles', inbox: state.inbox, outbox: state.outbox});
  return {
    engine, attic, state,
    async invoke(request) {
      switch (request.kind) {
        case 'computers': await engine.invoke(request); return {kind: 'computers', computers: state.computers};
        case 'bundles': await engine.invoke(request); return bundles();
        case 'send_entry':
          state.sent.push(request);
          state.outbox.push({bundle: String(state.outbox.length + 1).padStart(64, '0'), to: {computer: attic.computer, name: attic.name},
            meaning: 'A copy of “Wifi”, for attic.', bytes: 900, qr: true});
          return bundles();
        default: return engine.invoke(request);
      }
    },
  };
}
const copyFromAttic = (n, key) => ({bundle: String(n).padStart(64, 'c'), kind: 'entry_copy',
  from: {computer: 'a'.repeat(64), name: 'attic'}, meaning: `A copy of “${key}”, from attic.`, key});

test('send stays in the entry’s actions, disabled with its reason while a file is not stored here, and the tray counts what waits', async ({context}) => {
  const desk = pairedDesk();
  const page = await launch(context, desk, {pickFile: async () => null, writeClipboard: () => {}});
  await createVault(page, 'pw');
  await saveSecret(page, 'Wifi', 'hunter2');
  await expect(detail(page).getByRole('button', {name: /^Send to /})).toHaveCount(0);

  await test.step('pairing shows up in the open entry’s actions', async () => {
    desk.state.computers = [desk.attic];
    await more(page, 'Offline computer');
    await expect(offlineDialog(page).getByRole('heading', {name: 'what now?', exact: true})).toBeVisible();
    await expect(offlineDialog(page).getByRole('list', {name: 'Paired computers'}).getByRole('heading', {name: 'attic', exact: true})).toBeVisible();
    await page.getByRole('button', {name: 'Close offline computer', exact: true}).click();
    // Back from the vault's page is the entry it opened over.
    await page.getByRole('button', {name: 'Back', exact: true}).click();
    await expect(detail(page).getByRole('button', {name: 'Send to attic…', exact: true})).toBeEnabled();
  });

  await test.step('an entry whose file is not stored here says why it can’t go yet', async () => {
    desk.engine.incoming({shared: 0}, 'Docs/Shared', 'shared.pdf');
    await showVault(page, 'shared');
    await treeKey(page, 'Docs/Shared').locator('.row-open').click();
    const waiting = detail(page).getByRole('button', {name: 'Send to attic…', exact: true});
    await expect(waiting).toBeDisabled();
    await expect(waiting).toHaveAccessibleDescription('download its files first');
    await expect(detail(page).getByText('download its files first', {exact: true})).toBeVisible();
  });

  await test.step('a sent entry waits in the tray, and so does what came in', async () => {
    await showVault(page, 'shared');
    await treeKey(page, 'Wifi').locator('.row-open').click();
    await detail(page).getByRole('button', {name: 'Send to attic…', exact: true}).click();
    const bundles = page.getByRole('dialog', {name: 'bundles'});
    await expect(bundles.getByRole('heading', {name: 'to carry to attic', exact: true})).toBeVisible();
    await expect(bundles.getByRole('listitem').filter({hasText: 'A copy of “Wifi”, for attic.'})).toBeVisible();
    await expect(page.locator('#tray')).toHaveText('1 to carry');
    expect(desk.state.sent).toHaveLength(1);
    await page.getByRole('button', {name: 'Close bundles', exact: true}).click();

    desk.state.inbox = [copyFromAttic(1, 'Notes'), copyFromAttic(2, 'Pins')];
    await more(page, 'Offline computer');
    await expect(page.locator('#tray')).toHaveText('1 to carry · 2 came in');
    const card = offlineDialog(page).getByRole('list', {name: 'Paired computers'}).getByRole('listitem').filter({hasText: 'attic'});
    await expect(card.locator('.counts')).toHaveText('1 to carry there · 2 came in from it');
    await expect(card.getByRole('button', {name: 'carry to attic…', exact: true})).toBeVisible();
    await expect(card.getByRole('button', {name: 'Read what it sent…', exact: true})).toBeVisible();
    await page.getByRole('button', {name: 'Close offline computer', exact: true}).click();

    await page.locator('#tray').click();
    await expect(bundles.getByRole('heading', {name: 'to carry', exact: true})).toBeVisible();
    await expect(bundles.getByRole('heading', {name: 'came in', exact: true})).toBeVisible();
    await expect(bundles.getByRole('list', {name: 'Came in'}).getByRole('listitem')).toHaveCount(2);
    await expect(bundles.getByRole('list', {name: 'To carry'}).getByRole('listitem')).toHaveCount(1);
  });
  expect(desk.engine.violations).toEqual([]);
});
