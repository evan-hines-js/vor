import { test, expect } from '@playwright/test';
import { mkdir, readdir } from 'node:fs/promises';
import { join as joinPath } from 'node:path';
import { clients } from './backend.mjs';
import { launch, createVault, join, more, syncUntil, approves } from './ui.mjs';

// Two desktops split one home's roles: the existing home invites a new home
// on the networked computer, lets it in, names its device committer, and
// keeps the vault's approvals while its own device leaves. The removal's
// approval crosses on a drive and the networked home takes it in; nothing
// of either device moves between the computers.
test('an existing home splits: the networked desk runs the vault, the offline desk keeps its approvals', async ({browser}) => {
  test.setTimeout(600000);
  const run = await clients(browser, ['split-offline', 'split-networked']);
  const {session, engines, contexts} = run;
  try {
    const drive = joinPath(session, 'drive');
    await mkdir(drive, {recursive: true});
    const next = [null, null];
    const [offline, networked] = await Promise.all(contexts.map((context, i) => launch(context, engines[i], {
      pickFile: command => command === 'choose_folder' ? drive : next[i],
    })));
    const onDrive = async () => (await readdir(drive)).filter(name => !name.endsWith('.partial')).map(name => joinPath(drive, name));
    // Save the only bundle `scope` shows on a USB stick and hand it to the
    // other desk's file picker.
    const carry = async (scope, to) => {
      const before = new Set(await onDrive());
      await scope.getByRole('button', {name: 'Save to a USB stick…', exact: true}).click();
      await expect(scope.getByText(/^Saved as /)).toBeVisible();
      next[to] = (await onDrive()).find(path => !before.has(path));
      expect(next[to]).toBeTruthy();
    };

    await createVault(offline, 'offline password');
    await join(offline, networked, 'networked password');

    await test.step('the two homes pair by comparing one code', async () => {
      const dialogOf = page => page.getByRole('dialog', {name: 'offline computer'});
      await more(offline, 'Offline computer');
      await dialogOf(offline).getByRole('button', {name: 'pair an offline computer', exact: true}).click();
      await carry(dialogOf(offline), 1);
      await dialogOf(offline).getByRole('button', {name: 'Next step', exact: true}).click();
      await more(networked, 'Offline computer');
      await dialogOf(networked).getByRole('button', {name: 'I have an offer from my other computer', exact: true}).click();
      await dialogOf(networked).getByRole('button', {name: 'Read from a USB stick…', exact: true}).click();
      await carry(dialogOf(networked), 0);
      await dialogOf(networked).getByRole('button', {name: 'Next step', exact: true}).click();
      await dialogOf(offline).getByRole('button', {name: 'Read from a USB stick…', exact: true}).click();
      for (const [page, name] of [[offline, 'networked desk'], [networked, 'offline desk']]) {
        const dialog = dialogOf(page);
        await dialog.getByLabel('what do you call that computer?', {exact: true}).fill(name);
        await dialog.getByRole('button', {name: 'The codes are the same', exact: true}).click();
        await expect(dialog.getByRole('list', {name: 'Paired computers'}).getByRole('heading', {name, exact: true})).toBeVisible();
        await page.getByRole('button', {name: 'Close offline computer', exact: true}).click();
      }
    });

    const newDevice = (await engines[1].invoke({kind: 'members', shared: 0})).membership.local;
    const oldDevice = (await engines[0].invoke({kind: 'members', shared: 0})).membership.local;
    await test.step('the authority names the networked desk committer', async () => {
      await more(offline, 'Members');
      const row = offline.locator(`#member-list li[data-device="${newDevice}"]`);
      await row.getByRole('button', {name: 'Make coordinator…', exact: true}).click();
      await approves(offline);
      await row.getByRole('button', {name: 'Make coordinator', exact: true}).click();
      await offline.getByRole('button', {name: 'Close members', exact: true}).click();
      await syncUntil(offline, async () => {
        expect((await engines[0].invoke({kind: 'members', shared: 0})).membership.committer).toBe(newDevice);
        expect((await engines[1].invoke({kind: 'members', shared: 0})).membership.committer).toBe(newDevice);
      }, {pulls: 4});
    });

    await test.step('the offline desk keeps the approvals and its device leaves', async () => {
      await more(offline, 'Offline computer');
      const section = offline.getByRole('dialog', {name: 'offline computer'}).locator('details.approvals');
      await section.getByText('offline approvals for a shared vault', {exact: true}).click();
      await expect(section).toContainText('make networked desk’s device the coordinator');
      await section.getByRole('button', {name: 'Keep approvals here…', exact: true}).click();
      await expect(section).toContainText('It keeps its copy of what the vault held until now');
      await approves(offline);
      await section.getByRole('button', {name: 'Keep approvals here', exact: true}).click();
      const out = offline.getByRole('dialog', {name: 'bundles'}).getByRole('listitem')
        .filter({hasText: "Your approval to remove this computer's own device from shared vault 1, for networked desk."});
      await carry(out, 1);
      await expect(engines[0].invoke({kind: 'go_online', shared: 0})).rejects.toThrow('This vault now runs on your other computer.');
    });

    await test.step('the networked desk takes the approval in, once', async () => {
      await more(networked, 'Offline computer');
      await networked.getByRole('dialog', {name: 'offline computer'}).getByRole('list', {name: 'Paired computers'})
        .getByRole('listitem').filter({hasText: 'offline desk'})
        .getByRole('button', {name: 'Read what it sent…', exact: true}).click();
      const dialog = networked.getByRole('dialog', {name: 'bundles'});
      await dialog.getByRole('button', {name: 'Read from a USB stick…', exact: true}).click();
      const row = dialog.getByRole('listitem').filter({hasText: 'An approval to remove a device from shared vault 1, from offline desk.'});
      await row.getByRole('button', {name: 'Take in this approval', exact: true}).click();
      await expect(row).toHaveCount(0);
      const {membership} = await engines[1].invoke({kind: 'members', shared: 0});
      expect(membership.members.map(member => member.device)).not.toContain(oldDevice);
      expect(membership.authority).toBe(false);
      expect(membership.approvals_on.name).toBe('offline desk');
      await dialog.getByRole('button', {name: 'Read from a USB stick…', exact: true}).click();
      await expect(dialog.getByRole('alert')).toHaveText('This home already applied that bundle. Nothing changed.');
    });

    const {computers} = await engines[0].invoke({kind: 'computers'});
    expect(computers[0].kept).toEqual([0]);
    expect((await engines[0].invoke({kind: 'members', shared: 0})).membership.authority).toBe(true);
  } finally {
    await run.close();
  }
});
