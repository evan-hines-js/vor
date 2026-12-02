import { test, expect } from '@playwright/test';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { clients } from './backend.mjs';
import { launch, createVault, goOnline, unlock, lock, join as joinVault, saveSecret, seeSecret, sync, syncUntil, syncMs, paceMs, treeKey, more, fields, showVault, approves } from './ui.mjs';

test('a removal request waits for the owner, and the removed device reaches no one again', async ({browser}) => {
  // About a dozen Sync presses follow one another on the same devices, and
  // each may wait out a pace window before it dials.
  test.setTimeout(120000 + 12 * paceMs());
  const run = await clients(browser, ['members-owner', 'members-requester', 'members-removed']);
  const {homes, engines, contexts} = run;
  try {
    const pages = await Promise.all(contexts.map((context, i) => launch(context, engines[i])));
    const [owner, requester, removed] = pages;
    await createVault(owner, 'owner password');
    await saveSecret(owner, 'Shared secret', 'a little shared treasure');
    for (let i = 1; i < 3; i++) {
      await joinVault(owner, pages[i], `member ${i} password`);
      await seeSecret(pages[i], 'Shared secret', 'a little shared treasure');
    }
    await more(removed, 'Members');
    const target = await removed.getByRole('listitem').filter({hasText:'This device'}).getAttribute('data-device');
    expect(target).toMatch(/^[0-9a-f]{64}$/);
    await removed.getByRole('button', {name:'Close members', exact:true}).click();
    // A bounded owner round need not finish every exchange. The requester
    // must learn the roster before asking to remove the new device.
    await syncUntil(requester, async () => {
      await more(requester, 'Members');
      try {
        await expect(requester.locator(`[data-device="${target}"]`)).toBeVisible({timeout:1000});
      } finally {
        await requester.getByRole('button', {name:'Close members', exact:true}).click();
      }
    });
    const source = join(homes[0], 'opaque.bin');
    await writeFile(source, Buffer.from([0, 255, 1, 128]));
    // The owner's window forgets the finished job, so the stored entry is the evidence.
    await engines[0].invoke({kind:'set_value', vault: {shared: 0}, key:'Shared file', value: fields({}), attach: [{field: 'file', source}], expected:[]});
    await expect.poll(async () => (await engines[0].invoke({kind:'list'})).shared[0].entries.find(row => row.key === 'Shared file')?.versions[0].files?.length).toBe(1);
    await syncUntil(removed, async () => {
      await expect(treeKey(removed, 'Shared file')).toBeVisible({timeout:1000});
    });
    const retained = (await engines[2].invoke({kind:'list'})).shared[0].entries;
    expect(retained).toHaveLength(2);
    await lock(owner);
    await more(requester, 'Members');
    await requester.locator(`[data-device="${target}"]`).getByRole('button', {name:'Request removal', exact:true}).click();
    await expect(requester.getByText(/^Ask the owner to remove Device \d+\? Once approved, it stops receiving this vault’s changes\./)).toBeVisible();
    await requester.getByRole('button', {name:'Send removal request', exact:true}).click();
    await expect(requester.getByText('Waiting for the vault owner.', {exact:true})).toBeVisible();
    await seeSecret(removed, 'Shared secret', 'a little shared treasure');
    await unlock(owner, 'owner password');
    await goOnline(owner);
    await more(owner, 'Members');
    const approve = owner.getByRole('button', {name:'Approve removal', exact:true});
    await expect(async () => {
      if (await approve.isVisible()) return;
      await owner.getByRole('button', {name:'Close members', exact:true}).click();
      await sync(owner);
      await more(owner, 'Members');
      await expect(approve).toBeVisible({timeout:2000});
    }).toPass({timeout:2 * syncMs()});
    await approve.click();
    await expect(owner.getByText(/^Remove Device \d+ from this vault\? It loses access to future changes\./)).toBeVisible();
    // The owner approves the removal in Vor's secure window.
    await approves(owner);
    await owner.getByRole('button', {name:'Remove device', exact:true}).click();
    // A removed device gets no removal disclosure. Its Sync ends without
    // success, preserving its local copy.
    await engines[2].invoke({kind:'sync', shared: 0});
    await expect(async () => {
      await requester.getByRole('button', {name:'Close members', exact:true}).click();
      await sync(requester);
      await more(requester, 'Members');
      await expect(requester.getByText('Waiting for the vault owner.', {exact:true})).toHaveCount(0, {timeout:2000});
    }).toPass({timeout:2 * syncMs()});
    // Both remaining members now hold the removal. A version the removed
    // device writes from here never reaches them; one it wrote before a
    // member able to vouch for it learned of the removal would stay, by the
    // vault's rules, so the write waits until both know.
    await saveSecret(removed, 'Written after removal', 'stays on this device');
    await owner.getByRole('button', {name:'Close members', exact:true}).click();
    await requester.getByRole('button', {name:'Close members', exact:true}).click();
    // Unlocking shows the private vault first; what follows is shared.
    await showVault(owner, 'shared');
    await saveSecret(owner, 'After removal', 'for remaining members');
    await seeSecret(requester, 'After removal', 'for remaining members');
    await sync(owner);
    const keys = async engine => (await engine.invoke({kind:'list'})).shared[0].entries.map(row => row.key);
    // Every other member refuses the stale member: a Sync it starts once
    // both hold the removal tries each once and ends unreached.
    await engines[2].invoke({kind:'sync', shared: 0});
    await expect.poll(async () => {
      const state = await engines[2].invoke({kind:'list'});
      return state.shared[0].sync.kind;
    }, {timeout:60000}).toBe('unreached');
    await engines[2].invoke({kind:'cancel_sync', shared: 0});
    const stuck = await engines[2].invoke({kind:'list'});
    expect(stuck.shared[0].entries.map(row => row.key)).not.toContain('After removal');
    for (const engine of [engines[0], engines[1]]) {
      expect(await keys(engine)).not.toContain('Written after removal');
    }
    // A new process reaches no one either.
    await removed.close();
    await run.restart(2);
    const reopened = await engines[2].invoke({kind:'open', password:'member 2 password'});
    expect(reopened.shared[0].status).toBe('unlocked');
    await engines[2].invoke({kind:'go_online', shared: 0});
    await engines[2].invoke({kind:'sync', shared: 0});
    await saveSecret(owner, 'After restart', 'for remaining members');
    await seeSecret(requester, 'After restart', 'for remaining members');
    const later = await engines[2].invoke({kind:'list'});
    expect(later.shared[0].sync.kind).not.toBe('synced');
    expect(later.shared[0].entries.map(row => row.key)).not.toContain('After removal');
    expect(later.shared[0].entries.map(row => row.key)).not.toContain('After restart');
    for (const engine of [engines[0], engines[1]]) {
      expect(await keys(engine)).not.toContain('Written after removal');
    }
    if (process.env.PWDEBUG === '1') await owner.pause();
  } finally {
    await run.close();
  }
});
