import { test, expect } from '@playwright/test';
import { setTimeout as delay } from 'node:timers/promises';
import { performance } from 'node:perf_hooks';
import { clients } from './backend.mjs';
import { launch, createVault, createHome, invite, joinFromHome, awaitAdmission, approveAdmission, startAdmission, saveSecret, seeSecret } from './ui.mjs';

// Real engines and real serialized membership changes, with separate homes.
// Preparation is outside the minute: twenty independent requests are started
// three seconds apart without waiting for earlier admissions to finish.
test('twenty joins in a minute converge, then exclude removed members', async ({browser}) => {
  test.setTimeout(process.env.VOR_UAT_TOR === '1' ? 3 * 60 * 60 * 1000 : 12 * 60 * 1000);
  const run = await clients(browser, ['burst-owner', ...Array.from({length:20}, (_, i) => `burst-${i}`)]);
  const {engines, contexts} = run;
  try {
    const pages = await Promise.all(contexts.map((context, i) => launch(context, engines[i])));
    const [owner, ...members] = pages;
    await createVault(owner, 'burst owner password');
    await saveSecret(owner, 'Before the burst', 'same vault');
    await Promise.all(members.map((page, i) => createHome(page, `burst password ${i}`)));
    const invitations = [];
    for (const _ of members) invitations.push(await invite(owner));
    const started = performance.now();
    const launches = [];
    await Promise.all(members.map(async (page, i) => {
      await delay(Math.max(0, started + i * 3000 - performance.now()));
      launches.push(performance.now());
      await joinFromHome(page, invitations[i]);
    }));
    expect(Math.max(...launches) - Math.min(...launches)).toBeLessThan(60000);
    // The owner compares every independent code, then approves each request.
    // Keep one owner dialog at a time while all joiners continue polling.
    await Promise.all(members.map(page => startAdmission(page)));
    for (const page of members) {
      await expect(async () => expect(await approveAdmission(owner, page)).toBe(true))
        .toPass({timeout:60000});
    }
    await Promise.all(members.map(page => awaitAdmission(page)));
    const membership = async engine => (await engine.invoke({kind:'members', shared: 0})).membership;
    const roster = view => view.members.map(member => member.device).sort();
    const expected = roster(await membership(engines[0]));
    expect(expected).toHaveLength(21);
    // Every survivor holds the same roster and reads the vault: a device
    // that was let in reads once the owner's key grant reaches it.
    const convergeRoster = async survivors => {
      await expect(async () => {
        await Promise.all(survivors.map(engine => engine.invoke({kind:'sync', shared: 0})));
        for (const engine of survivors) {
          expect(roster(await membership(engine))).toEqual(expected);
          expect((await engine.invoke({kind:'list'})).shared[0].entries).not.toBe('awaiting_keys');
        }
      }).toPass({timeout:180000});
    };
    await convergeRoster(engines);
    await Promise.all(members.map((page, i) => saveSecret(page, `Member ${i}`, `value ${i}`)));
    const snapshot = async engine => (await engine.invoke({kind:'list'})).shared[0].entries
      .map(row => [row.key, [...row.revisions].sort()]).sort(([a], [b]) => a.localeCompare(b));
    await expect(async () => {
      await Promise.all(engines.map(engine => engine.invoke({kind:'sync', shared: 0})));
      const contents = await snapshot(engines[0]);
      expect(contents).toHaveLength(21);
      for (const engine of engines) expect(await snapshot(engine)).toEqual(contents);
    }).toPass({timeout:240000});
    // Keep all three on the same writable epoch while the owner removes
    // them. A later removal can otherwise see an earlier rekey before its
    // key arrives, so the local edit would fail before testing exclusion.
    const removed = engines.slice(1, 4);
    await Promise.all(removed.map(engine => engine.invoke({kind:'go_offline', shared: 0})));
    for (const engine of removed) {
      const device = (await membership(engine)).local;
      const reply = await engines[0].invoke({kind:'request_removal', shared: 0, device});
      const request = reply.membership.pending.find(item => item.device === device).request;
      // Each removal is approved in the owner's secure window.
      const {approval} = await engines[0].invoke({kind:'approve_removal', shared: 0, request});
      await engines[0].person({does: 'types', text: 'burst owner password'});
      await engines[0].page({command: 'approve', plan: approval.plan});
      expected.splice(expected.indexOf(device), 1);
    }
    const survivors = [engines[0], ...engines.slice(4)];
    await convergeRoster(survivors);
    await saveSecret(owner, 'After removal', 'survivors only');
    await Promise.all(members.slice(3).map(page => seeSecret(page, 'After removal', 'survivors only')));
    for (let i = 1; i <= 3; i++) {
      await saveSecret(pages[i], `Excluded ${i}`, 'must stay excluded');
    }
    await Promise.all(removed.map(async engine => {
      await engine.invoke({kind:'go_online', shared: 0});
      await engine.invoke({kind:'sync', shared: 0});
    }));
    // Observe each Sync's end, whichever it is. Removed devices may still
    // match each other in their old epoch. The security invariant is the
    // absence of data across the removal boundary.
    await Promise.all(removed.map(engine =>
      expect.poll(async () => ['checked', 'synced', 'unreached']
        .includes((await engine.invoke({kind:'list'})).shared[0].sync.kind),
        {timeout:90000}).toBe(true)));
    await Promise.all(survivors.map(engine => engine.invoke({kind:'sync', shared: 0})));
    for (const engine of survivors) {
      expect((await snapshot(engine)).some(([key]) => key.startsWith('Excluded '))).toBe(false);
    }
    for (const engine of removed) {
      expect((await snapshot(engine)).some(([key]) => key === 'After removal')).toBe(false);
    }
  } finally {
    await run.close();
  }
});
