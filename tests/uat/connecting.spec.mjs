import { test, expect } from '@playwright/test';
import { clients } from './backend.mjs';
import { launch, createVault, unlock, goOnline, join as joinVault, saveSecret, revealField, syncMs, vaultPage } from './ui.mjs';

test('Sync pressed while the network is still connecting waits, then pulls by itself once connected', async ({browser}) => {
  test.setTimeout(180000);
  const run = await clients(browser, ['owner', 'member']);
  const {contexts} = run;
  const ownerEngine = run.engines[0];
  let memberEngine = run.engines[1];
  try {
    const owner = await launch(contexts[0], ownerEngine);
    let member = await launch(contexts[1], memberEngine);
    await createVault(owner, 'owner password');
    await joinVault(owner, member, 'member password');
    await member.close();

    // The member restarts with its network held at connecting until released.
    memberEngine = await run.restart(1, {network: 'held'});
    member = await launch(contexts[1], memberEngine);
    await unlock(member, 'member password');
    await expect(member.getByRole('button', {name:'New entry', exact:true})).toBeVisible();
    await goOnline(member);
    await expect(member.locator('#network')).toHaveText(/^connecting · opening a private route · [0-9]+s$/);
    await saveSecret(owner, 'Arrived while connecting', 'patience pays');

    await vaultPage(member);
    const control = member.locator('#sync');
    await control.click();
    await expect(member.locator('#sync-status')).toHaveText('waiting for the network, then i’ll sync');
    await expect(control).toBeDisabled();
    expect((await memberEngine.invoke({kind:'list'})).shared[0].sync).toEqual({kind:'waiting'});

    // The restarted member forgot its pace windows, so the waiting Sync
    // dials at once; inside the window of the join's last pull the owner
    // may refuse that dial. The owner is the only other member, so that
    // Sync then ends unreached, and the person presses Sync again.
    await memberEngine.connect();
    await expect(member.locator('#network')).toHaveText('online ✧');
    await expect.poll(async () => {
      const directory = await memberEngine.invoke({kind:'list'});
      if (directory.shared[0].sync.kind === 'unreached') {
        await memberEngine.invoke({kind:'sync', shared: 0});
      }
      return directory.shared[0].entries.some(entry => entry.key === 'Arrived while connecting');
    }, {timeout:syncMs()}).toBe(true);
    expect(await revealField(member, 'Arrived while connecting')).toBe('patience pays');
  } finally {
    await run.close();
  }
});
