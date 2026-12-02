import { test, expect } from '@playwright/test';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { backend, topology } from './backend.mjs';
import { launch, answered, createVault, createHome, joinForm, goOnline, unlock, lock, saveSecret, seeSecret, awaitAdmission, types, showVault, vaultsListed, vaultPage } from './ui.mjs';

test('save a QR invitation offline, leave, restart, and receive access after a later Sync', async ({browser}) => {
  test.setTimeout(180000);
  const homes = await Promise.all(['owner', 'visitor'].map(name => mkdtemp(join(tmpdir(), `vor-offline-${name}-`))));
  const [ownerTransport, visitorTransport] = await topology(2);
  const ownerEngine = backend(homes[0], ownerTransport);
  let visitorEngine = backend(homes[1]); // No transport exists on this device.
  const ownerContext = await browser.newContext(), visitorContext = await browser.newContext();
  try {
    const owner = await launch(ownerContext, ownerEngine);
    await createVault(owner, 'owner password');
    await goOnline(owner);
    await saveSecret(owner, 'For your next visit', 'a little welcome');
    await vaultPage(owner);
    await owner.getByRole('button', {name:'Share vault', exact:true}).click();

    await owner.getByRole('button', {name:'Create invitation', exact:true}).click();
    await expect(owner.locator('#share-result')).toBeVisible();
    const qr = owner.getByRole('img', {name:'One-use vault invitation'});
    await expect(qr).toBeVisible();
    const image = await qr.screenshot();
    await owner.getByRole('button', {name:'Done', exact:true}).click();
    await lock(owner);

    await visitorEngine.invoke({kind:'create', password:'taken password'});
    await visitorEngine.invoke({kind:'lock'});
    let visitor = await launch(visitorContext, visitorEngine);
    // A home comes first, and its password must be its own: this one
    // already opens another vault on the visitor's device.
    await types(visitor, 'taken password');
    await answered(visitor, 'create', () => visitor.getByRole('button', {name:'Make my vault', exact:true}).click());
    await expect(visitor.locator('#message')).toHaveText('This password already opens a vault on this computer or one of its drives. Choose a different password for each vault.');
    expect((await visitorEngine.invoke({kind:'list'})).status).toBe('locked');
    await createHome(visitor, 'visitor password');
    const form = await joinForm(visitor);
    await form.getByLabel('Read invitation QR image').setInputFiles({name:'invite.png', mimeType:'image/png', buffer:image});
    await expect(visitor.locator('#invite')).not.toHaveValue('');
    await form.getByRole('button', {name:'Request access', exact:true}).click();
    await expect(visitor.getByRole('heading', {name:'Waiting for approval'})).toBeVisible();
    await expect(visitor.locator('#invite')).toHaveValue('');
    expect((await visitorEngine.invoke({kind:'list'})).shared[0].status).toBe('joining');
    // The visitor's own private vault works while the shared vault waits.
    expect(await vaultsListed(visitor)).toContain('Shared, waiting to be let in.');
    await expect(visitor.locator('#vault-audience')).toContainText('waiting for the owner to approve access');
    await expect(visitor.getByRole('button', {name:'New entry', exact:true})).toBeHidden();
    await visitor.keyboard.press('ControlOrMeta+N');
    await expect(visitor.locator('#message')).toHaveText('This vault is not ready for new entries. Open Personal to add one there.');
    await expect(visitor.locator('#joining-screen')).toBeVisible();
    await showVault(visitor, 'private');
    await expect(visitor.getByRole('button', {name:'New entry', exact:true})).toBeVisible();
    await showVault(visitor, 'shared');
    await vaultPage(visitor);
    await expect(visitor.getByRole('button', {name:'Sync', exact:true})).toBeVisible();
    await expect(visitor.getByRole('button', {name:'Share vault', exact:true})).toBeHidden();

    // The QR is gone and both processes may stop. Reopening offline must retain
    // the request without displaying an approval or needing another scan.
    await visitor.close();
    await visitorEngine.stop();
    visitorEngine = backend(homes[1]);
    visitor = await launch(visitorContext, visitorEngine);
    await unlock(visitor, 'visitor password');
    expect(await vaultsListed(visitor)).toContain('Shared, waiting to be let in.');
    await showVault(visitor, 'shared');
    await expect(visitor.getByRole('heading', {name:'Waiting for approval'})).toBeVisible();
    await visitor.close();
    await visitorEngine.stop();

    // A later online session submits the same durable request when the person
    // presses Sync, and receives the real MLS admission and existing entry.
    visitorEngine = backend(homes[1], visitorTransport);
    visitor = await launch(visitorContext, visitorEngine);
    await unlock(visitor, 'visitor password');
    expect(await vaultsListed(visitor)).toContain('Shared, waiting to be let in.');
    await showVault(visitor, 'shared');
    await expect(visitor.getByRole('heading', {name:'Waiting for approval'})).toBeVisible();
    // The owner's vault reopens offline; its person goes online so the
    // owner's device can answer the visitor's ask.
    await unlock(owner, 'owner password');
    await goOnline(owner);
    await awaitAdmission(visitor, owner);
    await seeSecret(visitor, 'For your next visit', 'a little welcome');
  } finally {
    await Promise.all([ownerContext.close(), visitorContext.close()]);
    await Promise.all([ownerEngine.stop(), visitorEngine.stop()]);
    await Promise.all(homes.map(home => rm(home, {recursive:true, force:true})));
    await rm(ownerTransport.registry, {recursive:true, force:true});
  }
});
