import { test, expect } from '@playwright/test';
import jsQR from 'jsqr';
import { PNG } from 'pngjs';
import { launch, createVault, createHome, joinForm, goOnline, saveSecret, seeSecret, sync, syncMs, awaitAdmission, treeKey, detail, revealField, expectInMore, startFrom, typeField, reads, shownLast, fieldState, vaultPage, sharedPage } from './ui.mjs';
import { clients } from './backend.mjs';
import { gateQrRead, finishQrRead } from './qr-helper.mjs';

// The state an editor's field row shows: empty, typed or unchanged.
// Press a Show button and read what the secure window showed.
async function shows(page, show) {
  await reads(page);
  await show.click();
  await expect(show).toBeEnabled();
  return shownLast(page);
}

test('two laptops: join with a QR invitation, sync both ways, and keep drafts through incoming changes', async ({browser}) => {
  test.setTimeout(180000);
  const run = await clients(browser, ['owner', 'joiner']);
  const [engineA, engineB] = run.engines, [contextA, contextB] = run.contexts;
  try {
    const alice = await launch(contextA, engineA), bob = await launch(contextB, engineB);
    let invitation, qrImage;
    await test.step('Owner creates a vault and an invitation with a scannable QR', async () => {
      await createVault(alice, 'first laptop password');
      await goOnline(alice);
      await vaultPage(alice);
      await alice.getByRole('button', {name:'Share vault', exact:true}).click();

      await alice.getByRole('button', {name:'Create invitation', exact:true}).click();
      await expect(alice.locator('#share-result')).toBeVisible();
      const qr = alice.getByRole('img', {name:'One-use vault invitation', includeHidden:true});
      await expect(qr).toBeVisible();
      qrImage = await qr.screenshot();
      const pixels = PNG.sync.read(qrImage);
      const decoded = jsQR(new Uint8ClampedArray(pixels.data), pixels.width, pixels.height);
      expect(decoded).not.toBeNull();
      invitation = decoded.data;
      expect(invitation).toBe(await alice.getByRole('dialog').getByLabel('Invitation', {exact:true}).inputValue());
      expect(() => JSON.parse(invitation)).not.toThrow();
      await alice.getByRole('button', {name:'Done', exact:true}).click();
      await expect(qr).not.toHaveAttribute('src');
    });
    await test.step('Joiner reads the QR; a read finished after Back is ignored', async () => {
      await createHome(bob, 'second laptop password');
      let form = await joinForm(bob);
      await gateQrRead(bob);
      await form.getByLabel('Read invitation QR image').setInputFiles({name:'invite.png', mimeType:'image/png', buffer:qrImage});
      await bob.waitForFunction(() => typeof window.finishQrDecode === 'function');
      await bob.getByRole('button', {name:'Back', exact:true}).click();
      await finishQrRead(bob);
      await expect(bob.locator('#invite')).toHaveValue('');
      await expect(bob.getByRole('status')).toHaveText('');
      form = await joinForm(bob);
      await form.getByLabel('Read invitation QR image').setInputFiles({name:'invite.png', mimeType:'image/png', buffer:qrImage});
      await expect(form.getByLabel('Invitation', {exact:true})).toHaveValue(invitation);
      expect((await engineB.invoke({kind:'list'})).status).toBe('open');
      await form.getByRole('button', {name:'Request access', exact:true}).click();
      await expect(bob.getByRole('heading', {name:'Waiting for approval'})).toBeVisible();
      await awaitAdmission(bob, alice);
    });
    await test.step('Only the owner’s device can invite', async () => {
      expect((await engineA.invoke({kind:'list'})).shared[0].role).toBe('admin');
      expect((await engineB.invoke({kind:'list'})).shared[0].role).toBe('read_write');
      await vaultPage(alice);
      await expect(alice.getByRole('button', {name:'Share vault', exact:true})).toBeVisible();
      await expectInMore(bob, 'Members');
      await expect(bob.getByRole('button', {name:'Share vault', exact:true})).toBeHidden();
      await expect(engineB.invoke({kind:'share', shared: 0, access:'read_write'})).rejects.toThrow('Only the device that answers for this vault can invite people: the owner\'s device, or the server the owner named.');
    });
    await test.step('Each side sees the other side’s entries after pressing Sync', async () => {
      await saveSecret(alice, 'Home/Wi-Fi', 'little-vault-big-password');
      await seeSecret(bob, 'Home/Wi-Fi', 'little-vault-big-password');
      // A press inside the pace window queues a Sync; it reports once it ran.
      await expect(bob.locator('#sync-status')).toContainText(/^checked selected peers ♡ /, {timeout: syncMs()});
      await saveSecret(bob, 'Shared account', 'back-the-other-way');
      await seeSecret(alice, 'Shared account', 'back-the-other-way');
    });
    await test.step('A new-entry draft survives an incoming sync', async () => {
      // Syncs arrive under an open draft on their own, from Sync automatically.
      await sharedPage(alice);
      await alice.getByRole('switch', {name:'Sync automatically', exact:true}).check();
      await alice.getByRole('button', {name:'New entry', exact:true}).click();
      await startFrom(alice, 'Login');
      await alice.getByLabel('Title', {exact:true}).fill('Still typing');
      await typeField(detail(alice), 'Password', 'keep my draft');
      await saveSecret(bob, 'Incoming', 'hello from the other desk');
      await expect(treeKey(alice, 'Incoming')).toBeVisible({timeout:2 * syncMs()});
      await expect(alice.getByLabel('Title', {exact:true})).toHaveValue('Still typing');
      await expect(fieldState(detail(alice), 'Password')).toHaveText('typed ✓');
      expect(await shows(alice, detail(alice).getByRole('button', {name:'Show Password', exact:true}))).toBe('keep my draft');
      await alice.getByRole('button', {name:'Save', exact:true}).click();
      await seeSecret(bob, 'Still typing', 'keep my draft');
    });
    await test.step('An edit draft blocks on a newer saved version until reviewed', async () => {
      await treeKey(alice, 'Home/Wi-Fi').locator('.row-open').click();
      await detail(alice).getByRole('button', {name:'Edit', exact:true}).click();
      await typeField(detail(alice), 'Password', 'unsaved local idea');
      await treeKey(bob, 'Home/Wi-Fi').locator('.row-open').click();
      await detail(bob).getByRole('button', {name:'Edit', exact:true}).click();
      await typeField(detail(bob), 'Password', 'saved at the other desk');
      await bob.getByRole('button', {name:'Save', exact:true}).click();
      await expect(treeKey(bob, 'Home/Wi-Fi')).toBeVisible();
      const notice = alice.getByText('This entry changed while you were editing. Your draft is only on this device.', {exact:true});
      await expect(notice).toBeVisible({timeout:2 * syncMs()});
      await expect(fieldState(detail(alice), 'Password')).toHaveText('typed ✓');
      expect(await shows(alice, detail(alice).getByRole('button', {name:'Show Password', exact:true}))).toBe('unsaved local idea');
      await expect(alice.getByRole('button', {name:'Save', exact:true})).toBeDisabled();
      const before = (await engineA.invoke({kind:'list'})).shared[0].entries.find(row => row.key === 'Home/Wi-Fi');
      expect(before.versions).toHaveLength(1);
      await alice.getByRole('button', {name:'Review saved changes', exact:true}).click();
      await alice.getByRole('button', {name:'Reveal saved version', exact:true}).click();
      expect(await shows(alice, alice.getByRole('button', {name:'Show Saved password', exact:true}))).toBe('saved at the other desk');
      await alice.getByRole('button', {name:'Save', exact:true}).click();
      expect(await revealField(alice, 'Home/Wi-Fi')).toBe('unsaved local idea');
      await seeSecret(bob, 'Home/Wi-Fi', 'unsaved local idea');
      const after = (await engineB.invoke({kind:'list'})).shared[0].entries.find(row => row.key === 'Home/Wi-Fi');
      expect(after.versions).toHaveLength(1);
    });
    // Keep both verified clients alive for hands-on UAT in Inspector mode.
    if (process.env.PWDEBUG === '1') await alice.pause();
  } finally {
    await run.close();
  }
});
