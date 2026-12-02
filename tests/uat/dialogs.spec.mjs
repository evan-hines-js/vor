// Every dialog closes the way people expect: the ✕, a click outside, Esc,
// or the system back.
import { test, expect } from '@playwright/test';
import { contractEngine } from './contract-engine.mjs';
import { launch, createVault, goOnline, more, vaultPage } from './ui.mjs';

// Share vault and Members open from the strip under the bar, the rest from
// the vault's page.
for (const [opener, title] of [['Share vault', 'Invite a friend'], ['Members', 'people in this vault'], ['Bridges', 'bridges'], ['Security', 'keeping this vault safe'], ['Security keys', 'security keys']]) {
  test(`the ${title} dialog closes by ✕, by clicking outside, by Esc, and by the system back`, async ({context}) => {
    const page = await launch(context, contractEngine(), {pickFile: async () => null, writeClipboard: () => {}});
    await createVault(page, 'pw');
    // Sharing asks an offline vault to go online first.
    await goOnline(page);
    const dialog = page.getByRole('dialog', {name: title});
    const open = async () => {
      await more(page, opener);
      await expect(dialog).toBeVisible();
    };
    await open();
    await dialog.getByRole('button', {name: 'Close', exact: true}).click();
    await expect(dialog).toBeHidden();
    await open();
    await page.mouse.click(5, page.viewportSize().height - 5);
    await expect(dialog).toBeHidden();
    await open();
    await page.keyboard.press('Escape');
    await expect(dialog).toBeHidden();
    await open();
    await page.goBack();
    await expect(dialog).toBeHidden();
    // The page stays where it was: closing a dialog is one step back.
    if (['Share vault', 'Members'].includes(opener)) {
      await expect(page.locator('#vault-screen')).toBeVisible();
      await expect(page.locator('#detail .vault-page')).toHaveCount(0);
    } else await expect(page.locator('#detail .vault-page')).toBeVisible();
  });
}

// Only the owner's device issues invitations, so only the owner sees Share
// vault in the strip; everyone else reads on the vault's page that only the
// owner invites.
for (const [role, owner] of [['admin', true], ['read_write', false], ['read_only', false]]) {
  test(`a ${role} device ${owner ? 'sees' : 'never sees'} Share vault`, async ({context}) => {
    const engine = contractEngine({role});
    const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
    await createVault(page, 'pw');
    await vaultPage(page);
    const share = page.getByRole('button', {name: 'Share vault', exact: true});
    if (owner) await expect(share).toBeVisible();
    else await expect(share).toBeHidden();
    await expect(page.getByText('Only the vault owner’s device invites people.', {exact: true})).toBeVisible({visible: !owner});
    await expect(page.getByRole('dialog', {name: 'Invite a friend'})).toBeHidden();
    expect(engine.calls.some(request => request.kind === 'share')).toBe(false);
  });
}
