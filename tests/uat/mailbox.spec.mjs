import {test, expect} from '@playwright/test';
import {clients} from './backend.mjs';
import {launch, createVault, more, requestAccess, awaitAdmission, showVault} from './ui.mjs';

test('a mailbox explains sealed storage and keeps personal entry creation separate', async ({browser}, testInfo) => {
  test.setTimeout(180000);
  const run = await clients(browser, ['mailbox-owner', 'mailbox-storage']);
  try {
    const [owner, mailbox] = await Promise.all(run.contexts.map((context, i) => launch(context, run.engines[i])));
    await createVault(owner, 'owner password');
    // Starting an invitation asks before bringing the vault online.
    await owner.getByRole('button', {name: 'Go online', exact: true}).click();
    await more(owner, 'Share vault');
    const invitation = owner.getByRole('dialog', {name: 'Invite a friend'});
    await invitation.getByRole('radio', {name: 'Mailbox', exact: true}).check();
    await expect(invitation).toContainText('It can’t read anything.');
    await invitation.getByRole('button', {name: 'Create invitation', exact: true}).click();
    await expect(owner.locator('#share-result')).toBeVisible();
    const text = await invitation.getByLabel('Invitation', {exact: true}).inputValue();
    await invitation.getByRole('button', {name: 'Done', exact: true}).click();
    await requestAccess(mailbox, text, 'mailbox password');
    await awaitAdmission(mailbox, owner);
    await expect(mailbox.locator('#list-empty')).toContainText('Mailbox');
    await expect(mailbox.getByRole('button', {name: 'New entry', exact: true})).toBeHidden();
    await mailbox.screenshot({path: testInfo.outputPath('mailbox-desktop.png')});
    await showVault(mailbox, 'private');
    await expect(mailbox.getByRole('button', {name: 'New entry', exact: true})).toBeVisible();
    await mailbox.getByRole('button', {name: 'Recent', exact: true}).click();
    await showVault(mailbox, 'shared');
    await mailbox.setViewportSize({width: 360, height: 740});
    const guidance = mailbox.locator('#list-empty');
    await expect(guidance).toBeInViewport();
    await expect(guidance.getByRole('button', {name: 'Open Personal', exact: true})).toBeInViewport();
    await expect(mailbox.locator('#list-tools')).toBeHidden();
    await expect(mailbox.getByRole('button', {name: 'New entry', exact: true})).toBeHidden();
    await mailbox.screenshot({path: testInfo.outputPath('mailbox-narrow.png')});
    await guidance.getByRole('button', {name: 'Open Personal', exact: true}).click();
    await expect(mailbox.locator('#vault-switcher')).toHaveAttribute('data-vault', 'private');
    await expect(mailbox.getByRole('button', {name: 'New entry', exact: true})).toBeVisible();
  } finally {
    await run.close();
  }
});
