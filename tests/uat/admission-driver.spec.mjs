import { test, expect } from '@playwright/test';
import { contractEngine } from './contract-engine.mjs';
import { launch, createVault, approveAdmission, invite, requestAccess, awaitAdmission } from './ui.mjs';

test('approval driver returns when the joining screen has already gone', async ({context}) => {
  test.setTimeout(10000);
  const owner = await launch(context, contractEngine());
  const joining = contractEngine();
  const member = await launch(context, joining);
  await createVault(owner, 'pw');
  await requestAccess(member, await invite(owner), 'pw');
  joining.approveJoin();
  await awaitAdmission(member);
  await expect(member.locator('#joining-code')).toBeHidden();
  expect(await approveAdmission(owner, member)).toBe(false);
  await expect(owner.getByRole('dialog')).toBeHidden();
});
