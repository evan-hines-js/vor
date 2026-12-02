import { test, expect } from '@playwright/test';
import { clients } from './backend.mjs';
import { launch, createVault, join as joinVault, saveSecret, seeSecret, sync, lock } from './ui.mjs';

test('three devices: a late member receives existing entries and shares new ones', async ({browser}) => {
  test.setTimeout(process.env.VOR_UAT_TOR === '1' ? 3 * 60 * 60 * 1000 : 180000);
  const run = await clients(browser, ['owner', 'second', 'third']);
  const {engines, contexts} = run;
  try {
    const pages = await Promise.all(contexts.map((context, i) => launch(context, engines[i])));
    const [owner, second, third] = pages;
    await createVault(owner, 'owner test password');
    await saveSecret(owner, 'Existing secret', 'here before you joined');
    for (let i = 1; i < 3; i++) {
      await joinVault(owner, pages[i], `device ${i} test password`);
      await seeSecret(pages[i], 'Existing secret', 'here before you joined');
      await saveSecret(pages[i], `Members/${i}`, `hello from member ${i}`);
      await seeSecret(owner, `Members/${i}`, `hello from member ${i}`);
    }
    await seeSecret(second, 'Members/2', 'hello from member 2');
    await seeSecret(third, 'Members/1', 'hello from member 1');
    // The second member must recover the later membership epoch before this edit.
    await saveSecret(second, 'After the third joined', 'everyone gets a copy');
    // Each member knows the owner's route; the second member's Sync hands its
    // edit to the owner, where the third member's Sync collects it.
    await sync(second);
    await seeSecret(third, 'After the third joined', 'everyone gets a copy');
    for (const page of pages) {
      await lock(page);
      await expect(page.getByRole('button', {name:'Show password', exact:true})).toHaveCount(0);
    }
  } finally {
    await run.close();
  }
});
