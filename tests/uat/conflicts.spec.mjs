import { test, expect } from '@playwright/test';
import { clients } from './backend.mjs';
import { launch, createVault, join as joinVault, saveSecret, seeSecret, sync, treeKey, detail, paceMs, syncMs, typeField, reads, shownLast } from './ui.mjs';

test('edits saved separately on three devices stay as versions until someone keeps one', async ({browser}) => {
  // Each of about a dozen Sync presses may wait out a pace window first.
  test.setTimeout(120000 + 12 * paceMs());
  const run = await clients(browser, ['conflicts-kitchen', 'conflicts-desk', 'conflicts-travel']);
  const {engines, contexts} = run;
  const values = ['from the kitchen laptop', 'from the desk laptop', 'from the travel laptop'];
  const pages = await Promise.all(contexts.map((context, i) => launch(context, engines[i])));
  const key = 'Shared/Credential';
  // One traversal of the other two peers, allowing interleaved owner work.
  const traversalMs = 2 * (pages.length - 1) * syncMs();
  async function edit(page, value) {
    await treeKey(page, key).locator('.row-open').click();
    await detail(page).getByRole('button', {name:'Edit', exact:true}).click();
    await expect(page.getByLabel('Choose concurrent versions automatically')).toHaveCount(0);
    await typeField(detail(page).locator('form.editor'), 'Password', value);
    await page.getByRole('button', {name:'Save', exact:true}).click();
    await expect(page.locator('#detail .entry-head')).toHaveAttribute('data-key', key);
  }
  // Pull until this device shows exactly these values as competing versions.
  // Keeping a version never pulls first, so separate resolutions can compete.
  async function review(page, expected, pull = true) {
    const cards = page.locator('#detail article.version');
    await expect(async () => {
      if (pull) await sync(page);
      await expect(treeKey(page, key)).toHaveAttribute('aria-label', 'Credential, needs review', {timeout:1000});
      await treeKey(page, key).locator('.row-open').click();
      await expect(cards).toHaveCount(expected.length, {timeout:1000});
    }).toPass({timeout:traversalMs});
    await expect(page.getByText(`This key has ${expected.length} versions saved separately. Look them over and keep one. Vor never picks for you.`, {exact:true})).toBeVisible();
    // Each competing version is titled with its own number in the entry's
    // history, which counts the version they all replaced too.
    const revealed = [], numbers = [];
    for (let i = 0; i < expected.length; i++) {
      const heading = cards.nth(i).getByRole('heading', {name:/^Version \d+ · Entry$/});
      await expect(heading).toBeVisible();
      numbers.push(Number(/\d+/.exec(await heading.textContent())[0]));
      const show = cards.nth(i).getByRole('button', {name:'Show password', exact:true});
      await reads(page);
      await show.click();
      await expect(show).toBeEnabled();
      revealed.push(await shownLast(page));
    }
    expect([...revealed].sort()).toEqual([...expected].sort());
    expect(new Set(numbers).size).toBe(expected.length);
    return {cards, revealed, numbers};
  }
  async function keep(page, expected, value) {
    const {cards, revealed, numbers} = await review(page, expected, false);
    const index = revealed.indexOf(value);
    expect(index).toBeGreaterThanOrEqual(0);
    await cards.nth(index).getByRole('button', {name:'Keep this version', exact:true}).click();
    await expect(cards.nth(index).getByText(`Keep version ${numbers[index]}? The other versions of “${key}” are replaced for everyone after they sync.`, {exact:true})).toBeVisible();
    await cards.nth(index).getByRole('button', {name:'Confirm keep', exact:true}).click();
    await expect(treeKey(page, key)).toHaveAttribute('aria-label', 'Credential');
  }
  try {
    await test.step('Pair three devices on one saved value', async () => {
      await createVault(pages[0], 'owner password');
      await saveSecret(pages[0], key, 'original');
      for (let i = 1; i < 3; i++) {
        await joinVault(pages[0], pages[i], `device ${i} password`);
        await seeSecret(pages[i], key, 'original');
      }
    });
    await test.step('Each device edits the same saved version before syncing', async () => {
      for (let i = 0; i < 3; i++) await edit(pages[i], values[i]);
    });
    await test.step('Syncing shows all three versions on every device; nothing is chosen automatically', async () => {
      await Promise.all(pages.map(page => review(page, values)));
      for (const engine of engines) {
        const row = (await engine.invoke({kind:'list'})).shared[0].entries.find(entry => entry.key === key);
        expect(row.selection).toEqual({kind:'conflict'});
      }
    });
    await test.step('Two devices keep different versions before syncing; both resolutions stay visible', async () => {
      await keep(pages[0], values, values[0]);
      await keep(pages[1], values, values[1]);
      await Promise.all(pages.map(page => review(page, values.slice(0, 2))));
    });
    await test.step('Keeping one of the competing resolutions converges every device', async () => {
      await keep(pages[2], values.slice(0, 2), values[1]);
      for (const page of pages) await seeSecret(page, key, values[1]);
      const revisions = [];
      for (const engine of engines) {
        const row = (await engine.invoke({kind:'list'})).shared[0].entries.find(entry => entry.key === key);
        expect(row.versions).toHaveLength(1);
        revisions.push(row.versions[0].revision);
      }
      expect(new Set(revisions).size).toBe(1);
    });
    await test.step('Two devices keeping the same version agree: one version shows, with a note', async () => {
      const again = ['kept by both', 'set aside'];
      await edit(pages[0], again[0]);
      await edit(pages[1], again[1]);
      await Promise.all(pages.slice(0, 2).map(page => review(page, again)));
      await keep(pages[0], again, again[0]);
      await keep(pages[1], again, again[0]);
      for (const page of pages) {
        await expect(async () => {
          await sync(page);
          await treeKey(page, key).locator('.row-open').click();
          await expect(page.getByText('2 devices saved this same version.', {exact:true})).toBeVisible({timeout:1000});
        }).toPass({timeout:traversalMs});
        await expect(treeKey(page, key)).toHaveAttribute('aria-label', 'Credential');
        await expect(page.locator('#detail article.version')).toHaveCount(1);
        await seeSecret(page, key, again[0]);
      }
      for (const engine of engines) {
        const row = (await engine.invoke({kind:'list'})).shared[0].entries.find(entry => entry.key === key);
        expect(row.selection).toMatchObject({kind:'agreed', agreed_by:2});
        expect(row.versions).toHaveLength(1);
        expect(row.revisions).toHaveLength(2);
      }
    });
    await test.step('Editing an agreed version replaces every agreeing version', async () => {
      await edit(pages[2], 'after agreeing');
      for (const page of pages) await seeSecret(page, key, 'after agreeing');
      const row = (await engines[2].invoke({kind:'list'})).shared[0].entries.find(entry => entry.key === key);
      expect(row.selection.kind).toBe('single');
    });
    if (process.env.PWDEBUG === '1') await pages[0].pause();
  } finally {
    await run.close();
  }
});
