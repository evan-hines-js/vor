import { test, expect } from '@playwright/test';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { backend, topology } from './backend.mjs';
import { contractEngine } from './contract-engine.mjs';
import { launch, createVault, join as joinVault, saveSecret, seeSecret, sync, syncUntil, treeKey, detail, paceMs, fields, showVault } from './ui.mjs';

// What another device deleted stays in the tree under a gravestone until the
// person erases their copy or keeps its history. Kept history stays browsable;
// their own deletions never show a grave. An erased entry stays gone from this device after every Sync,
// while the device that deleted it keeps its history.
test('a deletion by someone else shows a grave until erased or kept, at phone width too', async ({browser}) => {
  test.setTimeout(120000 + 10 * paceMs());
  const homes = await Promise.all([0, 1].map(() => mkdtemp(join(tmpdir(), 'vor-deletions-'))));
  const routes = await topology(2);
  const engines = homes.map((home, i) => backend(home, routes[i]));
  const contexts = await Promise.all(homes.map(() => browser.newContext()));
  const pages = await Promise.all(contexts.map((context, i) => launch(context, engines[i])));
  const [owner, member] = pages;
  const grave = (page, key) => treeKey(page, key).getByRole('img', {name: 'deleted by someone else', exact: true});
  async function remove(page, key) {
    await treeKey(page, key).locator('.row-open').click();
    await detail(page).getByRole('button', {name: 'Delete…', exact: true}).click();
    await detail(page).getByRole('button', {name: 'Delete entry', exact: true}).click();
    await expect(treeKey(page, key)).toHaveCount(0);
  }
  async function graveShows(key) {
    await syncUntil(member, async () => {
      await expect(grave(member, key)).toBeVisible({timeout: 1000});
    });
    await treeKey(member, key).locator('.row-open').click();
    await expect(detail(member).getByRole('heading', {name: /^Device \d deleted this$/})).toBeVisible();
    await expect(detail(member).getByRole('img', {name: 'deleted', exact: true})).toBeVisible();
  }
  try {
    await test.step('Two devices share three entries', async () => {
      await createVault(owner, 'owner password');
      for (const key of ['Home/Wifi', 'Home/Alarm', 'Home/Mine']) await saveSecret(owner, key, `${key} secret`);
      await joinVault(owner, member, 'member password');
      for (const key of ['Home/Wifi', 'Home/Alarm', 'Home/Mine']) await seeSecret(member, key, `${key} secret`);
    });
    await test.step('A device’s own deletion shows no grave', async () => {
      await remove(member, 'Home/Mine');
      await sync(member);
      await expect(treeKey(member, 'Home/Mine')).toHaveCount(0);
      const row = (await engines[1].invoke({kind: 'list'})).shared[0].entries.find(entry => entry.key === 'Home/Mine');
      expect(row.notice).toBeUndefined();
      await syncUntil(owner, async () => {
        await expect(grave(owner, 'Home/Mine')).toBeVisible({timeout: 1000});
      });
    });
    await test.step('Keep its history clears the grave and keeps the entry browsable', async () => {
      await remove(owner, 'Home/Alarm');
      await graveShows('Home/Alarm');
      await detail(member).getByRole('button', {name: 'Keep its history', exact: true}).click();
      await expect(treeKey(member, 'Home/Alarm')).toBeVisible();
      await expect(grave(member, 'Home/Alarm')).toHaveCount(0);
      await treeKey(member, 'Home/Alarm').locator('.row-open').click();
      await expect(detail(member).getByText('Deleted — history kept on this device. Open its history to read it.', {exact: true})).toBeVisible();
      await detail(member).getByRole('button', {name: /^History/}).click();
      await expect(detail(member).getByRole('listbox', {name: 'Versions'}).getByRole('option')).toHaveCount(2);
      const row = (await engines[1].invoke({kind: 'list'})).shared[0].entries.find(entry => entry.key === 'Home/Alarm');
      expect(row.notice).toBeUndefined();
      expect(row.history_kept).toBe(true);
      expect(row.versions.map(version => version.kind)).toEqual(['deleted']);
    });
    await test.step('Erase my copy, asked plainly at phone width, removes it from this device for good', async () => {
      await remove(owner, 'Home/Wifi');
      await graveShows('Home/Wifi');
      // At phone width the entry takes the whole window.
      await member.setViewportSize({width: 390, height: 844});
      await expect(detail(member).getByRole('heading', {name: /^Device \d deleted this$/})).toBeVisible();
      await detail(member).getByRole('button', {name: 'Erase my copy…', exact: true}).click();
      await expect(detail(member).getByText('Erase your copy of “Home/Wifi”? This erases it from this device only. Other people\'s copies and saved copies are unaffected.', {exact: true})).toBeVisible();
      const width = await member.evaluate(() => [document.scrollingElement.scrollWidth, innerWidth]);
      expect(width[0]).toBeLessThanOrEqual(width[1]);
      await detail(member).getByRole('button', {name: 'Erase my copy', exact: true}).click();
      await expect(treeKey(member, 'Home/Wifi')).toHaveCount(0);
      for (let i = 0; i < 2; i++) await sync(member);
      await expect(treeKey(member, 'Home/Wifi')).toHaveCount(0);
      const listed = (await engines[1].invoke({kind: 'list'})).shared[0].entries.map(entry => entry.key);
      expect(listed).not.toContain('Home/Wifi');
      const kept = await engines[0].invoke({kind: 'history', vault: {shared: 0}, key: 'Home/Wifi'});
      expect(kept.versions.map(version => version.kind)).toEqual(['value', 'deleted']);
    });
  } finally {
    await Promise.all(contexts.map(context => context.close()));
    await Promise.all(engines.map(engine => engine.stop()));
    await Promise.all(homes.map(home => rm(home, {recursive: true, force: true})));
    await rm(routes[0].registry, {recursive: true, force: true});
  }
});

// From an entry's Versions tab the person erases one earlier version, or
// their whole copy, from this device alone, after a plain question.
test('an earlier version or the whole entry is erased from this device from its versions', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  await engine.invoke({kind: 'set_value', vault: {shared: 0}, key: 'Work/Email', expected: [], value: fields({username: 'me'})});
  engine.olderVersions({shared: 0}, 'Work/Email', 2);
  await treeKey(page, 'Work/Email').locator('.row-open').click();
  const tab = detail(page).getByRole('button', {name: /^History/});
  await tab.click();
  const rows = detail(page).getByRole('listbox', {name: 'Versions'}).getByRole('option');
  await rows.nth(0).click();
  await expect(detail(page).getByRole('button', {name: 'Erase from this device…', exact: true})).toHaveCount(0);
  await rows.nth(1).click();
  await detail(page).getByRole('button', {name: 'Erase from this device…', exact: true}).click();
  await expect(detail(page).getByText('Erase version 2 of “Work/Email” from this device? This erases it from this device only. Other people\'s copies and saved copies are unaffected.', {exact: true})).toBeVisible();
  await detail(page).getByRole('button', {name: 'Erase version', exact: true}).click();
  await expect(rows).toHaveCount(2);
  await expect(detail(page).getByText('You erased 1 version of this entry from this device.', {exact: true})).toBeVisible();
  await detail(page).getByRole('button', {name: 'Erase my copy…', exact: true}).click();
  await detail(page).getByRole('button', {name: 'Erase my copy', exact: true}).click();
  await expect(treeKey(page, 'Work/Email')).toHaveCount(0);
  expect(engine.violations).toEqual([]);
});

// Retention is a local browsing choice, not a resurrection of shared data.
test('kept deletion history remains reachable after a UI reload and can still be erased', async ({context}) => {
  const engine = contractEngine();
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  await saveSecret(page, 'Archive/Key', 'retained secret');
  engine.deletedByPeer({shared: 0}, 'Archive/Key');
  await page.reload();
  // A fresh page opens on Personal.
  await showVault(page, 'shared');
  await treeKey(page, 'Archive/Key').locator('.row-open').click();
  await detail(page).getByRole('button', {name: 'Keep its history', exact: true}).click();
  await page.reload();
  // A fresh page opens on Personal.
  await showVault(page, 'shared');
  await treeKey(page, 'Archive/Key').locator('.row-open').click();
  await expect(detail(page).getByText('Deleted — history kept on this device. Open its history to read it.', {exact: true})).toBeVisible();
  await detail(page).getByRole('button', {name: /^History/}).click();
  await expect(detail(page).getByRole('listbox', {name: 'Versions'}).getByRole('option')).toHaveCount(2);
  await detail(page).getByRole('button', {name: 'Erase my copy…', exact: true}).click();
  await detail(page).getByRole('button', {name: 'Erase my copy', exact: true}).click();
  await expect(treeKey(page, 'Archive/Key')).toHaveCount(0);
  expect(engine.violations).toEqual([]);
});
