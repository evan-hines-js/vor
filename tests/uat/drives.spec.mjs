// A vault kept on a drive, such as a USB stick: chosen when it is made, plain
// about what a removable drive cannot protect, and locked plainly when the
// drive is pulled out.
import { test, expect } from '@playwright/test';
import { contractEngine } from './contract-engine.mjs';
import { launch, types, unlock } from './ui.mjs';

const stick = {name: 'STICK', root: '/Volumes/STICK', removable: true};
const notice = 'This vault is on a drive that can’t keep other people on this computer from changing its files. Its contents stay encrypted, but someone with this computer could swap in an older copy.';

async function createOn(page, place, password) {
  await page.getByRole('radiogroup', {name: 'Keep a new vault'}).getByRole('radio', {name: place, exact: true}).check();
  await types(page, password);
  await page.getByRole('button', {name: 'Make my vault', exact: true}).click();
  await expect(page.getByRole('button', {name: 'New entry', exact: true})).toBeVisible();
}

test('a new vault can be kept on a plugged-in drive, which says what it cannot protect', async ({context}) => {
  const engine = contractEngine({drives: [stick]});
  const page = await launch(context, engine);
  const place = page.getByRole('radiogroup', {name: 'Keep a new vault'});
  await expect(place.getByRole('radio')).toHaveCount(2);
  await expect(place.locator('label')).toHaveText(['on this computer', 'on the drive STICK']);
  await expect(place.getByRole('radio', {name: 'on this computer', exact: true})).toBeChecked();
  await createOn(page, 'on the drive STICK', 'pw');
  expect(engine.calls.find(call => call.kind === 'create').place).toEqual({kind: 'drive', root: '/Volumes/STICK'});
  await expect(page.getByText(notice, {exact: true})).toBeVisible();
  expect(engine.violations).toEqual([]);
});

test('a vault on this computer carries no drive notice', async ({context}) => {
  const engine = contractEngine({drives: [stick]});
  const page = await launch(context, engine);
  await createOn(page, 'on this computer', 'pw');
  expect(engine.calls.find(call => call.kind === 'create')).toEqual({kind: 'create', password: 'pw'});
  await expect(page.getByText(notice, {exact: true})).toHaveCount(0);
  expect(engine.violations).toEqual([]);
});

test('pulling out the drive locks the vault and says so plainly', async ({context}) => {
  const engine = contractEngine({drives: [stick]});
  const page = await launch(context, engine);
  await createOn(page, 'on the drive STICK', 'pw');
  // A press must never defer clearing a vault whose storage disappears.
  await page.mouse.move(900, 400);
  await page.mouse.down();
  engine.pullOutDrive();
  await expect(page.locator('#connect-screen')).toBeVisible();
  await expect(page.locator('#vault-screen')).toBeHidden();
  await page.mouse.up();
  await expect(page.locator('#vault-screen')).toBeHidden();
  await expect(page.getByRole('status')).toHaveText('This vault\'s files went away, so Vor locked it and saved nothing. If the vault is on a drive, plug the drive back in and unlock it again.');
  engine.plugInDrive();
  await unlock(page, 'pw');
  await expect(page.getByRole('button', {name: 'New entry', exact: true})).toBeVisible();
  expect(engine.violations).toEqual([]);
});
