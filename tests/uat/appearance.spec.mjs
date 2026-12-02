// Appearance: System follows the computer, Light and Dark hold whatever
// the computer says. It is this device's setting for the open home, kept
// sealed in the home: the choice applies once the home opens, comes back
// after a lock, and the start and locked screens follow the computer.
import { test, expect } from '@playwright/test';
import { contractEngine } from './contract-engine.mjs';
import { launch, createHome, vaultPage, lock, unlock } from './ui.mjs';

const LIGHT = '#fdf7f4', DARK = '#1d1917';
const paper = page => page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--bg').trim());
const bodyPaper = page => page.evaluate(() => getComputedStyle(document.body).backgroundColor);
const appearance = page => page.getByRole('radiogroup', {name: 'Appearance'});
const followsComputer = page => expect(page.locator('html')).not.toHaveAttribute('data-theme', /.*/);

async function chooseOn(browser, colorScheme, choice) {
  const context = await browser.newContext({colorScheme});
  const engine = contractEngine();
  const page = await launch(context, engine);
  await followsComputer(page);
  await createHome(page, 'pw');
  await vaultPage(page);
  await expect(appearance(page).getByRole('radio', {name: 'System', exact: true})).toBeChecked();
  if (choice) {
    await appearance(page).getByRole('radio', {name: choice, exact: true}).check();
    await expect(page.locator('html')).toHaveAttribute('data-theme', choice.toLowerCase());
  }
  return {context, page, engine};
}

test('Light on a dark computer shows the light paper, is kept in the home, and comes back after a lock', async ({browser}) => {
  const {context, page, engine} = await chooseOn(browser, 'dark', 'Light');
  expect(await paper(page)).toBe(LIGHT);
  expect(await bodyPaper(page)).toBe('rgb(253, 247, 244)');
  expect(engine.calls.filter(call => call.kind === 'set_appearance').map(call => call.appearance)).toEqual(['light']);
  await lock(page);
  await followsComputer(page);
  expect(await paper(page)).toBe(DARK);
  await unlock(page, 'pw');
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
  expect(await paper(page)).toBe(LIGHT);
  await vaultPage(page);
  await expect(appearance(page).getByRole('radio', {name: 'Light', exact: true})).toBeChecked();
  await context.close();
});

test('Dark on a light computer shows the dark paper, and the locked screen follows the computer', async ({browser}) => {
  const {context, page} = await chooseOn(browser, 'light', 'Dark');
  expect(await paper(page)).toBe(DARK);
  await lock(page);
  await followsComputer(page);
  expect(await paper(page)).toBe(LIGHT);
  await page.emulateMedia({colorScheme: 'dark'});
  expect(await paper(page)).toBe(DARK);
  await page.emulateMedia({colorScheme: 'light'});
  await unlock(page, 'pw');
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  expect(await paper(page)).toBe(DARK);
  await context.close();
});

test('System follows the computer, both ways, and going back to it is kept too', async ({browser}) => {
  for (const [scheme, expected] of [['light', LIGHT], ['dark', DARK]]) {
    const {context, page, engine} = await chooseOn(browser, scheme, null);
    await followsComputer(page);
    expect(await paper(page)).toBe(expected);
    await appearance(page).getByRole('radio', {name: scheme === 'light' ? 'Dark' : 'Light', exact: true}).check();
    await expect(page.locator('html')).toHaveAttribute('data-theme', /light|dark/);
    expect(await paper(page)).not.toBe(expected);
    await appearance(page).getByRole('radio', {name: 'System', exact: true}).check();
    await followsComputer(page);
    expect(await paper(page)).toBe(expected);
    await page.emulateMedia({colorScheme: scheme === 'light' ? 'dark' : 'light'});
    expect(await paper(page)).toBe(scheme === 'light' ? DARK : LIGHT);
    expect(engine.calls.filter(call => call.kind === 'set_appearance').at(-1).appearance).toBe('system');
    await lock(page);
    await unlock(page, 'pw');
    await followsComputer(page);
    await context.close();
  }
});
