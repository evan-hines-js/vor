// The window never scrolls, short labels never wrap, and everything is crisp
// (WCAG AA contrast), on every screen, at the smallest and the default
// desktop window, a tablet and a phone. At desktop sizes every screen fits
// as it is; at tablet and phone sizes a long list, page or dialog may
// scroll inside its own region, but its last row of actions stays in view,
// nothing scrolls sideways, and every control is a 44px touch target.
// Native selects and text accordions never appear. A screen that drifts
// fails here.
import { test, expect } from '@playwright/test';
import { contractEngine } from './contract-engine.mjs';
import { launch, createVault, createHome, joinForm, expectInMore, treeKey, detail, more, reads, shownLast, types, fields, startShared, startFrom, vaultPage } from './ui.mjs';

async function layoutProblems(page, {touch}) {
  return page.evaluate(({touch}) => {
    const problems = [];
    const visible = element => element.getClientRects().length > 0 && getComputedStyle(element).visibility !== 'hidden';
    function clippedMessages() {
      const found = [];
      for (const text of document.querySelectorAll('#message, .status-strip p, .field-error, [role=alert], .notice, .hint')) {
        if (!visible(text) || !text.textContent.trim()) continue;
        const style = getComputedStyle(text);
        const quoted = `“${text.textContent.trim().slice(0, 40)}”`;
        if (style.textOverflow === 'ellipsis' || style.whiteSpace === 'nowrap') found.push(`message on one line: ${quoted}`);
        if (text.scrollWidth > text.clientWidth + 1 || (style.overflow !== 'visible' && text.scrollHeight > text.clientHeight + 1)) found.push(`message cut off: ${quoted}`);
        const box = text.getBoundingClientRect();
        for (let around = text.parentElement; around && around !== document.body; around = around.parentElement) {
          const clip = getComputedStyle(around);
          if (clip.overflowX === 'visible' && clip.overflowY === 'visible') continue;
          // A region that scrolls shows the rest when scrolled.
          if (['auto', 'scroll'].includes(clip.overflowY)) break;
          const edge = around.getBoundingClientRect();
          if (box.bottom > edge.bottom + 1 || box.right > edge.right + 1) found.push(`message hidden by its box: ${quoted}`);
          break;
        }
      }
      return found;
    }
    const page = document.scrollingElement;
    if (page.scrollHeight > innerHeight + 1 || page.scrollWidth > innerWidth + 1) problems.push(`the window scrolls (${page.scrollWidth}x${page.scrollHeight} in ${innerWidth}x${innerHeight})`);
    for (const native of document.querySelectorAll('select, details')) problems.push(`a native <${native.tagName.toLowerCase()}>`);
    // The tree, the entry list, the detail pane and the version list grow,
    // and scroll inside themselves at any size; on a touch screen dialogs
    // may too.
    const scrolls = box => box.matches('.sidebar, .list-scroll, .version-list, #detail') || (touch && box.matches('dialog[open], .list-pane') && getComputedStyle(box).overflowY === 'auto');
    for (const box of document.querySelectorAll('main, #detail, .sidebar, .list-pane, .list-scroll, dialog[open], .card, .status-strip, .version-list')) {
      if (!visible(box)) continue;
      const name = box.id ? `#${box.id}` : `${box.tagName.toLowerCase()}.${box.className}`;
      if (box.scrollHeight > box.clientHeight + 1 && !scrolls(box)) problems.push(`${name} overflows vertically (${box.scrollHeight} > ${box.clientHeight})`);
      if (box.scrollWidth > box.clientWidth + 1) problems.push(`${name} overflows horizontally (${box.scrollWidth} > ${box.clientWidth})`);
    }
    // A dialog's last row of actions is always in view.
    for (const dialog of document.querySelectorAll('dialog[open]')) {
      const heading = dialog.querySelector('h2');
      const close = dialog.querySelector('.dialog-close')?.getBoundingClientRect();
      if (heading && close) {
        const title = document.createRange();
        title.selectNodeContents(heading);
        for (const rect of title.getClientRects()) {
          if (rect.left < close.right && rect.right > close.left && rect.top < close.bottom && rect.bottom > close.top) {
            problems.push(`#${dialog.id}'s title overlaps its close button`);
          }
        }
      }
      const rows = [...dialog.querySelectorAll('.actions')].filter(visible);
      const last = rows.at(-1)?.getBoundingClientRect(), box = dialog.getBoundingClientRect();
      if (last && (last.bottom > Math.min(box.bottom, innerHeight) + 1 || last.top < box.top - 1)) problems.push(`#${dialog.id}'s actions are out of view`);
    }
    // Every message wraps to show all it says, and nothing cuts it off:
    // not its own box, nor a box around it that hides what overflows.
    problems.push(...clippedMessages());
    // Labels stay on one line. The welcome greeting and dialog titles may wrap.
    const lines = 'button, label:not(.sentence), legend, h1, h2, h3, .brand, .crumb, .segment:not(.sentence)';
    for (const line of document.querySelectorAll(lines)) {
      if (!visible(line) || line.matches('dialog h2, #connect h1')) continue;
      for (const node of line.childNodes) {
        if (node.nodeType !== Node.TEXT_NODE || !node.textContent.trim()) continue;
        const range = document.createRange();
        range.selectNodeContents(node);
        const tops = new Set([...range.getClientRects()].map(rect => Math.round(rect.top)));
        if (tops.size > 1) problems.push(`wraps: “${node.textContent.trim()}”`);
      }
      if (line.scrollWidth > line.clientWidth + 1 && getComputedStyle(line).overflow !== 'visible') problems.push(`cut off: “${line.textContent.trim()}”`);
    }
    // Every control a finger presses is at least 44px tall on a touch screen.
    if (touch) {
      const inDialogBackdrop = element => document.querySelector('dialog[open]') && !element.closest('dialog[open]');
      for (const control of document.querySelectorAll('button, input:not([type=radio]):not([type=checkbox]), textarea, .segment, .switch, .checkbox, .generator label, [role=option], [role=tab], [role=menuitem], .tree-row')) {
        if (!visible(control) || inDialogBackdrop(control)) continue;
        const box = control.getBoundingClientRect();
        if (box.height < 43.5) problems.push(`small target ${Math.round(box.height)}px: ${control.tagName.toLowerCase()} “${(control.textContent || control.getAttribute('aria-label') || '').trim().slice(0, 30)}”`);
      }
    }
    // Legible, not blurry: text meets WCAG AA against what is behind it, and
    // every control's edge or fill stands out 3:1 from its surroundings.
    const rgb = value => { const m = value.match(/[\d.]+/g); return m ? m.map(Number) : [0, 0, 0, 0]; };
    const luminance = ([r, g, b]) => [r, g, b].map(v => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; })
      .reduce((sum, v, i) => sum + v * [0.2126, 0.7152, 0.0722][i], 0);
    const ratio = (a, b) => { const [x, y] = [luminance(a), luminance(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
    const behind = element => {
      for (let node = element; node; node = node.parentElement) {
        const color = rgb(getComputedStyle(node).backgroundColor);
        if (color[3] === undefined || color[3] > 0.5) return color;
      }
      return rgb(getComputedStyle(document.body).backgroundColor);
    };
    const inDialogBackdrop = element => document.querySelector('dialog[open]') && !element.closest('dialog[open]');
    for (const node of document.querySelectorAll('body *')) {
      if (!visible(node) || inDialogBackdrop(node) || node.closest('[disabled], :disabled')) continue;
      const style = getComputedStyle(node);
      const ownText = [...node.childNodes].some(child => child.nodeType === Node.TEXT_NODE && child.textContent.trim());
      if (ownText) {
        const size = parseFloat(style.fontSize), bold = Number(style.fontWeight) >= 700;
        if (!Number.isInteger(size) || size < 12) problems.push(`fuzzy type ${size}px: “${node.textContent.trim().slice(0, 40)}”`);
        const needed = size >= 24 || (bold && size >= 18.66) ? 3 : 4.5;
        const got = ratio(rgb(style.color), behind(node));
        if (got < needed) problems.push(`low contrast ${got.toFixed(2)}: “${node.textContent.trim().slice(0, 40)}”`);
      }
      if (node.matches('input:not([type=radio]):not([type=checkbox]):not([type=file]), textarea')) {
        const placeholder = node.placeholder && !node.value ? ratio(rgb(getComputedStyle(node, '::placeholder').color), behind(node)) : 99;
        if (placeholder < 4.5) problems.push(`faint placeholder ${placeholder.toFixed(2)}: “${node.placeholder}”`);
      }
      if (node.matches('input:not([type=radio]):not([type=checkbox]):not([type=file]), textarea, input[role=switch], button:not(.quiet):not(.dialog-close)')) {
        const around = behind(node.parentElement);
        const edge = Math.max(...[style.borderTopColor, style.borderRightColor, style.borderBottomColor, style.borderLeftColor].map(color => rgb(color)[3] === 0 ? 1 : ratio(rgb(color), around))), fill = ratio(behind(node), around);
        if (Math.max(edge, fill) < 3) problems.push(`control edge ${Math.max(edge, fill).toFixed(2)}: ${node.tagName.toLowerCase()} “${(node.textContent || node.getAttribute('aria-label') || '').trim().slice(0, 30)}”`);
      }
    }
    return problems;
  }, {touch});
}

const BRIDGES = Array(4).fill('obfs4 192.0.2.55:38114 316E643333645F6D79216558614D3931657A5F5F cert=YXJlIGZyZXF1ZW50bHkgZnVsbCBvZiBsaXR0bGUgbWVzc2FnZXMgeW91IGNhbiBmaW5kLg iat-mode=0').join('\n');
const PROGRAMS = 'obfs4 /Applications/Tor Browser.app/Contents/MacOS/Tor/PluggableTransports/lyrebird';
const stick = {name: 'STICK', root: '/Volumes/STICK', removable: true};

// With a drive plugged in, the welcome screen also asks where a new vault goes.
for (const [width, height, drives, kind] of [
  [820, 612, [], 'window'], [980, 672, [], 'window'], [820, 612, [stick], 'window'],
  [768, 1024, [], 'tablet'], [390, 844, [], 'phone'], [390, 844, [stick], 'phone'],
  [360, 740, [], 'phone'],
]) {
  test.describe(`a ${kind}`, () => {
    // Tablets and phones are touch screens.
    test.use({hasTouch: kind !== 'window'});
    test(`every screen fits a ${width}x${height} ${kind} without page scrolling or wrapping${drives.length ? ' with a drive plugged in' : ''}`, async ({context}, testInfo) => {
      test.setTimeout(120000);
      const engine = contractEngine({drives});
      const page = await launch(context, engine, {pickFile: async () => '/tmp/a-rather-long-file-name-for-the-report.pdf', writeClipboard: () => {}});
      await page.setViewportSize({width, height});
      const touch = kind !== 'window';
      const fits = async screen => {
        const problems = await layoutProblems(page, {touch});
        if (problems.length) await testInfo.attach(`${screen} at ${width}x${height}`, {body: await page.screenshot(), contentType: 'image/png'});
        expect(problems, screen).toEqual([]);
      };
      // At phone width an entry takes the whole window: the tree waits behind Back.
      const home = async () => {
        const back = page.getByRole('button', {name: 'Back', exact: true});
        if (kind === 'phone') while (await back.isVisible()) await back.click();
      };
      const open = async key => {
        await home();
        await treeKey(page, key).locator('.row-open').click();
        await expect(detail(page).locator('.entry-head')).toHaveAttribute('data-key', key);
      };

      await expect(page.getByRole('button', {name: 'Unlock', exact: true})).toBeVisible();
      await fits('welcome');
      await createHome(page, 'pw');
      const form = await joinForm(page);
      await fits('join');
      await form.getByRole('switch', {name: 'Connect through bridges', exact: true}).check();
      await form.getByLabel('Bridge lines', {exact: true}).fill(BRIDGES);
      await form.getByLabel('Bridge programs', {exact: true}).fill(PROGRAMS);
      await fits('join with bridges');
      await page.getByRole('button', {name: 'Back', exact: true}).click();
      await startShared(page);
      await expectInMore(page, 'Members');
      await fits('empty vault');
      await page.locator('#vault-switcher').click();
      await expect(page.getByRole('menu', {name: 'Vaults'})).toBeVisible();
      await fits('vault switcher');
      await page.keyboard.press('Escape');
      await expect(page.getByRole('menu', {name: 'Vaults'})).toBeHidden();
      await vaultPage(page);
      await fits('vault page');
      await page.getByRole('button', {name: 'Back', exact: true}).click();

      await engine.invoke({kind: 'set_value', vault: {shared: 0}, key: 'Work/Email/GitHub', expected: [],
        value: fields({username: 'me@example.com', password: 'correct horse battery staple', url: 'https://github.com', recovery: 'four words go here'})});
      await open('Work/Email/GitHub');
      await expect(detail(page).getByLabel('recovery, hidden', {exact: true})).toBeVisible();
      await reads(page);
      const showRecovery = detail(page).getByRole('button', {name: 'Show recovery', exact: true});
      await showRecovery.click();
      await expect(showRecovery).toBeEnabled();
      expect(await shownLast(page)).toBe('four words go here');
      await fits('entry with a shown field');
      if (kind === 'phone') {
        // The breadcrumb folds to Back and the place it goes back to.
        const crumbs = page.getByRole('navigation', {name: 'You are here'});
        await expect(crumbs.getByRole('listitem').filter({visible: true})).toHaveText(['Shared']);
        await expect(crumbs.getByRole('button', {name: 'Back', exact: true})).toBeVisible();
      }

      await engine.invoke({kind: 'set_value', vault: {shared: 0}, key: 'Docs/A rather long report title', value: fields({}), attach: [{field: 'file', source: '/tmp/a-rather-long-file-name-for-the-report.pdf'}], expected: []});
      await open('Docs/A rather long report title');
      await fits('stored file');
      await detail(page).getByRole('button', {name: 'Save a copy…', exact: true}).click();
      await expect(detail(page).getByRole('button', {name: 'Save copy', exact: true})).toBeVisible();
      await fits('save a copy warning');
      await detail(page).getByRole('button', {name: 'Save copy', exact: true}).click();
      await expect(page.getByRole('status')).toHaveText('saved a copy ✧');
      await fits('saved a copy');
      engine.incoming({shared: 0}, 'Docs/Shared with me', 'a-rather-long-file-name-for-the-shared-report.pdf');
      await open('Docs/Shared with me');
      await expect(detail(page).getByRole('button', {name: 'Download', exact: true})).toBeVisible();
      await fits('file to download');

      engine.olderVersions({shared: 0}, 'Work/Email/GitHub', 11);
      await open('Work/Email/GitHub');
      const versionsTab = detail(page).getByRole('button', {name: /^History/});
      await expect(versionsTab).toContainText('11 earlier versions');
      await versionsTab.click();
      const rows = detail(page).getByRole('listbox', {name: 'Versions'}).getByRole('option');
      await expect(rows).toHaveCount(12);
      await fits('entry with a long history opened');
      await rows.nth(3).click();
      await expect(detail(page).locator('.version-detail-card')).toBeVisible();
      await fits('a version picked');
      await detail(page).getByRole('button', {name: 'Reveal version 9', exact: true}).click();
      await expect(detail(page).locator('.version-detail-card').getByRole('button', {name: 'Show password', exact: true})).toBeVisible();
      await fits('a picked version revealed');
      await detail(page).getByRole('button', {name: 'Tidy history…', exact: true}).click();
      await expect(page.getByRole('dialog', {name: 'tidy this entry’s history'})).toBeVisible();
      await fits('tidy history');
      await page.keyboard.press('Escape');
      await page.keyboard.press('Escape');
      await expect(detail(page).getByRole('button', {name: 'Edit', exact: true})).toBeVisible();

      engine.concurrent({shared: 0}, 'Work/Email/GitHub', {password: 'a different one'});
      await expect(detail(page).getByText(/^This key has 2 versions saved separately/)).toBeVisible();
      await fits('two versions to review');

      await engine.invoke({kind: 'set_value', vault: {shared: 0}, key: 'Notes/Soon gone', expected: [], value: fields({text: 'bye'})});
      await open('Notes/Soon gone');
      engine.deletedByPeer({shared: 0}, 'Notes/Soon gone');
      await expect(detail(page).getByText('Device 2 deleted this', {exact: true})).toBeVisible();
      await fits('deleted by someone else');

      await home();
      const newOfType = async name => {
        await home();
        await page.getByRole('button', {name: 'New entry', exact: true}).click();
        await startFrom(page, name);
        await expect(detail(page).locator('form.editor')).toBeVisible();
      };
      await page.getByRole('button', {name: 'New entry', exact: true}).click();
      await fits('what are you adding');
      await startFrom(page, 'Login');
      await fits('new login');
      await page.getByRole('button', {name: 'Cancel', exact: true}).click();
      await newOfType('Card');
      await fits('new card');
      await detail(page).getByRole('button', {name: /^Expiry/}).click();
      await fits('expiry month picker');
      const calendar = await detail(page).locator('.month-panel:visible').boundingBox();
      const editorFooter = await detail(page).locator('.editor-footer').boundingBox();
      const detailBounds = await detail(page).boundingBox();
      expect(calendar.y).toBeGreaterThanOrEqual(detailBounds.y);
      expect(calendar.y + calendar.height).toBeLessThanOrEqual(editorFooter.y + 1);
      await detail(page).getByRole('button', {name: /^June /}).click();
      await fits('new card with an expiry');
      await page.getByRole('button', {name: 'Cancel', exact: true}).click();
      await page.getByRole('button', {name: 'Discard draft', exact: true}).click();
      await newOfType('File');
      await expect(page.getByLabel('Attached files', {exact: true})).not.toBeEmpty();
      await fits('new file');
      await page.getByRole('button', {name: 'Cancel', exact: true}).click();
      await expect(page.getByRole('button', {name: 'Discard draft', exact: true})).toBeVisible();
      await fits('discard draft question');
      await page.getByRole('button', {name: 'Discard draft', exact: true}).click();

      await vaultPage(page);
      await page.getByRole('button', {name: 'Share vault', exact: true}).click();
      const question = page.getByRole('alertdialog', {name: 'go online to share?'});
      await expect(question).toBeVisible();
      await fits('go online question');
      await vaultPage(question);
      await question.getByRole('button', {name: 'Go online', exact: true}).click();
      await fits('share');

      await fits('share, held until verified');
      await page.getByRole('button', {name: 'Create invitation', exact: true}).click();
      await expect(page.locator('#share-result')).toBeVisible();
      await fits('share, invitation ready');
      await page.keyboard.press('Escape');
      await more(page, 'Members');
      await expect(page.getByRole('button', {name: 'Request removal', exact: true})).toBeVisible();
      await fits('members');
      await page.keyboard.press('Escape');
      await more(page, 'Catch-up window');
      await fits('catch-up window');
      await page.getByLabel('Set a catch-up window').check();
      await fits('catch-up days');
      await page.getByRole('dialog', {name: 'catching up after time away'}).getByRole('button', {name: 'Back', exact: true}).click();
      await more(page, 'Security');
      await fits('security');
      await types(page, 'wrong');
      await types(page, 'a new one');
      await page.getByRole('button', {name: 'Change password', exact: true}).click();
      await expect(page.locator('#password-error')).not.toHaveText('');
      await fits('security with a refused password');
      await page.keyboard.press('Escape');
      await more(page, 'Security keys');
      await expect(page.getByRole('dialog', {name: 'security keys'})).toBeVisible();
      await fits('security keys');
      await page.keyboard.press('Escape');
      await more(page, 'Forget this home');
      await expect(page.getByRole('alertdialog', {name: 'forget this home on this device?'})).toBeVisible();
      await fits('forget this home');
      await page.keyboard.press('Escape');
      await vaultPage(page);
      await page.getByRole('switch', {name: 'Download shared files automatically', exact: true}).click();
      await fits('automatic download warning');
      await page.getByRole('button', {name: 'Keep it off', exact: true}).click();
      await page.keyboard.press('Escape');
      await open('Docs/A rather long report title');
      await engine.invoke({kind: 'set_value', vault: {shared: 0}, key: 'Work/Plain', expected: [], value: fields({password: 'pw'})});
      await open('Work/Plain');
      await detail(page).getByRole('button', {name: 'Copy password', exact: true}).click();
      await expect(page.getByRole('status')).toHaveText('copied ✧ i’ll clear it in 30 seconds');
      await fits('copied a secret');
      await more(page, 'Bridges');
      const bridges = page.getByRole('dialog', {name: 'bridges'});
      await bridges.getByLabel('Bridge lines', {exact: true}).fill(BRIDGES);
      await bridges.getByLabel('Bridge programs', {exact: true}).fill(PROGRAMS);
      await page.getByRole('button', {name: 'Save bridges', exact: true}).click();
      await more(page, 'Bridges');
      await bridges.getByLabel('Bridge lines', {exact: true}).fill('not a bridge');
      await page.getByRole('button', {name: 'Save bridges', exact: true}).click();
      await expect(page.locator('#bridges-error')).not.toHaveText('');
      await fits('bridges with a refused line');
    });
  });
}

// The panes reach the bottom of the window, and a long message under them
// shows every word, at a desktop window and at phone width.
for (const [width, height] of [[1280, 800], [360, 740]]) {
  test(`a long message shows in full and the panes fill a ${width}x${height} window`, async ({context}) => {
    const engine = contractEngine();
    const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
    await page.setViewportSize({width, height});
    await createVault(page, 'pw');
    const long = 'This vault\'s files went away, so Vor locked it and saved nothing. If the vault is on a drive, plug the drive back in and unlock it again. '.repeat(3).trim();
    await page.evaluate(text => problem(text), long);
    const shown = page.locator('#message');
    await expect(shown).toHaveText(long);
    const box = await shown.boundingBox();
    expect(box.y).toBeGreaterThanOrEqual(0);
    expect(box.y + box.height).toBeLessThanOrEqual(height + 1);
    expect(await shown.evaluate(node => node.scrollWidth <= node.clientWidth + 1 && node.scrollHeight <= node.clientHeight + 1)).toBe(true);
    const main = await page.locator('main').boundingBox();
    const bar = await page.locator('.statusbar').boundingBox();
    expect(Math.abs(main.y + main.height - bar.y)).toBeLessThanOrEqual(1);
    expect(Math.abs(bar.y + bar.height - height)).toBeLessThanOrEqual(1);
    expect(await layoutProblems(page, {touch: width < 700})).toEqual([]);
    if (width < 700) {
      const add = page.getByRole('button', {name: 'Add your first entry', exact: true});
      await add.scrollIntoViewIfNeeded();
      await expect(add).toBeInViewport();
      await add.click();
      await expect(page.getByRole('region', {name: 'What are you adding?'})).toBeVisible();
    }
  });
}
