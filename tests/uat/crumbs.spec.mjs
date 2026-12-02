// The breadcrumbs above an entry read as separate steps at every width: each
// one apart from the next, the separator between them, none on top of
// another.
import { test, expect } from '@playwright/test';
import { contractEngine } from './contract-engine.mjs';
import { launch, createVault, saveEntry } from './ui.mjs';

for (const [width, height] of [[1280, 800], [980, 672], [820, 612], [360, 740]]) {
  test(`breadcrumbs stay apart at ${width}x${height}`, async ({context}) => {
    const engine = contractEngine();
    const page = await launch(context, engine, {pickFile: async () => null, writeClipboard: () => {}});
    await page.setViewportSize({width, height});
    await createVault(page, 'crumbs');
    await saveEntry(page, 'Work/Email/Mail', {username: 'ada'});
    const crumbs = page.locator('#crumb-trail > li:visible');
    await expect(crumbs.first()).toBeVisible();
    const boxes = await crumbs.evaluateAll(items => items.map(item => {
      const text = item.querySelector('.crumb-text, .crumb-link');
      const box = text.getBoundingClientRect();
      return {left: box.left, right: box.right, top: box.top, bottom: box.bottom, height: box.height,
        full: text.scrollWidth <= text.clientWidth + 1, text: text.textContent};
    }));
    for (const box of boxes) expect(box.full, `${box.text} shows whole`).toBe(true);
    // The separator is drawn by the page itself, not by a style rule a
    // webview may not read: each step after the first carries its own.
    const separators = await crumbs.evaluateAll(items => items.slice(1).map(item => {
      const separator = item.querySelector('.crumb-sep');
      return separator && getComputedStyle(separator, '::before').content;
    }));
    for (const separator of separators) expect(separator).toBe('"›"');
    for (let index = 1; index < boxes.length; index++) {
      // The next step starts after the previous one ends, with room for the
      // separator between them, on the same line.
      expect(boxes[index].left - boxes[index - 1].right, `${boxes[index - 1].text} › ${boxes[index].text}`).toBeGreaterThanOrEqual(8);
      expect(Math.abs(boxes[index].top - boxes[index - 1].top), 'one line').toBeLessThan(boxes[index].height);
    }
    expect(engine.violations).toEqual([]);
  });
}
