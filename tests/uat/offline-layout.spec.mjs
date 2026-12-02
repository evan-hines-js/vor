import {test, expect} from '@playwright/test';
import {contractEngine} from './contract-engine.mjs';
import {launch, createHome, more} from './ui.mjs';

test.use({viewport: {width: 360, height: 740}, hasTouch: true});

for (const colorScheme of ['light', 'dark']) {
  test(`offline setup remains usable on a narrow ${colorScheme} screen`, async ({context}, testInfo) => {
    const page = await launch(context, contractEngine());
    await page.emulateMedia({colorScheme});
    await createHome(page, 'pw');
    await more(page, 'Offline computer');
    const dialog = page.getByRole('dialog', {name: 'offline computer'});
    const review = async name => {
      await expect(dialog).toBeVisible();
      expect(await dialog.evaluate(box => box.scrollWidth <= box.clientWidth + 1)).toBe(true);
      await expect(dialog.getByRole('button', {name: 'Close offline computer', exact: true})).toBeInViewport();
      await page.screenshot({path: testInfo.outputPath(`${name}.png`)});
    };
    await expect(dialog.getByRole('button', {name: 'pair an offline computer', exact: true})).toBeInViewport({ratio: 1});
    await expect(dialog.getByRole('button', {name: 'I have an offer from my other computer', exact: true})).toBeInViewport({ratio: 1});
    await review('overview');
    await dialog.getByRole('button', {name: 'pair an offline computer', exact: true}).click();
    await review('carry-offer');
    await dialog.getByRole('button', {name: 'Next step', exact: true}).click();
    await review('read-answer');
    await dialog.getByRole('button', {name: 'Stop pairing', exact: true}).click();
    await expect(dialog.getByRole('button', {name: 'pair an offline computer', exact: true})).toBeVisible();
  });
}
