import { test, expect } from '@playwright/test';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PNG } from 'pngjs';
import { backend } from './backend.mjs';
import { gateQrRead, finishQrRead } from './qr-helper.mjs';
import { launch, createHome, joinForm } from './ui.mjs';

test('QR input rejects malformed images and ignores a read completed after Back', async ({context}) => {
  const home = await mkdtemp(join(tmpdir(), 'vor-qr-input-'));
  const engine = backend(home);
  try {
    const page = await launch(context, engine);
    await createHome(page, 'pw');
    const picker=(await joinForm(page)).getByLabel('Read invitation QR image');
    await picker.setInputFiles({name:'bad.png', mimeType:'image/png', buffer:Buffer.from('not an image')});
    await expect(page.getByRole('status')).toHaveText(/Choose a PNG screenshot/);
    const tooLarge=Buffer.alloc(24);
    Buffer.from([137,80,78,71,13,10,26,10,0,0,0,13,73,72,68,82]).copy(tooLarge);
    tooLarge.writeUInt32BE(100000,16); tooLarge.writeUInt32BE(100000,20);
    await picker.setInputFiles({name:'large.png', mimeType:'image/png', buffer:tooLarge});
    await expect(page.getByRole('status')).toHaveText(/at most 4096/);
    const blank=new PNG({width:64,height:64}); blank.data.fill(255);
    const image={name:'blank.png', mimeType:'image/png', buffer:PNG.sync.write(blank)};
    await picker.setInputFiles(image);
    await expect(page.getByRole('status')).toHaveText(/No readable invitation QR/);
    await expect(page.locator('#invite')).toHaveValue('');
    expect((await engine.invoke({kind:'list'})).status).toBe('open');

    await gateQrRead(page);
    await picker.setInputFiles(image);
    await page.waitForFunction(()=>typeof window.finishQrDecode==='function');
    await expect(page.getByRole('button', {name:'Request access', exact:true})).toBeDisabled();
    await page.getByRole('button', {name:'Back', exact:true}).click();
    await finishQrRead(page);
    await expect(page.getByRole('heading', {name:'nothing tucked away yet ✧', exact:true})).toBeVisible();
    await expect(page.getByRole('status')).toHaveText('');
    await expect(page.locator('#invite')).toHaveValue('');
    expect((await engine.invoke({kind:'list'})).status).toBe('open');
  } finally {
    await engine.stop(); await rm(home, {recursive:true, force:true});
  }
});
