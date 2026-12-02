// Delay the real decoder, controlling cancellation without sleeps or fake QR results.
export async function gateQrRead(page) {
  await page.evaluate(() => {
    const read=window.readInvitationQr;
    window.qrReadFinished=false;
    window.readInvitationQr=async file=>{
      try { return await read(file); }
      finally { window.qrReadFinished=true; window.readInvitationQr=read; }
    };
    const decode=window.createImageBitmap.bind(window);
    window.createImageBitmap=async (...args)=>{
      await new Promise(resolve=>{ window.finishQrDecode=resolve; });
      try { return await decode(...args); }
      finally { window.createImageBitmap=decode; }
    };
  });
}
export async function finishQrRead(page) {
  await page.evaluate(()=>window.finishQrDecode());
  await page.waitForFunction(()=>window.qrReadFinished===true);
}
