// Keep native source builds independent of npm; ship the exact locked browser asset.
import { copyFile, mkdir, readFile } from 'node:fs/promises';
const destination = new URL('../crates/vor-desktop/ui/vendor/', import.meta.url);
const source = new URL('../node_modules/jsqr/', import.meta.url);
const files = [['dist/jsQR.js', 'jsQR.js'], ['LICENSE', 'jsQR.LICENSE']];
if (process.argv.includes('--check')) {
  for (const [from, to] of files) {
    const expected = await readFile(new URL(from, source));
    const actual = await readFile(new URL(to, destination));
    if (!expected.equals(actual)) throw new Error(`Vendored ${to} differs; run npm run vendor:ui`);
  }
} else {
  await mkdir(destination, {recursive:true});
  for (const [from, to] of files) await copyFile(new URL(from, source), new URL(to, destination));
}
