// Only pictures the person chose, or what the camera sees while they show
// it a code, enter this decoder: an invitation's QR code or the codes of a
// bundle from their other computer. Vault files never do. Every picture is
// read the one way, `readQrPicture`; `words` says what it was meant to hold.
async function readQrPicture(file, words) {
  if (file.size > 4 * 1024 * 1024) throw new Error('Choose a PNG screenshot smaller than 4 MiB.');
  const header = new Uint8Array(await file.slice(0, 24).arrayBuffer());
  const signature = [137,80,78,71,13,10,26,10,0,0,0,13,73,72,68,82];
  if (header.length !== 24 || !signature.every((byte,i)=>header[i]===byte)) {
    throw new Error(words.notPng);
  }
  const dimensions = new DataView(header.buffer, header.byteOffset, header.byteLength);
  const width = dimensions.getUint32(16), height = dimensions.getUint32(20);
  if (!width || !height || width > 4096 || height > 4096) {
    throw new Error(words.tooLarge);
  }
  let bitmap;
  const canvas = document.createElement('canvas');
  let pixels;
  try {
    bitmap = await createImageBitmap(file);
    const scale = Math.min(1, 1600 / Math.max(bitmap.width, bitmap.height));
    canvas.width = Math.max(1, Math.round(bitmap.width * scale));
    canvas.height = Math.max(1, Math.round(bitmap.height * scale));
    const context = canvas.getContext('2d', {willReadFrequently:true});
    context.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
    pixels = context.getImageData(0, 0, canvas.width, canvas.height);
    const code = jsQR(pixels.data, pixels.width, pixels.height);
    if (!code || code.data.length > 4096) throw new Error(words.unreadable);
    return code.data;
  } catch (error) {
    if (error instanceof DOMException) throw new Error('Could not read this PNG screenshot.');
    throw error;
  } finally {
    bitmap?.close();
    pixels?.data.fill(0);
    canvas.width = canvas.height = 0;
  }
}

const invitationWords = {
  notPng: 'Choose a PNG screenshot of the invitation QR.',
  tooLarge: 'Crop the invitation screenshot to at most 4096 × 4096 pixels.',
  unreadable: 'No readable invitation QR found. Try a closer crop.',
};
async function readInvitationQr(file) {
  return readQrPicture(file, invitationWords);
}

// The codes of one bundle, read in any order: each frame says which of how
// many it is (`VORQ1:<tag>:<n>/<count>:…`), so the page knows when it has
// them all. The app checks the whole sequence again before it reads it.
const bundleQrWords = {
  notPng: 'Choose PNG screenshots of your other computer’s bundle codes.',
  tooLarge: 'Crop each screenshot to at most 4096 × 4096 pixels.',
  unreadable: 'No readable bundle code found in one of the pictures. Try a closer crop.',
};
function bundleFrames() {
  const frames = new Map();
  let sequence = null;
  return {
    // Keep `text` when it is a frame of this sequence; true once every
    // frame of it is here.
    add(text) {
      const found = /^VORQ1:([0-9a-f]{8}):(\d+)\/(\d+):/.exec(text);
      if (!found) return false;
      const [, tag, index, count] = found;
      if (sequence && (sequence.tag !== tag || sequence.count !== Number(count))) return false;
      sequence ??= {tag, count: Number(count)};
      frames.set(Number(index), text);
      return frames.size === sequence.count;
    },
    seen: () => frames.size,
    count: () => sequence?.count ?? null,
    all: () => [...frames.values()],
  };
}

// Read bundle codes from the camera into `collected` until every frame of
// one sequence is in, the person stops, or `stopped()` says to. `video` shows
// what the camera sees; `progress` hears how many frames are in.
async function scanBundleFrames(video, collected, progress, stopped) {
  if (!navigator.mediaDevices?.getUserMedia) throw new Error('This computer offers Vor no camera. Read screenshots of the codes instead.');
  const stream = await navigator.mediaDevices.getUserMedia({video: {facingMode: 'environment'}, audio: false});
  const canvas = document.createElement('canvas');
  try {
    video.srcObject = stream;
    await video.play();
    for (;;) {
      if (stopped()) return false;
      await new Promise(resolve => setTimeout(resolve, 150));
      if (!video.videoWidth) continue;
      canvas.width = video.videoWidth;
      canvas.height = video.videoHeight;
      const context = canvas.getContext('2d', {willReadFrequently: true});
      context.drawImage(video, 0, 0, canvas.width, canvas.height);
      const pixels = context.getImageData(0, 0, canvas.width, canvas.height);
      const code = jsQR(pixels.data, pixels.width, pixels.height);
      pixels.data.fill(0);
      if (code && code.data.length <= 4096 && collected.add(code.data)) return true;
      progress(collected.seen(), collected.count());
    }
  } finally {
    for (const track of stream.getTracks()) track.stop();
    video.srcObject = null;
    canvas.width = canvas.height = 0;
  }
}
