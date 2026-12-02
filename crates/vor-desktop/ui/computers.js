'use strict';
// More › Offline computer: pair this home with a computer of the person's
// that never goes online, step by step, and carry entries to it and back
// as bundles, on a USB stick or as QR codes. Each bundle is applied only
// when the person says so. A chip in the top bar counts the bundles that
// wait to be carried and those that came in, and opens them.
(() => {
  const offlineItem = $('offline-computer'), tray = $('tray');
  // The latest `computers` reply, and the latest inbox and outbox.
  let paired = [];
  let lists = {inbox: [], outbox: []};
  // Bumped whenever a dialog closes or the home locks, so a late reply or a
  // camera still reading stops.
  let generation = 0;
  // What the backend has no word for: the outbox bundles the person said
  // they carried, and that this side waits to read an offer.
  let carried = new Set();
  let answering = false;
  // The computer and direction the bundles view shows, or everything.
  let focus = null;
  // The paired computers the open entry's send buttons were drawn for.
  let sendSignature = '';

  function makeDialog(id, heading, intro) {
    const box = element('dialog', null, 'plain');
    box.id = id;
    box.setAttribute('aria-labelledby', `${id}-title`);
    const title = element('h2', heading);
    title.id = `${id}-title`;
    const body = element('div');
    const error = element('p', '', 'notice danger');
    error.setAttribute('role', 'alert');
    error.hidden = true;
    const close = element('div', null, 'actions');
    box.append(title);
    if (intro) box.append(element('p', intro, 'hint'));
    box.append(body, error, close);
    document.body.append(box);
    return {box, body, error, close};
  }
  const offline = makeDialog('offline-dialog', 'offline computer', null);
  const bundles = makeDialog('bundles-dialog', 'bundles',
    'Sealed parcels between this computer and your other one. Each opens only on the computer it is for, and nothing in it is used until you apply it there.');
  const say = (dialog, text) => { dialog.error.textContent = text; dialog.error.hidden = !text; };
  const reporter = dialog => ({report: text => say(dialog, text)});

  window.closeComputers = () => { generation++; offline.box.close(); say(offline, ''); };
  window.closeBundles = () => { generation++; bundles.box.close(); say(bundles, ''); };
  offline.close.append(button('Close offline computer', () => nav.dismiss(offline.box, window.closeComputers)));
  bundles.close.append(button('Close bundles', () => nav.dismiss(bundles.box, window.closeBundles)));
  dismissable(offline.box, window.closeComputers);
  dismissable(bundles.box, window.closeBundles);

  const pairedOnes = () => paired.filter(computer => computer.status === 'paired');
  const nameOf = computer => computer?.name ?? 'that computer';
  const computerNamed = id => paired.find(computer => computer.computer === id);

  // The open entry's actions name each paired computer: a change redraws them.
  function setComputers(list) {
    paired = list;
    const signature = JSON.stringify(pairedOnes().map(computer => [computer.computer, computer.name]));
    if (signature === sendSignature) return;
    sendSignature = signature;
    if (app.view?.kind === 'entry') window.showKey(app.view.key);
  }
  function renderTray() {
    const out = lists.outbox.length, came = lists.inbox.length;
    tray.hidden = !out && !came;
    tray.textContent = [out ? `${out} to carry` : null, came ? `${came} came in` : null].filter(Boolean).join(' · ');
  }
  function setLists(reply) {
    lists = {inbox: reply.inbox, outbox: reply.outbox};
    renderTray();
    if (bundles.box.open) renderBundles();
  }
  const tookComputers = reply => {
    if (reply?.kind !== 'computers') return false;
    setComputers(reply.computers);
    return true;
  };
  const tookBundles = reply => {
    if (reply?.kind !== 'bundles') return false;
    setLists(reply);
    return true;
  };
  const refreshBundles = async () => tookBundles(await call({kind: 'bundles'}, {background: true, report: quietly}));
  const discard = async bundle => tookBundles(await call({kind: 'discard_bundle', bundle}, {background: true, report: quietly}));

  // Each open home learns whether it is paired and what waits, so send
  // buttons and the tray show from the start.
  window.refreshComputers = async () => {
    tookComputers(await call({kind: 'computers'}, {background: true, report: quietly}));
    await refreshBundles();
  };
  window.clearComputers = () => {
    generation++;
    paired = [];
    lists = {inbox: [], outbox: []};
    carried = new Set();
    answering = false;
    focus = null;
    sendSignature = '';
    renderTray();
    window.closeComputers();
    window.closeBundles();
  };

  // Where a pairing stands, from the computers and bundles this home holds:
  // a computer being compared, an answer or offer that came in, an offer
  // waiting to go, or this side waiting to read an offer.
  function pairingStep() {
    const comparing = paired.find(computer => computer.status === 'comparing');
    if (comparing) {
      const answer = lists.outbox.find(row => row.to?.computer === comparing.computer);
      if (answer && !carried.has(answer.bundle)) return {side: 'answering', step: 2, computer: comparing, row: answer};
      return {side: answer ? 'answering' : 'offering', step: 3, computer: comparing};
    }
    const offer = lists.outbox.find(row => row.to === null);
    const accept = lists.inbox.find(row => row.kind === 'pairing_accept');
    if (accept) return {side: 'offering', step: 2, row: offer, arrived: accept};
    const asked = lists.inbox.find(row => row.kind === 'pairing_offer');
    if (asked) return {side: 'answering', step: 1, arrived: asked};
    if (offer) return {side: 'offering', step: carried.has(offer.bundle) ? 2 : 1, row: offer};
    if (answering) return {side: 'answering', step: 1};
    return null;
  }

  function renderOffline() {
    const step = pairingStep();
    if (step) offline.body.replaceChildren(stepper(step));
    else if (!pairedOnes().length) offline.body.replaceChildren(...welcome());
    else offline.body.replaceChildren(...pairedView());
  }

  // Offering: this side makes the offer. Answering: this side reads it.
  async function startOffer() {
    say(offline, '');
    answering = false;
    if (!lists.outbox.some(row => row.to === null)
      && !tookBundles(await call({kind: 'pair_computer'}, reporter(offline)))) return;
    renderOffline();
  }
  function startAnswer() {
    say(offline, '');
    answering = true;
    renderOffline();
  }
  const pairButton = (text, className) => button(text, startOffer, className);
  const answerButton = () => button('I have an offer from my other computer', startAnswer);

  function welcome() {
    const local = privateOnly();
    const flow = element('ol', null, 'steps');
    flow.setAttribute('aria-label', 'How it goes');
    for (const step of local ? [
      'On your other computer, choose the entry you want to bring here.',
      'Send it to this computer, then carry the sealed bundle on a USB stick or as QR codes.',
      'Read the bundle here, review it, and choose “keep a copy”.',
      'Your entries stay here unless you explicitly send a copy back.',
    ] : [
      'Something arrives in your shared vault on this computer.',
      'Download it, then press “send to” with your offline computer’s name.',
      'Carry the stick over and keep it there.',
      'Back here, open its versions and choose “erase my copy”. The others in the vault keep theirs.',
    ]) flow.append(element('li', step));
    const parts = [
      element('p', local
        ? 'This computer stays offline. Pair it with your other computer to carry selected entries between them.'
        : 'Move what arrives in a shared vault onto a computer that never goes online.', 'lead'),
      element('p', 'Nothing goes over the network. Entries are added only when you apply them there. Each computer keeps its own password.', 'notice'),
      actionsRow(pairButton(local ? 'Pair another computer' : 'pair an offline computer', 'primary'), answerButton()),
      element('p', 'about two minutes, with Vor open on both', 'hint'),
      flow,
      element('p', 'Keep entries that never touch a networked computer. Bring things over from your laptop when you need them; nothing goes back unless you send it there yourself.'),
    ];
    if (!privateOnly()) {
      parts.push(element('p', 'It can also keep the approvals for a shared vault offline, for people with a lot to protect.', 'hint'));
      const own = button('Start a vault for just you', async () => {
        const before = sharedVaults().length;
        nav.dismiss(offline.box, window.closeComputers);
        await window.startShared();
        if (sharedVaults().length > before) message('your own vault is ready ✧ press share vault, then join it from your other computer.', {stays: true});
      });
      const redirect = element('div', null, 'redirect');
      redirect.append(element('p', 'Both computers go online? Share a vault with just yourself instead.'), actionsRow(own));
      parts.push(redirect);
    }
    return parts;
  }

  // One side of a step: what to do on this computer or on the other one.
  function place(where, text, ...controls) {
    const box = element('div', null, 'place');
    box.append(element('h4', where), element('p', text));
    if (controls.length) box.append(actionsRow(...controls));
    return box;
  }
  const here = (text, ...controls) => place('on this computer', text, ...controls);
  const there = text => place('on the other computer', text);
  function places(...boxes) {
    const row = element('div', null, 'here-there');
    row.append(...boxes);
    return row;
  }

  // Apply the pairing offer or answer `row`: it moves the pairing on a step.
  async function applyPairing(row) {
    say(offline, '');
    if (!tookComputers(await call({kind: 'apply_bundle', bundle: row.bundle}, reporter(offline)))) return;
    answering = false;
    await refreshBundles();
    renderOffline();
  }
  // Read a bundle in the stepper, and apply it when it is the `kind` of
  // pairing bundle this step waits for.
  const readPairing = kind => async request => {
    say(offline, '');
    if (!tookBundles(await call({kind: 'receive_bundle', from: request}, reporter(offline)))) return;
    const row = lists.inbox.find(incoming => incoming.kind === kind);
    if (row) { await applyPairing(row); return; }
    renderOffline();
    say(offline, kind === 'pairing_offer'
      ? 'That bundle is not a pairing offer. It waits in bundles, under came in.'
      : 'That bundle is not the answer to this offer. It waits in bundles, under came in.');
  };
  const nextStep = row => button('Next step', () => { carried.add(row.bundle); say(offline, ''); renderOffline(); });
  const backStep = row => button('Back', () => { carried.delete(row.bundle); say(offline, ''); renderOffline(); });

  const stepLabels = {
    offering: ['carry the offer', 'bring the answer back', 'compare codes'],
    answering: ['read the offer', 'carry the answer back', 'compare codes'],
  };
  function stepper(step) {
    const labels = stepLabels[step.side];
    const track = element('ol', null, 'stepper');
    track.setAttribute('aria-label', 'Pairing steps');
    labels.forEach((label, index) => {
      const item = element('li', label);
      if (index + 1 === step.step) item.setAttribute('aria-current', 'step');
      else if (index + 1 < step.step) item.className = 'done';
      track.append(item);
    });
    const panel = element('section', null, 'step-panel');
    const heading = element('h3', `step ${step.step} of 3 · ${labels[step.step - 1]}`);
    panel.append(heading);
    const area = element('div');
    if (step.step === 3) {
      panel.append(...compareCodes(step.computer));
    } else if (step.side === 'offering' && step.step === 1) {
      panel.append(places(
        here('Save the offer to a USB stick, or show it as QR codes.', ...carryControls(step.row, area, offline), nextStep(step.row)),
        there('Open Vor, choose More › Offline computer, then “I have an offer from my other computer”, and read the offer.')), area);
    } else if (step.side === 'offering') {
      const read = step.arrived
        ? here('The answer came in.', button('Use the answer', () => applyPairing(step.arrived), 'primary'))
        : here('Read the answer.', ...readControls(offline, readPairing('pairing_accept'), area), ...(step.row ? [backStep(step.row)] : []));
      panel.append(places(there('Vor makes an answer there. Save it to the USB stick, or show it as QR codes.'), read), area);
    } else if (step.step === 1) {
      const read = step.arrived
        ? here('The offer came in.', button('Use the offer', () => applyPairing(step.arrived), 'primary'))
        : here('Read the offer.', ...readControls(offline, readPairing('pairing_offer'), area));
      panel.append(places(there('Open Vor, choose More › Offline computer, then “pair an offline computer”, and save the offer to a USB stick or show its QR codes.'), read), area);
    } else {
      panel.append(places(
        here('Save this computer’s answer to the USB stick, or show it as QR codes.', ...carryControls(step.row, area, offline), nextStep(step.row)),
        there('Read the answer: “read from a USB stick…”, or scan its QR codes.')), area);
    }
    const wrap = element('div');
    wrap.append(track, panel, actionsRow(button('Stop pairing', stopPairing)));
    return wrap;
  }

  // Comparing the one code both screens show is what pairs the two: the
  // same code means each holds the other's key, and nobody else's.
  function compareCodes(computer) {
    const code = element('p', computer.code, 'join-code big-code');
    code.setAttribute('aria-label', 'Pairing code');
    const name = element('input');
    name.autocomplete = 'off';
    name.maxLength = 32;
    name.placeholder = 'attic laptop';
    name.value = computer.name ?? '';
    const label = element('label', 'what do you call that computer?');
    label.append(name);
    const same = button('The codes are the same', async () => {
      const chosen = name.value.trim();
      if (!chosen) { say(offline, 'Give that computer a name first.'); name.focus(); return; }
      const leftovers = lists.outbox.filter(row => row.to === null || row.to?.computer === computer.computer).map(row => row.bundle);
      if (!tookComputers(await call({kind: 'mark_paired', computer: computer.computer, name: chosen}, reporter(offline)))) return;
      for (const bundle of leftovers) await discard(bundle);
      say(offline, '');
      renderOffline();
      message(`paired ✧ ${chosen} and this computer can carry entries to each other now.`);
    }, 'primary');
    const different = button('They’re different', async () => {
      const offers = lists.outbox.filter(row => row.to === null).map(row => row.bundle);
      if (!tookComputers(await call({kind: 'unpair', computer: computer.computer}, reporter(offline)))) return;
      for (const bundle of offers) await discard(bundle);
      await refreshBundles();
      answering = false;
      renderOffline();
      say(offline, 'Not paired. Different codes mean something got between the two computers. Start again on both.');
    }, 'danger-outline');
    return [
      element('p', 'Both computers show a pairing code now. Check that they are the same.'),
      code, label, actionsRow(same, different),
      element('p', 'Press the same button on the other computer too.', 'hint'),
      element('p', 'Different codes mean something got between the two computers. Don’t pair them. Start again.', 'notice warn'),
    ];
  }

  async function stopPairing() {
    say(offline, '');
    const step = pairingStep();
    answering = false;
    if (step?.computer && !tookComputers(await call({kind: 'unpair', computer: step.computer.computer}, reporter(offline)))) return;
    for (const row of lists.outbox.filter(row => row.to === null)) await discard(row.bundle);
    for (const row of lists.inbox.filter(row => row.kind === 'pairing_offer' || row.kind === 'pairing_accept')) await discard(row.bundle);
    await refreshBundles();
    renderOffline();
  }

  function pairedView() {
    const computers = pairedOnes();
    const sendName = computers.length === 1 ? `“send to ${computers[0].name}”` : '“send to” with that computer’s name';
    const now = element('section', null, 'card what-now');
    now.setAttribute('aria-labelledby', 'what-now-title');
    const title = element('h3', 'what now?');
    title.id = 'what-now-title';
    const steps = element('ol', null, 'steps');
    for (const step of [
      `Open any entry and press ${sendName}.`,
      'Carry it: press the “to carry” chip at the top, then save it to a USB stick or show its QR codes.',
      'On the other computer, read it and choose “keep a copy”.',
    ]) steps.append(element('li', step));
    now.append(title, steps);
    const list = element('ul', null, 'computer-list');
    list.setAttribute('aria-label', 'Paired computers');
    for (const computer of computers) list.append(computerCard(computer));
    const parts = [now, list, actionsRow(pairButton('pair another offline computer'), answerButton())];
    if (!privateOnly()) parts.push(approvalsSection(computers));
    return parts;
  }

  function computerCard(computer) {
    const item = element('li', null, 'card');
    item.dataset.computer = computer.computer;
    const name = nameOf(computer);
    item.append(element('h3', name));
    item.append(element('p', `Pairing code ${computer.code}`, 'join-code'));
    const out = lists.outbox.filter(row => row.to?.computer === computer.computer).length;
    const came = lists.inbox.filter(row => row.from?.computer === computer.computer).length;
    item.append(element('p', out || came
      ? [out ? `${out} to carry there` : null, came ? `${came} came in from it` : null].filter(Boolean).join(' · ')
      : 'Nothing waiting either way.', 'hint counts'));
    for (const vault of computer.kept ?? []) {
      item.append(element('p', `Approvals for shared vault ${vault + 1} are kept on this computer. The vault runs on ${name}.`, 'hint'));
    }
    const area = element('div');
    const carry = button(`carry to ${name}…`, () => showBundles({computer: computer.computer, side: 'out'}), 'primary');
    const read = button('Read what it sent…', () => showBundles({computer: computer.computer, side: 'in'}));
    const rename = button('Rename', () => renameStep(computer, area));
    const unpair = button('Unpair…', () => confirmStep(area,
      `Unpair ${name}? This computer stops taking bundles from it, and drops the ones waiting from it or for it. Entries already kept on either computer stay.`,
      'Unpair', async () => {
        if (!tookComputers(await call({kind: 'unpair', computer: computer.computer}, reporter(offline)))) return;
        await refreshBundles();
        renderOffline();
      }));
    item.append(actionsRow(carry, read, rename, unpair), area);
    return item;
  }

  function renameStep(computer, area) {
    const name = element('input');
    name.autocomplete = 'off';
    name.maxLength = 32;
    name.value = computer.name ?? '';
    const label = element('label', 'new name');
    label.append(name);
    const save = button('Save name', async () => {
      const chosen = name.value.trim();
      if (!chosen) { say(offline, 'Give that computer a name first.'); name.focus(); return; }
      if (!tookComputers(await call({kind: 'mark_paired', computer: computer.computer, name: chosen}, reporter(offline)))) return;
      say(offline, '');
      renderOffline();
    }, 'primary');
    area.replaceChildren(label, actionsRow(save, button('Cancel', () => area.replaceChildren())));
    name.focus();
  }

  // Split: the vault runs on a paired computer, and this computer keeps its
  // approvals, offline. It reuses joining, so nothing of this device moves:
  // the other computer joins as any device does, and this one leaves.
  function approvalsSection(computers) {
    const section = element('details', null, 'approvals');
    section.append(element('summary', 'offline approvals for a shared vault'));
    const vaults = sharedVaults().filter(vault => statusOf(vault) === 'unlocked');
    const where = element('select');
    for (const computer of computers) {
      const option = element('option', nameOf(computer));
      option.value = computer.computer;
      where.append(option);
    }
    const whereLabel = element('label', 'runs on');
    whereLabel.append(where);
    const choice = element('select');
    for (const vault of vaults) {
      const option = element('option', vaultName(vault));
      option.value = vault;
      choice.append(option);
    }
    const label = element('label', 'vault');
    label.append(choice);
    const steps = element('ol', null, 'steps');
    const computer = () => computerNamed(where.value);
    const drawSteps = () => {
      const name = nameOf(computer());
      steps.replaceChildren(...[
        `Share the vault with ${name}, and let its device in once your codes match.`,
        `In Members, make ${name}’s device the coordinator, and sync until it shows as the coordinator here.`,
        'Then choose the vault below. This computer approves the removal of its own device, and you carry that approval to the other computer.',
      ].map(step => element('li', step)));
    };
    where.onchange = drawSteps;
    drawSteps();
    const confirmArea = element('div');
    const keep = button('Keep approvals here…', () => confirmStep(confirmArea,
      `Keep the approvals for ${vaultPhrase(choice.value)} on this computer, and let it run on ${nameOf(computer())}? This computer’s own device leaves the vault and this computer never takes it online again. It keeps its copy of what the vault held until now and gets none of its later changes. This can’t be undone.`,
      'Keep approvals here', async () => {
        const runsOn = computer();
        const reply = await call({kind: 'keep_approvals', shared: sharedNumber(choice.value), computer: runsOn.computer}, reporter(offline));
        if (reply?.kind !== 'bundles') return;
        nav.dismiss(offline.box, window.closeComputers);
        openBundles(reply, {computer: runsOn.computer, side: 'out'});
        await refreshNow();
        message(`kept ✧ carry the approval to ${nameOf(runsOn)}. This computer can now run the private-only build of Vor, which never goes online.`, {stays: true});
      }), 'primary');
    keep.disabled = vaults.length === 0;
    section.append(
      element('p', 'For people with a lot to protect: keep the approvals for a shared vault here, offline, while your other computer runs the vault. Every join and removal then waits for you on this computer, and crosses between the two as bundles.', 'hint'),
      steps);
    if (computers.length > 1) section.append(whereLabel);
    section.append(vaults.length ? label : element('p', 'Open a shared vault first.', 'empty'), actionsRow(keep), confirmArea);
    return section;
  }

  // The ways a bundle comes in from the person's other computer: a file
  // it saved on a USB stick, or pictures or the camera view of its QR codes.
  // `taken` gets what was read; the camera view shows in `container`.
  function readControls(dialog, taken, container) {
    const file = button('Read from a USB stick…', async () => {
      const token = generation;
      say(dialog, '');
      let path;
      try {
        path = await invoke('choose_file', {purpose: 'bundle'});
      } catch (error) {
        if (!(error instanceof StaleReply)) say(dialog, String(error?.message ?? error));
        return;
      }
      if (token !== generation || typeof path !== 'string') return;
      await taken({file: path});
    });
    const pictures = element('input');
    pictures.type = 'file';
    pictures.accept = 'image/png';
    pictures.multiple = true;
    pictures.hidden = true;
    pictures.onchange = async () => {
      const token = generation;
      const chosen = [...pictures.files];
      pictures.value = '';
      const collected = bundleFrames();
      try {
        for (const picture of chosen) collected.add(await readQrPicture(picture, bundleQrWords));
      } catch (error) {
        if (token === generation) say(dialog, String(error?.message ?? error));
        return;
      }
      if (token !== generation) return;
      if (collected.count() === null || collected.seen() < collected.count()) {
        say(dialog, `These pictures hold ${collected.seen()} of ${collected.count() ?? 'the'} codes. Choose a picture of every code your other computer shows.`);
        return;
      }
      await taken({frames: collected.all()});
    };
    const read = button('Read QR pictures…', () => pictures.click());
    const scan = button('Scan QR codes', async () => {
      const token = generation;
      say(dialog, '');
      const video = element('video');
      video.muted = true;
      video.setAttribute('playsinline', '');
      const status = element('p', 'Hold your other computer’s codes up to the camera.', 'hint');
      status.setAttribute('aria-live', 'polite');
      const stop = button('Stop scanning', () => { generation++; });
      const area = element('div', null, 'qr-scan');
      area.append(video, status, actionsRow(stop));
      container.append(area);
      const collected = bundleFrames();
      try {
        const done = await scanBundleFrames(video, collected,
          (seen, count) => { status.textContent = count ? `Read ${seen} of ${count} codes…` : 'Hold your other computer’s codes up to the camera.'; },
          () => token !== generation);
        if (done) await taken({frames: collected.all()});
      } catch (error) {
        if (token === generation) say(dialog, String(error?.message ?? error));
      } finally {
        area.remove();
      }
    });
    return [file, read, scan, pictures];
  }

  // The ways an outbox bundle leaves: a file on a USB stick, or its QR
  // codes on the screen. What happened shows in `area`.
  function carryControls(row, area, dialog) {
    const save = button('Save to a USB stick…', async () => {
      const token = generation;
      say(dialog, '');
      let directory;
      try {
        directory = await invoke('choose_folder', {});
      } catch (error) {
        if (!(error instanceof StaleReply)) say(dialog, String(error?.message ?? error));
        return;
      }
      if (token !== generation || typeof directory !== 'string') return;
      const reply = await call({kind: 'save_bundle', bundle: row.bundle, directory}, reporter(dialog));
      if (reply?.kind === 'saved_bundle') {
        area.replaceChildren(element('p', `Saved as ${reply.path}. On the other computer, choose “read from a USB stick…”.`, 'hint'));
      }
    }, 'primary');
    const controls = [save];
    if (row.qr) controls.push(button('Show QR codes', () => showFrames(row, area, dialog)));
    return controls;
  }

  // The bundle's codes, one after another, for the other computer's camera
  // or screenshots: each shows for a moment, and Next steps through by hand.
  async function showFrames(row, area, dialog) {
    const token = generation;
    const reply = await call({kind: 'show_bundle', bundle: row.bundle}, reporter(dialog));
    if (reply?.kind !== 'bundle_frames' || token !== generation) return;
    const picture = element('img', null, 'qr-frame');
    const caption = element('p', '', 'hint');
    caption.setAttribute('aria-live', 'polite');
    let at = 0, playing = true;
    const show = () => {
      picture.src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(reply.frames[at])}`;
      picture.alt = `Bundle code ${at + 1} of ${reply.frames.length}`;
      caption.textContent = `Code ${at + 1} of ${reply.frames.length}`;
    };
    const step = () => { at = (at + 1) % reply.frames.length; show(); };
    const pause = button('Pause', () => { playing = !playing; pause.textContent = playing ? 'pause' : 'play'; });
    area.replaceChildren(picture, caption, actionsRow(pause, button('Next code', step), button('Hide codes', () => { generation++; area.replaceChildren(); })));
    show();
    const timer = setInterval(() => {
      if (token !== generation || !picture.isConnected) { clearInterval(timer); return; }
      if (playing) step();
    }, 900);
  }

  function openBundles(reply, view = null) {
    focus = view;
    tookBundles(reply);
    renderBundles();
    if (!bundles.box.open) nav.overlay(bundles.box, window.closeBundles);
  }
  // The bundles view, fresh, from a card or the tray.
  async function showBundles(view) {
    say(bundles, '');
    const reply = await call({kind: 'bundles'}, reporter(offline.box.open ? offline : bundles));
    if (reply?.kind !== 'bundles') return;
    if (offline.box.open) nav.dismiss(offline.box, window.closeComputers);
    openBundles(reply, view);
  }

  // Where an entry copy goes: a vault open here and a key there. The copy
  // takes a key nothing holds yet, so applying it replaces nothing.
  function entryDestination(row, area) {
    const vaults = ['private', ...sharedVaults().filter(vault => statusOf(vault) === 'unlocked')];
    const choice = element('select');
    for (const vault of vaults) {
      const option = element('option', vaultName(vault));
      option.value = vault;
      choice.append(option);
    }
    const vaultLabel = element('label', 'keep it in');
    vaultLabel.append(choice);
    const key = element('input');
    key.value = row.key ?? '';
    key.autocomplete = 'off';
    const keyLabel = element('label', 'as');
    keyLabel.append(key);
    const warning = element('p', '', 'notice warn');
    const warn = () => {
      warning.textContent = isShared(choice.value) ? copyWarning(choice.value) : '';
      warning.hidden = !warning.textContent;
    };
    choice.onchange = warn;
    warn();
    const apply = button('Keep this copy', async () => {
      const vault = choice.value;
      if (app.vaults[vault]?.entries.some(entry => entry.key === key.value.replace(/^\/|\/$/g, ''))) {
        say(bundles, `“${key.value}” already holds an entry in ${vaultPhrase(vault)}. Choose another key.`);
        return;
      }
      const reply = await call({kind: 'apply_bundle', bundle: row.bundle,
        into: {vault: vaultWire(vault), key: key.value, expected: []}}, reporter(bundles));
      if (!reply) return;
      if (reply.kind === 'directory') applyDirectory(reply);
      else await refreshNow();
      message(`kept ✧ ${key.value} is in ${vaultPhrase(vault)}.`);
      await refreshBundles();
    }, 'primary');
    area.replaceChildren(vaultLabel, keyLabel, warning, actionsRow(apply, button('Cancel', () => area.replaceChildren())));
  }

  function inboxRow(row) {
    const item = element('li', null, 'card');
    item.dataset.bundle = row.bundle;
    const area = element('div');
    item.append(element('p', row.meaning));
    const drop = button('Discard', async () => {
      tookBundles(await call({kind: 'discard_bundle', bundle: row.bundle}, reporter(bundles)));
    });
    if (row.kind === 'entry_copy') {
      item.append(actionsRow(button('Keep a copy…', () => entryDestination(row, area), 'primary'), drop));
    } else if (row.kind === 'approval_request') {
      // A join or removal waiting for this computer's approval. A join
      // shows the code this home worked out from the request itself.
      if (row.code) {
        item.append(element('p', row.code, 'join-code'));
        item.append(element('p', 'Compare this code with the person you invited, any way you trust. Approve only if their code is the same.', 'hint'));
      }
      const approve = button('Approve…', () => confirmStep(area,
        row.returning ? `Let this device back in? ${RETURNING_WARNING} Carry the approval this makes back to your other computer.`
          : row.code ? 'Let this device in? Carry the approval this makes back to your other computer.'
          : 'Remove this device? Carry the approval this makes back to your other computer.',
        'Approve', async () => {
          if (!tookBundles(await call({kind: 'apply_bundle', bundle: row.bundle}, reporter(bundles)))) return;
          message('approved ✧ carry the approval back to your other computer.', {stays: true});
        }), 'primary');
      item.append(actionsRow(approve, drop));
    } else if (row.kind === 'approval') {
      const take = button('Take in this approval', async () => {
        if (!tookBundles(await call({kind: 'apply_bundle', bundle: row.bundle}, reporter(bundles)))) return;
        message('taken in ✧ the vault applies it now, or as it syncs with the device that orders its changes.');
      }, 'primary');
      item.append(actionsRow(take, drop));
    } else {
      // A pairing offer or answer: the pairing steps take it from here.
      item.append(actionsRow(button('Continue pairing', async () => {
        nav.dismiss(bundles.box, window.closeBundles);
        await openOffline();
      }, 'primary'), drop));
    }
    item.append(area);
    return item;
  }

  function outboxRow(row) {
    const item = element('li', null, 'card');
    item.dataset.bundle = row.bundle;
    const area = element('div');
    item.append(element('p', row.meaning));
    const drop = button('Discard', async () => {
      tookBundles(await call({kind: 'discard_bundle', bundle: row.bundle}, reporter(bundles)));
    });
    item.append(actionsRow(...carryControls(row, area, bundles), drop), area);
    return item;
  }

  // A bundle read here shows, even when the view was on another computer.
  async function receivedHere(request) {
    const before = new Set(lists.inbox.map(row => row.bundle));
    const reply = await call({kind: 'receive_bundle', from: request}, reporter(bundles));
    if (reply?.kind !== 'bundles') return;
    const arrived = reply.inbox.filter(row => !before.has(row.bundle));
    if (focus && arrived.some(row => row.from?.computer !== focus.computer)) focus = null;
    tookBundles(reply);
  }

  function renderBundles() {
    const who = focus ? nameOf(computerNamed(focus.computer)) : null;
    const parts = [];
    if (focus?.side !== 'in') {
      const rows = lists.outbox.filter(row => !focus || row.to?.computer === focus.computer);
      const outbox = element('ul');
      outbox.setAttribute('aria-label', 'To carry');
      for (const row of rows) outbox.append(outboxRow(row));
      parts.push(element('h3', focus ? `to carry to ${who}` : 'to carry', 'small-heading'),
        rows.length ? outbox : element('p', 'Nothing waits to be carried.', 'empty'));
    }
    if (focus?.side !== 'out') {
      const rows = lists.inbox.filter(row => !focus || row.from?.computer === focus.computer);
      const inbox = element('ul');
      inbox.setAttribute('aria-label', 'Came in');
      for (const row of rows) inbox.append(inboxRow(row));
      const scanArea = element('div');
      parts.push(element('h3', focus ? `came in from ${who}` : 'came in', 'small-heading'),
        rows.length ? inbox : element('p', 'Nothing came in yet. Read what your other computer saved or shows.', 'empty'),
        actionsRow(...readControls(bundles, receivedHere, scanArea)), scanArea);
    }
    if (focus) parts.push(actionsRow(button('Show everything', () => { focus = null; renderBundles(); })));
    bundles.body.replaceChildren(...parts);
  }

  // The approval requests a shared vault holds for its approval key on
  // another computer, in the outbox for it.
  window.sendApprovalRequests = async shared => {
    const reply = await call({kind: 'send_approval_requests', shared});
    if (reply?.kind !== 'bundles') return false;
    openBundles(reply);
    message('ready ✧ carry each request to the computer that approves for this vault.');
    return true;
  };

  async function openOffline() {
    say(offline, '');
    if (!tookComputers(await call({kind: 'computers'}, reporter(offline)))) setComputers([]);
    tookBundles(await call({kind: 'bundles'}, reporter(offline)));
    renderOffline();
    if (!offline.box.open) nav.overlay(offline.box, window.closeComputers);
  }
  offlineItem.onclick = openOffline;
  tray.onclick = () => showBundles(null);

  // Send one version to each paired computer: an outbox bundle, sealed for
  // it. A version with a file not stored here can't go yet, and says why.
  window.sendButtons = (vault, version) => {
    if (version.kind !== 'value') return [];
    const computers = pairedOnes();
    if (!computers.length) return [];
    const missing = version.files.some(file => file.here !== 'stored');
    const sends = computers.map(computer => {
      const send = button(`Send to ${computer.name}…`, async () => {
        const reply = await call({kind: 'send_entry', vault, revision: version.revision, computer: computer.computer});
        if (reply?.kind !== 'bundles') return;
        openBundles(reply, {computer: computer.computer, side: 'out'});
        message(`ready ✧ carry it to ${computer.name}: save it to a USB stick or show its QR codes.`);
      });
      send.disabled = missing;
      return send;
    });
    if (!missing) return sends;
    const reason = element('span', 'download its files first', 'hint send-reason');
    reason.id = 'send-reason';
    for (const send of sends) send.setAttribute('aria-describedby', reason.id);
    return [...sends, reason];
  };
})();
