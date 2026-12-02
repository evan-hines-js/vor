'use strict';
// One navigation stack for the whole window. Every place the person can be
// is a step on it: pages (the vault they look at, an entry, its versions,
// the editor, the join form) and, above them, overlays (dialogs). Back,
// Escape and the system back gesture all take the same one step back.
// The browser history mirrors the stack with one extra entry while there
// is somewhere to go back to, so a system back (Android's gesture, a
// mouse's back button) arrives here as `popstate` and takes that step.
const nav = {stack: [], traveling: 0};
history.replaceState({vor: 'base'}, '');

const pages = () => nav.stack.filter(step => step.kind === 'page');
const overlays = () => nav.stack.filter(step => step.kind === 'overlay');
const topPage = () => pages().at(-1) ?? null;
const samePlace = (step, place, vault, key) => step?.place === place && step.vault === vault && step.key === key;

function settleHistory() {
  if (nav.traveling) return;
  const deep = nav.stack.length > 1;
  const above = history.state?.vor === 'step';
  if (deep && !above) history.pushState({vor: 'step'}, '');
  else if (!deep && above) { nav.traveling++; history.back(); }
}
window.addEventListener('popstate', () => {
  if (nav.traveling) { nav.traveling--; settleHistory(); return; }
  goBack();
  settleHistory();
});

function setPages(list) {
  nav.stack = [...list, ...overlays()];
  renderCrumbs();
  settleHistory();
}
// Leave every overlay and page for `list`, as a lock or a new screen does.
function resetPages(list) {
  nav.stack = list;
  renderCrumbs();
  settleHistory();
}

// The pages, each shown again by the renderer that owns it.
const vaultPage = vault => ({kind: 'page', place: 'vault', vault, key: null, show: () => window.showVaultHome(vault)});
const entryPage = (place, vault, key) => ({kind: 'page', place, vault, key, show: () => { app.vault = vault; window.showKey(key); }});

// What a renderer says it is showing, so the stack always matches the screen.
nav.showingVault = vault => {
  const list = pages();
  if (list.length === 1 && samePlace(list[0], 'vault', vault, null)) return;
  setPages([vaultPage(vault)]);
};
nav.showingEntry = (vault, key) => {
  const top = topPage();
  if (samePlace(top, 'entry', vault, key) || samePlace(top, 'versions', vault, key)) return;
  setPages([vaultPage(vault), entryPage('entry', vault, key)]);
};
// A new entry is a place in its vault; editing one is a place in that entry.
nav.showingEditor = (vault, key) => {
  const editor = {kind: 'page', place: 'editor', vault, key};
  const under = pages().filter(step => step.place !== 'editor');
  const beside = key !== null && samePlace(under.at(-1), 'entry', vault, key);
  setPages(beside ? [...under, editor] : [vaultPage(vault), editor]);
};
nav.versionsOpen = (vault, key) => samePlace(topPage(), 'versions', vault, key);
nav.openVersions = (vault, key) => {
  if (nav.versionsOpen(vault, key)) return;
  setPages([...pages(), entryPage('versions', vault, key)]);
  window.showKey(key);
};
// A page of its own on top of the current ones; `leave` runs when the
// person goes back from it.
nav.push = step => setPages([...pages(), {kind: 'page', ...step}]);
nav.welcome = step => resetPages([{kind: 'page', place: 'welcome', vault: null, key: null, ...step}]);

// One step back. A page with an unsaved draft asks first.
function goBack() {
  const top = nav.stack.at(-1);
  if (!top) return;
  if (top.kind === 'overlay') {
    nav.stack.pop();
    top.leave();
    settleHistory();
    return;
  }
  if (top.back) { top.back(); return; }
  const list = pages();
  if (list.length > 1) backTo(list.length - 2);
}
nav.back = goBack;
// Go back to page `index`, leaving every page above it.
function backTo(index) {
  const proceed = () => {
    const list = pages();
    if (index >= list.length) return;
    const left = list.slice(index + 1).reverse();
    nav.stack = list.slice(0, index + 1);
    for (const step of left) step.leave?.();
    renderCrumbs();
    settleHistory();
    nav.stack.at(-1).show?.();
  };
  if (app.view?.dirty?.()) app.view.confirmLeave(proceed);
  else proceed();
}
// The page under the editor, once its draft is saved or discarded.
nav.leaveEditor = () => {
  const list = pages();
  if (list.at(-1)?.place === 'editor' && list.length > 1) {
    nav.stack = list.slice(0, -1);
    renderCrumbs();
    settleHistory();
    nav.stack.at(-1).show?.();
  } else {
    window.showHome();
  }
};

// Dialogs are overlays: opening one is a step, and every way out (its ✕,
// a click outside, Escape, the system back) is the same step back, which
// runs `leave`, the dialog's own cleanup. A dialog its own code closes
// leaves the stack too.
nav.overlay = (dialog, leave, vault = app.vault) => {
  // A result arriving after its vault was forgotten cannot reopen its dialog.
  if (isShared(vault) && !app.vaults[vault]) { leave(); return; }
  const step = {kind: 'overlay', dialog, leave, vault};
  dialog.showModal();
  nav.stack.push(step);
  dialog.addEventListener('close', function forget() {
    if (dialog.open) return;
    dialog.removeEventListener('close', forget);
    const index = nav.stack.indexOf(step);
    if (index < 0) return;
    nav.stack.splice(index, 1);
    settleHistory();
  });
  settleHistory();
};
// Retire only this vault's overlays, through their ordinary cleanup callbacks.
// Remove them first: closing a dialog may itself update navigation.
nav.forgetVault = vault => {
  const retired = overlays().filter(step => step.vault === vault);
  nav.stack = nav.stack.filter(step => !retired.includes(step));
  for (const step of retired.reverse()) step.leave();
  settleHistory();
};
nav.dismiss = (dialog, close) => {
  const top = nav.stack.at(-1);
  if (top?.kind === 'overlay' && top.dialog === dialog) goBack();
  else close();
};
// Every dialog closes the same ways: its ✕, a click outside, or Esc.
function dismissable(dialog, close) {
  const x = button('✕', () => nav.dismiss(dialog, close), 'dialog-close');
  x.setAttribute('aria-label', 'Close');
  dialog.prepend(x);
  dialog.addEventListener('click', event => {
    if (event.target !== dialog) return;
    const box = dialog.getBoundingClientRect();
    const inside = event.clientX >= box.left && event.clientX <= box.right && event.clientY >= box.top && event.clientY <= box.bottom;
    if (!inside) nav.dismiss(dialog, close);
  });
  dialog.addEventListener('cancel', event => { event.preventDefault(); nav.dismiss(dialog, close); });
}

document.addEventListener('keydown', event => {
  if (event.key !== 'Escape' || event.defaultPrevented || document.querySelector('dialog[open]')) return;
  event.preventDefault();
  goBack();
});

// Breadcrumbs for the pages below the vault: Private › Work › Bank login ›
// Versions. Each earlier place is a step back to it; folders only say
// where the entry sits. At phone width only Back and the parent show.
function crumbsOf(list) {
  const crumbs = [];
  list.forEach((step, index) => {
    if (step.place === 'vault') crumbs.push({text: vaultName(step.vault), index});
    else if (step.place === 'entry') {
      const parts = step.key.split('/');
      for (const folder of parts.slice(0, -1)) crumbs.push({text: folder});
      crumbs.push({text: parts.at(-1), index});
    } else if (step.place === 'versions') crumbs.push({text: 'History', index});
    else if (step.place === 'editor') {
      if (!step.key) crumbs.push({text: 'New entry', index});
      else {
        if (list[index - 1]?.place !== 'entry') for (const part of step.key.split('/')) crumbs.push({text: part});
        crumbs.push({text: 'Edit', index});
      }
    } else if (step.label) crumbs.push({text: step.label, index});
  });
  return crumbs;
}
function renderCrumbs() {
  const list = pages();
  // The layout follows the place: at phone width a page below the vault
  // takes the whole window, and the tree waits behind Back.
  document.body.dataset.place = list.length > 1 ? 'inside' : list[0]?.place ?? 'welcome';
  const shown = list.length > 1 && list[0].place === 'vault';
  $('crumbs').hidden = !shown;
  if (!shown) { $('crumb-trail').replaceChildren(); return; }
  const crumbs = crumbsOf(list);
  const parent = crumbs.slice(0, -1).findLast(crumb => crumb.index !== undefined);
  $('crumb-trail').replaceChildren(...crumbs.map((crumb, position) => {
    const item = element('li', null, crumb === parent ? 'crumb parent' : 'crumb');
    // Each step after the first opens with its separator, an element of its
    // own with plain generated text, which every webview draws (the
    // alternative-text form of `content` is one some do not read), and
    // screen readers skip.
    if (position > 0) {
      const separator = element('span', null, 'crumb-sep');
      separator.setAttribute('aria-hidden', 'true');
      item.append(separator);
    }
    if (position === crumbs.length - 1) {
      item.classList.add('current');
      item.append(element('span', crumb.text, 'crumb-text'));
      item.lastChild.setAttribute('aria-current', 'page');
    } else if (crumb.index !== undefined) {
      item.append(button(crumb.text, () => backTo(crumb.index), 'quiet crumb-link'));
    } else {
      item.append(element('span', crumb.text, 'crumb-text'));
    }
    return item;
  }));
}
$('back').onclick = goBack;

// A menu under its button: arrow keys move through its items, Escape and
// Tab close it, choosing an item or pressing outside closes it. `opened`
// runs as it opens, to draw its items afresh. Answers its close.
function menuButton(opener, menu, {opened = () => {}} = {}) {
  const items = () => [...menu.querySelectorAll('[role^=menuitem]')].filter(item => !item.hidden && !item.disabled);
  function close({focus = false} = {}) {
    if (menu.hidden) return;
    menu.hidden = true;
    opener.setAttribute('aria-expanded', 'false');
    if (focus) opener.focus();
  }
  function open(first = true) {
    opened();
    menu.hidden = false;
    opener.setAttribute('aria-expanded', 'true');
    const shown = items();
    (first ? shown[0] : shown.at(-1))?.focus();
  }
  opener.addEventListener('click', () => { if (menu.hidden) open(); else close({focus: true}); });
  opener.addEventListener('keydown', event => {
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') { event.preventDefault(); open(event.key === 'ArrowDown'); }
  });
  menu.addEventListener('keydown', event => {
    const shown = items();
    const index = shown.indexOf(document.activeElement);
    const move = to => { event.preventDefault(); shown[(to + shown.length) % shown.length]?.focus(); };
    switch (event.key) {
      case 'ArrowDown': move(index + 1); break;
      case 'ArrowUp': move(index - 1); break;
      case 'Home': move(0); break;
      case 'End': move(shown.length - 1); break;
      case 'Escape': event.preventDefault(); close({focus: true}); break;
      case 'Tab': close(); break;
      default:
    }
  });
  menu.addEventListener('click', event => { if (event.target.closest('[role^=menuitem]')) close(); }, {capture: true});
  const wrap = opener.closest('.menu-wrap');
  document.addEventListener('pointerdown', event => {
    if (!menu.hidden && !wrap.contains(event.target)) close();
  });
  return close;
}

window.closeMenu = () => { window.closeVaultMenu?.(); window.closeFolderMenu?.(); };
