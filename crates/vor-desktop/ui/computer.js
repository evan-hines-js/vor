'use strict';
// "This computer", in the More menu: what this computer may write of Vor's
// memory to its disk, checked once each time a vault opens. When it can
// write it unencrypted, or slept before Vor finished locking, a banner
// says so until the vault locks.
const computerDialog = $('computer-dialog'), computerNote = $('computer-note');
let computerReport = null;

window.checkComputer = async () => {
  computerReport = await call({kind: 'computer_check'}, {background: true, report: quietly});
  const said = [computerReport?.sleep, computerReport?.exposed ? computerReport.summary : null].filter(Boolean);
  computerNote.textContent = said.join(' ');
  computerNote.hidden = !said.length;
};
window.clearComputer = () => {
  computerReport = null;
  computerNote.textContent = '';
  computerNote.hidden = true;
};
window.closeComputer = () => computerDialog.close();
$('close-computer').onclick = () => nav.dismiss(computerDialog, window.closeComputer);
$('this-computer').onclick = () => {
  $('computer-summary').textContent = computerReport?.summary ?? 'Vor could not check this computer when the vault opened.';
  $('computer-findings').replaceChildren(...(computerReport?.findings ?? []).map(text => element('li', text)));
  nav.overlay(computerDialog, window.closeComputer);
  $('close-computer').focus();
};
