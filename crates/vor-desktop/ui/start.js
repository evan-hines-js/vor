'use strict';
// Each dialog closes the same ways (nav.js), each running its own cleanup.
dismissable($('share-dialog'), () => window.closeShare());
dismissable($('members-dialog'), () => window.closeMembers());
dismissable($('bridges-dialog'), () => window.closeBridges());
dismissable($('security-dialog'), () => window.closeSecurity());
dismissable($('computer-dialog'), () => window.closeComputer());
dismissable($('keys-dialog'), () => window.closeKeys());
dismissable($('history-dialog'), () => window.closeHistorySettings());
// Dismissing the question keeps the vault.
dismissable($('forget-dialog'), () => window.closeForget());
// Dismissing the warning keeps automatic downloads off.
dismissable($('auto-download-dialog'), () => $('auto-download-dialog').close());

// Local directory refresh only: `list` reads this device's state. Network
// exchange happens when the person presses Sync.
poll();
setInterval(poll, 1000);
