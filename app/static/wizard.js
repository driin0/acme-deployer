// Shared device code polling for all M365 wizards.
// Configure via data attributes on <div id="wizard-config">:
//   data-poll-url  → endpoint returning {status: pending|complete|redeemed|error}
//   data-done-url  → URL to navigate to when auth completes
(function () {
  "use strict";
  var cfg = document.getElementById("wizard-config");
  var pollUrl = cfg && cfg.dataset.pollUrl;
  var doneUrl = cfg && cfg.dataset.doneUrl;
  var codeEl = document.getElementById("user-code");
  var verifLink = document.getElementById("verification-uri");
  var statusEl = document.getElementById("poll-status");
  var msWin = null;
  var done = false;

  if (verifLink && codeEl) {
    verifLink.addEventListener("click", function (e) {
      e.preventDefault();
      var code = (codeEl.textContent || "").trim();
      if (code && navigator.clipboard) {
        navigator.clipboard.writeText(code).catch(function () {});
      }
      // No "noopener" — we need the WindowProxy ref to auto-close the tab.
      msWin = window.open(verifLink.href, "_blank");
    });
  }

  function closeMsTab() {
    if (msWin && !msWin.closed) {
      try { msWin.close(); } catch (_) {}
    }
  }

  function poll() {
    if (done) return;
    fetch(pollUrl)
      .then(function (r) { return r.json(); })
      .then(function (data) {
        if (done) return;
        if (data.status === "complete" || data.status === "redeemed") {
          done = true;
          closeMsTab();
          window.location.href = doneUrl;
        } else if (data.status === "error") {
          done = true;
          if (statusEl) {
            statusEl.textContent = data.error_description || data.error || "Errore";
          }
        }
        // "pending" → keep polling
      })
      .catch(function () {});
  }

  setInterval(poll, 4000);
  setTimeout(poll, 1500);
})();