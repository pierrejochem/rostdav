// Sign-in with the RustMFA phone: asks the server every two seconds whether the phone has
// answered. <div data-status-url="…" data-finish-form="id" data-back-url="…" data-login-url="…"> marks the
// waiting area. When the answer is "approved" the page submits the finish form; when it was denied
// or has expired, or the request is gone (404, 410), the page goes back to the second step. When
// the sign-in itself has run out (401) it goes to the sign-in page. A server or network error is
// tried again. Without this script the form's button does the same.
(function () {
  "use strict";
  var box = document.querySelector("[data-status-url]");
  if (!box || !window.fetch) return;
  var url = box.getAttribute("data-status-url");
  var form = document.getElementById(box.getAttribute("data-finish-form"));
  var back = box.getAttribute("data-back-url") || "/login/2fa";
  var login = box.getAttribute("data-login-url") || "/login";
  var done = false;
  function leave(to) { done = true; location.href = to; }
  function poll() {
    if (done) return;
    fetch(url, { credentials: "same-origin", cache: "no-store" })
      .then(function (r) {
        if (done) return null;
        if (r.status === 401) { leave(login); return null; }
        if (r.status === 404 || r.status === 410) { leave(back); return null; }
        return r.ok ? r.json() : null;
      })
      .then(function (j) {
        if (!j || done) return;
        if (j.status === "approved") { done = true; if (form) form.submit(); }
        else if (j.status === "denied" || j.status === "expired") leave(back);
      })
      .catch(function () {});
  }
  setInterval(poll, 2000);
})();
