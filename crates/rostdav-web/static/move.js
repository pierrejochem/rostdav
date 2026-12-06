// Move by drag and drop on the Files page: drag a row onto a folder row or onto a folder in
// the breadcrumb. Without this script the "Move to…" page does the same job. Text is only
// ever set with textContent.
(function () {
  "use strict";
  var DE = {
    "Your session has ended. Sign in again.": "Deine Sitzung ist beendet. Melde dich erneut an.",
    "You may not move that here.": "Das darfst du hier nicht verschieben.",
    "Could not move it.": "Das Verschieben ist fehlgeschlagen.",
    "Moved": "Verschoben"
  };
  var de = document.documentElement.lang === "de";
  function _(s) { return de && DE[s] ? DE[s] : s; }
  var MIME = "application/x-rostdav-path";
  var form = document.getElementById("upload-form");
  if (!form || !window.fetch) return;
  var csrf = form.elements.csrf.value;
  var note = document.getElementById("upload-status");

  var card = document.getElementById("upload-card");
  // the upload card is the page's one status line; it is hidden until there is something to say
  function say(text) {
    if (note) note.textContent = text;
    if (card) card.hidden = false;
  }
  function parent(p) { var i = p.lastIndexOf("/"); return i < 0 ? "" : p.slice(0, i); }
  function closest(el, sel) { return el && el.closest ? el.closest(sel) : null; }

  // The folder a drop target stands for, like "Docs/2026" ("" = the top); null = not a target.
  function targetOf(el) {
    var row = closest(el, "tr[data-kind=dir][data-path]");
    if (row) return row.getAttribute("data-path");
    var crumb = closest(el, ".crumbs a");
    if (crumb) {
      var href = crumb.getAttribute("href") || "";
      if (href === "/files") return "";
      if (href.indexOf("/files/") !== 0) return null;
      return href.slice(7).split("/").map(decodeURIComponent).join("/");
    }
    return null;
  }

  function dragging(ev) {
    var t = ev.dataTransfer && ev.dataTransfer.types;
    if (!t) return false;
    for (var i = 0; i < t.length; i++) if (t[i] === MIME) return true;
    return false;
  }

  var hot = null;
  function mark(el) {
    if (hot === el) return;
    if (hot) hot.classList.remove("drop-target");
    hot = el;
    if (hot) hot.classList.add("drop-target");
  }

  document.addEventListener("dragstart", function (ev) {
    var row = closest(ev.target, "tr[data-path][draggable]");
    if (!row || !ev.dataTransfer) return;
    ev.dataTransfer.setData(MIME, row.getAttribute("data-path"));
    ev.dataTransfer.effectAllowed = "move";
  });

  document.addEventListener("dragover", function (ev) {
    if (!dragging(ev)) return;
    var dest = targetOf(ev.target);
    if (dest === null) { mark(null); return; }
    ev.preventDefault();
    ev.dataTransfer.dropEffect = "move";
    mark(closest(ev.target, "tr") || closest(ev.target, ".crumbs a"));
  });

  document.addEventListener("dragleave", function (ev) {
    if (!closest(ev.relatedTarget, ".drop-target")) mark(null);
  });

  document.addEventListener("dragend", function () { mark(null); });

  document.addEventListener("drop", function (ev) {
    if (!dragging(ev)) return;
    mark(null);
    var dest = targetOf(ev.target);
    if (dest === null) return;
    ev.preventDefault();
    var from = ev.dataTransfer.getData(MIME);
    // onto itself, or into the folder it is in: nothing to do
    if (!from || from === dest || parent(from) === dest) return;
    move(from, dest);
  });

  function move(from, dest) {
    fetch("/web/move", {
      method: "POST",
      headers: { "X-CSRF-Token": csrf, "Content-Type": "application/json" },
      body: JSON.stringify({ from: from, to: dest }),
      credentials: "same-origin",
      redirect: "manual"
    }).then(function (r) {
      if (r.type === "opaqueredirect") { say(_("Your session has ended. Sign in again.")); return; }
      if (r.ok) { say(_("Moved")); location.reload(); return; }
      return r.json().catch(function () { return {}; }).then(function (b) {
        if (r.status === 409 && b.error === "exists") {
          // the name is taken: the server page asks before it replaces anything
          location.href = "/action/move?path=" + encodeURIComponent(from) + "&dest=" + encodeURIComponent(dest);
        } else if (r.status === 403) {
          say(_("You may not move that here."));
        } else {
          say(_("Could not move it."));
        }
      });
    }).catch(function () { say(_("Could not move it.")); });
  }
})();
