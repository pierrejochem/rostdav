// Tests for static/move.js, drag and drop move on the Files page. Run with `node --test
// crates/rostdav-web/tests/js/move.test.mjs` (no dependencies). The script runs in a sandbox with a
// fake page: document-level listeners, rows and breadcrumbs as plain objects, fetch and location.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const SOURCE = readFileSync(new URL("../../static/move.js", import.meta.url), "utf8");
const MIME = "application/x-rostdav-path";

function page(reply) {
  const listeners = {};
  const classes = new Set();
  const state = { calls: [], href: "/files", reloaded: 0, status: "", cardHidden: true };
  const el = (match) => ({
    closest: (sel) => (match[sel] ? match[sel] : null),
    classList: { add: (c) => classes.add(c), remove: (c) => classes.delete(c) },
    getAttribute: (k) => match.attrs?.[k] ?? null,
  });
  const document = {
    documentElement: { lang: "en" },
    addEventListener: (n, f) => { listeners[n] = f; },
    getElementById: (id) => {
      if (id === "upload-form") return { elements: { csrf: { value: "tok" } } };
      if (id === "upload-status") return { set textContent(v) { state.status = v; } };
      if (id === "upload-card") return { set hidden(v) { state.cardHidden = v; } };
      return null;
    },
  };
  const fetch = (url, opts) => {
    state.calls.push({ url, body: JSON.parse(opts.body), headers: opts.headers });
    return Promise.resolve({
      type: "basic",
      ok: reply.status < 300,
      status: reply.status,
      json: () => Promise.resolve(reply.body ?? {}),
    });
  };
  const location = {
    get href() { return state.href; },
    set href(v) { state.href = v; },
    reload: () => { state.reloaded += 1; },
  };
  const sandbox = { document, window: { fetch }, fetch, location, encodeURIComponent, decodeURIComponent, JSON };
  vm.runInNewContext(SOURCE, sandbox);
  return { listeners, state, el, classes };
}

function row(p, kind, path) {
  const r = p.el({ attrs: { "data-path": path } });
  const self = {
    ...r,
    closest: (sel) => {
      if (sel === "tr[data-path][draggable]") return self;
      if (sel === "tr[data-kind=dir][data-path]") return kind === "dir" ? self : null;
      if (sel === "tr") return self;
      return null;
    },
  };
  return self;
}

function crumb(p, href) {
  const self = {
    classList: { add: (c) => p.classes.add(c), remove: (c) => p.classes.delete(c) },
    getAttribute: (k) => (k === "href" ? href : null),
    closest: (sel) => (sel === ".crumbs a" ? self : null),
  };
  return self;
}

// Like a browser: the types list follows what was set during dragstart; files from the
// computer (`files = true`) list "Files" and nothing of ours.
function transfer(path, files = false) {
  const data = {};
  if (path !== undefined) data[MIME] = path;
  return {
    get types() { return files ? ["Files"] : Object.keys(data); },
    setData: (k, v) => { data[k] = v; },
    getData: (k) => data[k] ?? "",
  };
}

const tick = () => new Promise((r) => setImmediate(r));

test("dropping a file on a folder row moves it", async () => {
  const p = page({ status: 200 });
  const file = row(p, "file", "Docs/a.txt");
  const dir = row(p, "dir", "Archive");
  const dt = transfer();
  p.listeners.dragstart({ target: file, dataTransfer: dt });
  assert.equal(dt.getData(MIME), "Docs/a.txt");
  let prevented = 0;
  const ev = { target: dir, dataTransfer: dt, preventDefault: () => { prevented += 1; } };
  p.listeners.dragover(ev);
  assert.equal(prevented, 1);
  assert.ok(p.classes.has("drop-target"));
  p.listeners.drop(ev);
  await tick();
  assert.deepEqual(p.state.calls[0].body, { from: "Docs/a.txt", to: "Archive" });
  assert.equal(p.state.calls[0].headers["X-CSRF-Token"], "tok");
  assert.equal(p.state.reloaded, 1);
  assert.ok(!p.classes.has("drop-target"));
});

test("a breadcrumb is a target; the top one means the root", async () => {
  const p = page({ status: 200 });
  const dt = transfer("A/B/c.txt");
  p.listeners.drop({ target: crumb(p, "/files/A"), dataTransfer: dt, preventDefault() {} });
  p.listeners.drop({ target: crumb(p, "/files"), dataTransfer: dt, preventDefault() {} });
  await tick();
  assert.deepEqual(p.state.calls.map((c) => c.body.to), ["A", ""]);
});

test("onto itself or into the folder it is in does nothing", async () => {
  const p = page({ status: 200 });
  const dt = transfer("Docs/a.txt");
  p.listeners.drop({ target: crumb(p, "/files/Docs"), dataTransfer: dt, preventDefault() {} });
  p.listeners.drop({ target: row(p, "dir", "Docs/a.txt"), dataTransfer: dt, preventDefault() {} });
  await tick();
  assert.equal(p.state.calls.length, 0);
});

test("files dragged in from the computer are left to the upload script", async () => {
  const p = page({ status: 200 });
  let prevented = 0;
  const ev = { target: row(p, "dir", "Archive"), dataTransfer: transfer(undefined, true), preventDefault: () => { prevented += 1; } };
  p.listeners.dragover(ev);
  p.listeners.drop(ev);
  await tick();
  assert.equal(prevented, 0);
  assert.equal(p.state.calls.length, 0);
});

test("a taken name goes to the server page that asks before replacing", async () => {
  const p = page({ status: 409, body: { error: "exists" } });
  p.listeners.drop({ target: row(p, "dir", "Archive"), dataTransfer: transfer("Docs/a b.txt"), preventDefault() {} });
  await tick();
  assert.equal(p.state.href, "/action/move?path=Docs%2Fa%20b.txt&dest=Archive");
  assert.equal(p.state.reloaded, 0);
});

test("a refusal is said, not hidden", async () => {
  const p = page({ status: 403, body: { error: "forbidden" } });
  p.listeners.drop({ target: row(p, "dir", "Archive"), dataTransfer: transfer("Docs/a.txt"), preventDefault() {} });
  await tick();
  assert.equal(p.state.status, "You may not move that here.");
  assert.equal(p.state.cardHidden, false);
});
