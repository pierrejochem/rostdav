// Tests for static/phone.js, the poller of the phone sign-in page. Run with `node --test
// crates/rostdav-web/tests/js/phone.test.mjs` (no dependencies). The script runs in a sandbox with a fake page:
// one waiting area, the finish form, fetch, location and setInterval.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const SOURCE = readFileSync(new URL("../../static/phone.js", import.meta.url), "utf8");

function page(attrs, replies) {
  const box = {
    getAttribute: (k) => (k in attrs ? attrs[k] : null),
  };
  const page = { submitted: 0, fetches: 0, href: "/login/2fa/phone", tick: null };
  const form = { submit: () => { page.submitted += 1; } };
  const fetch = () => {
    page.fetches += 1;
    const r = replies.shift() ?? { status: 200, body: { status: "pending" } };
    if (r.network) return Promise.reject(new Error("offline"));
    return Promise.resolve({
      ok: r.status >= 200 && r.status < 300,
      status: r.status,
      json: () => Promise.resolve(r.body),
    });
  };
  const location = {
    get href() { return page.href; },
    set href(v) { page.href = v; },
  };
  const window = { fetch };
  const sandbox = {
    window,
    fetch,
    location,
    document: {
      querySelector: () => box,
      getElementById: (id) => (id === attrs["data-finish-form"] ? form : null),
    },
    setInterval: (fn) => { page.tick = fn; return 1; },
  };
  vm.runInNewContext(SOURCE, sandbox);
  return page;
}

const BROWSER = {
  "data-status-url": "/login/2fa/phone/status?id=ch_1",
  "data-finish-form": "phone-finish",
  "data-back-url": "/login/2fa",
  "data-login-url": "/login",
};

async function poll(p, times = 1) {
  for (let i = 0; i < times; i += 1) {
    p.tick();
    await new Promise((r) => setImmediate(r));
  }
}

test("an approval submits the finish form once", async () => {
  const p = page(BROWSER, [{ status: 200, body: { status: "approved" } }]);
  await poll(p, 3);
  assert.equal(p.submitted, 1);
  assert.equal(p.fetches, 1);
});

test("a denied request goes back to the second step", async () => {
  const p = page(BROWSER, [{ status: 200, body: { status: "denied" } }]);
  await poll(p, 2);
  assert.equal(p.href, "/login/2fa");
  assert.equal(p.fetches, 1);
});

test("an expired sign-in ticket (401) goes to the sign-in page and stops polling", async () => {
  const p = page(BROWSER, [{ status: 401 }]);
  await poll(p, 3);
  assert.equal(p.href, "/login");
  assert.equal(p.fetches, 1);
});

test("a challenge that is gone (404 or 410) goes back to the second step and stops polling", async () => {
  for (const status of [404, 410]) {
    const p = page(BROWSER, [{ status }]);
    await poll(p, 3);
    assert.equal(p.href, "/login/2fa", `status ${status}`);
    assert.equal(p.fetches, 1, `status ${status}`);
  }
});

test("without a sign-in address a 401 goes to /login", async () => {
  const { "data-login-url": _, ...attrs } = BROWSER;
  const p = page(attrs, [{ status: 401 }]);
  await poll(p, 2);
  assert.equal(p.href, "/login");
});

test("a server or network error keeps polling", async () => {
  const p = page(BROWSER, [{ status: 500 }, { network: true }, { status: 200, body: { status: "approved" } }]);
  await poll(p, 3);
  assert.equal(p.fetches, 3);
  assert.equal(p.submitted, 1);
  assert.equal(p.href, "/login/2fa/phone");
});
