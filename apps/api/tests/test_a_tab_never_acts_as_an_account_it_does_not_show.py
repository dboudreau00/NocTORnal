"""A console tab never sends a request as an account it does not show.

The cookie pair is per browser, and a sign-in in any tab replaces it, while the server binds a request to
whoever the pair names. A tab still showing analyst A after another tab signed the browser in as B would
otherwise send A's next save with B's session and B's CSRF value, and the graph would record it as B's.
`api()`, and every request that fetches for itself, compares the readable half with the one this tab took on with its account and, when it moved,
asks /auth/me who the browser holds before anything is sent: the same analyst is adopted, anyone else
ends the tab's workspace without touching B's cookies, and nothing is sent.

Pure: the real `api`, `authHeaders`, `csrfCookie` and `confirmCookieAccount` run under Node against stubs
(skipped where Node is absent).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

APP_JS = (Path(__file__).resolve().parents[1] / "src" / "noctornal_api" / "http"
          / "static" / "app.js")


def _js() -> str:
    return APP_JS.read_text(encoding="utf-8")


def _fn(name: str) -> str:
    js = _js()
    m = re.search(rf"^(?:async )?function {re.escape(name)}\(", js, flags=re.M)
    assert m, f"app.js has no top-level function {name}"
    return js[m.start():js.index("\n}", m.start()) + 2]


def _const(name: str) -> str:
    js = _js()
    m = re.search(rf"^const {re.escape(name)} =[^;]*;\n", js, flags=re.M | re.S)
    assert m, f"app.js has no top-level const {name}"
    return m.group(0)


def _node() -> str | None:
    found = shutil.which("node")
    if found:
        return found
    default = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "nodejs" / "node.exe"
    return str(default) if default.exists() else None


def _run(source: str) -> dict:
    node = _node()
    if not node:
        pytest.skip("Node is not installed; the browser-side check needs it")
    out = subprocess.run([node, "-"], input=source, capture_output=True,
                         text=True, encoding="utf-8", timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def _harness() -> str:
    stubs = r"""
const CSRF_COOKIE = '__Host-csrf';
const CSRF_HEADER = 'x-csrf-token';
class ApiError extends Error {
  constructor(status, title, detail) { super(title); this.status = status;
    this.title = title; this.detail = detail || ''; }
}
const _CREDENTIAL_CHECKS = new Set(['/auth/login', '/auth/cookie']);
const document = { cookie: '' };
const state = { token: null };
const SESSION = { userId: null, csrf: null };
const sent = [];
const ended = [];
let browserHolds = null;
function _busy() {}
async function _fetch(path, o, headers) {
  sent.push({ path, method: o.method || 'GET', headers });
  if (path === '/auth/me') return { user_id: browserHolds };
  return null;
}
function endSession(title, detail, evenWhileBooting, keepCookies) {
  ended.push({ title, keepCookies: !!keepCookies });
  SESSION.userId = null;
}
"""
    names = ["csrfCookie", "authHeaders", "api", "confirmCookieAccount"]
    body = "".join(_fn(n) + "\n" for n in names)
    body += "let _cookieOwnerCheck = null;\n"
    body += _const("ANOTHER_ACCOUNT_TITLE") + _const("ANOTHER_ACCOUNT_DETAIL")
    return stubs + body


def test_a_tab_showing_one_analyst_does_not_save_as_another():
    source = _harness() + r"""
const save = { method: 'POST', json: { label: 'x' } };
const reset = (cookie, holds) => { sent.length = 0; ended.length = 0;
  document.cookie = '__Host-csrf=' + cookie; browserHolds = holds;
  SESSION.userId = 'analyst-a'; SESSION.csrf = 'csrf-a'; };
(async () => {
  const out = {};
  // Nothing moved: the save goes, with no question first.
  reset('csrf-a', 'analyst-a');
  await api('/cases/c1/nodes', save);
  out.unchanged = sent.map((s) => s.path);
  // Another tab signed the browser in as B: nothing is sent as B.
  reset('csrf-b', 'analyst-b');
  try { await api('/cases/c1/nodes', save); out.threw = null; }
  catch (e) { out.threw = { status: e.status, handled: !!e.handled }; }
  out.other = sent.map((s) => s.method + ' ' + s.path + ' ' + (s.headers['x-csrf-token'] || ''));
  out.ended = ended.slice();
  // The same analyst signed in afresh in another tab: adopted, and the save goes.
  reset('csrf-a2', 'analyst-a');
  await api('/cases/c1/nodes', save);
  out.renewed = sent.map((s) => s.method + ' ' + s.path + ' ' + (s.headers['x-csrf-token'] || ''));
  out.adopted = SESSION.csrf;
  await api('/cases/c1/nodes', save);
  out.afterAdopt = sent.length;
  process.stdout.write(JSON.stringify(out));
})();
"""
    got = _run(source)
    assert got["unchanged"] == ["/cases/c1/nodes"]
    assert not any(line.startswith("POST") for line in got["other"]), (
        "a tab showing analyst A sent a save with analyst B's session", got["other"])
    assert got["other"] == ["GET /auth/me "], got["other"]
    assert got["threw"] == {"status": 401, "handled": True}, got["threw"]
    assert got["ended"] == [{"title": "Signed in as another account in this browser",
                             "keepCookies": True}], got["ended"]
    assert got["renewed"] == ["GET /auth/me ", "POST /cases/c1/nodes csrf-a2"], got["renewed"]
    assert got["adopted"] == "csrf-a2"
    assert got["afterAdopt"] == 3, "the adopted pair is asked about again"


def test_the_tab_takes_on_the_pair_it_signed_in_with_and_keeps_anothers_cookies():
    start = _fn("startApp")
    assert "const csrfAsked = csrfCookie();" in start
    assert start.index("const csrfAsked = csrfCookie();") < start.index("await api('/auth/me')")
    assert "SESSION.csrf = csrfAsked;" in start
    end = _fn("endSession")
    assert "if (!keepCookies) {" in end, "ending this tab would delete another account's CSRF cookie"
    assert "await confirmCookieAccount();" in _fn("api")


def test_an_export_from_a_tab_showing_one_analyst_is_not_sent_as_another():
    """`exportExhibit` fetches the file itself rather than through `api()`, because the answer is
    bytes; it asks the same question first. An export started in a tab showing A after another tab
    signed the browser in as B sends nothing, writes no custody row in B's name, and ends the tab's
    workspace."""
    source = _harness() + _fn("exportExhibit") + r"""
const API = '/api/v1';
const window = { confirm: () => true };
const visibleText = (s) => s;
const caseToken = () => 1, caseChanged = () => false, stepUpStale = () => false;
const signedIn = () => true, confirmIdentity = async () => true;
const cpath = (s) => '/cases/c1' + s;
const raw = [];
async function fetch(url, init) {
  raw.push(init.method + ' ' + url + ' ' + ((init.headers || {})['x-csrf-token'] || ''));
  return { ok: true, status: 200, blob: async () => 'bytes' };
}
async function sessionRefusedRaw() { return false; }
const exportFileName = () => 'exhibit.bin';
const URL = { createObjectURL: () => 'blob:x', revokeObjectURL() {} };
const el = () => ({ click() {}, remove() {} });
document.body = { appendChild() {} };
function loadCustody() {}
(async () => {
  const out = {};
  const msg = {}, box = { hidden: true };
  document.cookie = '__Host-csrf=csrf-b'; browserHolds = 'analyst-b';
  SESSION.userId = 'analyst-a'; SESSION.csrf = 'csrf-a';
  await exportExhibit({ id: 'e1', title: 'x' }, msg, box);
  out.raw = raw.slice();
  out.asked = sent.map((s) => s.method + ' ' + s.path);
  out.ended = ended.slice();
  process.stdout.write(JSON.stringify(out));
})();
"""
    got = _run(source)
    assert got["raw"] == [], ("a tab showing analyst A exported as analyst B", got["raw"])
    assert got["asked"] == ["GET /auth/me"], got["asked"]
    assert got["ended"] == [{"title": "Signed in as another account in this browser",
                             "keepCookies": True}], got["ended"]


#: Raw fetches with the session that answer the question themselves: `_fetch` is `api()`'s own,
#: and the two others ask /auth/me and compare its user before they act on anything.
_ASK_THEMSELVES = {"_fetch", "liveSessionStillOurs", "revokeIfStillOurs"}


def test_every_raw_fetch_with_the_session_asks_first():
    js = _js()
    callers = set()
    for m in re.finditer(r"= await fetch\(API \+", js):
        start = max(js.rfind("\nfunction ", 0, m.start()),
                    js.rfind("\nasync function ", 0, m.start()))
        callers.add(re.match(r"\n(?:async )?function (\w+)", js[start:]).group(1))
    assert "exportExhibit" in callers, callers
    for name in sorted(callers - _ASK_THEMSELVES):
        body = _fn(name)
        assert "await confirmCookieAccount();" in body, f"{name} fetches as whoever the cookie holds"
        assert body.index("await confirmCookieAccount();") < body.index("fetch(API +"), name
