"""A console tab never sends a request as an account it does not show.

The cookie pair is per browser, and a sign-in in any tab replaces it, while the server binds a request to
whoever the pair names. A tab still showing analyst A after another tab signed the browser in as B would
otherwise send A's next save with B's session and B's CSRF value, and the graph would record it as B's.
`api()`, and every request that fetches for itself, compares the readable half with the one this tab took on with its account and, when it moved,
asks /auth/me who the browser holds before anything is sent: the same analyst is adopted, anyone else
ends the tab's workspace without touching B's cookies, and nothing is sent.

The pair can still move between the question and the send, so every request the tab makes as its
analyst names them in `x-expected-user`, and the server refuses it with 409 when the session is anyone
else's (`test_a_request_sent_for_another_account_pg.py`); the tab then ends its workspace as the
question would have.

Pure: the real `api`, `_fetch`, `authHeaders`, `headersAs`, `csrfCookie` and `confirmCookieAccount` run
under Node against stubs (skipped where Node is absent).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from console_source import console_source

APP_JS = (Path(__file__).resolve().parents[1] / "src" / "noctornal_api" / "http"
          / "static" / "app.js")


def _js() -> str:
    return console_source()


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
function shared(key, run) { return run(); }
function dropFlights() {}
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
    names = ["csrfCookie", "authHeaders", "headersAs", "api", "sharesRead", "send",
             "confirmCookieAccount",
             "endForAnotherAccount"]
    body = "".join(_fn(n) + "\n" for n in names)
    body += "let _cookieOwnerCheck = null;\n"
    body += "".join(_const(n) for n in ("ANOTHER_ACCOUNT_TITLE", "ANOTHER_ACCOUNT_DETAIL",
                                        "EXPECTED_USER_HEADER", "ANOTHER_ACCOUNT_REFUSED"))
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
    assert "await confirmCookieAccount();" in _fn("send")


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


def test_the_header_and_the_refusal_are_named_as_the_server_names_them():
    from noctornal_api.http import deps
    js = _js()
    assert f"const EXPECTED_USER_HEADER = '{deps.EXPECTED_USER_HEADER}';" in js
    assert f"const ANOTHER_ACCOUNT_REFUSED = '{deps.ANOTHER_ACCOUNT_TITLE}';" in js


def test_every_request_names_the_analyst_the_tab_shows():
    """Saves and reads alike, and after a renewed pair is adopted. The question itself (/auth/me)
    and the credential checks name nobody: they ask who the browser holds, or make it so."""
    source = _harness() + r"""
(async () => {
  const seen = () => sent.map((s) => [s.method + ' ' + s.path, s.headers['x-expected-user'] || null]);
  document.cookie = '__Host-csrf=csrf-a'; browserHolds = 'analyst-a';
  SESSION.userId = 'analyst-a'; SESSION.csrf = 'csrf-a';
  await api('/cases/c1/nodes', { method: 'POST', json: {} });
  await api('/cases/c1/graph');
  await api('/auth/me');
  await api('/auth/login', { method: 'POST', json: {} });
  const out = { first: seen() };
  sent.length = 0; document.cookie = '__Host-csrf=csrf-a2';
  await api('/cases/c1/nodes', { method: 'POST', json: {} });
  out.renewed = seen();
  process.stdout.write(JSON.stringify(out));
})();
"""
    got = _run(source)
    assert got["first"] == [["POST /cases/c1/nodes", "analyst-a"], ["GET /cases/c1/graph", "analyst-a"],
                            ["GET /auth/me", None], ["POST /auth/login", None]], got["first"]
    assert got["renewed"] == [["GET /auth/me", None], ["POST /cases/c1/nodes", "analyst-a"]], (
        got["renewed"])


def test_the_servers_refusal_ends_the_workspace_as_the_question_would():
    """The pair moved after the question was answered, so the request went with another account's
    session and the server refused it (409, `ANOTHER_ACCOUNT_REFUSED`). `_fetch` ends the tab's
    workspace as `confirmCookieAccount` does, leaving that account's cookies, and marks the error as
    told. A read-only case is a 409 too, and ends nothing."""
    source = r"""
const API = '/api/v1';
const CASE_READ_ONLY_TITLE = 'Case is read-only';
class ApiError extends Error {
  constructor(status, title, detail) { super(title); this.status = status;
    this.title = title; this.detail = detail || ''; }
}
const _CREDENTIAL_CHECKS = new Set(['/auth/login', '/auth/cookie']);
const state = { userId: 'analyst-a', booting: false };
const SESSION = { userId: 'analyst-a' };
const ended = [];
function endSession(title, detail, evenWhileBooting, keepCookies) {
  ended.push({ title, keepCookies: !!keepCookies });
  SESSION.userId = null;
}
function noteSessionActivity() {}
let turnedReadOnly = 0;
function caseTurnedReadOnly() { turnedReadOnly += 1; }
function retryAfterSeconds() { return null; }
function sessionLapsed() { throw new Error('not a lapse'); }
async function problemOf(res) { return res.problem; }
let answer = null;
async function fetch() { return answer; }
""" + _fn("_fetch") + _fn("endForAnotherAccount") + "".join(
        _const(n) for n in ("ANOTHER_ACCOUNT_TITLE", "ANOTHER_ACCOUNT_DETAIL",
                            "ANOTHER_ACCOUNT_REFUSED")) + r"""
const refusal = (title) => ({ ok: false, status: 409, headers: { get: () => null },
  problem: { title, detail: 'nothing was done' } });
(async () => {
  const out = {};
  answer = refusal(ANOTHER_ACCOUNT_REFUSED);
  try { await _fetch('/cases/c1/nodes', { method: 'POST' }, {}, undefined); out.err = null; }
  catch (e) { out.err = { status: e.status, title: e.title, handled: !!e.handled }; }
  out.ended = ended.slice();
  ended.length = 0; SESSION.userId = 'analyst-a';
  answer = refusal(CASE_READ_ONLY_TITLE);
  try { await _fetch('/cases/c1/nodes', { method: 'POST' }, {}, undefined); }
  catch (e) { out.readOnly = { handled: !!e.handled, ended: ended.length, turnedReadOnly }; }
  process.stdout.write(JSON.stringify(out));
})();
"""
    got = _run(source)
    assert got["err"] == {"status": 409, "title": "Signed in as another account in this browser",
                          "handled": True}, got["err"]
    assert got["ended"] == [{"title": "Signed in as another account in this browser",
                             "keepCookies": True}], got["ended"]
    assert got["readOnly"] == {"handled": False, "ended": 0, "turnedReadOnly": 1}, got["readOnly"]


def test_an_export_names_the_analyst_and_a_refusal_ends_the_workspace():
    """The export's own fetch names the analyst too; when the pair moved after its question, the
    server's refusal ends the workspace as `_fetch` does, and the export says it did not happen."""
    source = _harness() + _fn("exportExhibit") + r"""
const API = '/api/v1';
const window = { confirm: () => true };
const visibleText = (s) => s;
const caseToken = () => 1, caseChanged = () => false, stepUpStale = () => false;
const signedIn = () => true, confirmIdentity = async () => true;
const cpath = (s) => '/cases/c1' + s;
const raw = [];
async function fetch(url, init) {
  raw.push(init.method + ' ' + url + ' ' + ((init.headers || {})['x-expected-user'] || ''));
  return { ok: false, status: 409, problem: { title: ANOTHER_ACCOUNT_REFUSED,
    detail: 'nothing was done' } };
}
async function sessionRefusedRaw() { return false; }
async function problemOf(res) { return res.problem; }
const exportRefusalText = (status, p) => 'Not exported: ' + p.detail;
function loadCustody() {}
(async () => {
  const msg = {}, box = { hidden: true };
  document.cookie = '__Host-csrf=csrf-a'; browserHolds = 'analyst-a';
  SESSION.userId = 'analyst-a'; SESSION.csrf = 'csrf-a';
  await exportExhibit({ id: 'e1', title: 'x' }, msg, box);
  process.stdout.write(JSON.stringify({ raw, ended, said: msg.textContent }));
})();
"""
    got = _run(source)
    assert got["raw"] == ["POST /api/v1/cases/c1/evidence/e1/export analyst-a"], got["raw"]
    assert got["ended"] == [{"title": "Signed in as another account in this browser",
                             "keepCookies": True}], got["ended"]
    assert got["said"] == "Not exported: nothing was done", got["said"]
