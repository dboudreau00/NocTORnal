/* The request layer: CSRF and account headers, api(), problem+json handling and the end of a session. */

import {
  $, ANOTHER_ACCOUNT_REFUSED, API, ApiError, CSRF_COOKIE, CSRF_HEADER, EXPECTED_USER_HEADER,
  setMsg, show, state,
} from './core.js';
import { banner } from './failures.js';
import { dropFlights, shared } from './flights.js';
import { CASE_READ_ONLY_TITLE, caseTurnedReadOnly, selectTab } from './cases.js';
import { stopGraph } from './sociogram.js';
import { hideCaseChrome, renderHeaderRole } from './caseview.js';
import { closePalette } from './palette.js';
import { closeTour } from './tour.js';
import { disconnectLive, forgetHeldLive } from './live.js';
import {
  SESSION, noteSessionActivity, rememberResume, sessionBanner, sessionLapsed, stopSessionClock,
} from './session.js';

export async function problemOf(res) {
  try {
    const body = await res.json();
    return {
      title: body.title || ('HTTP ' + res.status),
      detail: body.detail || '',
      /* The problem `type`, for a refusal the console must act on rather than print, such as
         sign-in's password-change-required. */
      type: body.type || '',
    };
  } catch (_e) {
    return { title: 'HTTP ' + res.status, detail: res.statusText || '' };
  }
}

/* ── the request indicator ─────────────────────────────────────────────
 *
 * Driven by an in-flight counter in `api()`, so every fetch is covered with no per-pane change.
 * It appears only after 180ms: most local requests finish in under 30ms, and a bar that flashes
 * on every one trains people to ignore it on the request that takes four seconds.
 */
let _inflight = 0;

let _busyTimer = null;

function _busy(delta) {
  _inflight = Math.max(0, _inflight + delta);
  const bar = $('busy');
  if (!bar) return;                       // login screen: no workspace yet
  if (_inflight > 0) {
    if (_busyTimer === null) {
      _busyTimer = setTimeout(() => { bar.hidden = false; }, 180);
    }
    return;
  }
  if (_busyTimer !== null) { clearTimeout(_busyTimer); _busyTimer = null; }
  bar.hidden = true;
}

/** The readable CSRF cookie, or null when the browser holds none -- which
 *  is also how the console learns that a Secure cookie was refused (plain
 *  HTTP from a non-localhost address) and falls back to the bearer. */
export function csrfCookie() {
  for (const part of document.cookie.split(';')) {
    const [k, ...rest] = part.trim().split('=');
    if (k === CSRF_COOKIE) return rest.join('=') || null;
  }
  return null;
}

/* A lapsed session is not signed in, though the app stays on screen behind the sign-in sheet:
   the palette, the shortcuts and the live reconnect ask this, and none may act for a session
   the server has ended. */
export function signedIn() { return !!state.userId && !SESSION.lapsed; }

/** Which credential a request carries, decided in one place for `api()`.
 *
 *  Cookie session first: the browser attaches `__Host-session` itself, and an unsafe method
 *  copies the CSRF cookie into the header the server demands. The in-memory bearer is used only
 *  when no CSRF cookie exists (the browser refused the Secure pair) or when a caller forces it:
 *  the `#token=` exchange, which must present the new token, not the tab's cookie session. */
export function authHeaders(method, forceBearer) {
  const headers = {};
  if (forceBearer) {
    headers['Authorization'] = 'Bearer ' + forceBearer;
    return headers;
  }
  const csrf = csrfCookie();
  if (csrf) {
    if (!/^(GET|HEAD|OPTIONS)$/i.test(method || 'GET')) headers[CSRF_HEADER] = csrf;
  } else if (state.token) {
    headers['Authorization'] = 'Bearer ' + state.token;
  }
  return headers;
}

/** `authHeaders` for a request sent as the analyst `userId`, named in `x-expected-user`: the
 *  server refuses it (409, `ANOTHER_ACCOUNT_REFUSED`) when the session the browser holds is
 *  anyone else's, and refuses an unsafe cookie request that names nobody. Not for /auth/me,
 *  which asks who the browser holds. */
export function headersAs(method, userId) {
  const headers = authHeaders(method);
  if (userId) headers[EXPECTED_USER_HEADER] = userId;
  return headers;
}

/* The account a request goes out as is the browser's cookie pair, which a sign-in in any tab
 * replaces, and the server binds the request to whoever that pair names. `SESSION.csrf` is the
 * readable half as it stood when this tab took on the account it shows. A request that finds
 * another value asks /auth/me who the browser holds now before it is sent: the same analyst (a
 * sign-in renewed in another tab) is adopted, anyone else ends this tab's workspace and nothing
 * is sent, so a tab never acts as an account it does not show. One check answers every request
 * waiting on it. */
let _cookieOwnerCheck = null;

export async function confirmCookieAccount() {
  const held = csrfCookie();
  /* No pair at all (signed out elsewhere): the request carries no cookie account, only this
     tab's own bearer if it has one, and a 401 says the rest. */
  if (!SESSION.userId || held === null || held === SESSION.csrf) return;
  if (!_cookieOwnerCheck) {
    _cookieOwnerCheck = (async () => {
      const asked = csrfCookie();
      const me = await api('/auth/me');
      if (me && me.user_id === SESSION.userId) {
        if (csrfCookie() === asked) SESSION.csrf = asked;
        return true;
      }
      return false;
    })().finally(() => { _cookieOwnerCheck = null; });
  }
  if (await _cookieOwnerCheck) {
    /* The pair moved again while the check was out: ask once more. */
    if (csrfCookie() !== SESSION.csrf) await confirmCookieAccount();
    return;
  }
  endForAnotherAccount();
  const err = new ApiError(401, ANOTHER_ACCOUNT_TITLE, ANOTHER_ACCOUNT_DETAIL);
  err.handled = true;
  throw err;
}

/* This tab's workspace ends, and the other account's cookies stay: asked by
   `confirmCookieAccount`, or answered by the server when the pair moved after the question. */
export function endForAnotherAccount() {
  if (SESSION.userId) {
    endSession(ANOTHER_ACCOUNT_TITLE, ANOTHER_ACCOUNT_DETAIL, false, true);
  }
}

const ANOTHER_ACCOUNT_TITLE = 'Signed in as another account in this browser';

const ANOTHER_ACCOUNT_DETAIL =
  'Another tab signed this browser in as a different account, so nothing '
  + 'more was sent from this one. Sign in again to carry on here.';

/** One request, answered with the parsed body or thrown as an `ApiError`.
 *
 *  Reads that overlap share one round trip (`flights.js`): two panes asking for the same path
 *  while the first request is out get the same answer, each its own copy. A write ends every
 *  shared read, before it is sent and again when it is answered, so no read begun after a write
 *  can join one begun before it. Only a plain read made as the signed-in analyst is shared; a
 *  request that carries its own bearer, headers or body is always sent. */
export async function api(path, options) {
  const o = options || {};
  const method = String(o.method || 'GET').toUpperCase();
  if (method === 'GET') {
    return sharesRead(path, o)
      ? shared(path + '\n' + (SESSION.userId || ''), () => send(path, o))
      : send(path, o);
  }
  if (method === 'HEAD' || method === 'OPTIONS') return send(path, o);
  dropFlights();
  try {
    return await send(path, o);
  } finally {
    dropFlights();
  }
}

/** Whether a GET may join a request already out for the same path. Not the credential checks
 *  (`/auth/me`, a forced bearer), which judge the credential rather than read data, and not a
 *  request with any option but its method. */
function sharesRead(path, o) {
  return !o.bearer && path !== '/auth/me' && !_CREDENTIAL_CHECKS.has(path)
    && Object.keys(o).every((key) => key === 'method');
}

async function send(path, o) {
  const asAnalyst = !o.bearer && path !== '/auth/me' && !_CREDENTIAL_CHECKS.has(path);
  if (asAnalyst) await confirmCookieAccount();
  const headers = asAnalyst ? headersAs(o.method || 'GET', SESSION.userId)
    : authHeaders(o.method || 'GET', o.bearer);
  /* Extra headers a caller names itself (the first-run setup token). Applied
     over the credential headers, never instead of them. */
  if (o.headers) Object.assign(headers, o.headers);
  let body;
  if (o.form) {
    body = o.form;                       // let the browser set the boundary
  } else if (o.json !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(o.json);
  }
  _busy(+1);
  try {
    return await _fetch(path, o, headers, body);
  } catch (err) {
    /* Which request, so `fail` can say what failed and whether a reload would ask again. */
    if (err instanceof ApiError && !err.path) {
      err.path = path;
      err.method = String(o.method || 'GET').toUpperCase();
    }
    throw err;
  } finally {
    /* `finally`, so a throw cannot strand the indicator on. A busy bar
       that never clears is worse than none: it says the app is working
       when it has given up. */
    _busy(-1);
  }
}

/** The routes whose 401 judges the credential in the request (a wrong password, a stale
 *  hand-off token) and says nothing about the session this tab holds. `_fetch` ends the session
 *  on every other 401; ending it here would delete the readable CSRF cookie browser-wide and
 *  leave every tab able to read but not write or sign out. `test_ui_invariants` holds this set
 *  to the routes `routers/auth.py` defines. */
const _CREDENTIAL_CHECKS = new Set(['/auth/login', '/auth/cookie']);

async function _fetch(path, o, headers, body) {
  let res;
  const sentAt = Date.now();
  try {
    /* `same-origin`: the session cookie must travel, and nothing here ever
       talks to another origin (the CSP's connect-src 'self' would refuse
       it anyway). The one cross-origin request, the sample download,
       does not come through here: see `fetchFromSampleOrigin`. */
    res = await fetch(API + path, { method: o.method || 'GET', headers, body,
                                    credentials: 'same-origin' });
  } catch (_e) {
    throw new ApiError(0, 'Cannot reach the API',
      'The request did not complete. Check the API service and your network.');
  }
  /* Any answer but a 401 or a 429 (answered before the session is read) means the server slid
     the session's idle window, so the idle warning restarts, timed from when the request left. */
  if (res.status !== 401 && res.status !== 429) noteSessionActivity(sentAt);
  if (!res.ok) {
    const p = await problemOf(res);
    const err = new ApiError(res.status, p.title, p.detail);
    err.type = p.type || '';
    /* The read-only gate. The error still goes to the caller, whose form or banner shows the
       server's sentence; this only updates the workspace's read-only mode when the case was
       closed somewhere else. */
    if (res.status === 409 && p.title === CASE_READ_ONLY_TITLE) {
      caseTurnedReadOnly();
    }
    /* The server's answer to `confirmCookieAccount`'s question, when the pair moved after it was
       asked: the session is another account's, and nothing was done. */
    if (res.status === 409 && p.title === ANOTHER_ACCOUNT_REFUSED) {
      endForAnotherAccount();
      err.title = ANOTHER_ACCOUNT_TITLE;
      err.detail = ANOTHER_ACCOUNT_DETAIL;
      err.handled = true;
    }
    /* When to come back, as the refusal said it, so a caller (the metrics retry, say) can wait
       it out instead of guessing; read from the limiter's own words when the header is missing. */
    const retryAfter = retryAfterSeconds(res.headers.get('Retry-After'), p.detail);
    if (retryAfter !== null) err.retryAfter = retryAfter;
    /* A request that forces its own bearer (the `#token=` hand-off) judges that bearer, as the
       credential checks do, and says nothing about the session this tab holds. */
    if (res.status === 401 && !_CREDENTIAL_CHECKS.has(path) && !o.bearer) {
      if (state.userId && !state.booting && path !== '/auth/logout') {
        /* Mid-session: the app stays mounted under an in-place sign-in, and the error says what
           did not happen, so the form that raised it can show that next to itself. */
        const unsafe = !/^(GET|HEAD|OPTIONS)$/i.test(o.method || 'GET');
        sessionLapsed({ cause: 'server', unsafe, detail: p.detail });
        err.title = unsafe ? 'Not saved: your session had ended'
          : 'Not loaded: your session had ended';
        err.detail = unsafe
          ? 'Nothing was saved. Sign in again in the dialog, then repeat this.'
          : 'Sign in again in the dialog, then open this again.';
      } else {
        /* The sentence, not the server's terse reason ("no session token"). */
        endSession('Session ended', 'Your session has ended. Sign in again '
          + 'to continue.');
      }
      err.handled = true;          // the analyst has already been told
    }
    throw err;
  }
  if (res.status === 204) return null;
  const ct = res.headers.get('Content-Type') || '';
  return ct.includes('json') ? res.json() : res.text();
}

/** A path under the open case. */
export function cpath(suffix) { return '/cases/' + state.caseId + suffix; }

/* What a request was for, by its path: the banner's prefix, and the pane whose reload re-issues
 * it. The tab is named only where `selectTab` reloads that pane's reads, so a Retry genuinely
 * asks again; elsewhere there is no Retry rather than one that does nothing. First match wins,
 * so the specific paths come first. */
const REQUEST_LABELS = [
  [/^\/cases\/[^/]+\/proposals/, 'Triage queue', 'triage'],
  [/^\/cases\/[^/]+\/approvals/, 'Approvals', 'triage'],
  [/^\/notifications/, 'Inbox', 'inbox'],
  [/^\/ingest\/keys/, 'Ingest keys', 'feeds'],
  [/^\/ingest\/dead-letters/, 'Dead letters', 'feeds'],
  [/^\/ingest\/quarantine/, 'Unattached records', 'feeds'],
  [/^\/ingest\//, 'Ingest queue', 'feeds'],
  [/^\/cases\/[^/]+\/collection\//, 'Watch hits', 'feeds'],
  [/^\/collection\//, 'Collection', 'feeds'],
  [/^\/retention\//, 'Retention', 'governance'],
  [/^\/break-glass/, 'Break-glass', 'governance'],
  [/^\/audit\//, 'Audit', null],
  [/^\/samples/, 'Lab', 'samples'],
  [/^\/cases\/[^/]+\/deception\//, 'Deception', 'deception'],
  [/^\/cases\/[^/]+\/comms\//, 'Comms', 'comms'],
  [/^\/comms\//, 'Comms', null],
  [/^\/cases\/[^/]+\/(ach|assumptions)/, 'ACH', 'ach'],
  [/^\/cases\/[^/]+\/analytics/, 'Analysis', 'analytics'],
  [/^\/cases\/[^/]+\/report/, 'Report', null],
  [/^\/cases\/[^/]+\/(evidence|evidence-list)/, 'Exhibits', null],
  [/^\/cases\/[^/]+\/search/, 'Search', null],
  [/^\/admin\//, 'Administration', 'admin'],
  [/^\/cases\/[^/]+\/(graph|nodes|edges|assertions|merges|curation|proposals)/,
    'Case file', null],
  [/^\/cases/, 'Cases', null],
  [/^\/(auth|setup)\//, 'Session', null],
];

/** `[label, tab]` for a failed request, or null when nothing names it. */
function requestLabel(err) {
  const path = err && err.path ? String(err.path) : '';
  if (!path) return null;
  for (const [re, label, tab] of REQUEST_LABELS) {
    if (re.test(path)) return [label, tab];
  }
  return null;
}

/** Seconds until a refused request may be retried: the Retry-After header
 *  when it holds a number, else the "retry in Ns" the limiter writes into
 *  its detail. Null when neither says. */
function retryAfterSeconds(header, detail) {
  const h = Number(header);
  if (header !== null && header !== undefined && header !== ''
      && Number.isFinite(h) && h >= 0) return Math.ceil(h);
  const m = /retry in (\d+)\s*s/i.exec(detail || '');
  return m ? Number(m[1]) : null;
}

/** Report an unexpected failure in the banner stack, prefixed with what failed (`what`, when the
 *  caller knows better than the path); `retry` is offered as Retry. A failed read of the pane on
 *  screen is offered a reload of it; a write never is, as repeating it is the analyst's decision. */
export function fail(err, what, retry) {
  if (err && err.handled) return;
  const named = requestLabel(err);
  const label = what || (named ? named[0] : '');
  const lead = (t) => (label ? label + ': ' + t : t);
  /* A rate limit is advice with a time on it, not a failure: a warning that goes once that time
     has passed. */
  if (err instanceof ApiError && err.status === 429) {
    const wait = Number.isFinite(err.retryAfter) ? err.retryAfter : 10;
    banner(lead(err.title), err.detail, 'warn', (wait + 1) * 1000);
    return;
  }
  let again = retry || null;
  if (!again && named && named[1] && err instanceof ApiError
      && err.method === 'GET' && state.tab === named[1]
      && !$('view-workspace').hidden) {
    const tab = named[1];
    again = () => selectTab(tab);
  }
  const opts = again ? { retry: again } : undefined;
  if (err instanceof ApiError) {
    banner(lead(err.title), err.detail, undefined, opts);
  } else {
    banner(lead('Unexpected error'),
      err && err.message ? err.message : String(err), undefined, opts);
  }
}

/** A rejected submission belongs next to the form; anything else is a banner.
 *  problem+json `detail` is shown as the server wrote it — never embellished. */
export function inlineProblem(errBox, err) {
  if (err instanceof ApiError && err.status >= 400 && err.status < 500) {
    setMsg(errBox, err.detail || err.title);
  } else {
    fail(err);
  }
}

/* ── session ──────────────────────────────────────────────────────────── */

/** Drop to the sign-in form: after a 401 on any request that is not a credential check, a
 *  sign-out the server accepted, or `startApp` refusing a half session. The banner is suppressed
 *  while booting (a stale session on first load is expected) unless `evenWhileBooting` says the
 *  analyst must hear why, as for a half session the browser still holds.
 *
 *  An ending the analyst did not ask for (it has a title; a sign-out passes none) remembers
 *  where they were, for `startApp` to reopen if the same account signs back in. */
export function endSession(title, detail, evenWhileBooting, keepCookies) {
  if (title) rememberResume();
  state.token = null;
  state.userId = null;
  state.caseId = null;
  state.caseRec = null;
  /* The readable half is dropped here; the HttpOnly half can only be
     deleted by the server (logout does), and a session that 401'd is
     dead there already. Without this, `csrfCookie()` would keep steering
     requests down the cookie path against a session that is gone.
     `keepCookies`: the pair belongs to another account's live sign-in
     (`confirmCookieAccount`), which this tab must not break. */
  if (!keepCookies) {
    document.cookie = CSRF_COOKIE + '=; Max-Age=0; Path=/; Secure; SameSite=Strict';
  }
  closePalette();
  closeTour(false);
  stopGraph();
  /* Before the view swap. A socket left open on a dead session keeps a
     database connection LISTENing on the server for as long as the tab
     lives, and the reconnect loop would retry against a token that is
     gone — which reads as an attack in the audit log. */
  disconnectLive();
  forgetHeldLive();            // the next analyst inherits no held refetch
  /* Nor this analyst's work counts: the case list's "Waiting for you" column and the inbox
     badges are one person's. */
  state.waiting = null;
  state.inboxUnread = 0;
  state.inboxUrgent = 0;
  stopSessionClock();
  /* The case chrome goes with the case: whoever signs in next lands on the list, where Case,
     Share and Status would offer to act on nothing. */
  hideCaseChrome();
  state.clearance = null;
  renderHeaderRole();
  show($('view-app'), false);
  show($('view-login'), true);
  /* The form as well as its view: first run hides the form under its card, and a 401 after the
     card's own sign-in would leave an empty page. A first-run card still on screen keeps its
     place; its secrets are its own to keep. */
  if ($('setup-form').hidden && $('setup-done').hidden && $('setup-codes').hidden) {
    show($('login-form'), true);
  }
  /* On first load a stale token is expected, not news — boot() handles it. */
  if (title && (evenWhileBooting || !state.booting)) {
    sessionBanner(title, detail);
  }
  $('login-password').value = '';
  $('login-totp').value = '';
  /* The email is usually still filled in: the password is the next thing
     to type, so that is where the caret goes. */
  ($('login-email').value ? $('login-password') : $('login-email')).focus();
}

/** True when this tab holds a session it cannot drive: the HttpOnly cookie authenticates reads,
 *  but with no readable `__Host-csrf` and no in-memory token `authHeaders()` has nothing to put
 *  on an unsafe method, so every write is 403 and the server cannot be asked to sign out. Two
 *  callers must agree on it: `startApp` refuses to show the app, and `adoptSessionFromFragment`
 *  treats it as a session the hand-off may repair rather than one it must keep. */
export function halfSession() { return !csrfCookie() && !state.token; }

/* Said to the analyst, who has no shell on the server: the way on is to sign in, and the
   operator's recovery link is the runbook's business, not this banner's. */
export const HALF_SESSION_TITLE = 'Signed-in session cannot be used';

export const HALF_SESSION_DETAIL =
  'This browser kept only part of your sign-in, which is not enough to '
  + 'save anything or to sign out. Sign in again to replace it. If this '
  + 'keeps happening, ask your administrator.';
