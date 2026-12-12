/* The live channel: presence and reconnect. */

import { $, API, debounce, state } from './core.js';
import { dropFlights } from './flights.js';
import { authHeaders, signedIn } from './api.js';
import { loadCaseGraph, refreshSociogram } from './projection.js';
import { reloadRegisterIfShown } from './evidence.js';
import { inboxOnScreen, loadInbox, refreshInboxBadge, refreshWaiting } from './inbox.js';
import { loadTriage } from './triage.js';
import { SESSION, sessionLapsed, sessionRefusedRaw } from './session.js';

/* ── live change hints ────────────────────────────────────────────────
 *
 * The socket carries no case content: an event says "case X changed, kind node" and the client
 * refetches through the ordinary gated endpoints, so nothing here reasons about classifications
 * or compartments. It is optional: if the socket will not connect the analyst refreshes, and
 * the status dot says so rather than pretending to be live.
 */

let _ws = null;

let _wsRetry = 0;

let _wsTimer = null;

/** Coalesce a burst: a bulk import fires one event per statement, and refetching per event
 *  would turn somebody else's write into our own denial of service.
 *
 *  Both refetches check `signedIn()` when they fire, not only when scheduled: one landing after
 *  a sign-out would 401 into a "Session ended" banner over the sign-in form, and one under the
 *  lapsed sheet would re-report the lapse. */
const _refetchSoon = debounce(async () => {
  if (!state.caseId || !signedIn()) return;
  /* Somebody else wrote: a shared read still in flight may have left before the write. */
  dropFlights();
  try {
    await loadCaseGraph();
    await refreshSociogram();
    /* Another analyst's link or retraction changes what an exhibit backs. */
    await reloadRegisterIfShown();
  } catch (_e) {
    /* A failed refetch is not worth a banner: the next event or a manual
       refresh will pick it up, and the socket is a convenience. */
  }
}, 900);

/* A notification refreshes the open list as well as the badge, so the pane does not say
   "Nothing waiting." under a badge that says otherwise. */
const _badgeSoon = debounce(() => {
  if (!signedIn()) return;
  dropFlights();
  refreshInboxBadge();
  if (inboxOnScreen()) loadInbox();
}, 400);

/* The triage queue changed: a capture, a feed, a contact block, another analyst's disposition
   (`proposals.announce`). The Triage badge is the one signal that work is waiting. */
const _triageSoon = debounce(() => {
  if (!state.caseId || !signedIn()) return;
  dropFlights();
  loadTriage();
  refreshWaiting();
}, 400);

/* Presence. Every refetch above is a request nobody at this desk asked for, and every request
 * slides the session's idle window (`deps.current_user` on the server, `noteSessionActivity`
 * here), so other analysts' edits alone would keep an unattended console signed in.
 *
 * After five minutes with no key, click, wheel or pointer movement, a change is held and the
 * dot says so; the next input loads it and reopens a dropped socket, whose handshake slides
 * the session too. The idle expiry falls at most 35 minutes after the analyst left. */
const LIVE_AWAY_MS = 5 * 60 * 1000;

let _lastPresence = Date.now();

let _presenceWatched = false;

const _liveHeld = { graph: false, badge: false, triage: false, reconnect: false };

function liveAway() { return Date.now() - _lastPresence > LIVE_AWAY_MS; }

/** Once per page, from `startApp`. Window and capture phase, so the
 *  session sheets' key guards (`onSheetKey`, `keepKeysInSheet`) cannot
 *  hide a key from it. */
export function watchPresence() {
  if (_presenceWatched) return;
  _presenceWatched = true;
  for (const type of ['keydown', 'pointerdown', 'pointermove', 'wheel']) {
    window.addEventListener(type, notePresence, { capture: true, passive: true });
  }
}

function notePresence() {
  _lastPresence = Date.now();
  if (!_liveHeld.graph && !_liveHeld.badge && !_liveHeld.triage
      && !_liveHeld.reconnect) return;
  /* Kept through a lapse: the password typed into the sheet is presence,
     but the session behind it cannot answer until the sign-in lands. */
  if (!signedIn()) return;
  const held = { ..._liveHeld };
  forgetHeldLive();
  if (held.reconnect) connectLive();
  else if (_ws && _ws.readyState === 1) liveStatus('live');   // 1: OPEN
  /* A reopened socket refetches as well: whatever changed while it was
     down was never announced to this tab. */
  if (held.graph || held.reconnect) _refetchSoon();
  if (held.badge || held.reconnect) _badgeSoon();
  if (held.triage || held.reconnect) _triageSoon();
}

export function forgetHeldLive() {
  _liveHeld.graph = false;
  _liveHeld.badge = false;
  _liveHeld.triage = false;
  _liveHeld.reconnect = false;
}

/** One 'change' frame: refetch now, or hold it while nobody is here. */
function onLiveChange(msg) {
  const which = msg.kind === 'notification' ? 'badge'
    : msg.kind === 'proposal' ? 'triage' : 'graph';
  if (liveAway()) {
    _liveHeld[which] = true;
    liveStatus('away');
    return;
  }
  if (which === 'badge') _badgeSoon();
  else if (which === 'triage') _triageSoon();
  else _refetchSoon();
}

function liveStatus(state_) {
  const dot = $('live-dot');
  if (!dot) return;
  /* 'away' is drawn as 'off': the socket is up but nothing on screen moves until the analyst
     is back, and a lit dot over a stopped picture is the silent stop this dot exists to
     prevent. */
  dot.className = 'live-dot live-'
    + (state_ === 'away' || state_ === 'ended' ? 'off' : state_);
  dot.title = {
    live: 'Live. Changes to this case by other analysts arrive without a '
      + 'refresh.',
    connecting: 'Connecting to the live channel…',
    off: 'Not live. The console works normally; you will need to refresh '
      + 'to see another analyst\'s changes. This is a convenience, not a '
      + 'correctness feature.',
    away: 'Paused while nobody is using this console, so that it can still '
      + 'time out. Changes made meanwhile load on your next click, key press '
      + 'or mouse movement.',
    /* The server closed the socket because the session behind it ended. */
    ended: 'Signed out. Your session has ended, so nothing arrives live '
      + 'until you sign in again.',
  }[state_] || '';
}

/** The close reason `routers/live.py` sends when the session behind a
 *  socket has ended (`SESSION_ENDED_REASON`, held equal by a test). */
const LIVE_SESSION_ENDED = 'session ended';

/** A policy close that says the session behind the socket ended: the dot says signed out and
 *  the in-place sign-in is offered now, rather than a green "Live" lasting until a refetch 401s.
 *
 *  The socket authenticated with the cookie its upgrade carried, and a sign-in (a renewal, a
 *  step-up, another tab's) replaces that cookie while the old session lives on, so the close
 *  may be about a session this tab no longer uses. This tab's own session is asked first
 *  (`liveSessionStillOurs`): only a refused session, or one now another account's, is a lapse.
 *  A confirmed one gets the socket reopened, at most once a minute so a server that says both
 *  things cannot loop; one that could not be asked leaves the dot off. */
async function noteLiveSessionEnded(event) {
  if (!event || event.code !== 1008 || event.reason !== LIVE_SESSION_ENDED) return;
  if (!signedIn()) return;
  const who = SESSION.userId;
  const verdict = await liveSessionStillOurs(who);
  /* Signed out or handed to someone else while the check was out: whatever
     did that has already said so. */
  if (!state.userId || SESSION.userId !== who) return;
  if (verdict === false) {
    /* A 401 has already opened the in-place sign-in (`sessionRefusedRaw`);
       this names the reason on it, and on the dot. */
    liveStatus('ended');
    sessionLapsed({ cause: 'server', unsafe: false,
                    detail: 'your session ended while the console was open' });
    return;
  }
  if (verdict === null || !signedIn()) return;
  const now = Date.now();
  if (state.caseId && !_ws && now - _liveRelinkedAt > LIVE_RELINK_MS) {
    _liveRelinkedAt = now;
    connectLive();
  }
}

/** The least time between two socket reopenings `noteLiveSessionEnded`
 *  makes for a session the server says is alive. */
const LIVE_RELINK_MS = 60 * 1000;

let _liveRelinkedAt = 0;

/** Whether the session this tab holds still answers, for the same analyst: true, false (refused,
 *  or someone else's), or null when the server could not be asked. Raw and time-bounded, since
 *  only the dot waits on it, with the usual session bookkeeping (`sessionRefusedRaw`). */
async function liveSessionStillOurs(userId) {
  const signal = typeof AbortSignal === 'function'
    && typeof AbortSignal.timeout === 'function'
    ? AbortSignal.timeout(4000) : undefined;
  const sentAt = Date.now();
  try {
    const res = await fetch(API + '/auth/me', {
      headers: authHeaders('GET'), credentials: 'same-origin', signal });
    if (await sessionRefusedRaw(res, sentAt, null, '')) return false;
    if (res.status === 401) return false;
    if (!res.ok) return null;
    const me = await res.json();
    return !!userId && me.user_id === userId;
  } catch (_e) {
    return null;
  }
}

/** A sign-in replaced the session cookie: reopen this case's socket so it rides the new
 *  session, because the server checks the one it was opened on at every ping and closes it as
 *  ended. A socket held for an absent analyst (`_liveHeld.reconnect`) is left alone: it reopens
 *  on whatever cookie is current when they are back. */
export function relinkLive() {
  if (!state.caseId) return;
  if (_ws || _wsTimer) connectLive();
}

export function connectLive() {
  if (!window.WebSocket) { liveStatus('off'); return; }
  disconnectLive();
  liveStatus('connecting');
  const scheme = location.protocol === 'https:' ? 'wss:' : 'ws:';
  let ws;
  try {
    ws = new WebSocket(`${scheme}//${location.host}${API}/live`);
  } catch (_e) {
    liveStatus('off');
    return;
  }
  _ws = ws;

  ws.addEventListener('open', () => {
    /* The hello frame is required because the case id has nowhere else to go (without one it
       subscribes to notifications alone). The credential is the cookie the browser attached to
       the upgrade, which `_handshake` in `routers/live.py` prefers to the frame; `token` is sent
       only when this tab holds one, where the browser refused the Secure cookie pair (plain
       HTTP, non-localhost). Never the URL, which lands in proxy logs, history and Referer: a
       browser WebSocket has no header API, so the first frame is the only place left. */
    const hello = { case_id: state.caseId };
    if (state.token) hello.token = state.token;
    ws.send(JSON.stringify(hello));
  });

  ws.addEventListener('message', (event) => {
    let msg;
    try { msg = JSON.parse(event.data); } catch (_e) { return; }
    if (msg.type === 'ready') { _wsRetry = 0; liveStatus('live'); return; }
    if (msg.type !== 'change') return;
    onLiveChange(msg);
  });

  ws.addEventListener('close', (event) => {
    if (_ws !== ws) return;      // closed on purpose (`disconnectLive`)
    _ws = null;
    liveStatus('off');
    /* `1008` is the policy close for a bad token, a revoked assignment or a refused hello: the
       server has decided, and retrying looks like an attack in the audit log. Every other close
       (a dropped connection, a restart, a pre-accept refusal reported as 1006) reconnects with a
       backoff and gives up after a while. */
    if (event && event.code === 1008) return;
    /* The session, not the token: this asks whether there is still
       anything to reconnect FOR, and a null token stopped meaning "no
       session" when the socket started taking the cookie. */
    if (!signedIn() || _wsRetry >= 6) return;
    if (liveAway()) { _liveHeld.reconnect = true; return; }
    const delay = Math.min(30000, 1000 * Math.pow(2, _wsRetry));
    _wsRetry += 1;
    _wsTimer = setTimeout(connectLive, delay);
  });

  /* After the handler above, which has set the dot to off and stopped on
     the policy close: this one then says why, when the reason is that the
     session ended. */
  ws.addEventListener('close', noteLiveSessionEnded);

  ws.addEventListener('error', () => { /* `close` follows; handled there */ });
}

/** Close this tab's socket on purpose: a case switch (`connectLive`), a lapse, a sign-out.
 *  `_ws` is let go before the close, and the close handler ignores any socket that is no longer
 *  `_ws`: its close event arrives after the retry timer is cleared, and reconnecting it would
 *  loop, each handshake sliding the session so the console never idles out. The dot is set
 *  here because the handler skips these sockets. */
export function disconnectLive() {
  if (_wsTimer) { clearTimeout(_wsTimer); _wsTimer = null; }
  if (_ws) {
    const ws = _ws;
    _ws = null;
    try { ws.close(); } catch (_e) { /* already gone */ }
    liveStatus('off');
  }
}
