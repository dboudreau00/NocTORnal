/* Boot, the idle warning, in-place sign-in, resume and the account sheets. */

import {
  $, API, ApiError, LEGACY_TOKEN_STORAGE, clear, countOf, el, setMsg, show, state,
} from './core.js';
import {
  api, authHeaders, csrfCookie, endSession, fail, headersAs, inlineProblem, problemOf, signedIn,
} from './api.js';
import { banner, closeClause } from './failures.js';
import { discardPage, isPasswordChangeRequired, startApp } from './signin.js';
import { showCaseList } from './cases.js';
import { closePalette } from './palette.js';
import { closeTour } from './tour.js';
import { adoptSessionFromFragment, wire } from './wiring.js';
import { fmtClock, refreshGlassChip } from './glass.js';
import { connectLive, disconnectLive, relinkLive } from './live.js';
import { credCopyButton, probeFirstRun } from './firstrun.js';

export async function boot() {
  wire();
  /* A tab open across an upgrade may still hold an older build's bearer token in
     sessionStorage, readable by any script on the origin. Remove it; nothing reads it now. */
  try { sessionStorage.removeItem(LEGACY_TOKEN_STORAGE); } catch (_e) { /* storage blocked */ }
  const notice = await adoptSessionFromFragment();
  /* Always attempted: after a reload the session is the HttpOnly cookie, which this script
     cannot see, so /auth/me is the only way to learn whether one exists. `startApp` refuses a
     session without its readable half (`halfSession`), with its own banner. */
  let up = false;
  try {
    await startApp();
    up = true;
  } catch (_err) {
    /* No session, or a stale one: not an error worth a banner (the 401
       path already routed through endSession with `booting` set), just
       ask again. */
    state.token = null;
  }
  state.booting = false;
  if (!up) {
    show($('view-app'), false);
    show($('view-login'), true);
    $('login-email').focus();
  }
  /* After `booting` clears, so it is not suppressed; after the view is
     settled, so it lands next to the form or the app it is about. */
  if (notice) banner(notice.title, notice.detail, notice.kind);
  if (!up) probeFirstRun();
}

/* --- session: idle warning, in-place sign-in, resume ------------------
 *
 * The server ends a session after 30 minutes without a request and 12 hours after sign-in
 * (`security/sessions.py`). `noteSessionActivity` records every answered request and a
 * one-second clock warns five minutes before either limit. At the limit, or on a 401
 * mid-session, `sessionLapsed` puts a sign-in for the same account over the app, so the case,
 * pane, selection and form contents stay; if the app is torn down anyway, `rememberResume`
 * keeps the case and pane for the same analyst's next sign-in.
 *
 * Tabs share one cookie session, so they share activity over a BroadcastChannel: a tab behind
 * the one being worked in must not declare the session dead. The client never polls, because a
 * request to ask would itself slide the idle window.
 */
const IDLE_WARN_MS = 5 * 60 * 1000;

const RESUME_KEY = 'noctornal.resume';

export const SESSION = {
  lapsed: false,
  lapseUnsafe: false,     // a write failed because the session had ended
  lapseMissedRead: false, // a read failed because the session had ended
  serverEnded: false,     // the server has refused the session (a 401)
  mode: null,             // 'lapsed' | 'confirm' | 'renew' while the sheet is up
  userId: null,
  csrf: null,             // the readable cookie half this tab's account came with
  email: '',
  idleMs: 30 * 60 * 1000,
  hardAt: null,           // Date.now() at which the 12-hour limit falls
  stepUpUntil: null,      // Date.now() at which the step-up gate closes
  lastActivity: 0,
  said: '',               // what the idle warning last announced
  timer: null,
  banners: [],
  channel: null,
  lastBroadcast: 0,
  restoreFocus: null,
  confirmWaiters: [],
};

export function noteSessionActivity(at) {
  const when = at || Date.now();
  if (when > SESSION.lastActivity) SESSION.lastActivity = when;
  if (SESSION.channel && SESSION.userId && when - SESSION.lastBroadcast > 10000) {
    SESSION.lastBroadcast = when;
    try {
      SESSION.channel.postMessage({ t: 'activity', at: when, user: SESSION.userId });
    } catch (_e) { /* a closed channel is not worth a banner */ }
  }
}

/** What /auth/me says about the session, turned into this tab's clock. */
export function adoptSessionFacts(me) {
  SESSION.userId = me.user_id;
  SESSION.email = me.email || '';
  if (Number.isFinite(me.idle_timeout_seconds) && me.idle_timeout_seconds > 0) {
    SESSION.idleMs = me.idle_timeout_seconds * 1000;
  }
  /* Relative, not a timestamp: this computer's clock and the server's
     need not agree, and a countdown only needs the distance. */
  SESSION.hardAt = Number.isFinite(me.session_expires_in_seconds)
    ? Date.now() + me.session_expires_in_seconds * 1000 : null;
  adoptStepUp(me);
  SESSION.lapsed = false;
  SESSION.lapseUnsafe = false;
  SESSION.lapseMissedRead = false;
  SESSION.serverEnded = false;
  noteSessionActivity();
  renderAccountChip(me.recovery_codes_remaining);
  startSessionClock();
}

/** How long the step-up gate stays open, from an /auth/me answer (or a
 *  sibling tab's word, `seconds` alone). Unknown stays unknown (null): an
 *  older server that does not say leaves the 403 path to decide. */
function adoptStepUp(me, seconds) {
  const s = me ? me.step_up_fresh_seconds : seconds;
  if (Number.isFinite(s)) SESSION.stepUpUntil = Date.now() + s * 1000;
}

/** True when a step-up gated request would be refused now (with a 30-second margin for the
 *  request's own trip). Asking for the sign-in first spares a doomed request, which on
 *  POST /auth/recovery-codes spends a token of its rate limit even when refused. */
export function stepUpStale() {
  return SESSION.stepUpUntil !== null && Date.now() > SESSION.stepUpUntil - 30000;
}

function startSessionClock() {
  if (SESSION.timer) clearInterval(SESSION.timer);
  SESSION.timer = setInterval(tickSession, 1000);
  if (!SESSION.channel && typeof BroadcastChannel === 'function') {
    try {
      SESSION.channel = new BroadcastChannel('noctornal-session');
      SESSION.channel.addEventListener('message', onSessionMessage);
    } catch (_e) { SESSION.channel = null; }
  }
}

/** Clear the one-time secrets on screen that belong to the session that showed them: this
 *  analyst's new recovery codes (Account), and the password, TOTP secret and QR code an
 *  administrator was just issued for someone else (Admin), with which whoever holds them can
 *  choose that account's password. The Admin card is shown as well as emptied, because a lapse
 *  hides it (`sessionLapsed`) and the next card issued must be seen. First run's card has rules
 *  of its own (`forgetFirstRunSecrets`). */
export function clearSessionSecrets() {
  clear($('account-codes-out'));
  clear($('adm-creds'));
  show($('adm-creds'), true);
  /* And what was typed into Account's password form: a current password left in a hidden
     field is the next person's. */
  $('account-pw-current').value = '';
  $('account-pw-new').value = '';
  $('account-pw-again').value = '';
  $('account-pw-code').value = '';
  /* An ingest key issued on the Keys tab: the same one-time rule as the Admin card. */
  clear($('key-secret-out'));
}

export function stopSessionClock() {
  if (SESSION.timer) { clearInterval(SESSION.timer); SESSION.timer = null; }
  SESSION.userId = null;
  SESSION.lapsed = false;
  SESSION.lapseUnsafe = false;
  SESSION.lapseMissedRead = false;
  SESSION.serverEnded = false;
  SESSION.stepUpUntil = null;
  SESSION.mode = null;
  hideIdleWarning();
  show($('reauth-scrim'), false);
  /* The sheet is taken down here without `closeReauth`, so its fields are emptied here too. */
  $('reauth-password').value = '';
  $('reauth-totp').value = '';
  endReauthChange();                 // and a held one-time password
  show($('account-scrim'), false);
  clearSessionSecrets();             // secrets do not outlive the session
  SESSION.accountWasOpen = false;
  $('view-app').inert = false;
  window.removeEventListener('beforeunload', guardUnsaved);
  const waiters = SESSION.confirmWaiters.splice(0);
  for (const w of waiters) w(false);
}

function onSessionMessage(event) {
  const m = event && event.data;
  if (!m || m.user !== SESSION.userId) return;
  if (m.t === 'activity' && m.at > SESSION.lastActivity) {
    SESSION.lastActivity = m.at;
  } else if (m.t === 'renewed') {
    /* Another tab signed the same analyst in afresh. The cookie pair is per browser, so this
       tab already holds the new session, lapsed or not, and counts down its limits from now
       on. Any sheet open here is answered by that sign-in too. */
    adoptStepUp(null, m.stepUpIn);
    sessionRenewed(m.expiresIn);
    const waiters = SESSION.confirmWaiters.splice(0);
    for (const w of waiters) w(true);
  }
}

function fmtCountdown(ms) {
  const s = Math.max(0, Math.ceil(ms / 1000));
  return Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0');
}

function tickSession() {
  if (!SESSION.userId || SESSION.lapsed || state.booting) return;
  const now = Date.now();
  const idleLeft = SESSION.lastActivity + SESSION.idleMs - now;
  const hardLeft = SESSION.hardAt === null ? Infinity : SESSION.hardAt - now;
  const idle = idleLeft <= hardLeft;
  const left = Math.min(idleLeft, hardLeft);
  if (left <= 0) {
    sessionLapsed({ cause: idle ? 'idle' : 'absolute', unsafe: false });
    return;
  }
  const box = $('idle-warn');
  if (left > IDLE_WARN_MS) {
    if (!box.hidden || SESSION.said) hideIdleWarning();
    return;
  }
  $('idle-warn-text').textContent = idleWarningText(idle, fmtCountdown(left));
  show($('idle-stay'), idle);
  show($('idle-renew'), !idle);
  show(box, true);
  /* The seconds are for the eye. The alert region beside them is rewritten only when the whole
     minute changes, because a live region rewritten every second is read out every second.
     Written after the box is shown, so the region is in the tree when its text arrives. */
  const mins = Math.ceil(left / 60000);   // "under", so never an overstatement
  const said = idleWarningText(idle, mins <= 1 ? 'under a minute'
    : 'under ' + mins + ' minutes');
  if (said !== SESSION.said) {
    SESSION.said = said;
    $('idle-warn-say').textContent = said;
  }
}

function idleWarningText(idle, when) {
  return idle
    ? 'Your session ends in ' + when + ' without activity. Anything you '
      + 'have not saved stays on screen, but saving it after that needs a '
      + 'fresh sign-in.'
    : 'This session reaches its 12-hour limit in ' + when + '. Sign in '
      + 'again now to carry on without interruption.';
}

/** Take the warning down and forget what it announced, so the next one
 *  is announced afresh rather than matched against a stale sentence. */
function hideIdleWarning() {
  show($('idle-warn'), false);
  SESSION.said = '';
  $('idle-warn-say').textContent = '';
}

/** The session is over, or this tab believes it is: put the sign-in over the app instead of
 *  tearing the app down.
 *
 *  `cause` is 'server' for a 401, 'idle' or 'absolute' for this tab's own clock. Unlike
 *  `endSession`, this never deletes the readable CSRF cookie: it is per browser, and another tab
 *  may already have signed back in and set a new one, which deleting would leave a half session
 *  (`halfSession`). Leaving the sheet goes through `endSession`, which drops it. */
export function sessionLapsed(info) {
  if (info.unsafe) SESSION.lapseUnsafe = true;
  else if (info.cause === 'server') SESSION.lapseMissedRead = true;
  if (info.cause === 'server') {
    state.token = null;              // a bearer that 401'd is dead
    SESSION.serverEnded = true;      // so leaving has nothing to revoke
  }
  if (SESSION.lapsed) {
    if (SESSION.mode === 'lapsed') describeLapse(info);
    return;
  }
  SESSION.lapsed = true;
  SESSION.lapseCause = info.cause;
  /* The socket's reconnect loop would retry against a dead session, which
     reads as an attack in the audit log (see `endSession`). */
  disconnectLive();
  closePalette();
  show($('keys-scrim'), false);
  closeTour(false);
  /* Account is hidden, not cleared: a set of recovery codes on it that
     the analyst was still copying out comes back with the sheet after
     the in-place sign-in (`sessionRenewed`). */
  SESSION.accountWasOpen = !$('account-scrim').hidden;
  show($('account-scrim'), false);
  /* The Admin card of another account's one-time credentials is hidden: a lapse is usually an
     empty desk, and the scrim over the app is translucent. Hidden, not cleared: the same
     administrator signing back in gets it back (`sessionRenewed`), and anyone else never sees
     it (`clearSessionSecrets`). */
  show($('adm-creds'), false);
  hideIdleWarning();
  rememberResume();
  /* A reload now would throw away whatever is typed behind the sheet;
     the browser's own "leave this page?" is the last chance to say so. */
  window.addEventListener('beforeunload', guardUnsaved);
  openReauth('lapsed', info);
}

/** Why a session ended, from the server's terse reason, in words. The server's own words stay
 *  in the line's tooltip for anyone who must quote them. */
function lapseReason(detail) {
  const said = String(detail || '');
  if (/no session token/i.test(said)) {
    return 'Your session has ended: this browser no longer holds your '
      + 'sign-in, which happens when its cookies are cleared.';
  }
  if (/unknown user|no account/i.test(said)) {
    return 'Your session has ended: the account it belonged to no longer '
      + 'exists here. Ask an administrator.';
  }
  return 'Your session has ended: it expired, or it was signed out from '
    + 'another tab or by an administrator.';
}

function describeLapse(info) {
  const idleMin = Math.round(SESSION.idleMs / 60000);
  const reason = {
    idle: 'You were signed out after ' + idleMin + ' minutes without activity.',
    absolute: 'This session reached its 12-hour limit.',
  }[SESSION.lapseCause || info.cause] || lapseReason(info.detail);
  $('reauth-reason').textContent = reason;
  $('reauth-reason').title = info.detail ? 'The server said: ' + info.detail : '';
  /* Said of what is actually behind the sheet: "All cases" clears the case before its read, so
     a 401 there must not promise a case and pane. */
  const behind = state.caseId ? 'your case, pane' : 'the case list';
  let after = '';
  if (SESSION.lapseMissedRead) {
    after = state.caseId
      ? ' Anything that did not load will load when you open it again.'
      : ' The case list reloads when you do.';
  }
  $('reauth-effect').textContent = SESSION.lapseUnsafe
    ? 'The change you just made was NOT saved. Everything else on screen '
      + 'is as you left it: sign in, then make that change again.'
    : 'Nothing has been lost: ' + behind + ' and anything you had typed '
      + 'are still here behind this dialog. Sign in to carry on.' + after;
}

/** Show the sign-in sheet. `mode` is 'lapsed' (the session is gone; the
 *  only other way out is a full sign-out), 'confirm' (a fresh sign-in for
 *  a step-up action such as recovery codes) or 'renew' (a fresh session
 *  before the 12-hour limit); the last two can be cancelled, because the
 *  session behind them still works. */
function openReauth(mode, info) {
  SESSION.mode = mode;
  /* First, so the focus to return to is the one under them. The idle
     warning's "Sign in again now" can be clicked over the palette. */
  closeOverSheets();
  if (!SESSION.restoreFocus) SESSION.restoreFocus = document.activeElement;
  endReauthChange();
  $('reauth-email').value = SESSION.email;
  $('reauth-password').value = '';
  $('reauth-totp').value = '';
  setMsg($('reauth-error'), '');
  if (mode === 'lapsed') {
    $('reauth-title').textContent = 'Sign in to continue';
    describeLapse(info || {});
    $('reauth-leave').textContent = 'Sign in as someone else';
  } else {
    $('reauth-title').textContent = mode === 'confirm'
      ? 'Confirm it is you' : 'Sign in again';
    $('reauth-reason').textContent = mode === 'confirm'
      ? (info && info.why) || 'This needs a sign-in from the last 15 minutes.'
      : 'Signing in now starts a fresh 12-hour session.';
    $('reauth-effect').textContent =
      'Nothing on screen changes, and your current session keeps working '
      + 'if you cancel.';
    $('reauth-leave').textContent = 'Cancel';
  }
  show($('reauth-scrim'), true);
  /* Inert, not merely covered: Tab must not walk into the app behind the
     sheet and fire requests the dead session can only refuse. */
  $('view-app').inert = true;
  $('reauth-password').focus();
}

function closeReauth() {
  show($('reauth-scrim'), false);
  /* The fields go with the sheet: a password typed and then cancelled, or left behind by "Sign
     in as someone else", would stay in the hidden input for whoever uses this tab next. */
  $('reauth-password').value = '';
  $('reauth-totp').value = '';
  /* And a one-time password held for the new-password stage, which still signs in until it is
     replaced. */
  endReauthChange();
  /* A step-up sheet opened from Account returns to Account, which is
     modal too: the app stays inert under it. */
  $('view-app').inert = !$('account-scrim').hidden;
  SESSION.mode = null;
  const back = SESSION.restoreFocus;
  SESSION.restoreFocus = null;
  if (back && document.contains(back) && typeof back.focus === 'function') {
    back.focus();
  }
}

function guardUnsaved(event) {
  event.preventDefault();
  event.returnValue = '';
}

/* --- a new password, inside the sign-in sheet ---------------------------
 *
 * An administrator's reset signs out every session, so a person who was working meets the
 * lapse sheet, types the one-time password they were given, and the server answers
 * password-change-required. The new password is asked for here, so the screen behind the sheet
 * stays, and the sign-in carries on through `sessionRenewed` like every other. The one-time
 * password is held in memory for that one request, never in a field, and dropped with the sheet
 * (`closeReauth`), when it opens again, and once the change is made.
 */
const REAUTH_CHANGE = { password: null };

const REAUTH_CODE_HELP = 'An authenticator code works once, so wait for your '
  + 'app to show the next one. A recovery code is used up only when the new '
  + 'password is set, so the one you just used still works.';

function startReauthChange(oneTime) {
  REAUTH_CHANGE.password = oneTime;
  $('reauth-password').value = '';
  $('reauth-totp').value = '';
  $('reauth-new').value = '';
  $('reauth-again').value = '';
  show($('reauth-password-field'), false);
  show($('reauth-newpw'), true);
  $('reauth-title').textContent = 'Choose a new password';
  $('reauth-reason').textContent = 'An administrator issued the password you '
    + 'signed in with, so it has to be replaced before it opens a session. It '
    + 'is not used again after this.';
  $('reauth-reason').title = '';
  $('reauth-totp-label').textContent = 'A fresh authenticator code';
  $('reauth-totp-help').textContent = REAUTH_CODE_HELP;
  show($('reauth-totp-help'), true);
  $('reauth-submit').textContent = 'Set password and sign in';
  setMsg($('reauth-error'), '');
  $('reauth-new').focus();
}

/** Back to the plain sign-in, forgetting the one-time password. */
function endReauthChange() {
  REAUTH_CHANGE.password = null;
  $('reauth-new').value = '';
  $('reauth-again').value = '';
  show($('reauth-password-field'), true);
  show($('reauth-newpw'), false);
  $('reauth-totp-label').textContent = 'Authenticator or recovery code';
  $('reauth-totp-help').textContent = '';
  show($('reauth-totp-help'), false);
  $('reauth-submit').textContent = 'Sign in';
}

/** What the sheet sends, or null after saying why it cannot yet. */
function reauthSignIn(errBox) {
  const code = $('reauth-totp').value.trim();
  if (REAUTH_CHANGE.password === null) {
    return { email: SESSION.email, password: $('reauth-password').value,
             totp_code: code };
  }
  /* The server's rule, said before anything is sent, as the sign-in
     page's card says it (`submitNewPassword`). */
  const next = $('reauth-new').value;
  if (next.length < 12) {
    setMsg(errBox, 'A new password needs at least 12 characters.');
    return null;
  }
  if (next !== $('reauth-again').value) {
    setMsg(errBox, 'The two new passwords are not the same.');
    return null;
  }
  if (!code) {
    setMsg(errBox, 'Enter a fresh code from your authenticator.');
    return null;
  }
  return { email: SESSION.email, password: REAUTH_CHANGE.password,
           totp_code: code, new_password: next };
}

async function submitReauth(event) {
  event.preventDefault();
  const btn = $('reauth-submit');
  const errBox = $('reauth-error');
  setMsg(errBox, '');
  const json = reauthSignIn(errBox);
  if (!json) return;
  const changing = 'new_password' in json;
  let changed = false;
  btn.disabled = true;
  try {
    await api('/auth/login', { method: 'POST', json: json });
    /* Set now, so a sign-in that has to be made again (the cookie refusal
       below) is made with the new password, which is the only one left. */
    if (changing) {
      changed = true;
      endReauthChange();
      $('reauth-title').textContent = 'Sign in with your new password';
    }
    if (!csrfCookie()) {
      setMsg(errBox, (changing ? 'Your new password is set. ' : '')
        + 'The browser refused the session cookies (plain HTTP '
        + 'from an address that is not localhost), so this tab still holds '
        + 'no session. Serve the console over HTTPS or reach it at localhost.');
      return;
    }
    const me = await api('/auth/me');
    $('reauth-password').value = '';
    $('reauth-totp').value = '';
    if (me.user_id !== SESSION.userId) {
      /* The email is fixed, so this should not happen; if it does, the
         screen behind the sheet belongs to someone else and must go. */
      closeReauth();
      SESSION.lapsed = false;
      window.removeEventListener('beforeunload', guardUnsaved);
      state.caseId = null;
      await startApp();
      return;
    }
    sessionRenewed(me.session_expires_in_seconds, me);
    if (SESSION.channel) {
      try {
        SESSION.channel.postMessage({ t: 'renewed', user: me.user_id,
                                      expiresIn: me.session_expires_in_seconds,
                                      stepUpIn: me.step_up_fresh_seconds });
      } catch (_e) { /* the other tabs will find out on their next 401 */ }
    }
    /* Any fresh sign-in satisfies a pending step-up, including one that
       began as a confirmation and became a lapse while it was open. */
    const waiters = SESSION.confirmWaiters.splice(0);
    for (const w of waiters) w(true);
  } catch (err) {
    /* An administrator reset this account's password while the session was open (which is what
       ended it): the one-time password was right and has to be replaced. Here, in this sheet,
       so the screen behind it stays. */
    if (!changing && isPasswordChangeRequired(err)) {
      startReauthChange(json.password);
      return;
    }
    if (changing && !changed) {
      $('reauth-totp').value = '';
      if (err instanceof ApiError && err.status === 401) {
        setMsg(errBox, 'That did not sign you in. Wait for the next code your '
          + 'app shows and try again; five failures lock the account for 15 '
          + 'minutes. If it keeps failing, ask your administrator for another '
          + 'one-time password.');
      } else {
        inlineProblem(errBox, err);
      }
      return;
    }
    /* `/auth/login` is a credential check, so its 401 comes back here
       instead of through `sessionLapsed`: say it next to the fields. */
    if (err instanceof ApiError && err.status === 401) {
      setMsg(errBox, 'That password and code did not sign you in. Check '
        + 'both; five failures lock the account for 15 minutes.');
    } else {
      inlineProblem(errBox, err);
    }
  } finally {
    btn.disabled = false;
  }
}

/** The same analyst holds a live session again: carry on where they were. */
function sessionRenewed(expiresIn, me) {
  const unsafe = SESSION.lapseUnsafe;
  const wasLapsed = SESSION.lapsed;
  /* A case list whose read met the lapse is reloaded: it is a read, and
     the sheet said it would be. A failed read inside a case is not
     re-run, because which one failed is not known here. */
  const reloadList = wasLapsed && SESSION.lapseMissedRead && !state.caseId
    && !$('view-cases').hidden;
  SESSION.lapsed = false;
  SESSION.lapseUnsafe = false;
  SESSION.lapseMissedRead = false;
  SESSION.lapseCause = null;
  SESSION.serverEnded = false;
  if (Number.isFinite(expiresIn)) SESSION.hardAt = Date.now() + expiresIn * 1000;
  if (me) adoptStepUp(me);
  noteSessionActivity();
  hideIdleWarning();
  if (me) renderAccountChip(me.recovery_codes_remaining);
  /* The live socket too, in a tab that had not lapsed (a lapsed one had
     its socket closed, and reopens it below): it is still on the session
     this sign-in replaced (`relinkLive`). */
  if (!wasLapsed) relinkLive();
  /* A sibling tab's sign-in, seen by a tab that had neither lapsed nor a
     sheet open: the new limits and the socket above are all that changes
     here. */
  if (!wasLapsed && SESSION.mode === null) return;
  window.removeEventListener('beforeunload', guardUnsaved);
  forgetResume();
  if (SESSION.mode !== null) closeReauth();
  clearSessionBanners();
  if (wasLapsed && state.caseId) connectLive();
  if (wasLapsed) refreshGlassChip();  // a refresh refused during the lapse is not retried
  if (wasLapsed) show($('adm-creds'), true);   // hidden by `sessionLapsed`
  if (reloadList) showCaseList();
  if (wasLapsed && SESSION.accountWasOpen) {
    SESSION.accountWasOpen = false;
    setAccountOpen(true);
    $('account-close').focus();
  }
  if (unsafe) {
    sessionBanner('Signed in again',
      'The change you made just before the session ended was not saved. '
      + 'Everything else is as you left it: make that change again.');
  }
}

/** Leave the in-place sign-in for the full one. `endSession` keeps the case and pane for this
 *  analyst's next sign-in, in this tab's storage; the page itself is discarded, because "Sign in
 *  as someone else" is the hand-over of the desk. */
async function leaveReauth() {
  if (SESSION.mode !== 'lapsed') {
    const waiters = SESSION.confirmWaiters.splice(0);
    for (const w of waiters) w(false);
    closeReauth();
    return;
  }
  if (!SESSION.serverEnded) {
    /* Before `endSession`, which drops the readable CSRF cookie the
       sign-out's double-submit needs. */
    const btn = $('reauth-leave');
    btn.disabled = true;
    try { await revokeIfStillOurs(SESSION.userId); }
    finally { btn.disabled = false; }
    /* Another tab signed this analyst in while that was out: the sheet
       has been answered, and this tab carries on with them. */
    if (SESSION.mode !== 'lapsed') return;
  }
  closeReauth();
  /* With a title, so `endSession` remembers the case and pane for this analyst's own return.
     Then the page goes, so the previous analyst's case is not left in memory and in the hidden
     DOM under the sign-in form handed to the next person. */
  endSession('Signed out', 'Your session had ended. Sign in to carry on.');
  discardPage();
}

/** "Sign in as someone else" after this tab's clock ended the session: revoke it if the server
 *  still holds it and it is still the same analyst's. The limit here is an estimate (requests
 *  this tab does not see slide the idle window), `endSession` cannot delete the HttpOnly cookie,
 *  and another tab may have signed someone else in since. Raw requests, not `api()`: a 401 here
 *  is the outcome wanted. Best effort and bounded; an unreachable server ends it at its idle
 *  timeout. */
async function revokeIfStillOurs(userId) {
  /* The sign-out's CSRF header is taken NOW, from the pair this tab
     lapsed on. If another tab signs in while the check below is out, the
     cookie pair changes, this header no longer matches it, and the server
     refuses the sign-out (403) instead of revoking the new session. It also
     names the analyst, so the server itself refuses (409) to sign out
     anyone else. */
  const write = headersAs('POST', userId);
  const signal = typeof AbortSignal === 'function'
    && typeof AbortSignal.timeout === 'function'
    ? AbortSignal.timeout(4000) : undefined;
  try {
    const who = await fetch(API + '/auth/me', {
      headers: authHeaders('GET'), credentials: 'same-origin', signal });
    if (!who.ok) return;
    const me = await who.json();
    if (!userId || me.user_id !== userId) return;
    if (SESSION.mode !== 'lapsed') return;       // answered meanwhile
    await fetch(API + '/auth/logout', {
      method: 'POST', headers: write, credentials: 'same-origin', signal });
  } catch (_e) { /* unreachable or too slow: see above */ }
}

/** Resolve true once the analyst has signed in afresh in the sheet, false
 *  if they cancel. For step-up actions: the server gates them on a sign-in
 *  from the last 15 minutes, and a fresh sign-in is the one re-challenge
 *  the console has. */
export function confirmIdentity(why) {
  return new Promise((resolve) => {
    SESSION.confirmWaiters.push(resolve);
    openReauth('confirm', { why });
  });
}

/* Where to come back to. Per tab (sessionStorage) and never a credential:
   the case id and the pane, and whose they were. */
export function rememberResume() {
  if (!state.userId || !state.caseId) return;
  try {
    sessionStorage.setItem(RESUME_KEY, JSON.stringify({
      user: state.userId, caseId: state.caseId, tab: state.tab || null,
      at: Date.now(),
    }));
  } catch (_e) { /* storage blocked: the in-place sign-in still works */ }
}

export function forgetResume() {
  try { sessionStorage.removeItem(RESUME_KEY); } catch (_e) { /* blocked */ }
}

/** `_fetch`'s session bookkeeping, for a request that has to call fetch() itself because it
 *  wants the raw body (a file download). An answer the server accepted slides the idle clock; a
 *  mid-session 401 opens the in-place sign-in and says, in `msg`, that `what` did not happen.
 *  True when the caller must stop there. */
export async function sessionRefusedRaw(res, sentAt, msg, what) {
  if (res.status !== 401 && res.status !== 429) noteSessionActivity(sentAt);
  if (res.status !== 401 || !state.userId || state.booting) return false;
  const p = await problemOf(res);
  sessionLapsed({ cause: 'server', unsafe: false, detail: p.detail });
  if (msg) {
    setMsg(msg, what + ': your session had ended. Sign in again in the '
      + 'dialog, then try again.');
  }
  return true;
}

/** Reopen the remembered case and pane, through the deep-link path, for
 *  the SAME analyst only, within the 12 hours a session can last. A
 *  deep link already in the URL wins: it was asked for more recently. */
export function applyResume(userId) {
  let saved = null;
  try { saved = JSON.parse(sessionStorage.getItem(RESUME_KEY) || 'null'); }
  catch (_e) { saved = null; }
  forgetResume();
  if (!saved || saved.user !== userId || !saved.caseId) return;
  if (Date.now() - (saved.at || 0) > 12 * 3600 * 1000) return;
  if (state.deepLinkCase) return;
  state.deepLinkCase = saved.caseId;
  if (saved.tab && !state.deepLinkTab) state.deepLinkTab = saved.tab;
}

/* Banners about the session are about this session: a new sign-in takes them down. Until then
   they are sticky, because "Session ended" is raised while the analyst may be away and "Signed
   in again" says a change was lost. The card kept is the one banner() hands back, not the
   stack's last child, which can be another card merged in between. */
export function sessionBanner(title, detail) {
  const node = banner(title, detail, 'warn', { sticky: true });
  if (node && SESSION.banners.indexOf(node) < 0) SESSION.banners.push(node);
}

export function clearSessionBanners() {
  for (const node of SESSION.banners.splice(0)) node.remove();
}

/* --- account: recovery codes -------------------------------------------
 *
 * Codes are issued at the first administrator's first sign-in and from this sheet, where the
 * count (`/auth/me`) is shown and a set can be replaced (`POST /auth/recovery-codes`).
 */
function renderAccountChip(remaining) {
  const flag = $('hdr-codes-flag');
  const btn = $('btn-account');
  const low = Number.isFinite(remaining) && remaining <= 2;
  const text = remaining === 0 ? 'no recovery codes'
    : remaining + ' recovery code' + (remaining === 1 ? '' : 's') + ' left';
  flag.textContent = low ? text : '';
  show(flag, low);
  btn.classList.toggle('codes-low', low);
  btn.title = low ? 'Account: ' + text + '. Open it to generate a set.'
    : 'Account: recovery codes and session';
}

export function renderRecoveryCodes(box, codes, note) {
  clear(box);
  const wrap = el('div', 'card stack creds');
  wrap.appendChild(el('p', 'req', 'Shown once: store them offline'));
  const list = el('ol', 'codes-grid');
  list.setAttribute('aria-label', 'Recovery codes');
  for (const c of codes) list.appendChild(el('li', null, c));
  wrap.appendChild(list);
  const tools = el('div', 'setup-actions');
  tools.appendChild(credCopyButton(codes.join('\n'), list, 'Copy all codes',
                                   'Copy all'));
  wrap.appendChild(tools);
  if (note) wrap.appendChild(el('p', 'help', note));
  box.appendChild(wrap);
}

/** The Account sheet says aria-modal, so the app behind it is inert, as it is behind the
 *  sign-in sheet, and Tab cannot walk out into the app it covers. */
function setAccountOpen(on) {
  if (on) closeOverSheets();
  show($('account-scrim'), on);
  $('view-app').inert = on || !$('reauth-scrim').hidden;
}

async function openAccount() {
  if (!signedIn()) return;
  setAccountOpen(true);
  clear($('account-codes-out'));
  show($('account-codes-confirm'), false);
  setMsg($('account-codes-msg'), '');
  resetAccountPassword();
  $('account-pw-box').open = false;
  $('account-close').focus();
  try {
    const me = await api('/auth/me');
    $('account-name').textContent = me.display_name || '';
    $('account-email').textContent = me.email || '';
    const idleMin = Math.round((me.idle_timeout_seconds || 1800) / 60);
    const endsAt = Number.isFinite(me.session_expires_in_seconds)
      ? new Date(Date.now() + me.session_expires_in_seconds * 1000) : null;
    $('account-session').textContent = 'Ends after ' + idleMin
      + ' minutes without activity'
      + (endsAt ? ', and at ' + fmtClock(endsAt) + ' at the latest.' : '.');
    showCodeCount(me.recovery_codes_remaining);
    renderAccountChip(me.recovery_codes_remaining);
    adoptStepUp(me);
  } catch (err) {
    if (!(err && err.handled)) setMsg($('account-codes-msg'), 'Account '
      + 'details could not be read: ' + (err.detail || err.message || err));
  }
}

function showCodeCount(n) {
  SESSION.codesLeft = n;
  $('account-codes-count').textContent = n === 0
    ? 'None issued yet. If your authenticator is lost, a recovery code is '
      + 'the way back in without an administrator.'
    : n + ' of 10 left.';
  $('account-codes-new').textContent = n === 0
    ? 'Generate recovery codes' : 'Replace them with a new set';
}

async function issueRecoveryCodes(alreadyConfirmed) {
  const btn = $('account-codes-new');
  const msg = $('account-codes-msg');
  msg.className = 'msg';
  setMsg(msg, '');
  /* The step-up gate: a sign-in within 15 minutes. When /auth/me has said it is shut, the
     sign-in is asked for first, because a refused request still spends a token of the route's
     rate limit (three). */
  if (!alreadyConfirmed && stepUpStale()) {
    await confirmThenIssue(msg);
    return;
  }
  btn.disabled = true;
  try {
    const out = await api('/auth/recovery-codes', { method: 'POST' });
    renderRecoveryCodes($('account-codes-out'), out.codes, out.note);
    showCodeCount(out.codes.length);
    renderAccountChip(out.codes.length);
  } catch (err) {
    if (err && err.handled) return;
    if (err instanceof ApiError && err.status === 403 && !alreadyConfirmed
        && /re-authenticate/i.test(err.detail || '')) {
      /* The gate shut sooner than this tab knew (an older server that
         does not say, or a clock): ask here and try again, rather than
         telling the analyst to sign out. */
      SESSION.stepUpUntil = 0;
      await confirmThenIssue(msg);
      return;
    }
    msg.className = 'msg bad';
    setMsg(msg, 'No codes were issued: '
      + (err instanceof ApiError ? (err.detail || err.title) : String(err)));
  } finally {
    btn.disabled = false;
  }
}

/* --- account: your own password ----------------------------------------
 *
 * `POST /auth/password` takes the current password and a code in the same request, so a
 * session somebody walked away from cannot be used to lock its owner out, and a wrong current
 * password counts toward the lockout as a wrong sign-in does. A refusal is a 403, never a 401:
 * the session is fine and stays.
 */
function resetAccountPassword() {
  for (const id of ['account-pw-current', 'account-pw-new', 'account-pw-again',
                    'account-pw-code']) {
    $(id).value = '';
  }
  setMsg($('account-pw-msg'), '');
}

async function changeOwnPassword(event) {
  event.preventDefault();
  const msg = $('account-pw-msg');
  msg.className = 'msg bad';
  setMsg(msg, '');
  const current = $('account-pw-current').value;
  const next = $('account-pw-new').value;
  const code = $('account-pw-code').value.trim();
  if (!current) { setMsg(msg, 'Enter your current password.'); return; }
  if (next.length < 12) {
    setMsg(msg, 'A new password needs at least 12 characters.');
    return;
  }
  if (next !== $('account-pw-again').value) {
    setMsg(msg, 'The two new passwords are not the same.');
    return;
  }
  if (!code) { setMsg(msg, 'Enter a code from your authenticator.'); return; }
  const btn = $('account-pw-submit');
  btn.disabled = true;
  try {
    const out = await api('/auth/password', {
      method: 'POST',
      json: { current_password: current, totp_code: code, new_password: next },
    });
    resetAccountPassword();
    const n = (out && out.other_sessions_signed_out) || 0;
    msg.className = 'msg ok';
    setMsg(msg, 'Password changed. ' + (n
      ? countOf(n, 'other session was', 'other sessions were')
        + ' signed out; this one stays.'
      : 'This session stays signed in.'));
  } catch (err) {
    if (err && err.handled) return;
    $('account-pw-code').value = '';
    msg.className = 'msg bad';
    setMsg(msg, 'Not changed. ' + (err instanceof ApiError
      ? closeClause(err.detail || err.title) : String(err)));
  } finally {
    btn.disabled = false;
  }
}

/** Wired apart from `initSession`, whose sheet handlers are driven on
 *  their own by the keyboard tests. */
export function initAccountPassword() {
  $('account-pw-form').addEventListener('submit', changeOwnPassword);
  /* Anything typed as a password leaves the page with the sheet. */
  $('account-close').addEventListener('click', resetAccountPassword);
}

async function confirmThenIssue(msg) {
  setAccountOpen(false);
  const ok = await confirmIdentity('Issuing recovery codes needs a '
    + 'sign-in from the last 15 minutes.');
  /* Left for the full sign-in while the sheet was up: Account is gone
     with the session, and must not reopen over the sign-in form. */
  if (!signedIn()) return;
  setAccountOpen(true);
  $('account-codes-new').focus();
  if (ok) await issueRecoveryCodes(true);
  else setMsg(msg, 'No codes were issued.');
}

/* --- the session sheets hold the keyboard ------------------------------
 *
 * `inert` on the app stops focus and clicks reaching it, but not the key handlers on
 * `document`, so a stray a, r or d would still dispose of the triage proposal behind a sheet.
 * A key belongs to the sheet on top: it reaches the field or button it was pressed on and stops
 * at the sheet's edge, a key pressed with the focus outside the sheet reaches nothing, Tab
 * cycles inside the sheet, and Escape answers the sheet alone.
 */

/** The session sheet on top, or null. The sign-in sheet (z 86) sits over
 *  Account (z 80) when a step-up is confirmed from it. */
export function topSessionSheet() {
  if (!$('reauth-scrim').hidden) return $('reauth-form');
  if (!$('account-scrim').hidden) return $('account-sheet');
  return null;
}

/** The palette and the keyboard sheet belong to the app a session sheet
 *  covers; they do not stay open over it. */
function closeOverSheets() {
  closePalette();
  show($('keys-scrim'), false);
  closeTour(false);
}

/** The idle warning shares the keyboard with Account: it is about this
 *  session, sits outside the inert app, and floats above Account's scrim
 *  (z 85 over 80). The sign-in sheet's scrim (z 86) covers it, and a
 *  button under a scrim is not one to Tab to. */
function warningBesides(sheet) {
  return sheet === $('account-sheet') && !$('idle-warn').hidden;
}

/** What Tab may reach while a session sheet is up, in order: the sheet,
 *  then the idle warning's buttons when `warningBesides` says so. */
function sheetFocusables(sheet) {
  const regions = [sheet];
  if (warningBesides(sheet)) regions.push($('idle-warn'));
  const out = [];
  for (const region of regions) {
    for (const n of region.querySelectorAll(
      'button, input, select, textarea, a[href], summary, [tabindex]')) {
      if (n.disabled || n.tabIndex < 0 || n.closest('[hidden]')) continue;
      if (!n.getClientRects().length) continue;     // display: none
      out.push(n);
    }
  }
  return out;
}

/** Window, capture phase: before any other key handler in the page. */
function onSheetKey(e) {
  const sheet = topSessionSheet();
  if (!sheet) return;
  if (e.key === 'Tab') {
    e.preventDefault();
    e.stopPropagation();
    const list = sheetFocusables(sheet);
    if (!list.length) return;
    const at = list.indexOf(document.activeElement);
    const step = e.shiftKey ? -1 : 1;
    const next = at === -1 ? (e.shiftKey ? list.length - 1 : 0)
      : (at + step + list.length) % list.length;
    list[next].focus();
    return;
  }
  if (e.key === 'Escape') {
    e.preventDefault();
    e.stopPropagation();
    escapeSessionSheet();
    return;
  }
  /* The focus is outside the sheet, on the page itself after a click on
     the dimmed backdrop: the key is nobody's, and the page's shortcuts
     must not take it. A key inside goes on to its field or button, and
     `keepKeysInSheet` stops it on the way back up. */
  const inside = sheet.contains(e.target)
    || (warningBesides(sheet) && $('idle-warn').contains(e.target));
  if (!inside) e.stopPropagation();
}

/** Bubble phase, on each sheet's scrim and on the idle warning. */
function keepKeysInSheet(e) {
  if (topSessionSheet()) e.stopPropagation();
}

function escapeSessionSheet() {
  if (!$('reauth-scrim').hidden) {
    /* The lapsed sheet has no Escape: its ways on are to sign in or to
       leave for the full sign-in, and both are deliberate. */
    if (SESSION.mode !== 'lapsed') leaveReauth();
    return;
  }
  if (!$('account-codes-confirm').hidden) {
    $('account-codes-cancel').click();       // the question first, then the sheet
    return;
  }
  $('account-close').click();
}

export function initSession() {
  $('reauth-form').addEventListener('submit', submitReauth);
  $('reauth-leave').addEventListener('click', leaveReauth);
  $('idle-stay').addEventListener('click', async () => {
    /* Any request slides the idle window; /auth/me is the cheapest. */
    try { adoptStepUp(await api('/auth/me')); hideIdleWarning(); }
    catch (err) { fail(err); }
  });
  $('idle-renew').addEventListener('click', () => openReauth('renew'));
  $('btn-account').addEventListener('click', openAccount);
  $('account-close').addEventListener('click', () => {
    clear($('account-codes-out'));   // codes leave the page with the sheet
    setAccountOpen(false);
    $('btn-account').focus();
  });
  $('account-codes-new').addEventListener('click', () => {
    if (!SESSION.codesLeft) { issueRecoveryCodes(false); return; }
    $('account-codes-confirm-text').textContent = 'Replace your '
      + SESSION.codesLeft + ' remaining code'
      + (SESSION.codesLeft === 1 ? '' : 's')
      + '? They stop working the moment the new set is issued.';
    show($('account-codes-confirm'), true);
    $('account-codes-cancel').focus();
  });
  $('account-codes-cancel').addEventListener('click', () => {
    show($('account-codes-confirm'), false);
    $('account-codes-new').focus();
  });
  $('account-codes-replace').addEventListener('click', () => {
    show($('account-codes-confirm'), false);
    issueRecoveryCodes(false);
  });
  window.addEventListener('keydown', onSheetKey, true);
  for (const id of ['reauth-scrim', 'account-scrim', 'idle-warn']) {
    $(id).addEventListener('keydown', keepKeysInSheet);
  }
}
