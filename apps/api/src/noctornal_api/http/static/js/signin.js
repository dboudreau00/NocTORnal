/* Sign-in, the forced password change, sign-out and the start of the application. */

import { $, ApiError, countOf, setMsg, show, state } from './core.js';
import {
  HALF_SESSION_DETAIL, HALF_SESSION_TITLE, api, csrfCookie, endSession, fail, halfSession,
  inlineProblem,
} from './api.js';
import { banner } from './failures.js';
import { showCaseList } from './cases.js';
import { renderHeaderRole } from './caseview.js';
import { maybeShowWelcomeTour } from './tour.js';
import { forgetHeldLive, watchPresence } from './live.js';
import {
  SESSION, adoptSessionFacts, applyResume, clearSessionBanners, clearSessionSecrets, forgetResume,
} from './session.js';

export async function doLogin(event) {
  event.preventDefault();
  const errBox = $('login-error');
  setMsg(errBox, '');
  const btn = $('login-submit');
  btn.disabled = true;
  try {
    await api('/auth/login', {
      method: 'POST',
      json: {
        email: $('login-email').value.trim(),
        password: $('login-password').value,
        totp_code: $('login-totp').value.trim(),
      },
    });
    $('login-password').value = '';
    $('login-totp').value = '';
    /* `POST /auth/login` answers 204 with the cookie pair and no body, so the pair is all a form
       sign-in produces, and it is checked before the app starts: a browser that refused the
       Secure cookies holds nothing, and `startApp` would report it as an expired session. */
    if (!csrfCookie()) {
      /* The operator's remedies (HTTPS, or a shell-minted session link) are in the runbook; the
         analyst is told what happened and who to ask. */
      banner('Session cookie refused by the browser',
        'Your password and code were accepted, but this browser refused '
        + 'to keep the sign-in, because the console is reached over plain '
        + 'HTTP at an address that is not this computer. Nothing was '
        + 'opened. Ask your administrator for the console\'s HTTPS '
        + 'address.', 'warn');
      return;
    }
    await startApp();
  } catch (err) {
    if (isPasswordChangeRequired(err)) {
      startPasswordChange($('login-email').value.trim(),
                          $('login-password').value);
      return;
    }
    signInRefused(errBox, err);
  } finally {
    btn.disabled = false;
  }
}

/* --- a new password after an administrator's reset ---------------------
 *
 * An administrator-issued password opens no session: `POST /auth/login` answers 403 with this
 * problem type, only once the password and the code were right. The console asks for a new
 * password and a fresh code (the one just sent is spent) and sends the sign-in again with
 * `new_password`. The one-time password is held in page memory for that one request, never
 * written to a field, storage or the URL, and forgotten on success or Cancel.
 */
const PASSWORD_CHANGE_TYPE = 'urn:noctornal:problem:password-change-required';

const PWCHANGE = { email: '', password: '' };

export function isPasswordChangeRequired(err) {
  return err instanceof ApiError && err.status === 403
    && err.type === PASSWORD_CHANGE_TYPE;
}

function startPasswordChange(email, password) {
  PWCHANGE.email = email;
  PWCHANGE.password = password;
  $('login-password').value = '';
  $('login-totp').value = '';
  setMsg($('login-error'), '');
  show($('login-form'), false);
  $('newpw-email').value = email;
  for (const id of ['newpw-new', 'newpw-again', 'newpw-code']) $(id).value = '';
  setMsg($('newpw-error'), '');
  show($('newpw-form'), true);
  /* The heading, which says why; the field is the next Tab. */
  $('newpw-title').focus();
}

function endPasswordChange() {
  PWCHANGE.email = '';
  PWCHANGE.password = '';
  for (const id of ['newpw-new', 'newpw-again', 'newpw-code']) $(id).value = '';
  setMsg($('newpw-error'), '');
  show($('newpw-form'), false);
}

async function submitNewPassword(event) {
  event.preventDefault();
  const errBox = $('newpw-error');
  setMsg(errBox, '');
  const next = $('newpw-new').value;
  const code = $('newpw-code').value.trim();
  /* The server's rule, said before anything is sent. It says it again if
     this copy ever drifts, and a refusal there costs no attempt either. */
  if (next.length < 12) {
    setMsg(errBox, 'A new password needs at least 12 characters.');
    return;
  }
  if (next !== $('newpw-again').value) {
    setMsg(errBox, 'The two new passwords are not the same.');
    return;
  }
  if (!code) {
    setMsg(errBox, 'Enter a fresh code from your authenticator.');
    return;
  }
  const btn = $('newpw-submit');
  btn.disabled = true;
  try {
    await api('/auth/login', {
      method: 'POST',
      json: { email: PWCHANGE.email, password: PWCHANGE.password,
              totp_code: code, new_password: next },
    });
  } catch (err) {
    $('newpw-code').value = '';
    if (err instanceof ApiError && err.status === 401) {
      setMsg(errBox, 'That did not sign you in. Wait for the next code your '
        + 'app shows and try again; five failures lock the account for 15 '
        + 'minutes. If it keeps failing, ask your administrator for another '
        + 'one-time password.');
    } else {
      inlineProblem(errBox, err);
    }
    return;
  } finally {
    btn.disabled = false;
  }
  endPasswordChange();
  show($('login-form'), true);
  if (!csrfCookie()) {
    banner('Session cookie refused by the browser',
      'Your new password is set. This console is served over plain HTTP '
      + 'from a non-localhost address, so the browser refused the Secure '
      + 'session cookies and holds no session. Serve it over HTTPS or reach '
      + 'it at localhost, then sign in with the new password.', 'warn');
    return;
  }
  await startApp();
}

export function initPasswordChange() {
  $('newpw-form').addEventListener('submit', (e) => {
    submitNewPassword(e).catch(fail);
  });
  $('newpw-cancel').addEventListener('click', () => {
    const email = PWCHANGE.email;
    endPasswordChange();
    show($('login-form'), true);
    $('login-email').value = email;
    $('login-password').focus();
  });
}

/** A refused sign-in, said so the analyst can act on it.
 *
 *  A locked account, a drifted clock and a typo all answer 401 on purpose, and stay one answer;
 *  the policy line under the button says what it cannot. The code is cleared, because a
 *  resubmitted 30-second code is a second failure spent on the lockout. A 429 says what it means
 *  and when to come back, not the limiter's internal key. */
function signInRefused(errBox, err) {
  $('login-totp').value = '';
  if (err instanceof ApiError && err.status === 401) {
    setMsg(errBox, 'That email, password and code did not sign you in. '
      + 'Check all three, and type a fresh code.');
    $('login-totp').focus();
    return;
  }
  if (err instanceof ApiError && err.status === 429) {
    const failed = /login_failed/.test(err.detail || '');
    const wait = Number.isFinite(err.retryAfter) ? err.retryAfter : null;
    setMsg(errBox, (failed
      ? 'Too many failed sign-ins from this network.'
      : 'Too many sign-in attempts from this network.')
      + (wait === null ? ' Try again shortly.'
        : ' Try again in ' + countOf(wait, 'second', 'seconds') + '.'));
    return;
  }
  inlineProblem(errBox, err);
}

export async function doLogout() {
  try {
    await api('/auth/logout', { method: 'POST' });
  } catch (err) {
    /* A 401 means the server holds no session to revoke (revoked, deactivated, or idled out
       first) and `_fetch` has ended this one, so the page goes as for an accepted sign-out, and
       the case `_fetch` remembered is forgotten. Anything else (a 403 because the readable half
       is gone, a rate limit, an unreachable API) means the server still holds the session, so
       the sign-in form is not shown: a reload would restore the session. */
    if (err && err.handled) { forgetResume(); discardPage(); return; }
    banner('Sign-out refused',
      (err instanceof ApiError ? (err.detail || err.title) : String(err))
      + ' The server still holds this session, so nothing was signed out. '
      + 'Reload the page to re-check it: a session the server has since '
      + 'ended lands on the sign-in form.', 'warn');
    return;
  }
  endSession(null, null);
  discardPage();
}

/** Throw the page away once whoever was using it has left: reload it with no fragment.
 *  `endSession` only hides the app, which leaves the case in memory and the hidden DOM, one
 *  devtools panel away for whoever sits down next. Called for Log out and "Sign in as someone
 *  else"; an expiry keeps the work behind the in-place sign-in instead. The case and pane
 *  survive in this tab's `sessionStorage` (`rememberResume`), reopened only for that account
 *  (`applyResume`). */
export function discardPage() {
  location.replace(location.pathname);
}

export async function startApp() {
  watchPresence();             // once per page: the live channel's idle hold
  /* Read before the question, so the pair this tab adopts is never newer than the answer. */
  const csrfAsked = csrfCookie();
  const me = await api('/auth/me');
  if (halfSession()) {
    /* Only the cookie answered that read (see `halfSession`): the app would refuse every save
       and the sign-out. The banner is forced through the boot suppression, because a sign-in
       form for a session the browser still holds needs its reason. */
    endSession(HALF_SESSION_TITLE, HALF_SESSION_DETAIL, true);
    const err = new ApiError(0, HALF_SESSION_TITLE, HALF_SESSION_DETAIL);
    err.handled = true;
    throw err;
  }
  state.userId = me.user_id;
  /* The display name in the bar; the id stays in the tooltip because a support request needs it. */
  $('hdr-user').textContent = me.display_name || me.user_id;
  $('hdr-user').title = me.email
    ? me.email + ' \u00b7 ' + me.user_id : me.user_id;
  /* Session bookkeeping: the account the Account sheet and the in-place sign-in are about, the
     clock the idle warning counts against, and the case to reopen when the same analyst comes
     back from an expiry. A "Session ended" banner is about the previous session, so it goes. */
  adoptSessionFacts(me);
  SESSION.csrf = csrfAsked;    // the account this tab acts as (`confirmCookieAccount`)
  /* What this person may open, for the app bar beside their role on the case. */
  state.clearance = me.tlp_clearance || null;
  renderHeaderRole();
  applyResume(me.user_id);
  clearSessionBanners();
  /* No one-time secret shown to the previous session, and no live change held for it, survives
     onto the screen of whoever signed in: the in-place sign-in comes here without `endSession`
     when the account differs. This session starts on the case list and loads what it opens. */
  clearSessionSecrets();
  forgetHeldLive();
  show($('view-login'), false);
  /* The sign-in view back to its default for the next time it shows: first run hides the form
     under its card (`probeFirstRun`), and the card's sign-in comes straight here. */
  show($('login-form'), true);
  show($('view-app'), true);
  await showCaseList();
  maybeShowWelcomeTour();      // once per browser: see the walkthrough block
}
