/* Banners, the wording of a failed load or a refused request, and the role names a permission refusal quotes. */

import { $, ApiError, clear, el, onCaseSwitch, show } from './core.js';
import { api, fail } from './api.js';
import { listWords } from './cases.js';

/* ── banners: every failure surfaces here, never only in the console ──── */

/* The banner stack starts under the app bar (app.css). A banner identical to one already up is
 * counted on it rather than stacked; `info` and `warn` banners go by themselves after
 * BANNER_EXPIRE_MS (held while pointed at or focused); a failure stays until dismissed; and
 * `fail` names what failed and offers Retry where a retry is honest.
 *
 * `opts.sticky` keeps an info or warn banner up until it is dismissed or its owner takes it
 * down: for a banner still true when the analyst comes back, or one that names a step still to
 * take. `opts` may also be a number, or carry `expireMs`: advice with a time on it ("retry in
 * 6s") goes once that time has passed, whatever its kind. Returns the card raised or counted. */
const BANNER_EXPIRE_MS = 8000;

export function banner(title, detail, kind, opts) {
  const o = typeof opts === 'number' ? { expireMs: opts } : (opts || {});
  const stack = $('banners');
  const key = (kind || 'error') + '\n' + title + '\n' + (detail || '');
  for (const seen of stack.children) {
    if (seen.dataset.key === key) {
      bumpBanner(seen, o);
      return seen;
    }
  }
  const b = el('div', 'banner' + (kind ? ' ' + kind : ''));
  b.dataset.key = key;
  b.dataset.count = '1';
  const text = el('div', 'banner-text');
  const head = el('div', 'banner-head');
  head.appendChild(el('div', 'banner-title', title));
  const count = el('span', 'banner-count');
  count.hidden = true;
  head.appendChild(count);
  text.appendChild(head);
  if (detail) text.appendChild(el('div', 'banner-detail', detail));
  const retry = el('button', 'btn small banner-retry', 'Retry');
  retry.type = 'button';
  retry.hidden = !o.retry;
  b._retry = o.retry || null;
  retry.addEventListener('click', () => {
    const again = b._retry;
    b.remove();
    if (again) Promise.resolve().then(again).catch(fail);
  });
  text.appendChild(retry);
  const close = el('button', 'banner-close', '×');
  close.type = 'button';
  close.setAttribute('aria-label', 'Dismiss message');
  close.addEventListener('click', () => b.remove());
  b.append(text, close);
  if (o.sticky) b._sticky = true;
  else if (Number.isFinite(o.expireMs) && o.expireMs > 0) {
    const expireMs = o.expireMs;
    setTimeout(() => b.remove(), expireMs);
  } else if (kind === 'info' || kind === 'warn') armBannerExpiry(b);
  stack.appendChild(b);
  return b;
}

/** The same banner again: counted on the one already up, its retry
 *  refreshed, and its expiry (if it has one) restarted. A sticky repeat
 *  makes the card sticky: the newer caller needs it to stay. */
function bumpBanner(b, opts) {
  const o = opts || {};
  const n = (parseInt(b.dataset.count, 10) || 1) + 1;
  b.dataset.count = String(n);
  const count = b.querySelector('.banner-count');
  count.textContent = n + ' times';
  count.hidden = false;
  if (o.retry) {
    b._retry = o.retry;
    b.querySelector('.banner-retry').hidden = false;
  }
  if (o.sticky) {
    b._sticky = true;
    if (b._expiry) clearTimeout(b._expiry);
    b._expiry = null;
  } else if (b._expiry !== undefined) {
    armBannerExpiry(b);
  }
}

/** Take a passing banner away after BANNER_EXPIRE_MS, but never from under
 *  the pointer or the keyboard, and never once it has been made sticky. */
function armBannerExpiry(b) {
  const stop = () => {
    if (b._expiry) clearTimeout(b._expiry);
    b._expiry = null;
  };
  const start = () => {
    stop();
    if (b._sticky) return;
    b._expiry = setTimeout(() => { if (!b._sticky) b.remove(); },
                           BANNER_EXPIRE_MS);
  };
  if (!b._expiryWired) {
    b._expiryWired = true;
    b.addEventListener('mouseenter', stop);
    b.addEventListener('focusin', stop);
    b.addEventListener('mouseleave', start);
    b.addEventListener('focusout', start);
  }
  start();
}

/* ── a read that failed is not an empty list ───────────────────────────
 *
 * An empty line ("Nothing awaiting review.") is a claim about the data, and after a failed read
 * the console knows nothing, so a failure gets one shared notice in every pane, with a retry.
 * The notice is a sibling placed just before the pane's empty element, never text written into
 * it: written in, "could not load" would stand after the next genuinely empty read.
 * `renderList` clears the notice on every successful render. */

/** Why a read failed, in a few words an analyst can act on. */
export function failureReason(err) {
  if (err instanceof ApiError) {
    if (err.status === 0) return 'the API could not be reached';
    if (/re-authentication/i.test(err.detail || '')) {
      return 'your step-up has expired; sign out and back in';
    }
    const said = err.detail || err.title || '';
    return 'HTTP ' + err.status + (said ? ': ' + said : '');
  }
  return err && err.message ? err.message : String(err);
}

/** The sentence the notice says, built so the grammatical number of `what` never matters. A
 *  refusal names the access, not the list. */
function loadFailureText(what, err) {
  const refused = err instanceof ApiError && err.status === 403;
  const lead = refused
    ? 'Access to ' + what.charAt(0).toLowerCase() + what.slice(1)
      + ' was refused ('
    : what + ' could not be loaded (';
  return lead + failureReason(err)
    + '). Until a read succeeds, this is unknown, not empty.';
}

/** Say in the pane that `what` could not be read, hide the empty state,
 *  and offer `retry`. `what` is a noun phrase, singular or plural: "The
 *  triage queue", "Your notifications". */
export function showLoadFailure(emptyId, what, err, retry) {
  const empty = $(emptyId);
  if (!empty) return;
  show(empty, false);
  let box = $(emptyId + '-failed');
  if (!box) {
    box = el('div', 'load-failed');
    box.id = emptyId + '-failed';
    box.setAttribute('role', 'alert');
    empty.parentNode.insertBefore(box, empty);
  }
  clear(box);
  box.appendChild(el('p', 'load-failed-text', loadFailureText(what, err)));
  if (retry) {
    const again = el('button', 'btn small', 'Retry');
    again.type = 'button';
    again.addEventListener('click', () => {
      again.disabled = true;
      Promise.resolve(retry()).finally(() => { again.disabled = false; });
    });
    box.appendChild(again);
  }
  show(box, true);
}

/** Remove the failure notice once a read has succeeded. */
export function clearLoadFailure(emptyId) {
  const box = $(emptyId + '-failed');
  if (box) box.remove();
}

/* ── an empty-state line says what it says only after an answer ────────
 *
 * The empty lines ship `hidden`; a loader calls `listPending` before it fetches, and the claim
 * appears only when `renderList` draws a successful answer, so loading never reads as empty.
 * The line's own text is kept in `data-default` the first time it is touched and put back on
 * every answer, so a refusal written into it never outlives the read, and a refusal is marked
 * `.refused` so it is styled as one and not as an empty list. */
const LIST_PENDING_TEXT = 'Loading…';

/** The line's resting text, as the markup wrote it. Stashed on first use,
 *  before anything can write over it. */
function emptyDefault(empty) {
  if (empty.dataset.default === undefined) {
    empty.dataset.default = empty.textContent.trim();
  }
  return empty.dataset.default;
}

/** Before a read: "Loading…" where the empty claim would go, while no
 *  answer is on screen. A list already showing rows keeps them: they are
 *  the last answer, and a case switch clears a case's own lists first. */
export function listPending(listId, emptyId) {
  const empty = $(emptyId);
  const box = listId ? $(listId) : null;
  if (!empty || (box && box.childElementCount)) return;
  emptyDefault(empty);
  empty.textContent = LIST_PENDING_TEXT;
  empty.classList.remove('refused');
  empty.classList.add('pending');
  show(empty, true);
}

/** After a successful read: the line's own words back, shown when there is
 *  nothing to list. Never the text a refusal or a pending read left. */
export function showEmptyState(emptyId, isEmpty) {
  const empty = $(emptyId);
  if (!empty) return;
  empty.textContent = emptyDefault(empty);
  empty.classList.remove('pending', 'refused');
  show(empty, isEmpty);
}

/** A 403: the refusal in the line, marked as a refusal. The next answer
 *  puts the line's own text back (`showEmptyState`). */
export function listRefused(emptyId, text) {
  const empty = $(emptyId);
  if (!empty) return;
  emptyDefault(empty);
  empty.textContent = text;
  empty.classList.remove('pending');
  empty.classList.add('refused');
  show(empty, true);
}

/** The words for a read the server turned down. A 403, or the 404 a case route gives a caller
 *  it hides the case from, is about access and takes the `permission` sentence; a 400 is the
 *  server's own reason about the request, not a permission problem. */
export function refusedWords(err, permission) {
  const access = err instanceof ApiError
    && (err.status === 403 || err.status === 404);
  if (access) return refusalText(err, permission);
  const said = err instanceof ApiError ? closeClause(err.detail) : '';
  return said || 'The server turned the request down ('
    + failureReason(err) + ').';
}

/** What to put on screen when a request was refused.
 *
 *  The server's `detail` first, always: a step-up gated permission also 403s on a stale
 *  step-up, so a guessed "needs ingest.manage" would tell its holder they lack it. The
 *  console's own explanation follows as context; only the detail is a fact about this caller.
 */
export function refusalText(err, context) {
  const said = (err instanceof ApiError && err.detail) ? err.detail : '';
  /* Roles, not permission codes: the server's "missing permission X" is said as the roles
     that hold X and who can give one; codes and role keys in the context become role names. */
  const refused = permissionRefusal(said, context);
  context = roleWords(context);
  if (!said) return context;
  if (/re-authentication/i.test(said)) {
    return 'Re-authentication required: your step-up has expired. Sign out '
      + 'and back in to refresh it. ' + context;
  }
  if (refused) {
    return refused.detail + (context ? ' ' + context : '') + ' ' + refused.ask;
  }
  /* The server writes most details as clauses ("missing global permission
     break_glass.review") and the context after it is a sentence, so a detail that is
     followed by something is closed as a sentence first. */
  const detail = context ? closeClause(said) : said;
  return detail + (context ? ' ' + context : '');
}

/* Which roles hold each permission, and each role's name, read from the
   server once a session exists (`GET /roles/holders`, which any signed-in
   account may read: the grant table is how the deployment is configured,
   not case content). Never a copy here: role names come from iam.role (migration 0062,
   test_role_names_ui). Null until the read has answered; until then every sentence keeps
   the codes it was written with. */
let permissionRoles = null;

async function loadPermissionRoles() {
  if (permissionRoles) return;
  try {
    const body = await api('/roles/holders');
    const names = new Map((body.roles || []).map((r) => [r.key, r.display_name]));
    permissionRoles = { names: names, holders: body.holders || {} };
  } catch (_) {
    /* A refusal names the permission as it always did. */
  }
}

/** "the Analyst or Lead investigator role", or null for a code the server
 *  did not list (or before it has answered). */
function rolesFor(permission) {
  const keys = permissionRoles && permissionRoles.holders[permission];
  if (!keys) return null;
  if (!keys.length) return 'a permission no role holds in this deployment';
  return 'the ' + listWords(keys.map((k) => permissionRoles.names.get(k) || k),
    'or') + ' role';
}

/** Permission codes and role keys in a sentence written for an analyst, turned into role
 *  names: "needs case.read" and "needs the case.read permission" both become "needs the
 *  Analyst, ... or Reviewer role", and "MALWARE_ANALYST" becomes "Malware analyst". A code
 *  the table does not know is left as written. A code that opens a sentence opens it with a
 *  capital. test_search_columns_pg renders every context against the real grant table. */
export function roleWords(text) {
  return String(text || '')
    .replace(/\b([Tt]he )?([a-z_]+(?:\.[a-z_]+)+)( permission)?\b/g,
      (whole, the, code, perm, at, all) => {
        const roles = rolesFor(code);
        if (!roles) return whole;
        const opens = (the && the.charAt(0) === 'T')
          || /(^|[.!?]\s+)$/.test(all.slice(0, at));
        return opens ? roles.charAt(0).toUpperCase() + roles.slice(1) : roles;
      })
    .replace(/\b[A-Z][A-Z_]+[A-Z]\b/g,
      (key) => (permissionRoles && permissionRoles.names.get(key)) || key);
}

/** The server's "missing permission X on this case" (deps.authorize_object)
 *  or "missing global permission X" (deps.require_global), as a sentence
 *  naming the roles that hold X, and who can give one: this case's Lead
 *  investigator shares a case in any role (case.grant), and an
 *  administrator grants the deployment-wide ones. When the console's own
 *  sentence already names the permission, the detail only says it was
 *  refused. Null for any other detail. */
function permissionRefusal(said, context) {
  const m = /^missing (global )?permission ([a-z_]+(?:\.[a-z_]+)+)(?: on this case)?\.?$/
    .exec(String(said || ''));
  const roles = m ? rolesFor(m[2]) : null;
  if (!roles) return null;
  const named = !!context && context.includes(m[2]);
  /* Whoever holds case.grant shares this case, and that is its owner's
     role; the name is the server's like every other (test_role_names_ui). */
  const owner = permissionRoles.names.get('CASE_OWNER') || 'owner';
  return {
    detail: named ? 'Refused.'
      : 'Refused: this needs ' + roles + (m[1] ? '' : ' on this case') + '.',
    ask: m[1] ? 'Ask an administrator.' : 'Ask this case\'s ' + owner + '.',
  };
}

/** A server clause as the first sentence of a line: a closing full stop,
 *  and a capital when it opens with an ordinary lower-case word. Unlike
 *  `asSentence` it leaves a first word that is an identifier alone, so
 *  "case.read required" is not printed as "Case.read required". */
export function closeClause(text) {
  const t = String(text || '').trim();
  if (!t) return '';
  const stopped = /[.!?:]$/.test(t) ? t : t + '.';
  return /^[a-z]+(\s|$)/.test(stopped)
    ? stopped.charAt(0).toUpperCase() + stopped.slice(1) : stopped;
}

/** Registers what this module hooks into the case switch, once every module is loaded. */
export function registerFailures() {
  /* Read when a case opens, which is always signed in and is where nearly
     every refusal is met; never awaited, and once per page. */
  onCaseSwitch(() => { loadPermissionRoles(); });
}
