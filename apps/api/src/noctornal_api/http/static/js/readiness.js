/* The Admin sections an account may open, the readiness register, the last analysis and the assumptions register. */

import {
  $, ApiError, agree, caseChanged, caseToken, clear, countOf, el, fmtTime, infoTip, moreDetails,
  safeLabelsDeep, setMsg, show, state,
} from './core.js';
import { api, cpath, fail } from './api.js';
import { closeClause, listRefused, refusalText, showLoadFailure } from './failures.js';
import { selectTab } from './cases.js';
import {
  AN_PROJECTION_CHANGED, anQuery, blankAnalytics, loadConcor, loadKeyPlayer, loadRege,
  storedRunStatus,
} from './analytics.js';
import { loadMetricHistory, renderAnalytics } from './analytics_view.js';
import { fact, renderList } from './shared.js';
import { openAchDecision, showAchRefusal } from './ach.js';
import {
  ADM, admStepUp, admStepUpRefused, admStepUpWords, canAdmin, paintAdminBlocking,
} from './admin.js';

/* --- the Admin sections an account may open ---------------------------------
 *
 * A subtab that names a flag in `data-needs` is shown only when the caller's
 * /admin/access answer holds it true. Subtabs without one follow their own rules, so an
 * account holding neither verb still gets Accounts, which explains its own refusal.
 */
function adminSubtabAllowed(btn) {
  const needs = btn.dataset.needs;
  return !needs || !!(ADM.access && ADM.access[needs]);
}

export function adminAnyAllowed() {
  return !!(ADM.access && ADM.access.integration_manage);
}

/** The section the pane opens on when nothing blocks and nothing was
 *  chosen: Accounts for an account administrator; otherwise the
 *  first data-needs section the account may open, so an account holding
 *  only integration.manage lands on Integrations rather than on the
 *  Accounts refusal. */
export function adminFirstSub() {
  if (canAdmin) return 'accounts';
  for (const btn of Array.from(document.querySelectorAll('#pane-admin .subtab'))) {
    if (btn.dataset.needs && adminSubtabAllowed(btn)) return btn.dataset.subtab;
  }
  return 'accounts';
}

export function applyAdminGates() {
  for (const btn of Array.from(document.querySelectorAll('#pane-admin .subtab'))) {
    if (!btn.dataset.needs) continue;
    const on = adminSubtabAllowed(btn);
    show(btn, on);
    if (!on) show($(btn.getAttribute('aria-controls')), false);
  }
  show($('inbox-ledger-pointer'), adminAnyAllowed());
}

/* --- the readiness register --------------------------------------------
 *
 * What the deployment can check about itself (docs/16), in one request.
 * Each line is a claim about THIS deployment with its evidence beside it,
 * and a failed check carries the action that closes it (an "action" on a
 * passing check would be noise, so the server sends none and this renders
 * none).
 *
 * Four of the checks carry `blocking: true` (readiness.BLOCKING_CHECKS) and the collection
 * run route refuses while any of them fails, so failing blockers get a banner above the
 * list, with each one's own evidence and action, and no dismiss control.
 *
 * The report is deliberately not kept on `state`: a copy would be a snapshot taken before
 * the refusal it was shown beside, and is null in the Feeds operator's session anyway (they
 * hold `collection.run`, not `user.manage`). The 409 names the failing checks in its own
 * detail.
 */
export async function loadReadiness() {
  const list = $('rdy-list');
  if (!list) return;
  /* Only the latest request draws. The register re-runs on every visit to its section and on
     "Check readiness", and a slow reply from before a fix must not land over the fresh one
     after it. Kept on the function so nothing outside it can move the count. */
  const gen = loadReadiness.gen = (loadReadiness.gen || 0) + 1;
  const summary = $('rdy-summary');
  summary.textContent = 'checking…';
  let body;
  let refused = null;
  try {
    /* Step-up gated like the rest of the pane: the sign-in is asked for here, and a stale
       step-up is never said as a missing role. Null is a sign-in cancelled. */
    body = await admStepUp(() => api('/admin/readiness'));
    if (!body) refused = admStepUpWords('The readiness register is', 'Check readiness');
  } catch (err) {
    refused = admStepUpRefused(err)
      ? admStepUpWords('The readiness register is', 'Check readiness')
      : refusalText(err, 'The readiness register needs user.manage.');
  }
  if (gen !== loadReadiness.gen) return;
  if (refused !== null) {
    clear(list);
    /* A refused read leaves NO banner standing. A stale "3 blocking checks
       failing" beside a refusal is a claim about a report this pane did
       not get, and the operator cannot tell it from a fresh one. */
    renderBlockingBanner(null);
    summary.textContent = refused;
    return;
  }
  clear(list);
  const failed = body.checks.filter((c) => !c.ok).length;
  const caveated = body.checks.filter((c) => c.ok && c.caveat);
  const k = caveated.length;
  /* "Every check in this register passes", never "the deployment is ready": the legal
     register's own items are decisions people make, and this endpoint cannot see them. The
     time is the server's, in UTC, so a stale report can be told from a fresh one. A pass with
     a caveat is counted in the same line, so "every check passes" is never the whole summary
     while one of them carries a warning. */
  summary.textContent = (body.ready
    ? 'Every check in this register passes'
      + (k ? ', and ' + k + ' ' + agree(k, 'carries', 'carry') + ' a caveat.' : '.')
    : failed + ' of ' + countOf(body.checks.length, 'check', 'checks') + ' '
      + agree(failed, 'needs', 'need') + ' attention.'
      + (k ? ' ' + countOf(k, 'passing check carries', 'passing checks carry')
        + ' a caveat.' : ''))
    + (body.checked_at ? ' Checked ' + fmtTime(body.checked_at, true) + '.' : '');
  renderBlockingBanner(body);
  /* Failed rows first, in register order, and the passing ones folded under one line. A pass
     with a caveat stays out of the fold, after the failures: a lone officer who can invoke
     break-glass passes on purpose yet has no emergency access, and a fold is never opened. */
  for (const c of body.checks) {
    if (!c.ok) list.appendChild(readinessRow(c));
  }
  for (const c of caveated) list.appendChild(readinessRow(c));
  const passing = body.checks.filter((c) => c.ok && !c.caveat);
  if (passing.length) {
    const more = el('details', 'rdy-passing');
    more.appendChild(el('summary', null, k
      ? countOf(passing.length, 'other check passes', 'other checks pass')
      : countOf(passing.length, 'check passes', 'checks pass')));
    for (const c of passing) more.appendChild(readinessRow(c));
    list.appendChild(more);
  }
}

/** The banner that cannot be missed while a blocking check fails.
 *
 *  Built from the check rows, which carry the evidence and the action, and then from
 *  `blocking_failures`: any name there that no row explained is listed too, bare, so a
 *  blocking failure can never appear in neither. The headline also comes from the failing
 *  rows: what is refused (each check's `consequence`), and which failures are settled in the
 *  console and which need the API's configuration changed and a restart.
 *
 *  `null` clears it. There is deliberately no close button: this notice's job is to still be
 *  there.
 */
function renderBlockingBanner(body) {
  const box = $('rdy-blocking');
  clear(box);
  if (!body) { show(box, false); return; }
  const failing = (body.checks || []).filter((c) => c.blocking && !c.ok);
  const named = new Set(failing.map((c) => c.check));
  const orphans = (body.blocking_failures || []).filter((n) => !named.has(n));
  const total = failing.length + orphans.length;
  /* The caveats are the blocking checks' own, the set GET /admin/access
     counts, so the mark on Readiness does not change with where it was
     last painted from. */
  paintAdminBlocking(failing.map((c) => c.check).concat(orphans),
    (body.checks || []).filter((c) => c.blocking && c.ok && c.caveat)
      .map((c) => c.check));
  if (!total) { show(box, false); return; }

  /* Unhidden before anything is appended: `hidden` is `display: none`, which takes the
     element out of the accessibility tree, and a live region outside the tree does not
     observe insertions, so a banner built first and revealed after is never announced. */
  show(box, true);

  const refused = ['Collection polling is refused until '
    + agree(total, 'it is', 'every one is') + ' settled.'];
  for (const c of failing) if (c.consequence) refused.push(c.consequence);
  const inConsole = failing.filter((c) => c.ui_target).length;
  const byConfig = total - inConsole;
  let how;
  if (total === 1) {
    how = inConsole ? 'It is settled here in the console.'
      : 'It needs a change to the API\'s configuration, then a restart.';
  } else {
    const parts = [];
    if (inConsole) {
      parts.push(inConsole + ' ' + agree(inConsole, 'is', 'are')
        + ' settled here in the console');
    }
    if (byConfig) {
      parts.push(byConfig + ' ' + agree(byConfig, 'needs', 'need')
        + ' a change to the API\'s configuration, then a restart');
    }
    how = closeClause(parts.join('; '));
  }
  const head = el('p', 'rdy-blocking-head');
  head.appendChild(el('strong', null,
    countOf(total, 'BLOCKING check', 'BLOCKING checks') + ' failing.'));
  head.appendChild(document.createTextNode(' ' + refused.join(' ') + ' ' + how));
  box.appendChild(head);

  const items = el('ul', 'rdy-blocking-list');
  for (const c of failing) {
    const li = el('li', 'rdy-blocking-item');
    li.appendChild(el('span', 'rdy-blocking-name', c.check));
    li.appendChild(moreDetails('Details', readinessDetail(c)));
    const go = readinessGoTo(c.ui_target);
    if (go) li.appendChild(go);
    items.appendChild(li);
  }
  for (const name of orphans) {
    const li = el('li', 'rdy-blocking-item');
    li.appendChild(el('span', 'rdy-blocking-name', name));
    li.appendChild(el('p', 'why',
      'The server lists this as a blocking failure but sent no check row for it.'));
    items.appendChild(li);
  }
  box.appendChild(items);
}

/** A way to where a check is settled, from its `ui_target` ("tab/subtab", the console's own
 *  data-tab and data-subtab values), in the words of the console's own tab and subtab
 *  labels. A case pane cannot be reached from Administration without a case, so there it says
 *  which to open instead. Null when the target is unknown. */
function readinessGoTo(target) {
  const m = /^([a-z]+)\/([a-z]+)$/.exec(target || '');
  if (!m) return null;
  const tabBtn = $('tab-' + m[1]);
  const pane = $('pane-' + m[1]);
  const subBtn = pane ? pane.querySelector('.subtab[data-subtab="' + m[2] + '"]') : null;
  if (!tabBtn || !subBtn) return null;
  const cap = tabBtn.querySelector('.rail-cap');
  const where = (cap ? cap.textContent : m[1]) + ', ' + subBtn.firstChild.textContent;
  if (m[1] !== 'admin' && !state.caseId) {
    return el('p', 'help', 'Settled in the console: open any case, then '
      + where + '.');
  }
  const go = el('button', 'btn ghost small rdy-goto', 'Go to ' + where);
  go.type = 'button';
  go.addEventListener('click', () => {
    if (m[1] !== 'admin') selectTab(m[1]);
    subBtn.click();
    subBtn.focus();
  });
  return go;
}

/** What a check found and what to do about it. Read on request: the row's name and verdict are the signal. */
function readinessDetail(c) {
  const box = el('div');
  box.appendChild(el('p', 'why', c.evidence));
  if (c.action) box.appendChild(el('p', 'help warn', c.action));
  return box;
}

function readinessRow(c) {
  const caveat = c.ok && c.caveat ? c.caveat : '';
  const card = el('div', 'card row-card compact'
    + (c.ok ? '' : ' row-incomplete')
    + (c.blocking && !c.ok ? ' rdy-row-blocking' : '')
    + (caveat ? ' rdy-row-caveat' : ''));
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', c.check));
  /* ATTENTION is amber for an ordinary failure and red only on a failing blocker: app.css
     reserves red for what stops collection. */
  head.appendChild(el('span', 'chip ' + (c.ok ? 'good' : (c.blocking ? 'bad' : 'warn')),
    c.ok ? 'PASS' : 'ATTENTION'));
  /* A pass with a caveat keeps its green verdict and gains an amber one beside it: the
     verdict is right, and what the operator must read is next to it. Amber, never red:
     nothing is refused on this row's account. */
  if (caveat) head.appendChild(el('span', 'chip warn', 'CAVEAT'));
  /* Marked on the passing blockers too, quietly: which four are the gate is a standing fact,
     and a chip seen only on red rows would make "blocking" read as "failed". `subtle` while it
     passes and `bad` (the banner's red) once it fails, never amber, which would call the
     thing that makes the poll route answer 409 untidy. app.css keeps the same rule above
     `.rdy-blocking` and `.rdy-row-blocking`. */
  if (c.blocking) {
    head.appendChild(el('span', 'chip ' + (c.ok ? 'subtle' : 'bad'),
      'BLOCKING'));
  }
  card.appendChild(head);
  /* A failing blocker's evidence and action are in the banner above, in full; printing them again
     here was the same four paragraphs twice, and a sentence pointing at them three times over is
     no better, so the row carries a small "i" instead. */
  if (c.blocking && !c.ok) {
    head.appendChild(infoTip('What it refuses and how to settle it are in the red box above.',
      'Where the detail is'));
    return card;
  }
  if (caveat) card.appendChild(el('p', 'help warn', caveat));
  card.appendChild(moreDetails('Details', readinessDetail(c)));
  const go = c.ok && !caveat ? null : readinessGoTo(c.ui_target);
  if (go) card.appendChild(go);
  return card;
}

/* --- the last completed analysis ---------------------------------------
 *
 * Opening the pane shows the stored run, so telling an analysed case from an unanalysed one
 * costs no fresh run. `/analytics/latest` reads the stored run for this exact projection
 * (the parameters name the projection row) and 404s when there is none.
 */
export async function loadLatestAnalysis() {
  /* Not while a Run is out either: the fresh answer is on its way, and a
     stored one drawn first would put "Showing the run of ..." over
     "computing...". */
  if (!state.caseId || state.analyticsRunning) return;
  /* A result computed under another projection (the as-of time moved while this pane was
     hidden) is cleared before anything is asked; one for this projection stays, since it is
     what this read would return. */
  if (state.analytics) {
    if (state.analyticsQuery === anQuery().toString()) return;
    blankAnalytics(AN_PROJECTION_CHANGED);
  }
  /* A stored run is one case's and one projection's. A reply that a switch, a Run or a
     changed projection has overtaken is dropped, never drawn under the new header. */
  const token = caseToken();
  const gen = state.analyticsGen || 0;
  /* And a projection moved while the read was out, which bumps nothing because nothing is on
     screen to blank: dropped, the pane keeps its empty note, which is true of the new
     projection too. */
  const q = anQuery();
  const stale = () => caseChanged(token) || gen !== (state.analyticsGen || 0)
    || anQuery().toString() !== q.toString();
  let suite;
  try {
    suite = await api(cpath('/analytics/latest?' + q.toString()));
  } catch (err) {
    if (stale()) return;
    /* 404 is the ordinary answer for a case nobody has analysed, and 403
       for an account without analytics.run. Neither is a malfunction, and
       neither should raise a banner on a pane the analyst merely opened. */
    if (err instanceof ApiError
        && (err.status === 404 || err.status === 403)) return;
    fail(err);
    return;
  }
  if (stale()) return;
  /* De-fang at the boundary, exactly as runAnalysis does: this is the pane
     that NAMES people, and a stored run is no more trustworthy than a fresh
     one -- the labels came from the same graph. */
  state.analytics = safeLabelsDeep(suite);
  state.analyticsQuery = q.toString();
  state.analyticsAt = suite.computed_at || null;
  /* `current` is checked by the server, so the status line can say whether the numbers still
     hold. */
  state.analyticsCurrency = {
    current: suite.current === true ? true : (suite.current === false ? false : null),
    checkedAt: new Date().toISOString(), note: '' };
  /* The stored key player is read after the suite has drawn, on its own:
     its absence must not hold the table back (kpp-blank-on-stored-run). */
  state.analyticsKpp = { missing: true, n: Number($('an-kpp-n').value) };
  renderAnalytics();
  setMsg($('an-status'), storedRunStatus(suite));
  loadKeyPlayer(true);
  /* And the stored role analysis after it, on its own, for the same reason: a stored read
     never computes. */
  loadConcor(true);
  /* The stored regular roles too, read and never computed on opening. */
  loadRege(true);
  /* The open trend is fetched again, as after a Run: the stored run may be one computed since
     Trend was pressed, by this analyst under another view or by a colleague. */
  if (state.analyticsHistoryNode) {
    loadMetricHistory(state.analyticsHistoryNode, state.analyticsHistoryLabel);
  }
}

/* --- the assumptions register ------------------------------------------
 *
 * Migration 0056. An assumption is a claim the analysis rests on that nobody has evidenced;
 * written down, it becomes a row with a name, a date and a status somebody can argue with.
 * Only OPEN and CONFIRMED reach the report (`REPORTABLE_STATUSES` in assumptions.py), and the
 * panel says so, so nobody guesses whether a withdrawn one still appears.
 */
export function wireAssumptions() {
  const form = $('asm-create');
  if (!form) return;
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const msg = $('asm-msg');
    const statement = $('asm-statement').value.trim();
    if (!statement) { setMsg(msg, 'Write the assumption first.'); return; }
    const btn = $('asm-create-btn');
    btn.disabled = true;
    setMsg(msg, 'recording…');
    try {
      await api(cpath('/assumptions'), {
        method: 'POST',
        json: { statement, basis: $('asm-basis').value.trim() || null },
      });
    } catch (err) {
      btn.disabled = false;
      setMsg(msg, refusalText(err, 'Recording an assumption needs case.update.'));
      return;
    }
    btn.disabled = false;
    setMsg(msg, '');
    $('asm-statement').value = '';
    $('asm-basis').value = '';
    await loadAssumptions();
  });
  $('asm-withdrawn').addEventListener('change', () => loadAssumptions());
}

export async function loadAssumptions() {
  if (!state.caseId) return;
  const q = $('asm-withdrawn').checked ? '?include_withdrawn=true' : '';
  try {
    const body = await api(cpath('/assumptions' + q));
    renderList('asm-list', 'asm-empty', body.assumptions, assumptionRow);
  } catch (err) {
    clear($('asm-list'));
    /* The empty line carries the refusal rather than a banner: "no assumptions recorded" and
       "you may not read them" are different facts, and on this panel the first one is an
       accusation. A failure that is not a refusal gets the shared notice. */
    if (err instanceof ApiError && err.status === 403) {
      listRefused('asm-empty', refusalText(err, 'Assumptions need case.read.'));
    } else {
      showLoadFailure('asm-empty', 'The assumptions', err, loadAssumptions);
    }
  }
}

/** One assumption, with the two review verbs beside it.
 *
 *  CONFIRMED is not styled as a pass and REFUTED is not styled as a failure: a refuted
 *  assumption is a good outcome, since somebody checked and the analysis can still be
 *  corrected. The warning colour is for an OPEN one, the question still owed an answer.
 */
function assumptionRow(a) {
  const card = el('div', 'card row-card'
    + (a.status === 'OPEN' ? ' row-incomplete' : ''));
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', a.statement));
  head.appendChild(el('span', 'chip ' + (a.status === 'OPEN' ? 'warn'
    : (a.status === 'CONFIRMED' ? 'good' : 'subtle')), a.status));
  card.appendChild(head);
  if (a.basis) card.appendChild(el('p', 'why', a.basis));
  const facts = el('div', 'facts');
  facts.appendChild(fact('recorded', fmtTime(a.made_at)));
  if (a.reviewed_at) facts.appendChild(fact('reviewed', fmtTime(a.reviewed_at)));
  card.appendChild(facts);
  if (a.review_note) card.appendChild(el('p', 'why', a.review_note));

  /* A withdrawn assumption is out of the analysis and out of the report;
     re-reviewing it would be a status change with no meaning, so the verbs
     are not offered. */
  if (a.status === 'WITHDRAWN') return card;
  /* The row's own message line: a refusal is said beside the row that was acted on, not in
     the form at the top of the card. */
  const msg = el('p', 'msg');
  msg.hidden = true;
  const actions = el('div', 'row-actions');
  for (const [label, status] of assumptionVerbs(a.status)) {
    const b = el('button', 'btn small'
      + (status === 'WITHDRAWN' ? ' danger' : ''), label);
    b.type = 'button';
    b.addEventListener('click', () => reviewAssumption(a, status, b, msg));
    actions.appendChild(b);
  }
  card.appendChild(actions);
  card.appendChild(msg);
  return card;
}

/** The verbs a row offers, from its status. Reopen puts a confirmed or
 *  refuted assumption back to OPEN, "a question still owed an answer". */
function assumptionVerbs(status) {
  const verbs = [];
  if (status !== 'CONFIRMED') {
    verbs.push([status === 'REFUTED' ? 'Confirm…' : 'Confirm', 'CONFIRMED']);
  }
  if (status !== 'REFUTED') verbs.push(['Refute…', 'REFUTED']);
  if (status !== 'OPEN') verbs.push(['Reopen…', 'OPEN']);
  verbs.push(['Withdraw…', 'WITHDRAWN']);
  return verbs;
}

/** Change one assumption's status.
 *
 *  Confirming an open assumption is one click. Everything else opens the
 *  decision sheet, which says what the change does and asks for the note
 *  the service will demand: a refutation, and any move off REFUTED
 *  (assumptions.py: "un-refuting it in silence erases one"). Cancel on the sheet does nothing.
 */
function reviewAssumption(a, status, button, rowMsg) {
  const needs = 'Reviewing an assumption needs case.update.';
  const send = async (note) => {
    await api(cpath('/assumptions/' + encodeURIComponent(a.id)),
      { method: 'PATCH', json: { status: status, note: note || null } });
    setMsg($('asm-msg'), '');
    await loadAssumptions();
  };
  if (status === 'CONFIRMED' && a.status === 'OPEN') {
    setMsg(rowMsg, '');
    send(null).catch((err) => showAchRefusal(rowMsg, err, needs));
    return;
  }
  const fromRefuted = a.status === 'REFUTED';
  const spec = {
    CONFIRMED: ['Confirm this assumption?', 'Confirm it',
      'It was refuted. Confirming it takes back a finding, so say why the '
      + 'refutation no longer stands.',
      'Why does the refutation no longer stand? Required.', true],
    REFUTED: ['Refute this assumption?', 'Refute it',
      'Refuting is a finding: the premise is false. It leaves the report '
      + 'and stays in the register with your reason.',
      'What refutes it? Required: kept with the assumption.', true],
    OPEN: ['Reopen this assumption?', 'Reopen it',
      'It goes back to OPEN: a question still owed an answer, listed in '
      + 'the report as one.',
      fromRefuted ? 'Why does the refutation no longer stand? Required.'
        : 'Why reopen it? (optional)', fromRefuted],
    WITHDRAWN: ['Withdraw this assumption?', 'Withdraw it',
      'Withdrawing is permanent. It records that the assumption was entered '
      + 'in error: it leaves the report and the working list, stays in the '
      + 'audit trail under your name, and can never be reviewed again. To '
      + 'say it is false, refute it instead.',
      'Why withdraw it? (optional)', false],
  }[status];
  openAchDecision({
    title: spec[0], subject: a.statement, value: status,
    what: () => spec[2], noteLabel: () => spec[3],
    noteRequired: () => spec[4], go: () => spec[1],
    danger: () => status === 'WITHDRAWN',
    needs: needs, run: (_, note) => send(note), back: button,
  });
}
