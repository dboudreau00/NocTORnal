/* Running and loading analyses: key players, CONCOR, REGE and metric history. */

import {
  $, ApiError, caseChanged, caseToken, clear, countOf, debounce, fmtTime, num, onCaseSwitch,
  safeLabelsDeep, setMsg, show, state,
} from './core.js';
import { api, cpath, fail } from './api.js';
import { closeClause } from './failures.js';
import { projQuery, renderFocusFlag } from './projection.js';
import {
  drawHistory, histRow, loadMetricHistory, renderAnalytics, renderAnalyticsFlags, renderConcor,
  renderKeyPlayer, renderRege, syncAnalysisSizeOptions,
} from './analytics_view.js';
import { renderList } from './shared.js';

/* =====================================================================
 * ANALYSIS PANEL
 *
 * Global structural metrics: brokerage, structural holes, communities,
 * cut vertices, signed balance and the key-player set.
 *
 * Two rules from docs/03. The projection parameters are restated on the panel, because a
 * number without its projection is not reproducible. And every caveat the API returns is
 * rendered: an approximation flag, a truncated node set, a two-mode graph or a disconnected
 * eigenvector basis all change what a number may mean.
 * ===================================================================== */

/** num() coerces null to 0, which for a structural metric is a lie: an
 *  isolate has no effective size, and printing 0.00 ranks it as the worst
 *  broker in the case rather than as undefined. The API returns null for
 *  exactly these cases, so preserve the distinction, in words: "not
 *  defined" and not a lone dash. */
export function metricNum(v, dp) {
  return (v === null || v === undefined) ? 'not defined' : num(v, dp);
}

/** The cell class for a value the row does not have. A word standing
 *  in for a number takes the quiet `td.absent` style the entity table's
 *  missing dates use, so it does not become the brightest text in a
 *  column of figures. */
export function absentClass(v) {
  return v === null || v === undefined || v === '' ? 'absent' : null;
}

/** The venue families the pane can project to entities, with the word each is called in the
 *  pane's sentences. Conversations are not among them (docs/00 decision 73): the Comms pane
 *  projects those, with its protections for third parties. */
export const AN_ONE_MODE = [['forum', 'forums'], ['wallet', 'wallets']];

export function anQuery() {
  const q = projQuery();
  const decay = $('an-decay').value;
  if (decay) q.set('decay_half_life_months', decay);
  /* Each option is set only when it is not the default, so the default query string, and with
     it every stored projection name and the query a run is remembered under, stays the same. */
  if ($('an-ties').value === 'accepted') q.set('review_scope', 'accepted');
  let venues = false;
  for (const [family] of AN_ONE_MODE) {
    if ($('an-om-' + family).checked) {
      q.append('one_mode', family);
      venues = true;
    }
  }
  if (venues && $('an-om-max').value && $('an-om-max').value !== '50') {
    q.set('max_venue_size', $('an-om-max').value);
  }
  return q;
}

/* `state.analyticsGen` numbers what may draw here. A run, a case switch, a changed projection
 * and a changed parameter each take a new number, and a reply carrying an older one is
 * dropped, the way graphSeq works for the canvas, so one case's ranked actors never draw
 * under another's header. The case token is checked beside it because it is the codebase's
 * one test for "this reply is for a case I have left". */
const AN_EMPTY_TEXT = 'Run the analysis to see brokers, communities and key players.';

const AN_HIST_EMPTY_TEXT = 'Press Trend on a row to chart that entity across past runs.';

export const AN_PROJECTION_CHANGED = 'The projection changed. Run the analysis '
  + 'again to recompute against it.';

/** What a failed analysis request says to an analyst.
 *
 *  A throttle never shows the internal bucket name. The budget is shared on purpose with the
 *  sociogram's own metrics (ratelimit.py: two doors onto one cost), and every timeline settle
 *  spends from it, so an analyst who has not pressed Run for minutes can still be throttled.
 *  The line says that, and when to try again. */
function analysisFailureText(err, fallback) {
  /* Role analysis and a view with venues projected spend budgets of their own, so a throttle
     there says so rather than blaming the timeline. Regular roles (REGE) count as role
     analysis here. */
  if (err instanceof ApiError && err.status === 429
      && /analytics\.(one_mode|concor|rege)/.test(err.detail || '')) {
    const m = /retry in (\d+)\s*s/i.exec(err.detail || '');
    const which = /analytics\.one_mode/.test(err.detail || '')
      ? 'Projecting venues to entities' : 'Role analysis';
    return which + ' is briefly throttled: it has a budget of its own, spent '
      + 'by each run and each check with it. Try again '
      + (m ? 'in ' + countOf(Number(m[1]), 'second', 'seconds') : 'shortly') + '.';
  }
  if (err instanceof ApiError && err.status === 429) {
    const m = /retry in (\d+)\s*s/i.exec(err.detail || '');
    return 'Analysis is briefly throttled: the graph view and this pane '
      + 'share one budget, and moving the timeline spends from it. Try again '
      + (m ? 'in ' + countOf(Number(m[1]), 'second', 'seconds') : 'shortly')
      + '.';
  }
  if (err instanceof ApiError) return err.detail || err.title;
  return fallback;
}

/** How long ago an instant was, in words: "5 days ago". */
export function ageText(iso) {
  const ms = Date.now() - Date.parse(iso);
  if (!Number.isFinite(ms)) return 'age unknown';
  const min = Math.round(ms / 60000);
  if (min < 1) return 'just now';
  if (min < 60) return countOf(min, 'minute', 'minutes') + ' ago';
  const hours = Math.round(min / 60);
  if (hours < 48) return countOf(hours, 'hour', 'hours') + ' ago';
  return countOf(Math.round(hours / 24), 'day', 'days') + ' ago';
}

/** The server's currency verdict, in words. `current` is checked by re-projecting the graph:
 *  true, false, or not checked. */
function currencyText(current) {
  if (current === true) return 'The graph is unchanged since.';
  if (current === false) return 'The graph has changed since. Run the analysis again.';
  return 'Not checked against the current graph.';
}

/** The status line for a run read back from storage: when, how long ago,
 *  and whether it still describes the graph. */
export function storedRunStatus(body) {
  const when = body.computed_at
    ? 'Showing the run of ' + fmtTime(body.computed_at) + ' ('
      + ageText(body.computed_at) + ').'
    : 'Showing the last completed run.';
  return when + ' ' + currencyText(body.current);
}

/** Nothing on screen, nothing in flight: the one way this pane is emptied.
 *  The caption and the caveats sit OUTSIDE #an-results, so hiding that
 *  alone left the previous run's projection line and its warnings above a
 *  note saying there was no result. */
export function blankAnalytics(note) {
  state.analyticsGen = (state.analyticsGen || 0) + 1;
  state.analytics = null;
  state.analyticsKpp = null;
  /* The Roles card is one run's too. */
  state.analyticsConcor = null;
  state.analyticsConcorAll = {};
  /* And the regular-role card (REGE). */
  state.analyticsRege = null;
  state.analyticsRegeAll = {};
  /* A held-back one-mode check was for the run just cleared. */
  if (state.analyticsOneModeTimer) {
    clearTimeout(state.analyticsOneModeTimer);
    state.analyticsOneModeTimer = null;
  }
  state.analyticsQuery = '';
  state.analyticsCurrency = null;
  show($('an-results'), false);
  show($('an-empty'), true);
  $('an-empty').textContent = note;
  $('an-projection').textContent = '';
  clear($('an-flags'));
  setMsg($('an-status'), '');
  syncAnalysisSizeOptions();
  /* A set shown on the graph from the run just cleared says so. */
  if (state.focus && state.focus.kind === 'set') renderFocusFlag();
}

export async function runAnalysis() {
  if (!state.caseId) return;
  const btn = $('an-run');
  const token = caseToken();
  const gen = state.analyticsGen = (state.analyticsGen || 0) + 1;
  /* The projection is compared when each reply lands, not only the case and the generation.
     An as-of move reaches this pane through analyticsAfterGraphRefresh, which returns at once
     when nothing is on screen, so during a first Run only this check stops an old instant's
     suite being drawn beside the graph at the new one. A drag that comes back to the same
     instant keeps its run. */
  const q = anQuery();
  const moved = () => anQuery().toString() !== q.toString();
  const stale = () => caseChanged(token) || gen !== state.analyticsGen || moved();
  /* A reply dropped ONLY because the projection moved has nobody else to
     clear its "computing..." line: the other two reasons each come with a
     reset (the case switch, or the blank that bumped the generation). */
  const retire = () => {
    if (!caseChanged(token) && gen === state.analyticsGen && moved()) {
      blankAnalytics(AN_PROJECTION_CHANGED);
    }
  };
  btn.disabled = true;
  state.analyticsRunning = true;
  setMsg($('an-status'), 'computing...');
  try {
    /* The suite and the key player are separate runs: the suite is one
       pass over one materialised graph, while key player is combinatorial
       and is cached against its own removal-set size. A failure of the
       expensive one must not blank the cheap one. */
    const suite = await api(cpath('/analytics?' + q.toString()));
    /* Before anything is kept: this suite belongs to the case and the parameters the run
       started under. */
    if (stale()) { retire(); return; }
    /* De-fang at the boundary. Analytics is the pane that NAMES people —
       "removing these three would disconnect the network" — so a label
       carrying a right-to-left override here renames the person an analyst
       is about to act on. */
    state.analytics = safeLabelsDeep(suite);
    state.analyticsQuery = q.toString();
    state.analyticsAt = new Date().toISOString();
    state.analyticsCurrency = { current: suite.current === true ? true : null,
                                checkedAt: state.analyticsAt, note: '' };
    /* The size is read here, once the suite has landed, and the card is drawn only under the
       key-player number taken with it, so a size changed during the suite never puts the old
       size's set under the new control. A size changed during this request has started its
       own load, whose answer is the one for the control on screen, so this reply must not
       overwrite it. */
    const kq = new URLSearchParams(q);
    kq.set('n', $('an-kpp-n').value);
    const kgen = state.analyticsKppGen = (state.analyticsKppGen || 0) + 1;
    let kpp = null;
    try {
      kpp = await api(cpath('/analytics/key-player?' + kq.toString()));
    } catch (err) {
      kpp = { error: analysisFailureText(err, 'The key-player request failed.'),
              n: Number(kq.get('n')) };
    }
    if (stale()) { retire(); return; }
    if (kgen === state.analyticsKppGen) state.analyticsKpp = safeLabelsDeep(kpp);
    renderAnalytics();
    /* The Roles card after the suite and the key player are drawn, and not awaited, so a slow
       or failed role analysis never delays or blanks the table. It reads the stored run first
       and computes only when there is none or the graph has moved. */
    loadConcor(false);
    /* The regular-role card the same way, on its own run and meter, so neither role card
       waits on the other. */
    loadRege(false);
    /* The open trend is fetched again, not only re-filtered: renderAnalytics re-draws the
       series fetched when Trend was pressed, which lacks the run just computed, and docs/03
       reads a promotion from that line's latest point. Nothing is spent when no actor has
       been charted. */
    if (state.analyticsHistoryNode) {
      loadMetricHistory(state.analyticsHistoryNode, state.analyticsHistoryLabel);
    }
    /* computed_at_ms is how long the original run took, so on a cache hit it describes that
       run, not this response. "unchanged" is a claim about the graph, so it is read from
       `current`, the API's currency verdict, not from `cached`, which says only that the bytes
       came out of storage. */
    const ms = (suite.computed_at_ms || 0) + ' ms';
    setMsg($('an-status'), suite.cached
      ? (suite.current === true
          ? 'unchanged since the last run, served from cache (computed in '
            + ms + ')'
          : 'served from cache; currency not checked (computed in ' + ms + ')')
      : 'computed in ' + ms);
  } catch (err) {
    /* A failure for a case or projection the analyst has left says
       nothing about what is on screen now. */
    if (stale()) { retire(); return; }
    const why = analysisFailureText(err, 'The analysis request failed.');
    /* A failed re-run keeps the valid results for the same projection, and the status line
       says the new run did not happen. */
    if (state.analytics && state.analyticsQuery === q.toString()) {
      setMsg($('an-status'), 'The new run did not complete. ' + closeClause(why)
        + ' The results below are from the earlier run.');
    } else {
      blankAnalytics(why);
    }
    if (!(err instanceof ApiError) || (err.status !== 422 && err.status !== 429)) {
      fail(err);
    }
  } finally {
    /* The switch reset re-enables the button for the next case; a run
       left behind must not re-enable it over that case's own run. */
    if (!caseChanged(token)) {
      btn.disabled = false;
      state.analyticsRunning = false;
    }
  }
}

/* --- the graph moving under the numbers ---------------------------------
 *
 * Every path that changes the graph ends in refreshSociogram, which calls
 * analyticsAfterGraphRefresh once the new projection has landed. Two rules:
 *
 *  - the projection the results were computed under is not the one on screen (most often
 *    the as-of time moved): they describe another question, so they are cleared, as a preset
 *    change clears them;
 *  - the projection is the same but the graph may have moved: the numbers stay, and the
 *    server is asked whether the run on screen still hashes as the graph does now. A "no"
 *    marks them stale with the time of the check; a "yes" clears any mark, so an edit outside
 *    this projection, or one undone, is not called a change.
 */
export function analyticsAfterGraphRefresh() {
  if (!state.analytics) return;
  if (state.analyticsQuery !== anQuery().toString()) {
    blankAnalytics(AN_PROJECTION_CHANGED);
    return;
  }
  /* With venues projected, every check re-projects and transforms, and spends the one-mode
     budget an explicit Run needs too, so on a busy case colleagues' live edits could empty it.
     Those checks run at most once in AN_ONE_MODE_CHECK_MS; the status line says when the last
     one was made. */
  if (new URLSearchParams(state.analyticsQuery).has('one_mode')) {
    checkOneModeCurrencyLater();
    return;
  }
  checkAnalysisCurrencySoon();
}

const checkAnalysisCurrencySoon = debounce(() => { checkAnalysisCurrency(); }, 600);

const AN_ONE_MODE_CHECK_MS = 30000;

function checkOneModeCurrencyLater() {
  if (state.analyticsOneModeTimer) return;
  const since = Date.now() - (state.analyticsOneModeCheckAt || 0);
  state.analyticsOneModeTimer = setTimeout(() => {
    state.analyticsOneModeTimer = null;
    state.analyticsOneModeCheckAt = Date.now();
    checkAnalysisCurrency();
  }, Math.max(600, AN_ONE_MODE_CHECK_MS - since));
}

/** Whether the runs on screen still describe the graph: one request for every card, so the
 *  graph is projected once rather than once per card. Each verdict lands only on the card it
 *  was asked for: the suite's under the pane's own guard, and the key player's and the roles'
 *  only while that card is still the one on screen, since a size or depth changed during the
 *  check has started its own load. */
async function checkAnalysisCurrency() {
  const a = state.analytics;
  if (!state.caseId || !a || !a.run_id) return;
  const token = caseToken();
  const gen = state.analyticsGen || 0;
  const stale = () => caseChanged(token) || gen !== (state.analyticsGen || 0)
    || state.analytics !== a;
  const q = new URLSearchParams(state.analyticsQuery);
  const k = state.analyticsKpp;
  const roles = state.analyticsConcor;
  /* The regular-role run (REGE): the fourth and last run the route takes in one ask. */
  const regular = state.analyticsRege;
  const asked = (card) => !!(card && card.run_id && !card.error);
  q.append('run_id', a.run_id);
  if (asked(k)) q.append('run_id', k.run_id);
  if (asked(roles)) q.append('run_id', roles.run_id);
  if (asked(regular)) q.append('run_id', regular.run_id);
  let verdicts = null, note = '';
  try {
    const out = await api(cpath('/analytics/currency?' + q.toString()));
    verdicts = new Map((out.runs || []).map((v) => [v.run_id, v.current]));
  } catch (err) {
    if (stale()) return;
    note = analysisFailureText(err, 'the check could not be made.');
  }
  if (stale()) return;
  const verdict = (runId) => {
    const v = verdicts ? verdicts.get(runId) : null;
    return v === true ? true : (v === false ? false : null);
  };
  const current = verdict(a.run_id);
  state.analyticsCurrency = { current, note, checkedAt: new Date().toISOString() };
  if (asked(k) && state.analyticsKpp === k) {
    k.current = verdict(k.run_id);
    renderKeyPlayer();
  }
  if (asked(roles) && state.analyticsConcor === roles) {
    roles.current = verdict(roles.run_id);
    renderConcor();
  }
  if (asked(regular) && state.analyticsRege === regular) {
    regular.current = verdict(regular.run_id);
    renderRege();
  }
  renderAnalyticsFlags(state.analytics);
  if (current === false) {
    setMsg($('an-status'), 'Run the analysis again to recompute.');
  } else if (current === true) {
    setMsg($('an-status'), 'The graph is unchanged since this run.');
  }
}

/* --- the key-player card, on its own ------------------------------------
 *
 * The suite does not depend on the removal-set size, so the card loads on its own: the stored
 * run for this size first (a read), and a fresh one only when there is none or the graph has
 * moved since. `state.analyticsKppGen` numbers what may draw on the card: every size change
 * takes a new number, and runAnalysis and loadKeyPlayer draw the card only under the number
 * they took, so a late reply for an old size never lands under the new control. */

/** The removal-set size control changed: only the card is fetched again. */
export function onKppSizeChange() {
  state.analyticsKppGen = (state.analyticsKppGen || 0) + 1;
  if (state.analytics) loadKeyPlayer(false);
}

export async function loadKeyPlayer(storedOnly) {
  if (!state.caseId || !state.analytics) return;
  const n = Number($('an-kpp-n').value);
  const token = caseToken();
  const gen = state.analyticsGen || 0;
  const kgen = state.analyticsKppGen = (state.analyticsKppGen || 0) + 1;
  const stale = () => caseChanged(token) || gen !== (state.analyticsGen || 0)
    || kgen !== state.analyticsKppGen;
  const q = new URLSearchParams(state.analyticsQuery);
  q.set('n', String(n));
  /* `reading` until a computation is actually asked for, so a read of a stored set does not
     sound like the metered search. */
  state.analyticsKpp = { pending: true, reading: true, n };
  renderKeyPlayer();
  let kpp = null;
  try {
    try {
      const stored = await api(cpath('/analytics/key-player/latest?' + q.toString()));
      if (stale()) return;
      if (storedOnly || stored.current !== false) kpp = stored;
    } catch (err) {
      if (stale()) return;
      if (!(err instanceof ApiError && (err.status === 404 || err.status === 403))) {
        throw err;
      }
    }
    if (!kpp && storedOnly) kpp = { missing: true, n };
    if (!kpp) {
      state.analyticsKpp = { pending: true, n };
      renderKeyPlayer();
      kpp = await api(cpath('/analytics/key-player?' + q.toString()));
    }
  } catch (err) {
    if (stale()) return;
    kpp = { error: analysisFailureText(err, 'The key-player request failed.'), n };
  }
  if (stale()) return;
  state.analyticsKpp = safeLabelsDeep(kpp);
  renderKeyPlayer();
}

/* --- the Roles card: CONCOR positions -----------------------------------
 *
 * The key-player card's shape, on purpose: its own run, stored for each
 * number of splits, read first and computed only when there is none or the
 * graph has moved since. `state.analyticsConcorGen` numbers what may draw
 * on the card, so a depth changed while a reply is out draws only the
 * answer for the depth on screen, and the case token drops a reply for a
 * case the analyst has left. */

/** The number of splits changed: only the Roles card is fetched again. */
export function onConcorDepthChange() {
  state.analyticsConcorGen = (state.analyticsConcorGen || 0) + 1;
  state.analyticsConcorAll = {};
  if (state.analytics) loadConcor(false);
}

export async function loadConcor(storedOnly) {
  if (!state.caseId || !state.analytics) return;
  const depth = Number($('an-concor-depth').value) || 2;
  const token = caseToken();
  const gen = state.analyticsGen || 0;
  const rgen = state.analyticsConcorGen = (state.analyticsConcorGen || 0) + 1;
  const stale = () => caseChanged(token) || gen !== (state.analyticsGen || 0)
    || rgen !== state.analyticsConcorGen;
  const q = new URLSearchParams(state.analyticsQuery);
  q.set('depth', String(depth));
  state.analyticsConcor = { pending: true, reading: true, depth };
  renderConcor();
  let roles = null;
  try {
    try {
      const stored = await api(cpath('/analytics/concor/latest?' + q.toString()));
      if (stale()) return;
      if (storedOnly || stored.current !== false) roles = stored;
    } catch (err) {
      if (stale()) return;
      if (!(err instanceof ApiError && (err.status === 404 || err.status === 403))) {
        throw err;
      }
    }
    if (!roles && storedOnly) roles = { missing: true, depth };
    if (!roles) {
      state.analyticsConcor = { pending: true, depth };
      renderConcor();
      roles = await api(cpath('/analytics/concor?' + q.toString()));
    }
  } catch (err) {
    if (stale()) return;
    roles = { error: analysisFailureText(err, 'The role analysis request failed.'),
              depth };
  }
  if (stale()) return;
  /* De-fang at the boundary: positions and "alike but not tied" pairs name
     people, as the key-player set does. */
  state.analyticsConcor = safeLabelsDeep(roles);
  renderConcor();
}

/* --- the regular-role card: REGE -----------------------------------------
 *
 * The Roles card's shape, on purpose: its own run, stored for each number
 * of roles and weighting, read first and computed only when there is none
 * or the graph has moved since. `state.analyticsRegeGen` numbers what may
 * draw on the card, so a control changed while a reply is out draws only
 * the answer for the controls on screen, and the case token drops a reply
 * for a case the analyst has left. */

/** The number of roles or the weighting changed: only this card is
 *  fetched again. */
export function onRegeChange() {
  state.analyticsRegeGen = (state.analyticsRegeGen || 0) + 1;
  state.analyticsRegeAll = {};
  if (state.analytics) loadRege(false);
}

export async function loadRege(storedOnly) {
  if (!state.caseId || !state.analytics) return;
  const roles = Number($('an-rege-roles').value) || 4;
  const weighting = $('an-rege-weighting').value === 'weight' ? 'weight' : 'presence';
  const token = caseToken();
  const gen = state.analyticsGen || 0;
  const rgen = state.analyticsRegeGen = (state.analyticsRegeGen || 0) + 1;
  const stale = () => caseChanged(token) || gen !== (state.analyticsGen || 0)
    || rgen !== state.analyticsRegeGen;
  const q = new URLSearchParams(state.analyticsQuery);
  q.set('roles', String(roles));
  q.set('weighting', weighting);
  state.analyticsRege = { pending: true, reading: true, roles, weighting };
  renderRege();
  let found = null;
  try {
    try {
      const stored = await api(cpath('/analytics/rege/latest?' + q.toString()));
      if (stale()) return;
      if (storedOnly || stored.current !== false) found = stored;
    } catch (err) {
      if (stale()) return;
      if (!(err instanceof ApiError && (err.status === 404 || err.status === 403))) {
        throw err;
      }
    }
    if (!found && storedOnly) found = { missing: true, roles, weighting };
    if (!found) {
      state.analyticsRege = { pending: true, roles, weighting };
      renderRege();
      found = await api(cpath('/analytics/rege?' + q.toString()));
    }
  } catch (err) {
    if (stale()) return;
    found = { error: analysisFailureText(err, 'The regular-role request failed.'),
              roles, weighting };
  }
  if (stale()) return;
  /* De-fang at the boundary: every role names its members. */
  state.analyticsRege = safeLabelsDeep(found);
  renderRege();
}

/** Registers what this module hooks into the case switch, once every module is loaded. */
export function registerAnalytics() {
  onCaseSwitch(() => {
    blankAnalytics(AN_EMPTY_TEXT);
    state.analyticsRunning = false;
    $('an-run').disabled = false;
    for (const id of ['an-body', 'an-leads', 'an-kpp', 'an-cohesion', 'an-concor',
                      'an-rege', 'an-balance']) {
      clear($(id));
    }
    /* Sort, filter and the expanded lead lists are a way of reading ONE
       case's table; the next case opens on the default order. */
    state.analyticsSort = null;
    state.analyticsCommunity = '';
    state.analyticsLeadsAll = {};
    /* The trend names ONE actor of the case being left. */
    state.analyticsHistory = null;
    state.analyticsHistoryNode = null;
    state.analyticsHistoryLabel = '';
    state.analyticsHistoryGen = (state.analyticsHistoryGen || 0) + 1;
    renderList('an-hist-body', 'an-hist-empty', [], histRow);
    $('an-hist-empty').textContent = AN_HIST_EMPTY_TEXT;
    $('an-hist-box').classList.remove('on');
    $('an-hist-who').textContent = '';
    drawHistory();
  });
}
