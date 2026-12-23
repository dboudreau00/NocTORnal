/* Startup wiring of the static controls, the sign-in link fragment and deep links. */

import {
  $, ApiError, SIZE_METRICS, TLP, foldHelp, opts, show, state, visibleText, wireTips,
} from './core.js';
import { api, csrfCookie, halfSession } from './api.js';
import { doLogin, doLogout, initPasswordChange } from './signin.js';
import { createCase, initTabs, selectTab, showCaseList } from './cases.js';
import {
  MIN_CONF_OPTIONS, leaveFocusOrAnchor, onScrubCommit, onScrubInput, reloadAll,
  renderProjectionBar, resetAsOf, resizeDensity, setIncludeInferred, setMinConfidence, setPreset,
  setSizeMetric,
} from './projection.js';
import { draw, fitView, loadPaint, redrawSizeKey, settle } from './sociogram.js';
import { clearPins, initCanvas, saveLayout } from './sociogram_input.js';
import { renderEntities, wireEntityList } from './entities.js';
import { loadEvidence, uploadEvidence, wireEvidencePane } from './evidence.js';
import { runSearch } from './search.js';
import { renderInspector, wireInspectorPlace } from './inspector.js';
import { wireAuditVerify, wireCaseActions, wireCaseHold, wireElementActions } from './caseview.js';
import {
  buildEndpointSelect, createEdge, createForms, createNode, onEdgeTypeChange, onEndpointFilterKey,
  refreshEdgeTypes, resetGrading, swapEndpoints, syncRationaleHint, watchCreatePanes,
  wireCreateFoot, wireCreatedNote, wireNodeCheck,
} from './create.js';
import { initPalette } from './palette.js';
import { wireTour } from './tour.js';
import { initInbox } from './inbox.js';
import { initComms } from './comms.js';
import { initCasePolicy, runMerge } from './merge.js';
import { loadApprovals } from './approvals.js';
import {
  loadTriage, onTriageKey, runCapture, wireQueueEntry, wireTriageLetters,
} from './triage.js';
import {
  blankAnalytics, onConcorDepthChange, onKppSizeChange, onRegeChange, runAnalysis,
} from './analytics.js';
import {
  communityNo, loadMetricHistory, pairsWithin, renderAnalyticsTable, renderMetricHistory,
  resizeHistory, returnToChartedRow, showSetOnGraph, sortAnalysisBy,
} from './analytics_view.js';
import { wireCustodyVerify, wireRetentionConfirm } from './custody.js';
import { wireDeliveries } from './deliveries.js';
import { initIntegrations } from './integrations.js';
import { initProviders } from './providers.js';
import { initCaseRouting } from './lookups.js';
import { wireAssumptions } from './readiness.js';
import { initAdmin, initCompartmentKeys } from './admin.js';
import { initOpsPanes } from './ops.js';
import { initAccountPassword } from './session.js';
import { initSetup } from './firstrun.js';

/** A button that opens a panel of reference beside it (the canvas key, the shortcuts). One is open
 *  at a time; Esc, a press elsewhere or another panel's button closes it. */
function wirePanels() {
  const buttons = [...document.querySelectorAll('.panel-btn[aria-controls]')];
  const panelOf = (b) => $(b.getAttribute('aria-controls'));
  const closeAll = (except) => {
    for (const b of buttons) {
      if (b === except) continue;
      b.setAttribute('aria-expanded', 'false');
      show(panelOf(b), false);
    }
  };
  for (const b of buttons) {
    b.addEventListener('click', () => {
      const open = b.getAttribute('aria-expanded') !== 'true';
      closeAll(b);
      b.setAttribute('aria-expanded', open ? 'true' : 'false');
      show(panelOf(b), open);
      /* The size key is a canvas, drawn only while it has a size. */
      if (open && state.graph) { redrawSizeKey(state.graph); }
    });
  }
  /* A menu's item closes it before it acts, and the focus is on the menu's button by then: that is
     the control a dialog returns to, since the item is out of sight. */
  for (const menu of document.querySelectorAll('.menu-pop')) {
    menu.addEventListener('click', (e) => {
      if (!(e.target instanceof Element) || !e.target.closest('button')) return;
      const opener = buttons.find((b) => panelOf(b) === menu);
      closeAll(null);
      opener.focus({ preventScroll: true });
    }, true);
  }
  document.addEventListener('click', (e) => {
    if (e.target instanceof Element && e.target.closest('.panel-pop, .panel-btn')) return;
    closeAll(null);
  });
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    const open = buttons.find((b) => b.getAttribute('aria-expanded') === 'true');
    if (!open) return;
    closeAll(null);
    open.focus({ preventScroll: true });
  });
}

/* ── boot ─────────────────────────────────────────────────────────────── */

export function wire() {
  loadPaint();
  wireTips();
  wirePanels();
  foldHelp();
  initTabs();
  initInbox();
  initComms();
  initOpsPanes();
  initAdmin();
  initCompartmentKeys();
  initSetup();
  wireElementActions();
  wireAuditVerify();
  wireCustodyVerify();
  wireRetentionConfirm();
  wireDeliveries();
  initIntegrations();
  initProviders();
  initCaseRouting();
  wireAssumptions();
  wireCaseActions();
  wireCaseHold();
  wireTour();
  initCanvas();
  initPalette();
  opts($('case-class'), TLP.map((t) => [t, t]), 'AMBER');
  opts($('ev-class'), TLP.map((t) => [t, t]), 'AMBER');
  opts($('cap-class'), TLP.map((t) => [t, t]), 'AMBER');
  opts($('sel-metric'), SIZE_METRICS, state.sizeMetric);
  opts($('sel-minconf'), MIN_CONF_OPTIONS, state.proj.min_confidence);

  $('login-form').addEventListener('submit', doLogin);
  initPasswordChange();
  initAccountPassword();
  $('btn-logout').addEventListener('click', doLogout);
  $('btn-cases').addEventListener('click', showCaseList);
  $('btn-cases-direct').addEventListener('click', showCaseList);
  wireInspectorPlace();
  $('case-form').addEventListener('submit', createCase);
  $('ent-filter').addEventListener('change', renderEntities);
  wireEntityList();
  $('chk-provenance').addEventListener('change', (e) => {
    state.showProvenance = e.target.checked;
    renderProjectionBar();
    draw();
  });
  $('merge-run').addEventListener('click', runMerge);
  $('cap-run').addEventListener('click', runCapture);
  $('triage-state').addEventListener('change', () => {
    state.triageIndex = 0;
    state.triageId = null;
    loadTriage();
  });
  $('apr-refresh').addEventListener('click', loadApprovals);
  $('apr-state').addEventListener('change', loadApprovals);
  initCasePolicy();   // the merge switch
  document.addEventListener('keydown', onTriageKey);
  wireTriageLetters();
  wireQueueEntry();
  $('an-run').addEventListener('click', runAnalysis);
  /* Changing decay invalidates what is on screen, since every number depends on it: blanked
     through blankAnalytics, so a run still out under the old parameters is dropped rather than
     drawn under the new ones. */
  $('an-decay').addEventListener('change', () => {
    blankAnalytics('Parameters changed. Run the analysis again.');
  });
  /* The projection options are part of what every number means, as decay is, so changing one
     blanks the pane the same way. */
  for (const id of ['an-ties', 'an-om-forum', 'an-om-wallet', 'an-om-max']) {
    $(id).addEventListener('change', () => {
      blankAnalytics('Parameters changed. Run the analysis again.');
    });
  }
  $('an-kpp-n').addEventListener('change', onKppSizeChange);
  $('an-concor-depth').addEventListener('change', onConcorDepthChange);
  /* REGE: the regular-role card's two controls fetch only it. */
  $('an-rege-roles').addEventListener('change', onRegeChange);
  $('an-rege-weighting').addEventListener('change', onRegeChange);
  for (const th of document.querySelectorAll('#an-table th[data-sort]')) {
    const b = th.querySelector('button');
    if (b) b.addEventListener('click', () => sortAnalysisBy(th.dataset.sort));
  }
  $('an-community').addEventListener('change', () => {
    state.analyticsCommunity = $('an-community').value;
    if (state.analytics) renderAnalyticsTable(state.analytics);
  });
  $('an-community-show').addEventListener('click', () => {
    const id = state.analyticsCommunity;
    if (!id || !state.analytics) return;
    const members = new Set((state.analytics.nodes || [])
      .filter((n) => String(n.community) === id).map((n) => n.id));
    const no = communityNo(Number(id));
    showSetOnGraph({ label: 'cluster ' + no, lit: members,
                     pairs: pairsWithin(members),
                     note: 'Cluster ' + no + ' of the last analysis run, '
                       + 'emphasised on the whole projection with the ties '
                       + 'inside it.' });
  });
  $('an-hist-back').addEventListener('click', returnToChartedRow);
  $('an-hist-all').addEventListener('change', () => {
    if (state.analyticsHistory) renderMetricHistory();
  });
  $('ev-form').addEventListener('submit', uploadEvidence);
  wireEvidencePane();
  $('search-form').addEventListener('submit', runSearch);
  $('node-form').addEventListener('submit', createNode);
  $('edge-form').addEventListener('submit', createEdge);
  $('node-basis').addEventListener('change', () => syncRationaleHint('node'));
  $('edge-basis').addEventListener('change', () => syncRationaleHint('edge'));
  $('edge-src').addEventListener('change', refreshEdgeTypes);
  $('edge-dst').addEventListener('change', refreshEdgeTypes);
  $('edge-type').addEventListener('change', onEdgeTypeChange);
  $('edge-swap').addEventListener('click', swapEndpoints);
  $('edge-need-entities').addEventListener('click', () => {
    selectTab('add-node');
    $('node-label').focus();
  });
  for (const which of ['src', 'dst']) {
    $('edge-' + which + '-filter').addEventListener('input',
      () => buildEndpointSelect(which));
    $('edge-' + which + '-filter').addEventListener('keydown',
      (e) => onEndpointFilterKey(which, e));
  }
  for (const prefix of ['node', 'edge']) {
    $(prefix + '-same-grading').addEventListener('click', () => {
      resetGrading(prefix, createForms.lastGrading[prefix]);
    });
  }
  wireNodeCheck();
  wireCreateFoot();
  watchCreatePanes();
  wireCreatedNote();

  /* projection */
  $('sel-preset').addEventListener('change', (e) => setPreset(e.target.value));
  $('sel-minconf').addEventListener('change', (e) => setMinConfidence(e.target.value));
  $('sel-metric').addEventListener('change', (e) => setSizeMetric(e.target.value));
  $('chk-inferred').addEventListener('change', (e) => setIncludeInferred(e.target.checked));

  /* canvas actions */
  $('btn-fit').addEventListener('click', fitView);
  $('btn-relayout').addEventListener('click', () => settle());
  $('btn-save-layout').addEventListener('click', saveLayout);
  $('btn-clear-pins').addEventListener('click', clearPins);
  $('btn-refresh').addEventListener('click', () => { reloadAll(); loadEvidence(); });
  $('btn-exit-focus').addEventListener('click', leaveFocusOrAnchor);

  /* timeline */
  $('tl-range').addEventListener('input', onScrubInput);
  $('tl-range').addEventListener('change', onScrubCommit);
  $('btn-asof-now').addEventListener('click', resetAsOf);

  $('chk-retracted').addEventListener('change', (e) => {
    state.includeRetracted = e.target.checked;
    renderInspector();
  });

  /* Re-chart on a metric change, but only when an actor has been picked:
     firing a fetch for the empty selection would spend a request to render
     the same "pick an actor" line. */
  $('an-hist-metric').addEventListener('change', () => {
    state.analyticsHistoryMetric = $('an-hist-metric').value;
    if (state.analyticsHistoryNode) {
      loadMetricHistory(state.analyticsHistoryNode,
                        state.analyticsHistoryLabel);
    }
  });

  window.addEventListener('resize', () => { resizeDensity(); resizeHistory(); });
}

/* A token handed over in the URL fragment (#token=...) is adopted and the fragment erased at
 * once, so it never reaches a bookmark, the history entry or a Referer header; a fragment is
 * never sent to the server, so it is not in the access log either. For `bootstrap.py session`,
 * the way in when TOTP cannot work (a host clock that disagrees with the phone's).
 *
 * Returns the banner to show once boot() has settled the view (title, detail, kind), or null:
 * banners raised here would be lost, since `endSession` suppresses them while `state.booting`
 * is set. */
export async function adoptSessionFromFragment() {
  const hash = window.location.hash || '';
  /* Read the deep link before the fragment is erased: `#case=<id>&tab=feeds` opens a named case
   * at a named pane. Kept in the same fragment as the token because a fragment is never sent to
   * the server, so neither the token nor the case id reaches an access log. */
  const wanted = /(?:^|[#&])tab=([a-z-]+)/.exec(hash);
  const wantedCase = /(?:^|[#&])case=([0-9a-fA-F-]{36})/.exec(hash);
  if (wanted) state.deepLinkTab = wanted[1];
  if (wantedCase) state.deepLinkCase = wantedCase[1];

  const match = /(?:^|[#&])token=([^&]+)/.exec(hash);
  if (!match) {
    /* No token, but possibly a tab: strip the fragment anyway so a
     * bookmark of this page does not carry a stale one. */
    if (hash) history.replaceState(null, '', window.location.pathname);
    return null;
  }
  /* Erased before the decode: a bad percent-escape throws, and the bearer must not stay in the
     address bar or the history entry because of it. */
  history.replaceState(null, '', window.location.pathname);
  let token;
  try {
    token = decodeURIComponent(match[1]);
  } catch (_err) {
    return signInLinkRefused('The link is damaged: it was cut short or altered when it was copied.');
  }

  /* A fragment must never replace a session this browser already holds: cookies are per
     profile, not per tab, so a link carrying someone else's token would swap the cookie under
     every open tab and attribute their writes to the other account. So /auth/me is asked on the
     cookie first (`state.token` is null here, so no bearer goes with it). A live session with its
     readable half is kept and the handed-over token dropped. One without it (`halfSession`) the
     exchange may repair: the server re-mints the pair for the same account and refuses a
     different one with 409, which holds even when this code is wrong. */
  let holder = null;
  try {
    holder = await api('/auth/me');
  } catch (_err) {
    /* No session (that 401 went through `endSession` with `booting` set,
       which resets a dead pair and shows nothing) or the API is
       unreachable, which the exchange below reports. */
  }
  if (holder && !halfSession()) {
    return {
      title: 'Already signed in as ' + (holder.display_name || holder.user_id),
      detail: 'The session handed over in the link was not used: a link '
        + 'never replaces the session this browser already holds. Sign '
        + 'out first to use it.',
      kind: 'warn',
    };
  }

  /* Ask before signing in: the link was made by whoever holds a session token, not necessarily
     the person who opened it, and a quiet exchange would sign a colleague in as the link's
     author, who could then read everything they did. `GET /auth/me` with the handed-over token as
     the bearer names the account without signing anything in (it sets no cookie), and the person
     is asked about that account by name. Held in memory only for the question, dropped on a
     refusal. */
  let who = null;
  try {
    who = await api('/auth/me', { bearer: token });
  } catch (err) {
    return signInLinkRefused(err);
  }
  /* A half session of the SAME account is not a sign-in: the exchange only
     re-mints the pair it lost, so there is nothing to ask. A different
     account is asked about, and the server refuses it with 409 besides. */
  const repairing = !!(holder && who && holder.user_id === who.user_id);
  if (!repairing && !window.confirm(signInLinkQuestion(who))) {
    return {
      title: 'Sign-in link not used',
      detail: 'You chose not to sign in as '
        + visibleText((who && (who.display_name || who.email)) || 'that account')
        + '. Sign in with your email, password and code, or ask whoever sent '
        + 'the link for a new one.',
      kind: 'warn',
    };
  }

  /* Exchange it once for the cookie pair (`POST /auth/cookie`), forcing the bearer so the new
     token is presented, not the cookie. Held in memory first, because where the browser refuses
     Secure cookies the console runs on this token alone. A refusal (a stale token's 401, another
     account's 409) comes back here, not through `endSession`: the tab's own session was not what
     was judged. Nothing is written to storage on any path. */
  state.token = token;
  try {
    await api('/auth/cookie', { method: 'POST', bearer: token });
    /* With the readable CSRF cookie in place the HttpOnly cookie is the session; a bearer kept
       in memory would only be readable to script and sent in the live hello. */
    if (csrfCookie()) state.token = null;
    return null;
  } catch (err) {
    state.token = null;
    return signInLinkRefused(err);
  }
}

/** The question a `#token=` link asks before it signs this browser in: the account by name and
 *  address, what signing in means, and that the person should continue only if they expected
 *  it. Names go through `visibleText`, so a display name built to look like somebody else's
 *  cannot hide its odd characters. */
function signInLinkQuestion(who) {
  const w = who || {};
  /* `visibleText` keeps line breaks and tabs, so they are flattened here: a name with its own
     paragraphs could rewrite the question it sits in. */
  const name = visibleText(w.display_name || w.user_id || 'an account')
    .replace(/[\r\n\t\u2028\u2029]+/g, ' ');
  const email = w.email
    ? ' (' + visibleText(w.email).replace(/[\r\n\t\u2028\u2029]+/g, ' ') + ')' : '';
  return 'This link signs this browser in as ' + name + email + '.\n\n'
    + 'Everything you do afterwards is recorded against that account, and '
    + 'its owner can read it. Only continue if you were expecting a link '
    + 'for it.\n\nSign in as ' + name + '?';
}

/** The banner for a link that was refused: a stale or spent token, another account's session, an
 *  API that did not answer. Written to whoever opened the link, who may not be the operator who
 *  made it. */
function signInLinkRefused(err) {
  const why = err instanceof ApiError && err.status === 401
    ? 'The link has expired or has already been used.'
    : (err instanceof ApiError ? (err.detail || err.title) : String(err));
  return {
    title: 'Sign-in link not used',
    detail: why.replace(/\.?$/, '. ') + 'Sign in with your email, '
      + 'password and code, or ask whoever sent the link for a new one.',
    kind: 'warn',
  };
}

/** Honour a `#tab=` deep link once the workspace is up: selected before `state.caseId` exists, a
 *  case-scoped pane renders its empty state and never refreshes. `chosenMeanwhile` is true when
 *  the analyst picked a pane while the case was loading: the link is spent either way, but does
 *  not take the pane back.
 */
export function applyDeepLinkTab(chosenMeanwhile) {
  const name = state.deepLinkTab;
  state.deepLinkTab = null;
  if (!name || chosenMeanwhile) return;
  if (!document.querySelector('.rail-btn[data-tab="' + name + '"]')) return;
  selectTab(name);
}
