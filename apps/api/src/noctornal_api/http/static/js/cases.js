/* The case list, the case record states, opening a case and the tab strip. */

import {
  $, ApiError, NO_VALUE, caseChanged, caseToken, clear, countOf, el, fmtDate, fmtTime,
  onCaseSwitch, opts, runCaseSwitchResets, setMsg, show, state, tlpChip, visibleText,
} from './core.js';
import { api, fail, inlineProblem } from './api.js';
import { banner, clearLoadFailure } from './failures.js';
import {
  applyMetrics, buildProjectionControls, drawDensity, loadCaseGraph, loadPresets,
  refreshSociogram, renderProjectionBar, resizeDensity,
} from './projection.js';
import { renderGraphEmpty, resizeGraph, stopGraph, stopWorkerLayout } from './sociogram.js';
import { loadLayout } from './sociogram_input.js';
import { dropEvidenceReturn, loadEvidence } from './evidence.js';
import { renderInspector, syncInspector } from './inspector.js';
import {
  caseTitle, hideCaseChrome, paintHeaderCase, renderHeaderRole, showCaseChrome, writeLocation,
} from './caseview.js';
import { loadCaseTags } from './claims.js';
import { buildPickers } from './create.js';
import { loadInbox, loadInboxPreferences, paintCaseWaiting, refreshInboxBadge } from './inbox.js';
import { loadCommsPlatforms } from './comms.js';
import { applyDeepLinkTab } from './wiring.js';
import { loadApprovals } from './approvals.js';
import { loadTriage, repaintWorkBadges } from './triage.js';
import { resizeHistory } from './analytics_view.js';
import { refreshFeedsBadge } from './ingest.js';
import { clearKeySecret } from './keys.js';
import { loadLookupProviders } from './lookups.js';
import { loadAssumptions, loadLatestAnalysis } from './readiness.js';
import { loadAch } from './ach.js';
import { loadKeyDirectory, loadKeyLookups, loadPgpKeys, loadUnverified } from './pgp.js';
import { clearAdminCreds, enterAdminPane, showAdmin } from './admin.js';
import { selectDeceptionSub, selectFeedsSub, selectGovSub, selectSamplesSub } from './ops.js';
import { loadSamplePolicy, refreshSampleBadge } from './samples.js';
import { loadSignoffs } from './sample_send.js';
import { connectLive, disconnectLive } from './live.js';

/* ── the case's lifecycle state, inside the workspace ───────────────────
 *
 * Said every time, in the chrome every pane shares, however the analyst arrived: material added
 * after closed_at matters for disclosure. The server refuses content writes on a CLOSED,
 * ARCHIVED or PURGED case and `applyCaseReadOnly` turns the content controls off, so the strip
 * describes what is enforced. */
const CASE_STATE_TEXT = {
  DRAFT: 'This case is a DRAFT. Move it to ACTIVE before working it.',
  DORMANT: 'This case is DORMANT. Reactivate it before adding material.',
  CLOSED: 'This case is CLOSED and read-only. Reopen it if the work is resuming.',
  ARCHIVED: 'This case is ARCHIVED: read-only, and it cannot be reopened.',
  PURGED: 'This case is PURGED. Its material is marked for destruction and '
    + 'its content is read-only.',
};

/** States in which the case is not taking new work. The case record's own
 *  `read_only` is what `caseReadOnly` trusts; this is the fallback for a
 *  record that predates the field. */
export const CASE_STATES_SHUT = new Set(['CLOSED', 'ARCHIVED', 'PURGED']);

/* ── a read-only case: one class and one helper ─────────────────────────
 *
 * The server refuses every content write on a read-only case with a 409 titled
 * CASE_READ_ONLY_TITLE, at the one gate those writes pass. The console's half is
 * `case-read-only` on the workspace and the controls below made inert (and dimmed by
 * `.case-ro-off`): two lists rather than a check in every pane, where one gets missed. Only
 * controls that do nothing but write content are listed; a filter, a search or a read stays
 * live. A case closed in another tab reaches `_fetch` as that 409, which turns all this on. */
export const CASE_READ_ONLY_TITLE = 'Case is read-only';

/** The content controls in the markup, by id. */
const CASE_CONTENT_CONTROLS = [
  'tab-add-node', 'tab-add-edge', 'node-form', 'edge-form',   // add
  'insp-actions', 'insp-claim', 'insp-fix', 'review-form',    // inspector
  'merge-target', 'merge-run',                                // merge
  'btn-save-layout',                                          // graph
  'capture-box',                                              // triage
  'ev-box',                                                   // evidence
  'ev-form',
  'comms-bind-form', 'comms-block-form', 'comms-pgp-form',    // comms
  'comms-pgpkey-form', 'comms-pgpkey-wkd-form',   // comms: PGP keys
  'dcp-cap-new', 'dcp-eml-new', 'dcp-call-new',               // deception
  'ach-score-card', 'ach-add-card', 'asm-create',             // analysis
  'col-watch-box',                                            // feeds: a watch
];

/** The content controls a pane builds at render time, by the class its builder gives them.
 *  They are not in the page when the case opens, so `caseContentWatch` marks each one as it is
 *  drawn. `case-write` marks a control that shares its class with a governance control or a
 *  read: a merge approval's Approve, Reject and Execute merge carry it and Withdraw does not; a
 *  Feeds record's triage and category verbs carry it and Open and Rescore do not; so does ACH's
 *  Score it now. */
const CASE_CONTENT_RENDERED = [
  '.tag-x', '.insp-linker',                 // inspector: tags, exhibit links
  '.assert-actions', '#merge-history button', // retract a claim, reverse a merge
  '.triage-actions',                        // accept, reject, defer
  '.case-write',                            // any other drawn write, by class
  '.ach-cell-btn',                          // score a cell
  '#asm-list .row-actions',                 // confirm, refute, withdraw
].join(', ');

/** Rendered controls that also SHOW content: an ACH cell's button is how
 *  a stance is changed and the only place it is written down. Made inert,
 *  a closed case's matrix would leave the accessibility tree, so these are
 *  disabled instead, which keeps each cell's value readable. */
const CASE_CONTENT_READABLE = '.ach-cell-btn';

/** True while the open case's content is read-only. */
export function caseReadOnly(rec) {
  const r = rec === undefined ? state.caseRec : rec;
  if (!r) return false;
  return typeof r.read_only === 'boolean' ? r.read_only
    : CASE_STATES_SHUT.has(r.status);
}

/** True when the control `id` is one of CASE_CONTENT_CONTROLS and the case is read-only. For the
 *  command palette, which offers the same controls by keystroke. */
export function caseControlOff(id) {
  return CASE_CONTENT_CONTROLS.includes(id) && caseReadOnly();
}

function markCaseContent(node, on) {
  if (node.matches(CASE_CONTENT_READABLE)) { node.disabled = on; return; }
  node.inert = on;
  node.classList.toggle('case-ro-off', on);
}

/* Connected only while the case is read-only. A MutationObserver's
   callback runs before the browser paints what was added, so a control a
   pane draws is marked before anyone can see it, let alone press it. */
const caseContentWatch = new MutationObserver((records) => {
  for (const r of records) {
    for (const added of r.addedNodes) {
      if (added.nodeType !== Node.ELEMENT_NODE) continue;
      if (added.matches(CASE_CONTENT_RENDERED)) markCaseContent(added, true);
      for (const n of added.querySelectorAll(CASE_CONTENT_RENDERED)) {
        markCaseContent(n, true);
      }
    }
  }
});

function applyCaseReadOnly(rec) {
  const on = caseReadOnly(rec);
  const ws = $('view-workspace');
  ws.classList.toggle('case-read-only', on);
  for (const id of CASE_CONTENT_CONTROLS) {
    const node = document.getElementById(id);
    if (!node) continue;
    node.inert = on;
    node.classList.toggle('case-ro-off', on);
  }
  caseContentWatch.disconnect();
  for (const n of ws.querySelectorAll(CASE_CONTENT_RENDERED)) {
    markCaseContent(n, on);
  }
  if (on) caseContentWatch.observe(ws, { childList: true, subtree: true });
}

/** A 409 from the read-only gate while the console still thought the case
 *  was open: somebody closed it in another tab. Re-read the record so the
 *  strip, the chip and the controls catch up with the server. */
export async function caseTurnedReadOnly() {
  const id = state.caseId;
  if (!id || caseReadOnly()) return;
  try {
    const rec = await api('/cases/' + id);
    if (state.caseId !== id) return;
    state.caseRec = rec;
    renderCaseState(rec);
    /* The Triage and Feeds badges count no work on a read-only case, so they are repainted here
       too, or a case closed in another tab keeps its count until the next load. */
    repaintWorkBadges();
  } catch (_e) { /* the 409's own message has already said enough */ }
}

export function renderCaseState(rec) {
  const chip = $('hdr-state');
  const strip = $('case-state-strip');
  applyCaseReadOnly(rec);
  /* The canvas's empty state also invites new work, so it reads the case state itself
     (renderGraphEmpty) and says whether the case or the projection is what is empty. */
  renderGraphEmpty();
  if (!rec) {
    show(chip, false);
    show(strip, false);
    return;
  }
  const status = rec.status || 'UNKNOWN';
  const active = status === 'ACTIVE';
  /* closed_at survives a reopen (only the move to CLOSED stamps it), so it
     is stated only while the case is shut; on a reopened-then-dormant case
     it would date a close that no longer applies. */
  const closed = CASE_STATES_SHUT.has(status) && rec.closed_at
    ? fmtTime(rec.closed_at) : '';
  chip.className = 'chip case-state case-state-' + status
    + (active ? '' : ' case-state-off');
  chip.textContent = status;
  chip.title = active
    ? 'Case status: ACTIVE.'
    : 'Case status: ' + status + (closed ? ', closed ' + closed : '')
      + '. Status… in this bar changes it.';
  show(chip, true);

  const says = CASE_STATE_TEXT[status];
  if (!active && says) {
    $('case-state-text').textContent = says
      + (closed ? ' Closed ' + closed + '.' : '');
    strip.className = 'case-state-strip'
      + (CASE_STATES_SHUT.has(status) ? ' shut' : '');
    show(strip, true);
  } else {
    show(strip, false);
  }
}

/* ── case list ────────────────────────────────────────────────────────── */

export async function showCaseList() {
  const leaving = !!state.caseId;
  runCaseSwitchResets();
  state.caseId = null;
  state.caseRec = null;
  stopGraph();
  /* No case is open, so nothing is live about one: the socket leaves the case just left. */
  disconnectLive();
  hideCaseChrome();
  show($('view-workspace'), false);
  show($('view-cases'), true);
  show($('btn-cases'), false);
  show($('case-menu-box'), false);
  show($('btn-cases-direct'), false);
  show($('hdr-tlp'), false);
  show($('hdr-asof'), false);
  renderCaseState(null);
  renderHeaderRole();
  $('hdr-case').textContent = 'No case selected';
  writeLocation(null, null, leaving);
  try {
    state.cases = await api('/cases');
    renderCases();
    /* A `#case=` deep link opens straight through the list. Consumed once,
       so "All cases" is not a button that bounces you back where you came
       from. */
    const wanted = state.deepLinkCase;
    state.deepLinkCase = null;
    if (wanted && state.cases.some((c) => c.id === wanted)) openCase(wanted);
    /* `#tab=admin` with no case opens Administration from the list: it is deployment-wide. */
    else if (!wanted && state.deepLinkTab === 'admin') {
      state.deepLinkTab = null;
      showAdmin();
    }
  } catch (err) { fail(err); }
}

/* The case list: the status as a chip, the reader's own role, the review date in the alert
 * colour once it has passed, the creation date, open-for-work cases first, a filter, and the
 * whole row opens the case. */

/** The order the list is sorted in: the cases open for work first. */
export const CASE_STATUS_RANK = { ACTIVE: 0, DRAFT: 1, DORMANT: 2, CLOSED: 3,
                           ARCHIVED: 4, PURGED: 5 };

/** Statuses the list's "open for work" filter keeps. */
const CASE_STATES_OPEN = new Set(['DRAFT', 'ACTIVE', 'DORMANT']);

/** Today as a UTC calendar day, "YYYY-MM-DD", to compare a review date
 *  with: every day in this console is a UTC day. */
function todayUtc() { return new Date().toISOString().slice(0, 10); }

/** True when a review date has passed. A case that is not open for work
 *  is not overdue for review: nothing is being done on it to review. */
export function reviewOverdue(c) {
  return !!c.review_due && CASE_STATES_OPEN.has(c.status)
    && String(c.review_due).slice(0, 10) < todayUtc();
}

/** The chip a case's status reads as, on the list and in the dialogs:
 *  the header's own classes, so ACTIVE is quiet and a case not open for
 *  work stands out, and a DRAFT is outlined rather than filled. */
export function caseStatusChip(status) {
  const on = status === 'ACTIVE';
  const chip = el('span', 'chip case-state case-state-' + status
    + (on ? '' : ' case-state-off')
    + (status === 'DRAFT' ? ' case-state-draft' : ''), status);
  return chip;
}

/** The list in the order and under the filter the reader chose. */
function casesShown() {
  const which = $('cases-filter') ? $('cases-filter').value : 'all';
  const keep = (c) => which === 'all'
    || (which === 'open' ? CASE_STATES_OPEN.has(c.status)
      : !CASE_STATES_OPEN.has(c.status));
  return (state.cases || []).filter(keep).slice().sort((a, b) => {
    const ra = CASE_STATUS_RANK[a.status] ?? 9;
    const rb = CASE_STATUS_RANK[b.status] ?? 9;
    if (ra !== rb) return ra - rb;
    return String(b.created_at || '').localeCompare(String(a.created_at || ''));
  });
}

export function renderCases() {
  const body = $('cases-body');
  const rows = casesShown();
  const built = document.createDocumentFragment();
  for (const c of rows) {
    const tr = el('tr', 'case-row');
    const tdCase = el('td');
    tdCase.appendChild(el('span', 'case-code', c.code));
    tdCase.appendChild(el('span', 'case-name', visibleText(c.title)));
    tr.appendChild(tdCase);
    const tdStatus = el('td');
    const chips = el('span', 'case-chips');
    chips.appendChild(caseStatusChip(c.status));
    chips.appendChild(tlpChip(c.classification));
    tdStatus.appendChild(chips);
    tr.appendChild(tdStatus);
    tr.appendChild(el('td', c.my_role_name ? null : 'absent',
      c.my_role_name ? visibleText(c.my_role_name) : NO_VALUE));
    const late = reviewOverdue(c);
    const tdReview = el('td', 'num' + (late ? ' overdue' : ''),
      fmtDate(c.review_due) + (late ? ', overdue' : ''));
    tr.appendChild(tdReview);
    tr.appendChild(el('td', 'num', fmtDate(c.created_at)));
    /* What needs this person here, filled by paintCaseWaiting from /notifications/waiting. */
    const tdWait = el('td', 'case-waiting absent', 'not counted');
    tdWait.dataset.caseId = c.id;
    tr.appendChild(tdWait);
    const tdOpen = el('td');
    const b = el('button', 'btn small', 'Open');
    b.type = 'button';
    b.setAttribute('aria-label', 'Open case ' + c.code);
    b.addEventListener('click', (e) => { e.stopPropagation(); openCase(c.id); });
    tdOpen.appendChild(b);
    tr.appendChild(tdOpen);
    /* The row opens the case too. Not a tab stop of its own: the Open
       button is the keyboard's way in, and one stop per case is enough. */
    tr.addEventListener('click', () => openCase(c.id));
    built.appendChild(tr);
  }
  body.replaceChildren(built);
  const total = (state.cases || []).length;
  show($('cases-empty'), total === 0);
  const hiddenCount = total - rows.length;
  setMsg($('cases-filtered'), total && hiddenCount
    ? countOf(hiddenCount, 'case is', 'cases are') + ' hidden by the filter.'
    : '');
  paintCaseWaiting();
}

export async function createCase(event) {
  event.preventDefault();
  const errBox = $('case-error');
  setMsg(errBox, '');
  const legal = $('case-legal').value.trim();
  const retention = $('case-retention').value;
  const review = $('case-review').value;
  if (!legal) {
    setMsg(errBox, 'A lawful basis is required. A case cannot exist without one.');
    return;
  }
  /* Every required field is checked here, by the name on its label, rather than reaching the
     server and coming back as a validation path. */
  const missing = [['case-code', 'Code'], ['case-title', 'Title'],
    ['case-review', 'Review due'], ['case-retention', 'Retention until']]
    .filter(([id]) => !$(id).value.trim()).map(([, label]) => label);
  if (missing.length) {
    setMsg(errBox, 'Fill in ' + listWords(missing) + '. '
      + (missing.length === 1 ? 'It is' : 'They are') + ' required.');
    return;
  }
  if (retention && review && review > retention) {
    setMsg(errBox, 'Review due must be on or before the retention date.');
    return;
  }
  const payload = {
    code: $('case-code').value.trim(),
    title: $('case-title').value.trim(),
    legal_basis: legal,
    retention_until: retention,
    review_due: review,
    classification: $('case-class').value,
  };
  const summary = $('case-summary').value.trim();
  const authority = $('case-authority').value.trim();
  if (summary) payload.summary = summary;
  if (authority) payload.authority_ref = authority;
  try {
    const created = await api('/cases', { method: 'POST', json: payload });
    state.cases.unshift(created);
    renderCases();
    $('case-form').reset();
    $('case-class').value = 'AMBER';
    banner('Case ' + created.code + ' created', 'Status ' + created.status + '.', 'warn');
  } catch (err) {
    if (err instanceof ApiError && err.status === 422 && err.detail) {
      setMsg(errBox, fieldProblemText(err.detail, CASE_FIELD_LABELS));
      return;
    }
    inlineProblem(errBox, err);
  }
}

/* The case form's labels, by the field name the server reports. */
const CASE_FIELD_LABELS = {
  code: 'Code', title: 'Title', legal_basis: 'Lawful basis',
  authority_ref: 'Authority reference', retention_until: 'Retention until',
  review_due: 'Review due', classification: 'Classification',
  summary: 'Summary',
};

/** A validation refusal ("body.review_due: Input should be a valid date;
 *  body.code: ...", app.py's 422 handler) with each field path replaced by
 *  the label the analyst sees on the form. A field the map does not name
 *  keeps the server's own words. */
function fieldProblemText(detail, labels) {
  return String(detail).split(/;\s*/).map((part) => {
    const m = /^body\.([A-Za-z_]+)(?:\.[^:]*)?:\s*(.*)$/.exec(part);
    if (!m || !labels[m[1]]) return part;
    return labels[m[1]] + ': ' + m[2];
  }).join('. ').replace(/\.?$/, '.');
}

/** "a", "a and b", "a, b and c" (or "a, b or c"). */
export function listWords(items, conj) {
  if (items.length < 2) return items.join('');
  return items.slice(0, -1).join(', ') + ' ' + (conj || 'and') + ' '
    + items[items.length - 1];
}

/* ── workspace ────────────────────────────────────────────────────────── */

export async function openCase(caseId) {
  runCaseSwitchResets();
  /* An open that a newer switch has overtaken must stop, not finish: a slow open of case A could
     write A's code and TLP into the header after case B had drawn. */
  const token = caseToken();
  /* Nor does the previous case's header stand while this one loads: until
     the record arrives the bar names what is being opened, with no TLP
     chip, because the old chip over reset panes is a marking for nothing
     on screen. */
  const listed = (state.cases || []).find((c) => c.id === caseId);
  const openingCode = listed ? listed.code : 'case';
  /* The address says which case this is, so a reload comes back to it and Back returns to the
     list. A new entry only when the case changes. */
  writeLocation(caseId,
                state.caseId === caseId ? state.tab : (state.deepLinkTab || null),
                state.caseId !== caseId);
  $('hdr-case').textContent = 'Opening ' + openingCode + '…';
  show($('hdr-tlp'), false);
  renderCaseState(null);
  state.caseRec = null;
  state.caseId = caseId;
  state.selection = null;
  state.focus = null;
  state.pathAnchor = null;
  state.pathIds = null;
  state.hoverId = null;
  state.needFit = true;
  state.metricsWarned = false;
  state.proj.as_of = null;
  state.layout = new Map();
  state.gnodes = [];
  state.gedges = [];
  state.projMeta = null;
  state.view = { scale: 1, tx: NaN, ty: NaN };
  // A new case re-centres from scratch, so the previous case's
  // canvas size must not contribute a resize delta.
  state.viewport = null;
  /* Analysis is per-case and per-projection; carrying another case's
     numbers into this one would be worse than showing none. */
  state.analytics = null;
  state.analyticsKpp = null;
  /* The trend names ONE actor. Left standing across a case switch it would
     chart case A's person under case B's header. */
  state.analyticsHistory = null;
  state.analyticsHistoryNode = null;
  state.analyticsHistoryLabel = '';
  state.triage = [];
  state.triageCounts = {};
  state.triageIndex = 0;
  state.triageId = null;
  stopWorkerLayout();
  applyMetrics(null);
  /* A pane chosen from here on is the analyst's: the rail is live seconds before a large case
     has loaded, and the Graph this open ends on is only a default. `selectTab` counts the
     choices, and nothing this function awaits calls it. */
  const choicesAtOpen = _tabChoices;
  try {
    const [rec, ontology] = await Promise.all([
      api('/cases/' + caseId),
      api('/cases/' + caseId + '/ontology'),
    ]);
    if (caseChanged(token)) return;
    state.caseRec = rec;
    state.ontology = ontology;
    state.nodeTypeMeta = new Map(ontology.node_types.map((t) => [t.key, t]));
    paintHeaderCase(rec);
    const tlp = $('hdr-tlp');
    tlp.className = 'chip tlp-' + rec.classification;
    tlp.textContent = 'TLP:' + rec.classification;
    show(tlp, true);
    renderCaseState(rec);
    show($('btn-cases'), true);
    show($('case-menu-box'), true);
    show($('btn-cases-direct'), false);
    showCaseChrome(rec);
    renderHeaderRole();
    loadLookupProviders();   // the inspector's Look up
    document.title = caseTitle();
    show($('hdr-asof'), true);
    show($('view-cases'), false);
    show($('view-workspace'), true);
    buildPickers();
    /* The tag vocabulary, once per case. Not awaited: only the "apply an existing tag" picker
       needs it, and the case open should not wait on a curation read. */
    loadCaseTags();
    renderInspector();
    /* Presets and the saved layout must land before the first projection
       fetch: the layout seeds node positions, and re-seeding after the fact
       would visibly reshuffle a picture the analyst already knows. */
    await Promise.all([loadPresets(), loadLayout()]);
    if (caseChanged(token)) return;
    buildProjectionControls();
    renderProjectionBar();     // the parameters are on screen before the data
    await loadCaseGraph();
    if (caseChanged(token)) return;
    await refreshSociogram();
    if (caseChanged(token)) return;
    await loadEvidence();
    if (caseChanged(token)) return;
    // The badge is the only signal that work is waiting, so the
    // queue is counted on open rather than on first visit.
    await loadTriage();
    if (caseChanged(token)) return;
    await refreshInboxBadge();
    if (caseChanged(token)) return;
    /* Not awaited: an analyst without `sample.read` gets a 403, and neither the wait nor the
       failure should delay the workspace. The badge counts this case's waiting samples and drops
       a reply that lands after a later case switch. */
    refreshSampleBadge();
    /* The Feeds badge the same way, and for the same reason: counted on open, never awaited. */
    refreshFeedsBadge();
    /* After the first full load, so an event arriving mid-boot cannot
       race the initial fetch and redraw a half-built workspace. */
    connectLive();
    /* The default pane, unless the analyst picked one while the case was loading; their pick
       also outranks a deep link's, which was written before they clicked. */
    const picked = _tabChoices !== choicesAtOpen;
    if (!picked) selectTab('graph');
    // After the graph, so a deep-linked pane lands on a workspace that is
    // already populated rather than one still fetching.
    applyDeepLinkTab(picked);
  } catch (err) {
    if (caseChanged(token)) return;
    /* The record itself could not be read: say so in the bar rather than
       leaving "Opening…" there as if it were still on its way. */
    if (!state.caseRec) {
      $('hdr-case').textContent = 'Could not open ' + openingCode;
      /* Nor may the previous case's buttons stand, offering to act on a record never read. */
      hideCaseChrome();
    }
    fail(err);
  }
}

/** How many times a pane has been chosen, by anyone: a click, a key, a
 *  palette jump, a link inside the console. `openCase` reads it before and
 *  after it loads to tell whether the analyst chose a pane meanwhile. */
let _tabChoices = 0;

export function selectTab(name) {
  _tabChoices += 1;
  state.tab = name;
  /* The pane goes into the address as well, in place: a reload lands on it, and a pane change
     is not a Back step. */
  if (state.caseId) writeLocation(state.caseId, name, false);
  for (const tab of document.querySelectorAll('.tab')) {
    const on = tab.dataset.tab === name;
    tab.setAttribute('aria-selected', on ? 'true' : 'false');
    tab.tabIndex = on ? 0 : -1;
    show($('pane-' + tab.dataset.tab), on);
  }
  syncInspector();
  if (name === 'graph') { resizeGraph(); resizeDensity(); }
  /* A canvas in a hidden pane has clientWidth 0, so it has to be sized on
     the way in or the trend draws into nothing and reads as "no data". */
  if (name === 'analytics') { resizeHistory(); loadLatestAnalysis(); }
  if (name === 'triage') { loadTriage(); loadApprovals(); }
  /* The register page again, as triage and the inbox are: what each exhibit backs is the
     server's answer at read time, and a link, claim or retraction may have come from another
     tab (see reloadRegisterIfShown). */
  if (name === 'evidence' && state.caseId) loadEvidence({ pageOnly: true });
  if (name !== 'evidence') dropEvidenceReturn();
  if (name === 'admin') enterAdminPane();
  /* One-time credentials leave with the pane, so a live password does not wait on the Admin pane. */
  else clearAdminCreds();
  /* And an issued ingest key with the Feeds pane. */
  if (name !== 'feeds') clearKeySecret();
  /* Platforms are reference data: fetched once, on first use, so the
     workspace does not pay for a tab nobody opened. */
  if (name === 'comms') {
    loadCommsPlatforms().catch(fail);
    /* The unverified queue loads with the pane; co-participation does NOT.
       It is a projection over every conversation in the case and belongs
       behind a button for the same reason the report does. */
    loadUnverified();
    /* The vendor keys, the lookups and whether lookups are on; the recorded checks stay behind
       their button. */
    loadPgpKeys();
    loadKeyDirectory();
    loadKeyLookups();
  }
  if (name === 'inbox') { loadInbox(); loadInboxPreferences(); }
  /* Only the visible subtab loads. Four fetches on tab-open would mean
     three of them are for a panel nobody is looking at, and one of those
     three is a rate-limited search. */
  if (name === 'ach') { loadAch(); loadAssumptions(); }
  if (name === 'feeds' && selectFeedsSub) selectFeedsSub(currentSub('pane-feeds'));
  if (name === 'governance' && selectGovSub) {
    selectGovSub(currentSub('pane-governance'));
  }
  if (name === 'samples' && selectSamplesSub) {
    /* The policy banner loads on every visit, not once: whether ingest is
       lawfully permitted is the first thing this pane has to say, and a
       cached "declared" after somebody unset the variable would be the
       worst possible stale value. */
    loadSamplePolicy();
    loadSignoffs();   // the requests waiting for your sign-off
    selectSamplesSub(currentSub('pane-samples'));
  }
  if (name === 'deception' && selectDeceptionSub) {
    selectDeceptionSub(currentSub('pane-deception'));
  }
}

/** Which subtab is selected in a pane, so re-entering it reloads THAT one
 *  rather than snapping back to the first. */
function currentSub(paneId) {
  const on = $(paneId).querySelector('.subtab[aria-selected="true"]');
  return on ? on.dataset.subtab : null;
}

export function initTabs() {
  const tabs = Array.from(document.querySelectorAll('.tab'));
  tabs.forEach((tab) => {
    tab.addEventListener('click', () => selectTab(tab.dataset.tab));
    tab.addEventListener('keydown', (e) => {
      let next = null;
      /* Only the tabs that can take focus: on a read-only case the Entity and Link tabs are
         inert, and an arrow landing on one would open its pane while focus stayed put. */
      const live = tabs.filter((t) => !t.inert);
      const i = live.indexOf(tab);
      /* The rail is a vertical tablist, so Up/Down are the primary keys —
         Left/Right stay wired because muscle memory from the old tab strip
         is real and costs nothing to honour. */
      if (e.key === 'ArrowDown' || e.key === 'ArrowRight') {
        next = live[(i + 1) % live.length];
      } else if (e.key === 'ArrowUp' || e.key === 'ArrowLeft') {
        next = live[(i - 1 + live.length) % live.length];
      } else if (e.key === 'Home') next = live[0];
      else if (e.key === 'End') next = live[live.length - 1];
      if (next) { e.preventDefault(); selectTab(next.dataset.tab); next.focus(); }
    });
  });
}

/** Registers what this module hooks into the case switch, once every module is loaded. */
export function registerCases() {
  /* The case file itself: entities, relationships, exhibits, the ACH matrix and the timeline
   * drawn from them. Emptied before the fetches, so a failed read leaves nothing rather than the
   * previous case (whose entities the new-edge pickers would offer for a write here). The DOM is
   * cleared rather than re-rendered, because a render would print "0 of 0 entities", a claim
   * about a case nobody has read yet. */
  onCaseSwitch(() => {
    state.nodes = [];
    state.edges = [];
    state.evidence = [];
    state.ach = null;
    state.achPick = [];
    state.assertionMeta = new Map();
    state.timeSpan = null;
    state.timePoints = [];

    clear($('ent-body'));
    $('ent-count').textContent = '';
    $('ent-filter').value = '';
    show($('ent-empty'), false);
    clearLoadFailure('ent-empty');

    clear($('ev-list'));
    show($('ev-empty'), false);
    clearLoadFailure('ev-empty');

    /* And what was chosen or typed for the case being left: a file left in the form would be
       lodged into the next case as a WORM exhibit, a write nothing can withdraw. Setting a file
       input's value to '' is the one way to empty it. */
    $('ev-file').value = '';
    $('ev-title').value = '';
    setMsg($('ev-result'), '');
    setMsg($('ev-error'), '');

    /* The write pickers too: they offered the previous case's entities and
       exhibits for a write into this one. The loaders refill them; until
       they do (or if they fail) there is nothing to pick. */
    clear($('edge-src'));
    clear($('edge-dst'));
    for (const id of ['node-evidence', 'edge-evidence']) {
      opts($(id), [['', 'Exhibits not loaded for this case']], '');
    }

    clear($('ach-ranking'));
    clear($('ach-matrix'));
    clear($('ach-warnings'));
    $('ach-counts').textContent = '';
    $('ach-method').textContent = '';
    $('ach-method-box').hidden = true;
    show($('ach-empty'), false);
    clearLoadFailure('ach-empty');
    /* A hypothesis or an assumption worded for one case is a claim about that case; added after a
       switch it would land in the other's matrix and register. */
    $('ach-statement').value = '';
    setMsg($('ach-msg'), '');
    $('asm-statement').value = '';
    $('asm-basis').value = '';
    setMsg($('asm-msg'), '');

    /* The density strip's note and dates belong to the case being left. */
    $('tl-note').textContent = '';
    $('tl-min').textContent = '';
    $('tl-max').textContent = '';
    drawDensity();
  });
}
