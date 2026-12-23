/* Selecting an entity or tie, the inspector, the relationships list and tags. */

import {
  $, caseChanged, caseToken, clear, copyable, countOf, edgeTypeName, el, fmtDate, fmtInterval,
  fmtTime,
  fmtWhen, hueClass, labelClass, onCaseSwitch, shortId, show, state, typeName, visibleText,
} from './core.js';
import { api, cpath, fail } from './api.js';
import { banner } from './failures.js';
import { selectTab } from './cases.js';
import { ZOOM_MAX, canvas, draw, takeView } from './sociogram.js';
import { renderEntities } from './entities.js';
import {
  ASSERT_PAGE, focusAssertionCard, loadCaseTags, loadInto, loadMissingNode, paintAssertions,
  renderLinkedEvidence, renderNodeMetrics, renderSelectors, syncCorrection, syncTieClaim,
  syncTieReview,
} from './claims.js';
import { syncCreatedNote } from './create.js';
import { noteRecentEntity } from './palette.js';
import { renderMergePanel } from './merge.js';
import { renderInspectorAnalysis } from './analytics_view.js';

/* The inspector reads a selection's assertions asynchronously (loadInto), so the card appears
   some time after the selection: polled briefly, and given up the moment the analyst selects
   something else or leaves the case. `focusAssertionCard` says why when it never appears. */
const CARD_WAIT_MS = 100;

const CARD_WAIT_TRIES = 50;

export function showCardWhenLoaded(assertionId, key, token, tries) {
  if (caseChanged(token)) return;
  const sel = state.selection;
  if (!sel || sel.kind + ':' + sel.id !== key) return;
  const loaded = assertLoad && assertLoad.key === key
    && (assertLoad.all !== null || assertLoad.failed);
  if ($('assert-' + assertionId) || (loaded && tries > 2)
      || tries >= CARD_WAIT_TRIES) {
    focusAssertionCard(assertionId);
    return;
  }
  setTimeout(() => showCardWhenLoaded(assertionId, key, token, tries + 1),
    CARD_WAIT_MS);
}

/* A jump from Search or the palette is a request to look at one entity, so unlike the general
   reveal (followSelection), which pans but never zooms, it centres the entity and zooms in to
   at least JUMP_SCALE, never out. An entity the projection leaves off the canvas cannot be
   shown, and a banner says so (the inspector says why, under Metrics). */
const JUMP_SCALE = 1;

export function jumpToEntity(id) {
  selectNode(id);
  selectTab('graph');
  const g = state.graph;
  if (!g) return;
  const n = g.index.get(id);
  if (!n) {
    banner('Not drawn in this view', labelOf(id) + ' is in the case, but '
      + 'the current projection leaves it off the canvas. The inspector '
      + 'shows it and says how to widen the view.', 'info');
    return;
  }
  /* A layout still fitting itself frames every entity anyway, and taking
     the view here would cancel the fit; followSelection reveals it once
     the fit is done. */
  if (state.needFit) return;
  const w = canvas.clientWidth, h = canvas.clientHeight;
  if (!w || !h) return;
  const v = state.view;
  if (v.scale < JUMP_SCALE) v.scale = Math.min(JUMP_SCALE, ZOOM_MAX);
  v.tx = w / 2 - n.x * v.scale;
  v.ty = h / 2 - n.y * v.scale;
  takeView();
  g.revealed = state.selection;
  draw();
}

/* The selector that put an entity in the results. Shown when the name does not already say why
   the entity is here (usual for a wallet or a Jabber id), and always for an exact match,
   because "this wallet is this entity's" is the finding. */
export function viaLine(hit, q) {
  const v = hit.via;
  /* A merged record's own name finds its survivor, and the server names the record whose name
     matched when it is the only or the better reason; without this line the survivor is a hit
     whose name does not explain it. An exact selector says more, so it wins. */
  if (hit.merged_name && !(v && v.exact)) {
    return 'via the name of merged record ' + visibleText(hit.merged_name);
  }
  /* Names and attributes share one search vector, so a hit can come through an attribute alone;
     the server names the attribute only when nothing else explains the hit. An attribute key is
     data like a label, so it is de-fanged the same way. */
  if (!v && hit.attribute) {
    return 'via attribute ' + visibleText(hit.attribute);
  }
  if (!v) return '';
  const inName = String(hit.label || '').toLowerCase()
    .includes(String(q || '').toLowerCase());
  if (inName && !v.exact) return '';
  let line = 'via selector ' + v.selector_type + ' ' + visibleText(v.value);
  if (v.exact) line += ' (exact)';
  if (v.more) line += ', and ' + v.more + ' more';
  if (v.merged_from) line += ', held by merged record ' + visibleText(v.merged_from);
  return line;
}

/* ── inspector: "why do we believe this?" ─────────────────────────────── */

export function nodeById(id) {
  return state.nodes.find((x) => x.id === id) ||
         state.gnodes.find((x) => x.id === id) || null;
}

/** The display label for a node id, never null: the entity list (the richer record), then the
 *  projection (a node the sociogram drew that the entity page does not hold), then a
 *  placeholder that says what it stands in for and carries the short id. Keep this the only
 *  declaration: function declarations hoist and the last one wins.
 */
export function labelOf(id) {
  const n = nodeById(id);
  if (n && typeof n.label === 'string' && n.label) return n.label;
  return 'entity ' + shortId(id);
}

/** /graph edges carry endpoint ids, /edges carries endpoint labels. Prefer the
 *  richer record and synthesise the labels when only the projection has it. */
export function edgeById(id) {
  const e = state.edges.find((x) => x.id === id);
  if (e) return e;
  const g = state.gedges.find((x) => x.id === id);
  if (!g) return null;
  return Object.assign({}, g, { src_label: labelOf(g.src_node_id),
                                dst_label: labelOf(g.dst_node_id) });
}

/* ── where the inspector stands ────────────────────────────────────────
 *
 * It keeps its column on the two panes that are read beside it, Graph and Entities, so selecting
 * never moves what is under the pointer. Every other pane has the width to itself, and the
 * inspector comes when something is selected there. A selection made elsewhere is kept, and named
 * in the pane's head as the way back to it. */
const INSPECTOR_HOME = new Set(['graph', 'entities']);

/** The visiting panes where it was opened, until it is closed there or the case changes. */
const inspectorAt = new Set();

/** The selection in a few words: an entity by its label, a tie by its two ends. */
function selectionName(sel) {
  if (sel.kind === 'node') return visibleText(labelOf(sel.id));
  const e = edgeById(sel.id) || relTieCache.get(sel.id);
  return e ? visibleText(e.src_label) + ' → ' + visibleText(e.dst_label) : 'a tie';
}

export function syncInspector() {
  const ws = $('view-workspace');
  const sel = state.selection;
  const home = INSPECTOR_HOME.has(state.tab);
  const open = home || (!!sel && inspectorAt.has(state.tab));
  const was = ws.classList.contains('insp-off');
  ws.classList.toggle('insp-off', !open);
  ws.classList.toggle('insp-none', !sel);
  show($('insp-close'), open && !home);
  const recall = $('insp-recall');
  show(recall, !open && !!sel);
  if (!open && sel) {
    recall.textContent = 'Inspect · ' + selectionName(sel) + ' →';
    recall.title = 'Open the inspector on this selection';
    const head = $('pane-' + state.tab).querySelector('.pane-title');
    if (head && recall.parentNode !== head) head.appendChild(recall);
  }
  return was === open;   // its column came or went
}

/** Open it on the pane on screen, for a selection made there or for the way back. */
function openInspectorHere() {
  if (!INSPECTOR_HOME.has(state.tab)) inspectorAt.add(state.tab);
  syncInspector();
}

export function wireInspectorPlace() {
  $('insp-recall').addEventListener('click', () => {
    openInspectorHere();
    $('insp-label').focus({ preventScroll: true });
  });
  $('insp-close').addEventListener('click', () => {
    inspectorAt.delete(state.tab);
    syncInspector();
    const recall = $('insp-recall');
    if (!recall.hidden) recall.focus({ preventScroll: true });
  });
}

export function selectNode(id) {
  state.selection = { kind: 'node', id: id };
  openInspectorHere();
  noteRecentEntity(id);   // the palette's first screen
  renderEntities();
  renderInspector();
  draw();
}

/* ── what the keyboard did, said out loud ─────────────────────────────
 *
 * The canvas is role="application" and the inspector is not a live region, so one polite status
 * region under the canvas says what each key did. Emptied first, so the same sentence twice is
 * still heard twice. */
let _graphSayTimer = null;

export function sayGraph(text) {
  const node = $('graph-say');
  if (!node) return;
  if (_graphSayTimer) clearTimeout(_graphSayTimer);
  node.textContent = '';
  _graphSayTimer = setTimeout(() => {
    _graphSayTimer = null;
    node.textContent = text || '';
  }, 40);
}

/** "sable_marten, Persona, 11 ties, 11 unreviewed proposals, 20 of 146". */
function describeNodeForSpeech(id) {
  const g = state.graph;
  const n = nodeById(id);
  const parts = [labelOf(id)];
  if (n && n.node_type) parts.push(typeName(n.node_type));
  parts.push(countOf(state.nodeTies.get(id) || 0, 'tie', 'ties'));
  /* Both halves of the ring, as the inspector names them: a proposal waiting in Triage, and a
     tie still to review. */
  const proposed = state.nodeProposed.get(id) || 0;
  if (proposed) {
    parts.push(countOf(proposed, 'proposal in Triage', 'proposals in Triage'));
  }
  const unreviewed = (state.nodeUnreviewed && state.nodeUnreviewed.get(id)) || 0;
  if (unreviewed) parts.push(countOf(unreviewed, 'tie to review', 'ties to review'));
  if (state.pathAnchor === id) parts.push('path anchor');
  if (g && g.nodes.length) {
    const at = g.nodes.findIndex((x) => x.id === id);
    if (at >= 0) parts.push((at + 1) + ' of ' + g.nodes.length);
  }
  return parts.join(', ');
}

/** A tie, as the [ and ] keys step to it. */
function describeEdgeForSpeech(id) {
  const e = edgeById(id);
  if (!e) return 'Tie selected';
  return (e.edge_type || 'tie') + ' between ' + (e.src_label || 'one entity')
    + ' and ' + (e.dst_label || 'another') + (e.is_inferred ? ', inferred' : '')
    + (e.confidence ? ', ' + e.confidence + ' confidence' : '');
}

/** The selection as it stands, for after a key changed it. */
export function saySelection() {
  const sel = state.selection;
  if (!sel) { sayGraph('Nothing selected'); return; }
  sayGraph(sel.kind === 'node' ? describeNodeForSpeech(sel.id)
    : describeEdgeForSpeech(sel.id));
}

export function selectEdge(id) {
  state.selection = { kind: 'edge', id: id };
  openInspectorHere();
  renderInspector();
  draw();
}

/** An entity's observation window as one phrase. The server derives both ends from the observed
 *  times of the entity's live claims (`projections.seen_sql`), so one date means one sighting,
 *  said once. Pure, for test_first_seen_ui.py. */
function seenPhrase(first, last) {
  if (!first && !last) return 'no claim records when it was observed';
  if (!first || !last || first === last) return 'seen ' + fmtWhen(first || last);
  return 'first seen ' + fmtWhen(first) + ', last seen ' + fmtWhen(last);
}

/* ── when an entity was observed ────────────────────────────────────────
 *
 * The window is read from the observed times on the entity's live claims, and says so; the
 * server's window, derived from the same claims (`seenPhrase` above), is shown until the claims
 * arrive; when neither exists the line says no claim dates an observation, never a blank that
 * looks like data. The selectors below carry their own first and last observation. */

/** The earliest and latest `observed_at` among live claims, or null.
 *  Pure, for test_inspector_entry_ui.py. */
function observedWindow(assertions) {
  let first = null, last = null;
  for (const a of assertions || []) {
    if (a.retracted_at || a.superseded_at || !a.observed_at) continue;
    const t = new Date(a.observed_at).getTime();
    if (Number.isNaN(t)) continue;
    if (first === null || t < first.t) first = { t: t, iso: a.observed_at };
    if (last === null || t > last.t) last = { t: t, iso: a.observed_at };
  }
  return first ? { first: first.iso, last: last.iso } : null;
}

/** Both ends of one window in one format: calendar days when both are whole days, times (UTC)
 *  when either carries a time of day, never one window in two styles. One end, or two that print
 *  the same, read as one. Pure. */
export function fmtWindow(first, last) {
  if (!first || !last || fmtWhen(first) === fmtWhen(last)) {
    return fmtWhen(first || last);
  }
  const whole = (iso) => fmtWhen(iso) === fmtDate(iso);
  return whole(first) && whole(last)
    ? fmtDate(first) + ' to ' + fmtDate(last)
    : fmtTime(first) + ' to ' + fmtTime(last);
}

/** The observed half of the sub-line. `assertions` null means the claims
 *  have not arrived yet. Pure. */
function seenWords(n, assertions) {
  const w = assertions ? observedWindow(assertions) : null;
  if (w) {
    return 'observed ' + fmtWindow(w.first, w.last) + ' (from its claims)';
  }
  if (n.first_seen || n.last_seen) return seenPhrase(n.first_seen, n.last_seen);
  return assertions ? 'no claim dates an observation' : '';
}

/** The whole sub-line: observed window, validity interval. Pure. The id has a fold of its own. */
function nodeSubLine(n, assertions) {
  const seen = seenWords(n, assertions);
  const line = (seen ? seen + ' · ' : '') + fmtInterval(n.valid_from, n.valid_to);
  return line.charAt(0).toUpperCase() + line.slice(1);
}

/** Repaint the sub-line once the claims are in, if the same entity is
 *  still selected. */
export function paintSeen(nodeId, assertions) {
  const sel = state.selection;
  const n = nodeById(nodeId);
  if (!n || !sel || sel.kind !== 'node' || sel.id !== nodeId) return;
  $('insp-sub').textContent = nodeSubLine(n, assertions);
}

export function renderInspector() {
  const sel = state.selection;
  show($('insp-empty'), !sel);
  show($('insp-body'), !!sel);
  syncInspector();
  /* What a create just made, on the element it made (post-create-state). */
  syncCreatedNote(sel);
  if (!sel) return;
  const typeChip = $('insp-type');
  const classChip = $('insp-class');
  const sub = $('insp-sub');
  let tie = null;

  if (sel.kind === 'node') {
    const n = nodeById(sel.id);
    if (!n) { loadMissingNode(sel.id); return; }
    typeChip.className = 'chip type-chip ' + hueClass(n.node_type);
    typeChip.textContent = typeName(n.node_type);
    classChip.className = 'chip tlp-' + n.classification;
    classChip.textContent = 'TLP:' + n.classification;
    $('insp-label').textContent = n.label;
    $('insp-label').className = 'insp-label ' + labelClass(n.node_type);
    /* fmtWhen, not a local-time formatter, so a day-precision value does not read back a day
       early west of UTC. The validity interval is the node's world time, which the form records.
       The observed window is painted again once the claims arrive (`paintSeen`). */
    sub.textContent = nodeSubLine(n, null);
    show($('insp-sel-sec'), true);
    show($('insp-metrics-sec'), true);
    show($('insp-merge-sec'), true);
    renderMergePanel(n);
    renderNodeMetrics(sel.id);
    renderInspectorAnalysis(sel.id);
  } else {
    /* `relTieCache`: a tie the Relationships list fetched for one entity
       can lie beyond the case's first 1000, which is all `state.edges`
       holds, and opening it from that list must not drop the selection. */
    const e = edgeById(sel.id) || relTieCache.get(sel.id) || null;
    if (!e) { state.selection = null; renderInspector(); return; }
    tie = e;
    typeChip.className = 'chip type-chip';
    /* The display name, as the entity chip gives its type's. */
    typeChip.textContent = edgeTypeName(e.edge_type);
    classChip.className = 'chip tlp-' + e.classification;
    classChip.textContent = 'TLP:' + e.classification;
    /* Through `tieEndLabel`: `/edges` hands back endpoint labels raw, and
       this line names the two actors the analyst is judging. */
    $('insp-label').textContent = tieEndLabel(e, 'src') + ' → ' + tieEndLabel(e, 'dst');
    $('insp-label').className = 'insp-label ident';
    const signWord = e.sign > 0 ? 'positive tie'
      : (e.sign < 0 ? 'negative tie' : 'neutral tie');
    /* A tie's stored confidence is its strongest live claim (migration 0064), so this and the
       assertion cards below cannot disagree; the words say it is the value the canvas draws and
       the confidence filter tests. A tie held up only by a weight or attribute correction has no
       grading claim and takes LOW. */
    /* "tie confidence", not to be confused with each card's "assertion confidence" below. */
    sub.textContent = signWord + ' · weight ' + e.weight +
      ' · tie confidence ' + e.confidence +
      ' (the highest grade among its live claims, LOW when none grades it;' +
      ' the canvas and the filter use it)' +
      ' · ' + (e.is_inferred ? 'INFERRED (dashed, excluded from metrics unless ' +
                              'the projection opts in)' : 'asserted') +
      /* No review state in this line: it is said, with its verbs, in the tie's own Review
         section below. */
      ' · ' + fmtInterval(e.valid_from, e.valid_to);
    show($('insp-sel-sec'), false);
    show($('insp-metrics-sec'), false);
    show($('insp-merge-sec'), false);
  }

  const ident = $('insp-ident');
  clear(ident);
  ident.appendChild(copyable(el('code', 'sel-val', sel.id), sel.id, 'the identifier'));

  show($('insp-actions'), true);
  /* Linking starts from an entity, never from a tie. */
  show($('btn-link-from'), sel.kind === 'node');
  show($('btn-link-to'), sel.kind === 'node');
  /* Adding a claim is offered on a tie. */
  syncTieClaim(sel);
  /* The Correct form belongs to one element. */
  syncCorrection(sel);

  const seq = ++state.inspSeq;
  /* A tie's review: shown and read on a tie, hidden on an entity. */
  syncTieReview(sel, tie, seq);
  renderRelationships(sel, seq);
  const base = cpath((sel.kind === 'node' ? '/nodes/' : '/edges/') + sel.id);
  /* Always with the retracted rows; the checkbox decides only what renderAssertions shows. The
     Retract confirmation counts what actually holds the element up, by the projection's
     live-provenance rule (`retracted_at IS NULL AND superseded_at IS NULL`), from the server's own
     count on each row (`live_total`), not from the rendered list or from the page read: an older
     live claim can sit on a page not loaded yet. */
  /* What the section holds, and whether it is still loading or failed,
     so the Evidence section's "Show assertion" can say WHY a card is
     missing instead of always blaming the checkbox. */
  const load = assertLoad = { key: sel.kind + ':' + sel.id, all: null, failed: false,
    base: base, more: false, busy: false };
  loadInto($('insp-assertions'), seq, async () => {
    try {
      const all = await api(base + '/assertions?include_retracted=true&limit=' + ASSERT_PAGE);
      load.all = all;
      load.more = all.length >= ASSERT_PAGE;
      return all;
    } catch (err) { load.failed = true; throw err; }
  }, (box) => paintAssertions(box, load, sel, seq));
  loadInto($('insp-evidence'), seq, () => api(base + '/evidence'),
    renderLinkedEvidence);
  /* Tags are node-only for now: `core.tag_assignment` can carry an edge or
     an evidence target too, but the router exposes node assignment alone,
     so the section is hidden rather than rendered empty against an edge —
     an empty panel reads as "no tags", not "not supported here". */
  const tagSec = $('insp-tags-sec');
  if (tagSec) tagSec.hidden = sel.kind !== 'node';

  if (sel.kind === 'node') {
    loadInto($('insp-selectors'), seq, () => api(base + '/selectors'),
      renderSelectors);
    loadInto($('insp-tags'), seq,
      () => api(cpath('/curation/nodes/' + sel.id + '/tags')),
      (box, list) => renderTags(box, list, sel));
  }
}

/* ── inspector: relationships ──────────────────────────────────────────
 *
 * The model records disagreement as separate ties, so the entity inspector lists every tie at
 * the entity, and the tie inspector names its two ends and every other tie between the same
 * pair. Every row is a <button> into the tie inspector, reachable by keyboard, and T on the
 * sociogram jumps here.
 *
 * Rows come from the projection first (what the canvas draws), then from the unprojected tie
 * list marked "not drawn": a tie a filter leaves off the canvas is still a claim somebody may
 * need to open. That list is fetched for the entity (`/edges?node_id=`), not taken from the
 * case-wide page, which stops at 1000 ties. The rows the console already holds are painted at
 * once, and repainted when the entity's own list arrives.
 */

const TIE_ROWS_SHOWN = 8;

/** The most ties one entity's list is fetched with. The server caps
 *  `/edges` at 2000; a full page is said to be a page. */
const REL_TIE_PAGE = 2000;

/** Ties fetched for an entity's list: id -> the `/edges` record. Cleared
 *  on a case switch. Read by renderInspector for a tie not in state.edges. */
export const relTieCache = new Map();

/** The selection whose list the analyst expanded with "Show all", so a
 *  repaint when the full list arrives does not fold it back up. */
let relShowAll = null;

/** Every tie the console holds: id -> {e, drawn}, projection first. */
export function allTies() {
  const out = new Map();
  for (const g of state.gedges) out.set(g.id, { e: g, drawn: true });
  for (const x of state.edges) {
    if (!out.has(x.id)) out.set(x.id, { e: x, drawn: false });
  }
  for (const x of relTieCache.values()) {
    if (!out.has(x.id)) out.set(x.id, { e: x, drawn: false });
  }
  return out;
}

/** One end of a tie, by name, de-fanged. The node records went through
 *  `withSafeLabel` where they landed; `/edges` endpoint labels did not. */
function tieEndLabel(e, end) {
  const id = end === 'src' ? e.src_node_id : e.dst_node_id;
  const n = nodeById(id);
  if (n && typeof n.label === 'string' && n.label) return n.label;
  const raw = end === 'src' ? e.src_label : e.dst_label;
  return raw ? visibleText(raw) : labelOf(id);
}

function tieSignWord(sign) {
  return sign > 0 ? 'positive' : (sign < 0 ? 'negative' : 'neutral');
}

function samePair(a, b) {
  return (a.src_node_id === b.src_node_id && a.dst_node_id === b.dst_node_id)
      || (a.src_node_id === b.dst_node_id && a.dst_node_id === b.src_node_id);
}

/** Drawn ties first, then the ties still PROPOSED, then by the other end's name, then by type,
 *  so the list reads the same way twice. A PROPOSED tie comes first because the entity's "Ties
 *  awaiting review" row sends the analyst here, and on a hub it would otherwise sit behind
 *  "Show all N ties". */
function tieOrder(from) {
  const other = (e) => (from && e.src_node_id === from
    ? tieEndLabel(e, 'dst') : tieEndLabel(e, 'src')).toLowerCase();
  const waiting = (e) => Number(e.review === 'PROPOSED');
  return (a, b) => (Number(b.drawn) - Number(a.drawn))
    || (waiting(b.e) - waiting(a.e))
    || other(a.e).localeCompare(other(b.e))
    || String(a.e.edge_type).localeCompare(String(b.e.edge_type));
}

/** A tie's review state as its Relationships row says it, or null when there is nothing to
 *  say. Only the states that ask something of the analyst are marked: an ACCEPTED tie is the
 *  normal case. Pure, for test_tie_review_ui.py. */
function tieReviewFlag(review) {
  if (review === 'PROPOSED') {
    return { flag: 'PROPOSED', spoken: ', review PROPOSED, awaiting a person' };
  }
  if (review === 'DISPUTED') {
    return { flag: 'DISPUTED', spoken: ', review DISPUTED' };
  }
  return null;
}

/** Select an element from inside the inspector and put focus on its name.
 *  The list that held the button has just been rebuilt under it, so focus
 *  would otherwise fall to <body> and a screen reader would say nothing
 *  about what was opened. */
function openFromInspector(kind, id) {
  if (kind === 'edge') selectEdge(id); else selectNode(id);
  const label = $('insp-label');
  if (label) label.focus();
}

/** One tie as a button into the tie inspector. `from` is the entity the list belongs to, so a
 *  tie reads as outgoing or incoming; null names both ends. Type, direction, sign, confidence
 *  and review are all on the row, because telling a vouch from a dispute between the same two
 *  actors is the reason the row exists. The review is marked only when it is PROPOSED or
 *  DISPUTED (`tieReviewFlag`), so the ring's "tie to review" can be found here. */
function tieButton(rec, from) {
  const e = rec.e;
  const src = tieEndLabel(e, 'src'), dst = tieEndLabel(e, 'dst');
  const out = from && e.src_node_id === from;
  const b = el('button', 'tie-item' + (rec.drawn ? '' : ' undrawn'));
  b.type = 'button';
  /* So a repaint can put focus back on the same tie. */
  b.dataset.tieFocus = 'tie-' + e.id;
  let who, dir;
  if (!from) { who = src + ' → ' + dst; dir = 'from ' + src + ' to ' + dst; }
  else if (out && e.dst_node_id === from) { who = '↻ itself'; dir = 'to itself'; }
  else if (out) { who = '→ ' + dst; dir = 'to ' + dst; }
  else { who = '← ' + src; dir = 'from ' + src; }
  b.appendChild(el('span', 'tie-who', who));
  const facts = el('span', 'tie-facts');
  facts.appendChild(el('span', 'tie-type', edgeTypeName(e.edge_type)));
  facts.appendChild(el('span', 'tie-sign ' + tieSignWord(e.sign),
    e.sign > 0 ? '+' : (e.sign < 0 ? '−' : '0')));
  /* Confidence as the same opacity-plus-word the assertion cards use:
     never a hue (docs/06). */
  facts.appendChild(el('span', 'conf conf-' + e.confidence, e.confidence));
  const review = tieReviewFlag(e.review);
  if (review) {
    facts.appendChild(el('span', 'tie-flag review-' + e.review, review.flag));
  }
  if (e.is_inferred) facts.appendChild(el('span', 'tie-flag', 'inferred'));
  if (!rec.drawn) facts.appendChild(el('span', 'tie-flag', 'not drawn'));
  b.appendChild(facts);
  b.setAttribute('aria-label', edgeTypeName(e.edge_type) + ' ' + dir + ', '
    + tieSignWord(e.sign) + ' tie, confidence ' + e.confidence
    + (review ? review.spoken : '')
    + (e.is_inferred ? ', inferred' : ', asserted')
    + (rec.drawn ? '' : ', not drawn in this projection')
    + '. Opens the tie in the inspector.');
  b.addEventListener('click', () => openFromInspector('edge', e.id));
  return b;
}

/** Rows up to TIE_ROWS_SHOWN, then a button for the rest: a hub with sixty
 *  ties would otherwise push Assertions off the bottom of the rail. `key`
 *  names the selection, so an expanded list stays expanded on a repaint. */
function appendTieRows(box, recs, from, key) {
  const all = relShowAll === key;
  const first = all ? recs : recs.slice(0, TIE_ROWS_SHOWN);
  for (const rec of first) box.appendChild(tieButton(rec, from));
  if (all || recs.length <= TIE_ROWS_SHOWN) return;
  const more = el('button', 'btn ghost small',
    'Show all ' + recs.length + ' ties');
  more.type = 'button';
  more.dataset.tieFocus = 'more';
  more.addEventListener('click', () => {
    relShowAll = key;
    const rest = recs.slice(TIE_ROWS_SHOWN).map((rec) => tieButton(rec, from));
    more.replaceWith(...rest);
    if (rest.length) rest[0].focus();
  });
  box.appendChild(more);
}

function endButton(e, end) {
  const id = end === 'src' ? e.src_node_id : e.dst_node_id;
  const name = tieEndLabel(e, end);
  const b = el('button', 'btn ghost small tie-end', name);
  b.type = 'button';
  b.dataset.tieFocus = 'end-' + end;
  b.setAttribute('aria-label', 'Open the ' + (end === 'src' ? 'source' : 'target')
    + ' entity, ' + name);
  b.addEventListener('click', () => openFromInspector('node', id));
  return b;
}

/** What the list cannot yet vouch for, as a sentence, or null when it is
 *  complete. `status`: 'loading' (only what the console held at case
 *  open is painted), 'failed' (the entity's own list could not be read),
 *  'page-full' (it filled a page, so there may be more) or 'complete'.
 *  `kind` is the selection's. Pure, for test_inspector_evidence_ui.py. */
function tieListNote(status, kind) {
  const scope = kind === 'edge' ? 'Other ties between this pair'
    : 'Ties at this entity';
  if (status === 'loading') {
    return 'Reading every tie ' + (kind === 'edge' ? 'between this pair'
      : 'at this entity') + ' from the case…';
  }
  if (status === 'failed') {
    return 'The full tie list could not be read, so this shows only the ties '
      + 'loaded when the case opened (its first 1000). ' + scope
      + ' may be missing.';
  }
  if (status === 'page-full') {
    return 'This entity has more ties than one read returns, so only the '
      + 'first ' + REL_TIE_PAGE + ' are listed. ' + scope + ' may be missing.';
  }
  return null;
}

/** Paint the Relationships section from the ties the console holds now.
 *  Called twice per selection: at once, and again when the entity's own
 *  tie list arrives. Focus on a tie row survives the repaint. */
function paintRelationships(sel, status) {
  const sec = $('insp-rel-sec'), box = $('insp-rel'), count = $('insp-rel-count');
  if (!sec || !box) return;
  const active = document.activeElement;
  const focusKey = active && box.contains(active) && active.dataset
    ? (active.dataset.tieFocus || 'first') : null;
  clear(box);
  show(sec, true);
  const ties = allTies();
  const key = sel.kind + ':' + sel.id;
  const note = tieListNote(status, sel.kind);
  const more = status === 'page-full' || status === 'failed' ? '+' : '';

  if (sel.kind === 'node') {
    const mine = [];
    for (const rec of ties.values()) {
      if (rec.e.src_node_id === sel.id || rec.e.dst_node_id === sel.id) mine.push(rec);
    }
    mine.sort(tieOrder(sel.id));
    const undrawn = mine.filter((r) => !r.drawn).length;
    /* Drawn and not drawn counted apart, so this agrees with the metrics
       panel's "Ties in projection" rather than appearing to contradict it. */
    count.textContent = (mine.length - undrawn) + ' drawn'
      + (undrawn || more ? ' · ' + undrawn + more + ' not' : '');
    if (!mine.length) {
      box.appendChild(el('p', 'empty', status === 'complete'
        ? 'No ties at this entity.' : 'No ties at this entity loaded yet.'));
    } else {
      appendTieRows(box, mine, sel.id, key);
    }
    if (undrawn) {
      box.appendChild(el('p', 'help', undrawn + ' of these ' + (undrawn === 1
        ? 'is' : 'are') + ' not drawn: the projection\'s preset, confidence, '
        + 'inferred or as-of filter leaves ' + (undrawn === 1 ? 'it' : 'them')
        + ' off the canvas, or no live assertion holds ' + (undrawn === 1
        ? 'it' : 'them') + ' up any more.'));
    }
  } else {
    const rec = ties.get(sel.id);
    const e = rec ? rec.e : edgeById(sel.id);
    if (!e) { show(sec, false); return; }
    const ends = el('div', 'tie-ends');
    ends.appendChild(el('span', 'label', 'Between'));
    ends.appendChild(endButton(e, 'src'));
    ends.appendChild(el('span', 'tie-arrow', '→'));
    ends.appendChild(endButton(e, 'dst'));
    box.appendChild(ends);
    if (rec && !rec.drawn) {
      box.appendChild(el('p', 'help', 'This tie is not drawn in the current '
        + 'projection.'));
    }
    const others = [];
    for (const r of ties.values()) {
      if (r.e.id !== e.id && samePair(r.e, e)) others.push(r);
    }
    others.sort(tieOrder(null));
    count.textContent = others.length
      ? (others.length + 1) + more + ' ties in this pair'
      : (more ? 'others unknown' : 'the only tie');
    if (!others.length) {
      if (status === 'complete') {
        box.appendChild(el('p', 'help', 'No other tie joins this pair.'));
      }
    } else {
      /* Said out loud and in the alert tone: each other tie is a separate claim to open. */
      box.appendChild(el('p', 'help warn', 'This pair has ' + others.length
        + more + ' other tie' + (others.length === 1 && !more ? '' : 's')
        + '. Each is a separate claim with its own assertions and grading; '
        + 'open ' + (others.length === 1 ? 'it' : 'each') + ' here.'));
      appendTieRows(box, others, null, key);
    }
  }
  if (note) box.appendChild(el('p', 'help' + (status === 'loading' ? '' : ' warn'), note));
  /* The keyboard analyst who pressed T before the full list arrived keeps
     their place: the same row if it is still listed, else the first. */
  if (focusKey) {
    const buttons = Array.from(box.querySelectorAll('button'));
    const again = buttons.find((b) => b.dataset.tieFocus === focusKey)
      || buttons[0] || box;
    again.focus();
  }
}

/** The Relationships section for a selection: painted at once from what the console holds, then
 *  completed from the entity's own tie list (for a tie, its source end's, which holds every tie
 *  of the pair). `seq` is the inspector's, so a reply for a changed selection or case is dropped. */
function renderRelationships(sel, seq) {
  paintRelationships(sel, 'loading');
  let anchor = sel.id;
  if (sel.kind === 'edge') {
    const e = edgeById(sel.id) || relTieCache.get(sel.id);
    if (!e) return;
    anchor = e.src_node_id;
  }
  const token = caseToken();
  api(cpath('/edges?node_id=' + encodeURIComponent(anchor) + '&limit='
            + REL_TIE_PAGE + '&include_inferred=true'))
    .then((list) => {
      if (seq !== state.inspSeq || caseChanged(token)) return;
      for (const x of list) relTieCache.set(x.id, x);
      paintRelationships(sel, list.length >= REL_TIE_PAGE ? 'page-full' : 'complete');
    })
    .catch(() => {
      /* No banner: the section says what it could not read, in place, and
         still lists every tie the console already held. */
      if (seq !== state.inspSeq || caseChanged(token)) return;
      paintRelationships(sel, 'failed');
    });
}

/** T on the sociogram: move focus into the Relationships list, the one
 *  keyboard route to a tie. A listener of its own, next to the list it
 *  serves, rather than another branch in `onCanvasKey`. */
function focusRelationships() {
  const sec = $('insp-rel-sec'), box = $('insp-rel');
  if (!sec || sec.hidden || !box) return false;
  sec.open = true;
  const target = box.querySelector('button') || box;
  target.focus();
  return true;
}

export function wireRelationshipKeys() {
  canvas.addEventListener('keydown', (e) => {
    if (e.key !== 't' && e.key !== 'T') return;
    if (e.ctrlKey || e.metaKey || e.altKey || !state.selection) return;
    e.preventDefault();
    focusRelationships();
  });
}

/* Tags on the selected node, plus the controls to add and remove them. `state.caseTags` is the
 * case's vocabulary, fetched once per case. A tag the node already carries is not offered:
 * assigning twice is idempotent at the endpoint, but the click would appear to do nothing.
 */
function renderTags(box, list, sel) {
  if (!list.length) box.appendChild(el('p', 'empty', 'No tags.'));

  const chips = el('div', 'tag-chips');
  for (const t of list) {
    const chip = el('span', 'chip tag-chip');
    /* namespace:name, because a bare "broker" means different things in
       different namespaces and the schema keys uniqueness on the pair. */
    chip.appendChild(el('span', null, t.namespace + ':' + t.name));
    if (t.scope === 'global') {
      /* A global tag is shared vocabulary (MITRE ATT&CK and the like).
         Marked so nobody assumes an unfamiliar one was coined on this
         case. */
      chip.appendChild(el('span', 'tag-scope', 'global'));
    }
    const drop = el('button', 'tag-x', '×');
    drop.type = 'button';
    drop.title = 'Remove this tag from the entity';
    drop.setAttribute('aria-label', 'Remove tag ' + t.namespace + ':' + t.name);
    drop.addEventListener('click', async () => {
      drop.disabled = true;
      try {
        await api(cpath('/curation/tags/' + t.id + '/nodes/' + sel.id),
                  { method: 'DELETE' });
        renderInspector();
      } catch (err) { fail(err); drop.disabled = false; }
    });
    chip.appendChild(drop);
    chips.appendChild(chip);
  }
  if (list.length) box.appendChild(chips);

  const already = new Set(list.map((t) => t.id));
  const free = (state.caseTags || []).filter((t) => !already.has(t.id));
  const row = el('div', 'insp-linker');
  if (free.length) {
    const pick = el('select', 'input small');
    pick.setAttribute('aria-label', 'Tag to apply');
    /* An empty value, as the exhibit linker's prompt has: an option with no value attribute
       submits its text, which would be posted as a tag id. Not choosable again once a tag is,
       like the role picker's prompt. */
    const none = el('option', null, 'Apply a tag…');
    none.value = ''; none.disabled = true; none.selected = true;
    pick.appendChild(none);
    for (const t of free) {
      const o = el('option', null,
                   t.namespace + ':' + t.name +
                   (t.scope === 'global' ? ' (global)' : ''));
      o.value = t.id;
      pick.appendChild(o);
    }
    const go = el('button', 'btn small', 'Tag');
    go.type = 'button';
    go.addEventListener('click', async () => {
      if (!pick.value) { pick.focus(); return; }   // the picker is the answer
      go.disabled = true;
      try {
        await api(cpath('/curation/tags/' + pick.value + '/nodes'),
                  { method: 'POST', json: { node_id: sel.id } });
        renderInspector();
      } catch (err) { fail(err); go.disabled = false; }
    });
    row.appendChild(pick);
    row.appendChild(go);
  }

  const make = el('button', 'btn ghost small', 'New tag…');
  make.type = 'button';
  make.addEventListener('click', async () => {
    /* `prompt` rather than a modal: this is one short string, the console
       has no modal primitive, and inventing one for a tag name would be
       more surface than the feature is worth. */
    const raw = window.prompt(
      'New tag as namespace:name (e.g. role:broker)');
    if (!raw) return;
    const at = raw.indexOf(':');
    if (at < 1 || at === raw.length - 1) {
      banner('Tag not created',
             'Use namespace:name. Both halves are required, because the ' +
             'same name means different things in different namespaces.');
      return;
    }
    try {
      const made = await api(cpath('/curation/tags'), {
        method: 'POST',
        json: { namespace: raw.slice(0, at).trim(), name: raw.slice(at + 1).trim() },
      });
      await loadCaseTags();
      await api(cpath('/curation/tags/' + made.id + '/nodes'),
                { method: 'POST', json: { node_id: sel.id } });
      renderInspector();
    } catch (err) { fail(err); }
  });
  row.appendChild(make);
  box.appendChild(row);
}

/** The inspector's Assertions section for the current selection: its
 *  selection key, the rows once read (retracted included) and whether the
 *  read failed. Set by renderInspector, cleared on a case switch. */
export let assertLoad = null;

/** Registers what this module hooks into the case switch, once every module is loaded. */
export function registerInspector() {
  /* The inspector's reads are case-scoped. A case switch bumps `inspSeq`, so a section still
   * loading for the old case's selection drops its reply in `loadInto` instead of rendering it
   * under the new case, and forgets what the old selection had linked. */
  onCaseSwitch(() => {
    state.inspSeq = (state.inspSeq || 0) + 1;
    state.linkedEvidenceIds = [];
    relTieCache.clear();
    inspectorAt.clear();
    relShowAll = null;
    assertLoad = null;
  });
}
