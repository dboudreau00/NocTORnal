/* Loading a case's graph, the projection controls, metrics, the readout, focus modes and the timeline scrubber. */

import {
  $, ApiError, CONF_RANK, METRIC_GLOSS, METRIC_LABEL, NODE_PAGE_STEPS, SIZE_METRICS, agree,
  caseChanged, caseToken, clamp, clear, countOf, el, fmtDay, fmtTime, infoTip, num, opts, setMsg,
  show, state, withSafeLabel,
} from './core.js';
import { api, cpath, fail } from './api.js';
import { banner, clearLoadFailure, roleWords, showLoadFailure } from './failures.js';
import { PAINT, draw, setRendered } from './sociogram.js';
import { buildEntityFilter, refreshEntityTotal, renderEntities } from './entities.js';
import { reloadRegisterIfShown } from './evidence.js';
import { labelOf, renderInspector } from './inspector.js';
import { caseCan } from './caseview.js';
import { buildEdgePickers } from './create.js';
import { analyticsAfterGraphRefresh, blankAnalytics } from './analytics.js';
import { applySetFocus, setFocusSource } from './analytics_view.js';

/** The case's entity page: the newest this many, which is the server's
 *  own cap on `/nodes`. The entity list says when a case holds more. */
export const ENTITY_PAGE = 1000;

/** The case's tie page, likewise. The count line says when a case holds more ties than this. */
export const EDGE_PAGE = 1000;

/* ── whole-case lists (entity table, pickers, timeline span) ───────────
 * Unprojected on purpose: the entity list is the case file, and nothing in it may be hidden by
 * a filter chosen for the graph. They also give the timeline a span that does not shrink as
 * `as_of` moves. */

/** The whole-case lists come a page at a time; a full page is a floor.
 *  The entity page, by its other name: one number, not two to keep in
 *  step. */
const CASE_LIST_PAGE = ENTITY_PAGE;

export async function loadCaseGraph() {
  const token = caseToken();
  try {
    const [nodes, edges] = await Promise.all([
      api(cpath('/nodes?limit=' + ENTITY_PAGE)),
      api(cpath('/edges?limit=' + EDGE_PAGE + '&include_inferred=true')),
    ]);
    /* A reply for a case the analyst has since left is dropped, never drawn under the new header. */
    if (caseChanged(token)) return;
    clearLoadFailure('ent-empty');
    /* Sanitised here, at the boundary, not at the places a label is drawn: an IDENTITY node's
       label is a forum handle, attacker-chosen, and a bidi override in it would flip how that
       actor reads everywhere. `label_raw` keeps the original bytes. */
    state.nodes = nodes.map(withSafeLabel);
    state.edges = edges;
    buildEntityFilter();
    renderEntities();
    /* A full page may not be the whole case. */
    refreshEntityTotal();
    buildEdgePickers();
    computeTimeSpan();
    renderScrubber(true);
  } catch (err) {
    if (caseChanged(token)) return;
    /* Not an empty case: an unread one. The entity list says so with a
       retry, and the timeline does not claim "no temporal data" about
       elements it never received. */
    showLoadFailure('ent-empty', "This case's entities and relationships",
      err, reloadAll);
    $('tl-note').textContent = 'The case could not be read, so its timeline '
      + 'is unknown rather than empty.';
    fail(err);
  }
}

/** Reload everything a write could have changed. The register too, when it is on screen: a
 *  retraction or a claim changes what an exhibit backs. */
export async function reloadAll() {
  await loadCaseGraph();
  await refreshSociogram();
  await reloadRegisterIfShown();
}

/* ── projection: the only thing a metric is ever computed against ─────── */

export async function loadPresets() {
  /* Token-guarded like loadLayout below: openCase checks the case only after both land, and by
     then an older case's reply would already have written the shared state. */
  const token = caseToken();
  try {
    const out = await api(cpath('/graph/presets'));
    if (caseChanged(token)) return;
    state.presets = out.presets || [];
  } catch (err) {
    if (caseChanged(token)) return;
    /* Without presets the projection selector cannot be honest about what it
       is filtering, so fall back to the one preset whose meaning is not in
       doubt and say so. */
    state.presets = [{ key: 'all', label: 'All social ties',
                       description: 'Preset list unavailable. This is the ' +
                                    'server default.', edge_types: null }];
    fail(err);
  }
  state.presetMap = new Map(state.presets.map((p) => [p.key, p]));
  if (!state.presetMap.has(state.proj.preset)) {
    state.proj.preset = state.presets.length ? state.presets[0].key : 'all';
  }
}

/* The confidence floor's options, short, because the projection bar has to fit on one row. */
export const MIN_CONF_OPTIONS = [
  ['LOW', 'LOW and up'],
  ['MODERATE', 'MODERATE and up'],
  ['HIGH', 'HIGH only'],
];

export function buildProjectionControls() {
  opts($('sel-preset'), state.presets.map((p) => [p.key, p.label]),
       state.proj.preset);
  opts($('sel-minconf'), MIN_CONF_OPTIONS, state.proj.min_confidence);
  opts($('sel-metric'), SIZE_METRICS, state.sizeMetric);
  $('chk-inferred').checked = state.proj.include_inferred;
}

export function projQuery() {
  const q = new URLSearchParams();
  q.set('preset', state.proj.preset);
  q.set('include_inferred', state.proj.include_inferred ? 'true' : 'false');
  q.set('min_confidence', state.proj.min_confidence);
  if (state.proj.as_of) q.set('as_of', state.proj.as_of);
  return q;
}

/** One fetch path for the sociogram. Sequence-guarded, because a scrubber drag can start three
 *  of these before the first returns and the newest must win.
 *
 *  `{ metrics: false }` fetches the picture and not the metered metrics: a scrubber drag asks
 *  for that at every pause and for the metrics once, when the thumb is let go, so a short scrub
 *  cannot spend the analyst's whole metrics budget. */
export async function refreshSociogram(options) {
  const o = options || {};
  if (!state.caseId) return;
  const seq = ++state.graphSeq;
  const q = projQuery();
  const gq = new URLSearchParams(q);
  gq.set('limit', String(state.nodeLimit));
  let g;
  try {
    g = await api(cpath('/graph?' + gq.toString()));
  } catch (err) {
    /* Only the newest request may raise a banner: an older one, including one for a case the
       analyst has left, would be noise about nothing on screen. */
    if (seq === state.graphSeq) fail(err);
    return;
  }
  if (seq !== state.graphSeq) return;

  /* The projection is a second fetch of the same labels, so it needs the
     same boundary treatment as `loadCaseGraph` — the sociogram canvas is
     the single most consequential place a flipped handle could sit. */
  state.gnodes = (g.nodes || []).map(withSafeLabel);
  state.gedges = g.edges || [];
  state.projMeta = g.projection || null;
  state.projTruncated = !!g.truncated;
  state.withheld = g.withheld || null;
  indexProjection();

  if (o.metrics === false) holdMetrics(q);
  else await refreshMetrics(seq, q);
  if (seq !== state.graphSeq) return;

  await reapplyFocus(seq, q);
  if (seq !== state.graphSeq) return;

  renderProjectionBar();
  renderInspector();
  /* The Analysis pane's results, checked against the graph that just landed. */
  analyticsAfterGraphRefresh();
}

/** Per-node facts the projection implies but does not carry as columns. */
export function indexProjection() {
  const conf = new Map(), ties = new Map(), unreviewed = new Map();
  for (const e of state.gedges) {
    for (const id of [e.src_node_id, e.dst_node_id]) {
      ties.set(id, (ties.get(id) || 0) + 1);
      const cur = conf.get(id);
      const rank = CONF_RANK[e.confidence];
      if (rank !== undefined &&
          (cur === undefined || rank > CONF_RANK[cur])) conf.set(id, e.confidence);
      /* Invariant 3: machines propose, analysts dispose. A PROPOSED review on an incident tie
         is the analyst's cue that something is waiting. */
      if (e.review === 'PROPOSED') unreviewed.set(id, (unreviewed.get(id) || 0) + 1);
    }
  }
  state.nodeConf = conf;
  state.nodeTies = ties;
  state.nodeUnreviewed = unreviewed;
  /* The ring has two sources, each cleared where it is decided: a proposal waiting in Triage
     (`loadTriage` sets `state.nodeProposed` from the queue's `pending_by_node`), and a tie still
     PROPOSED, counted above. A tie is born ACCEPTED unless a machine founded it, and its Review
     moves it. */
}

/** A short, stable fingerprint of the subgraph on screen: FNV-1a over every
 *  field a metric or the coverage figure is computed from. Two replies
 *  with the same key describe the same graph, so a metrics answer cached
 *  under one is the answer for the other. */
function subgraphKey() {
  let h = 0x811c9dc5;
  const mix = (s) => {
    for (let i = 0; i < s.length; i += 1) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 0x01000193) >>> 0;
    }
  };
  // Projection ROWS (the API's), not sim nodes: the flag lives on the row.
  for (const row of state.gnodes) mix(row.id + (row.has_evidence ? '+' : '-') + ';');
  /* A tie's has_evidence too: the cached answer carries evidence_coverage, which the coverage
     chip cross-checks, so linking an exhibit to a relationship must change the fingerprint. */
  for (const e of state.gedges) {
    mix(e.id + ',' + e.src_node_id + ',' + e.dst_node_id + ',' + e.weight + ','
        + e.sign + ',' + e.confidence + ',' + (e.is_inferred ? 1 : 0)
        + (e.has_evidence ? '+' : '-') + ';');
  }
  return state.gnodes.length + ':' + state.gedges.length + ':' + h.toString(16);
}

/** The cache key for this projection's metrics, or null when the answer
 *  must not be cached: the server computes metrics over up to 5,000
 *  entities, so a truncated page's fingerprint does not cover what they
 *  were computed from. */
function metricsKey(q) {
  if (state.projTruncated) return null;
  return q.toString() + '|' + subgraphKey();
}

const METRICS_CACHE_MAX = 48;

const METRICS_RETRY_DEFAULT = 5;   // seconds, when a refusal names none

/** The metrics are on screen: the size control works and nothing is owed. */
function metricsUp() {
  clearTimeout(state.metricsRetry);
  state.metricsRetry = 0;
  state.metricsDown = null;
  state.metricsNote = '';
  $('sel-metric').disabled = false;
}

/** A scrubber drag: size by what a cached answer says for this exact
 *  projection, and otherwise by the degree drawn, saying so, until the
 *  thumb is released and the real call is made. Not a failure, so no
 *  warning and no retry. */
function holdMetrics(q) {
  const key = metricsKey(q);
  const hit = key && state.metricsCache.get(key);
  if (hit) { applyMetrics(hit); metricsUp(); return; }
  applyMetrics(null);
  clearTimeout(state.metricsRetry);
  state.metricsRetry = 0;
  state.metricsDown = null;
  state.metricsNote = 'sized by the ties drawn while the timeline moves; ' +
    'the projection metrics follow when you let go';
}

async function refreshMetrics(seq, q) {
  clearTimeout(state.metricsRetry);
  state.metricsRetry = 0;
  const key = metricsKey(q);
  const hit = key && state.metricsCache.get(key);
  if (hit) { applyMetrics(hit); metricsUp(); return; }
  /* A role the case record says lacks analytics.run is not asked: the server refuses it every
     time, and every refusal is a permanent AUTHZ_DENIED row (as in `refreshFeedsBadge`). */
  if (!caseCan(state.caseRec, 'analytics.run')) {
    applyMetrics(null);
    $('sel-metric').disabled = true;
    const why = roleWords('they need analytics.run on this case');
    state.metricsDown = { why: why, retryIn: 0 };
    state.metricsNote = 'metrics unavailable (' + why + '), so nodes are sized by ' +
      'the ties drawn, which is not the same number as the projection metric';
    return;
  }
  try {
    const m = await api(cpath('/graph/metrics?' + q.toString()));
    if (seq !== state.graphSeq) return;
    if (key) {
      state.metricsCache.set(key, m);
      if (state.metricsCache.size > METRICS_CACHE_MAX) {
        state.metricsCache.delete(state.metricsCache.keys().next().value);
      }
    }
    applyMetrics(m);
    metricsUp();
  } catch (err) {
    if (seq !== state.graphSeq) return;
    applyMetrics(null);
    $('sel-metric').disabled = true;
    /* A refusal that says when to come back is waited out and retried by
       itself. Nothing re-fetched when the budget refilled, so the degraded
       view stood until the analyst happened to touch another control. */
    const limited = err instanceof ApiError && (err.status === 429 || err.status === 503);
    const why = err instanceof ApiError && err.status === 403
      ? roleWords('they need analytics.run on this case')
      : (err instanceof ApiError && err.status === 429 ? 'the rate limit'
        : (err instanceof ApiError ? err.title : 'the request failed'));
    const wait = limited ? Math.max(1, Math.ceil(err.retryAfter || METRICS_RETRY_DEFAULT)) : 0;
    state.metricsDown = { why: why, retryIn: wait };
    state.metricsNote = 'metrics unavailable (' + why + '), so nodes are sized by ' +
      'the ties drawn, which is not the same number as the projection metric' +
      (wait ? '. Retrying in ' + wait + ' s' : '');
    if (wait) {
      state.metricsRetry = setTimeout(() => { retryMetrics(q); }, wait * 1000);
      return;
    }
    /* Surfaced once. A scrubber drag fires this on every step and a wall of
       identical banners would bury the rest of the stack. A refusal being
       retried raises none: the canvas status line says it, and says when. */
    if (!state.metricsWarned) {
      state.metricsWarned = true;
      fail(err);
    }
  }
}

/** The retry a refusal scheduled, for the projection it was refused for.
 *  A projection that has moved on made its own call, which decides. */
async function retryMetrics(q) {
  state.metricsRetry = 0;
  if (!state.caseId || projQuery().toString() !== q.toString()) return;
  const seq = state.graphSeq;
  await refreshMetrics(seq, q);
  if (seq !== state.graphSeq) return;
  renderProjectionBar();
  renderInspector();
  draw();
}

export function applyMetrics(m) {
  state.metrics = m;
  state.metricById = new Map();
  state.ranks = null;
  state.rankTotal = 0;
  if (!m || !Array.isArray(m.nodes)) return;
  for (const row of m.nodes) state.metricById.set(row.id, row);
  const r = computeRanks(m.nodes);
  state.ranks = r.ranks;
  state.rankTotal = r.total;
}

/** docs/03: "Always show rank and percentile alongside raw value." A raw
 *  clustering of 0.4142 means nothing; "12th of 214" does. Ties share a rank. */
function computeRanks(list) {
  const ranks = {};
  for (const [key] of SIZE_METRICS) {
    const sorted = list.slice()
      .sort((a, b) => (Number(b[key]) || 0) - (Number(a[key]) || 0));
    const map = new Map();
    let rank = 0, prev = null;
    sorted.forEach((row, i) => {
      const v = Number(row[key]) || 0;
      if (prev === null || v !== prev) { rank = i + 1; prev = v; }
      map.set(row.id, rank);
    });
    ranks[key] = map;
  }
  return { ranks: ranks, total: list.length };
}

/** The analysis panel restates the projection it was computed under, so
 *  leaving its numbers on screen after the projection moves would caption
 *  one graph's metrics with another graph's parameters. Blank them and say
 *  why (docs/03: the projection parameters travel with the result). */
export function invalidateAnalytics() {
  /* A run or a stored-run read still in flight was started under the old projection, so it is
     retired even when nothing is on screen yet; otherwise its reply would draw the old
     projection's numbers under the new one. */
  if (!state.analytics && !state.analyticsRunning) {
    state.analyticsGen = (state.analyticsGen || 0) + 1;
    return;
  }
  blankAnalytics(
    'The projection changed. Run the analysis again to recompute against it.');
}

export function setPreset(key) {
  if (!state.presetMap.has(key) || key === state.proj.preset) return;
  state.proj.preset = key;
  $('sel-preset').value = key;
  invalidateAnalytics();
  refreshSociogram();
}

export function setMinConfidence(value) {
  if (!CONF_RANK.hasOwnProperty(value) || value === state.proj.min_confidence) return;
  state.proj.min_confidence = value;
  $('sel-minconf').value = value;
  invalidateAnalytics();
  refreshSociogram();
}

export function setIncludeInferred(on) {
  if (on === state.proj.include_inferred) return;
  state.proj.include_inferred = on;
  $('chk-inferred').checked = on;
  invalidateAnalytics();
  refreshSociogram();
}

export function setSizeMetric(key) {
  if (!METRIC_LABEL.has(key)) return;
  state.sizeMetric = key;
  $('sel-metric').value = key;
  renderProjectionBar();
  renderInspector();
  draw();
}

/** How much of what is on screen rests on an exhibit: a headline number, because this ratio is
 *  the difference between a graph of evidence and a graph of opinions.
 *
 *  Counted here from the has_evidence flag every element of the /graph reply carries
 *  (`coverageLine`), not from the metered /graph/metrics, so it never vanishes when the budget
 *  runs out. The rule behind the flag is the server's (`evidenced_sql`); the metrics answer is
 *  only a cross-check in the chip's title. */
function renderEvidenceCoverage() {
  const box = $('evidence-coverage');
  if (!box) return;
  /* What the canvas draws. An ego or a set focus draws part of the projection, so it is counted
     from the rows setRendered keeps on each sim node and link (their .ref carries has_evidence),
     and the title gives the whole projection's figure beside it. A path focus draws the whole
     projection, so it is counted as the projection. */
  const gnodes = state.gnodes || [], gedges = state.gedges || [];
  const g = state.graph;
  const sub = !!(g && state.focus && state.focus.kind !== 'path'
    && (g.nodes.length !== gnodes.length || g.links.length !== gedges.length));
  const nodes = sub ? g.nodes.map((n) => n.ref) : gnodes;
  const edges = sub ? g.links.map((l) => l.ref) : gedges;
  const whole = sub ? backedCount(gnodes, gedges) : null;
  const line = coverageLine(nodes, edges,
                            state.metrics && state.metrics.evidence_coverage,
                            !!state.projTruncated,
                            whole && whole.known === whole.elements ? whole : null);
  setMsg(box, line.text);
  box.className = line.cls;
  box.title = line.title;
}

/** How many of these projection rows rest on an exhibit, and how many say
 *  either way. */
function backedCount(nodes, edges) {
  let backed = 0, known = 0;
  for (const row of nodes.concat(edges)) {
    if (typeof row.has_evidence !== 'boolean') continue;
    known += 1;
    if (row.has_evidence) backed += 1;
  }
  return { backed: backed, known: known, elements: nodes.length + edges.length };
}

/** The coverage figure, counted from the canvas: {text, cls, title}.
 *
 *  Every node and edge in the projection carries `has_evidence` (the one rule in
 *  projections.evidenced_sql), so the figure is counted from those; the metrics answer, when
 *  there is one for the same elements, is only a cross-check. Missing flags read as "figure
 *  unavailable", not a gap. `whole` ({backed, elements}) is given while the canvas draws a
 *  focus: the figure is then the focus's and says so, the title adds the whole projection's,
 *  and the metrics cross-check is left out, since the metrics cover the whole projection. */
function coverageLine(nodes, edges, fromMetrics, truncated, whole) {
  const elements = nodes.length + edges.length;
  const base = 'cs-chip';        // a chip in the canvas status line
  if (!elements) return { text: '', cls: base, title: '' };
  /* The projection's rows, not the sim nodes: the flag is on the row
     (setRendered keeps it at n.ref). */
  const count = backedCount(nodes, edges);
  if (count.known < elements) {
    return { text: 'evidence coverage unavailable', cls: base + ' coverage-low',
      title: 'The projection did not say which elements rest on an exhibit, '
        + 'so the share cannot be counted.' };
  }
  const backed = count.backed;
  const exact = backed / elements * 100;
  const pct = backed && exact < 1 ? '<1' : String(Math.round(exact));
  const cls = base + (backed === 0 ? ' coverage-none'
                                   : (exact < 50 ? ' coverage-low' : ''));
  let title = 'Counted from the elements on the canvas'
    + (whole ? ', which shows a focus and not the whole projection' : '')
    + ': those backed by an '
    + 'exhibit you can see, either carried by a live assertion or linked to '
    + 'the element directly.';
  if (truncated) {
    title += ' The canvas is truncated, so this counts the elements drawn.';
  }
  if (whole) {
    title += ' In the whole projection, ' + whole.backed + ' of '
      + countOf(whole.elements, 'element', 'elements') + ' '
      + agree(whole.elements, 'rests', 'rest') + ' on an exhibit.';
  } else if (fromMetrics && fromMetrics.elements === elements
      && fromMetrics.nodes + fromMetrics.edges !== backed) {
    title += ' The metrics service counted ' + (fromMetrics.nodes
      + fromMetrics.edges) + ' for the same elements; the figure shown is '
      + 'the canvas count.';
  }
  title += ' Unevidenced entities are drawn hollow and unevidenced ties '
    + 'carry a hollow bead at their midpoint while "Mark unevidenced" is on.';
  return { text: 'evidence: ' + backed + ' of '
    + countOf(elements, 'element', 'elements') + (whole ? ' in this focus' : '')
    + ' (' + pct + '%) '
    + agree(elements, 'rests', 'rest') + ' on an exhibit',
  cls: cls, title: title };
}

/** The always-visible projection panel. docs/03: "Show the projection
 *  parameters next to the results, always." */
export function renderProjectionBar() {
  const preset = state.presetMap.get(state.proj.preset);
  const desc = $('preset-desc');
  desc.textContent = preset
    ? preset.label + ': ' + preset.description
    : 'No projection description available.';
  $('sel-preset').title = preset ? preset.description : '';
  const gloss = METRIC_GLOSS.get(state.sizeMetric) || '';
  $('sel-metric').title = 'Node size: ' + (METRIC_LABEL.get(state.sizeMetric)
    || state.sizeMetric) + ', ' + gloss + '. The area of a node is in '
    + 'proportion to it.';

  /* When the sizes are not the chosen metric, the canvas status line says so
     (renderCanvasStatus), where it costs the canvas no height. */
  renderEvidenceCoverage();
  const sizeBox = $('legend-size');
  sizeBox.textContent = state.metrics
    ? 'area = ' + (METRIC_LABEL.get(state.sizeMetric) || state.sizeMetric)
    : 'area = ties drawn';
  sizeBox.title = state.metrics
    ? (METRIC_LABEL.get(state.sizeMetric) || state.sizeMetric) + ': ' + gloss
      + '. A node\'s area is in proportion to it, from zero; the circles '
      + 'beside this show two values at the current zoom.'
    : 'The metrics are not on screen, so a node\'s area follows the ties '
      + 'drawn to it.';

  renderFocusFlag();
  renderReadout();
  renderCanvasStatus();
  renderAsOfHeader();
}

/** The view (the projection) in the words of its own controls, said one way everywhere. `p` is
 *  a projection as the server describes it (`state.projMeta`, an analysis run's `projection`)
 *  or the console's own `state.proj`. */
export function viewWords(p) {
  const key = p.preset || state.proj.preset;
  const preset = (state.presets || []).find((x) => x.key === key);
  const inferred = p.include_inferred === undefined
    ? state.proj.include_inferred : p.include_inferred;
  const parts = ['View: ' + (p.label || (preset ? preset.label : key))];
  if (Array.isArray(p.edge_types)) {
    parts.push(countOf(p.edge_types.length, 'relationship type',
      'relationship types'));
  }
  parts.push('confidence ' + (p.min_confidence || state.proj.min_confidence)
    + ' and above');
  parts.push(inferred ? 'inferred included' : 'inferred left out');
  parts.push('as of ' + (p.as_of ? fmtTime(p.as_of) : 'now'));
  return parts.join(' · ');
}

/** The same view as parameters, for a tooltip: what a disclosure or a
 *  re-run quotes exactly. */
function viewParameters(p) {
  const inferred = p.include_inferred === undefined
    ? state.proj.include_inferred : p.include_inferred;
  return 'preset=' + (p.preset || state.proj.preset)
    + ' include_inferred=' + String(!!inferred)
    + ' min_confidence=' + (p.min_confidence || state.proj.min_confidence)
    + ' as_of=' + (p.as_of || 'now')
    + (Array.isArray(p.edge_types) ? ' edge_types=' + p.edge_types.join(',') : '');
}

/** The projection, in words, under the canvas: what is drawn, with the view in viewWords' words
 *  and its parameters in the title. The warnings sit on the canvas (renderCanvasStatus). */
function renderReadout() {
  const box = $('proj-readout');
  clear(box);
  const p = state.projMeta || {};
  const g = state.graph;
  const drawnNodes = g ? g.nodes.length : 0;
  const drawnTies = g ? g.links.length : 0;
  /* The case list is read a page of 1,000 at a time (loadCaseGraph), so
     a full page is a floor, not a count. */
  const inCase = state.nodes.length >= CASE_LIST_PAGE
    ? CASE_LIST_PAGE.toLocaleString('en-GB') + ' or more entities'
    : countOf(state.nodes.length, 'entity', 'entities');
  const inferred = p.include_inferred === undefined
    ? state.proj.include_inferred : p.include_inferred;
  /* What is drawn stays in view; how the view is cut sits behind the "i". "Counted in the metrics"
     only while there are metrics to count them in: an empty case, a refused call or a timeline
     drag has none. */
  const more = [];
  more.push(inferred
    ? 'inferred ties included'
      + (state.metrics && drawnNodes ? ', and counted in the metrics' : '')
    : 'asserted ties only');
  if (state.metrics && state.metrics.node_count > 1) {
    more.push('density ' + num(state.metrics.density, 2));
  }
  box.appendChild(el('span', null, 'Showing ' + drawnNodes + ' of ' + inCase
    + ' and ' + countOf(drawnTies, 'tie', 'ties')));
  /* The view in the words every other place uses, and the parameters a disclosure or a re-run
     quotes exactly. */
  box.appendChild(infoTip(more.join(' · ') + '. ' + viewWords(p) + '. ' + viewParameters(p)
    + '. The metrics are computed over this view and nothing else.', 'About this view'));
}

/** What changes how the picture may be read, on the picture: how much of it is evidenced, a
 *  truncated page, material above the reader's clearance, metrics that did not load. */
function renderCanvasStatus() {
  const box = $('graph-warnings');
  if (!box) return;
  clear(box);
  const chip = (text, cls, title) => {
    const c = el('span', 'cs-chip ' + (cls || ''), text);
    if (title) c.title = title;
    box.appendChild(c);
    return c;
  };
  if (state.projTruncated) {
    const c = chip('TRUNCATED at ' + state.nodeLimit + ' entities: a partial picture',
      'cs-warn', 'The projection has more entities than this page holds. Narrow '
        + 'it, or raise the ceiling, before reading structure off it.');
    /* The way out of the truncation, offered where it is reported. The warning stays
       regardless: raising the ceiling and still hitting it is when somebody most needs to know
       the picture is partial. */
    const next = NODE_PAGE_STEPS.find(function (n) { return n > state.nodeLimit; });
    if (next) {
      const more = el('button', 'btn ghost small cs-btn', 'show up to ' + next);
      more.type = 'button';
      more.title = 'Re-fetch with a higher node ceiling. Layout is a ' +
                   'force-directed simulation; larger projections take ' +
                   'longer to settle.';
      more.addEventListener('click', function () {
        state.nodeLimit = next;
        refreshSociogram();
      });
      c.appendChild(more);
    }
  }
  /* Without this an analyst cannot tell a sparse network from a censored one and reads
     structure off a picture they believe is complete (docs/14). It never says which
     classification, compartment or where: the count is per case, because "a hidden tie next to
     this person" would localise the withheld material. */
  const w = state.withheld;
  if (w && w.incomplete) {
    const detail = (w.nodes === undefined)
      ? 'part of this case is above your clearance and is not drawn'
      : countOf(w.nodes, 'entity', 'entities') + ' and '
        + countOf(w.edges, 'tie', 'ties') + ' are above your clearance and '
        + 'are not drawn';
    chip('INCOMPLETE: ' + detail, 'cs-warn',
      'Structural readings from this canvas are lower bounds.');
  }
  const down = state.metricsDown;
  if (down) {
    chip('metrics unavailable (' + down.why + ')'
      + (down.retryIn ? ': retrying in ' + down.retryIn + ' s' : ''), 'cs-warn',
      'Nodes are sized by the ties drawn until the metrics load, which is not '
        + 'the same number as the projection metric.');
  } else if (!state.metrics && state.metricsNote) {
    // A timeline drag: sized by the ties drawn until the thumb is let go.
    chip('size: ties drawn until you let go of the timeline', '', state.metricsNote);
  }
}

function renderAsOfHeader() {
  const hdr = $('hdr-asof');
  const past = !!state.proj.as_of;
  hdr.className = 'hdr-asof mono' + (past ? ' past' : '');
  hdr.textContent = past ? '⏱ as-of: ' + fmtTime(state.proj.as_of) : '⏱ as-of: now';
}

/* ── focus mode: ego networks and shortest paths ───────────────────────
 * Focus is a state the analyst must be able to see and leave. A picture that
 * silently shows a subset is a picture that gets misread. */

export function renderFocusFlag() {
  const flag = $('focus-flag'), text = $('focus-text');
  /* Only the label span is rewritten — the button also holds a <kbd>Esc</kbd>
     hint, and setting textContent on the button would delete it. */
  const btn = $('focus-btn-text');
  if (!state.focus) {
    if (state.pathAnchor) {
      /* An anchor waiting for its second click is a mode too, and a mode the
         analyst cannot see is a mode they will forget they are in. */
      text.textContent = 'PATH ANCHOR · ' + labelOf(state.pathAnchor) +
        ' · shift-click a second entity';
      flag.title = '';
      btn.textContent = 'Cancel';
      show(flag, true);
      return;
    }
    show(flag, false);
    return;
  }
  btn.textContent = 'Full projection';
  if (state.focus.kind === 'set') {
    /* Shown from the Analysis pane, saying when that run has left the pane or gone stale
       (setFocusSource). */
    text.textContent = 'FOCUS · ' + state.focus.label + ', '
      + setFocusSource(state.focus);
    flag.title = state.focus.note;
    show(flag, true);
    return;
  }
  if (state.focus.kind === 'ego') {
    text.textContent = 'FOCUS · ego of ' + labelOf(state.focus.id) +
      ' at depth ' + state.focus.depth;
    flag.title = 'Only this neighbourhood is on screen. The metrics panel still ' +
      'reports numbers for the whole projection, not for this subgraph.';
  } else {
    /* Three states, not two: `null` is "the recompute failed, so nobody knows", distinct from
       `false`, a real finding about the graph. Collapsing them turns a failure into an assertion. */
    const verdict = state.focus.connected === null
      ? ' · CONNECTIVITY UNKNOWN: the recompute failed'
      : state.focus.connected
        ? ' · ' + state.focus.hops + ' hops'
        : ' · NOT CONNECTED in this projection';
    text.textContent = 'FOCUS · path ' + labelOf(state.focus.src) + ' → ' +
      labelOf(state.focus.dst) + verdict;
    flag.title = state.focus.connected === null
      ? 'The path could not be recomputed for this projection. Whether '
        + 'these two are connected is UNKNOWN. This is NOT a finding that '
        + 'they are unconnected. Change the projection, or press Escape and '
        + 'shift-click them again.'
      : 'Shortest path, treated as undirected. The path endpoint does '
        + 'not take an as-of parameter, so the path is traced against the '
        + 'latest state of the projection even when the scrubber is in the '
        + 'past.';
  }
  show(flag, true);
}

/** Double-click, or Enter on the canvas: render just the ego network. */
export async function enterEgo(nodeId, depth) {
  if (!nodeId) return;
  const seq = ++state.graphSeq;
  const q = projQuery();
  q.set('depth', String(depth || 1));
  try {
    const sub = await api(cpath('/graph/ego/' + nodeId + '?' + q.toString()));
    if (seq !== state.graphSeq) return;
    state.focus = { kind: 'ego', id: nodeId, depth: depth || 1 };
    state.pathIds = null;
    state.pathAnchor = null;
    state.needFit = true;
    setRendered(sub.nodes || [], sub.edges || []);
    renderProjectionBar();
    if (sub.truncated) {
      /* Built outward from the entity and stopped at what one view draws,
         the nearer entities kept: said, because a partial neighbourhood
         read as the whole one misleads. */
      /* When one step read more ties than a view holds, what is kept at that distance is the
         oldest recorded and a smaller depth may not help, so it says that instead. */
      const byRows = (sub.cut_by || []).indexOf('row_cap') >= 0;
      banner('Neighbourhood cut',
        byRows
          ? 'One step from this entity reads more ties than a view holds, so the neighbours ' +
            'shown at that distance are the oldest recorded and the newer ones are left ' +
            'out. A narrower projection shows others.'
          : 'This entity has more neighbours within ' + (depth || 1) + ' hops than one ' +
            'view draws, so the nearest are shown. A smaller depth shows all of them.',
        'warn');
    }
  } catch (err) {
    if (seq !== state.graphSeq) return;
    fail(err);
  }
}

/** Shift-click a second node: highlight the shortest path, dim the rest. */
export async function enterPath(srcId, dstId) {
  if (!srcId || !dstId || srcId === dstId) return;
  const seq = ++state.graphSeq;
  const q = projQuery();
  q.delete('as_of');           // the endpoint takes no as_of; say so, below
  q.set('src', srcId);
  q.set('dst', dstId);
  try {
    const out = await api(cpath('/graph/path?' + q.toString()));
    if (seq !== state.graphSeq) return;
    state.focus = { kind: 'path', src: srcId, dst: dstId,
                    hops: out.hops, connected: !!out.connected };
    state.pathIds = out.connected ? (out.path || []) : [];
    state.pathAnchor = null;
    /* The path is computed on the full projection, so the full projection is
       what must be on screen underneath it. */
    setRendered(state.gnodes, state.gedges, { keepView: true });
    renderProjectionBar();
    if (!out.connected) {
      banner('No path in this projection',
        labelOf(srcId) + ' and ' + labelOf(dstId) + ' are not connected under ' +
        'the current projection. A different preset, or including inferred ' +
        'edges, may connect them, and whether it does is itself a finding.',
        'warn');
    }
  } catch (err) {
    if (seq !== state.graphSeq) return;
    fail(err);
  }
}

/** What the "Full projection" / "Cancel" button and Escape both do. */
export function leaveFocusOrAnchor() {
  if (state.focus) { exitFocus(); return; }
  if (state.pathAnchor) {
    state.pathAnchor = null;
    renderFocusFlag();
    draw();
  }
}

export function exitFocus() {
  if (!state.focus) return;
  state.focus = null;
  state.pathIds = null;
  state.pathAnchor = null;
  state.needFit = true;
  setRendered(state.gnodes, state.gedges);
  renderProjectionBar();
}

/** After a projection change, a focus computed under the old parameters is
 *  stale. Re-derive it rather than dropping it silently — the analyst asked to
 *  look at one neighbourhood and moving the scrubber should play THAT through
 *  history, not throw them back to the whole graph. */
async function reapplyFocus(seq, q) {
  if (!state.focus) { setRendered(state.gnodes, state.gedges); return; }
  /* An Analysis set is ids, not a server query: re-cut the new projection by them. */
  if (state.focus.kind === 'set') { applySetFocus({ keepView: true }); return; }
  const present = new Set(state.gnodes.map((n) => n.id));
  if (state.focus.kind === 'ego') {
    if (!present.has(state.focus.id)) {
      state.focus = null;
      setRendered(state.gnodes, state.gedges);
      banner('Focus dropped', 'The focused entity is not in the projection any ' +
        'more, so the view is back to the whole projection.', 'warn');
      return;
    }
    const eq = new URLSearchParams(q);
    eq.set('depth', String(state.focus.depth));
    try {
      const sub = await api(cpath('/graph/ego/' + state.focus.id + '?' + eq.toString()));
      if (seq !== state.graphSeq) return;
      setRendered(sub.nodes || [], sub.edges || [], { keepView: true });
    } catch (err) {
      if (seq !== state.graphSeq) return;
      state.focus = null;
      setRendered(state.gnodes, state.gedges);
      fail(err);
    }
    return;
  }
  /* path focus */
  if (!present.has(state.focus.src) || !present.has(state.focus.dst)) {
    state.focus = null;
    state.pathIds = null;
    setRendered(state.gnodes, state.gedges);
    return;
  }
  const pq = new URLSearchParams(q);
  pq.delete('as_of');
  pq.set('src', state.focus.src);
  pq.set('dst', state.focus.dst);
  try {
    const out = await api(cpath('/graph/path?' + pq.toString()));
    if (seq !== state.graphSeq) return;
    state.focus.hops = out.hops;
    state.focus.connected = !!out.connected;
    state.pathIds = out.connected ? (out.path || []) : [];
  } catch (err) {
    if (seq !== state.graphSeq) return;
    /* Connectivity becomes unknown, a third state: keeping the previous projection's verdict
       would print "3 hops" or NOT CONNECTED for a path nothing computed. The focus itself is
       kept (unlike the ego branch): the endpoints are still in the projection, and a transient
       500 should not cost the analyst the selection. */
    state.focus.connected = null;
    state.focus.hops = null;
    state.pathIds = null;
    fail(err);
  }
  setRendered(state.gnodes, state.gedges, { keepView: true });
}

/* ── timeline scrubber: the signature element (docs/06) ─────────────────
 * Drag it and the graph plays through history. `as_of` is world time ("the thing existed
 * then"), not record time, so an edge can leave the picture without anything being deleted.
 * The span comes from the unprojected case lists so it cannot shrink as the scrubber moves. */

const tlCanvas = $('tl-density');

const tlCtx = tlCanvas.getContext('2d');

let scrubTimer = 0;

function pushTime(out, value) {
  if (!value) return;
  const t = Date.parse(value);
  if (Number.isFinite(t)) out.push(t);
}

/** The strip's span and its density marks.
 *
 *  Density is world time only: an element with no valid-from and no first-seen is counted and
 *  said, not drawn at its created_at, or a bulk import would read as a burst of activity on the
 *  import date. created_at still stretches the span, so the right-hand end is now. */
function computeTimeSpan() {
  const bounds = [];
  const arrivals = [];
  let undated = 0;
  for (const n of state.nodes) {
    pushTime(bounds, n.valid_from);
    pushTime(bounds, n.valid_to);
    pushTime(bounds, n.first_seen);
    pushTime(bounds, n.last_seen);
    pushTime(bounds, n.created_at);
    const one = [];
    pushTime(one, n.valid_from);
    if (!one.length) pushTime(one, n.first_seen);
    if (one.length) arrivals.push(one[0]);
    else undated += 1;
  }
  for (const e of state.edges) {
    pushTime(bounds, e.valid_from);
    pushTime(bounds, e.valid_to);
    const one = [];
    pushTime(one, e.valid_from);
    if (one.length) arrivals.push(one[0]);
    else undated += 1;
  }
  state.timePoints = arrivals;
  state.timeUndated = undated;
  if (bounds.length < 2) { state.timeSpan = null; return; }
  const min = Math.min.apply(null, bounds);
  const max = Math.max.apply(null, bounds);
  state.timeSpan = max > min ? { min: min, max: max } : null;
}

function scrubUsable() {
  return !!(state.timeSpan && state.timeSpan.max > state.timeSpan.min);
}

/** @param syncValue write the slider position back from `as_of`. Skipped while
 *  the analyst is dragging, so the control never fights its own owner. */
function renderScrubber(syncValue) {
  const range = $('tl-range');
  const strip = $('scrubber');
  const usable = scrubUsable();
  strip.classList.toggle('dead', !usable);
  range.disabled = !usable;

  if (!usable) {
    /* Blank, as before a case opens, rather than a dash at each end: the note between them says
       there is no axis to label. */
    $('tl-min').textContent = '';
    $('tl-max').textContent = '';
    $('tl-current').textContent = 'as-of: now';
    $('tl-note').textContent = 'No temporal data in this case yet: nothing ' +
      'carries a valid-from, first-seen or last-seen time, so there is no ' +
      'history to play through. The strip switches on as soon as one element ' +
      'does.';
    range.setAttribute('aria-valuetext', 'unavailable: no temporal data');
    if (syncValue !== false) range.value = '1000';
    drawDensity();
    return;
  }

  const span = state.timeSpan;
  $('tl-min').textContent = fmtDay(span.min);
  $('tl-max').textContent = fmtDay(span.max);
  if (syncValue !== false) range.value = String(posFromAsOf());
  const label = state.proj.as_of ? fmtTime(state.proj.as_of) : 'now (latest)';
  $('tl-current').textContent = 'as-of: ' + label;
  range.setAttribute('aria-valuetext', 'as-of ' + label);
  const days = Math.max(1, Math.round((span.max - span.min) / 86400000));
  const undated = state.timeUndated || 0;
  $('tl-note').textContent = 'density: ' + countOf(state.timePoints.length,
    'dated element', 'dated elements') + ' over ' + countOf(days, 'day', 'days')
    + (undated ? ', ' + undated + ' undated not drawn' : '') + '. '
    + 'Each bar counts the elements whose world time (valid '
    + 'from, or first seen) falls in it. Bar height grows with the square '
    + 'root of the count, so one busy stretch cannot flatten the rest. '
    + (undated ? countOf(undated, 'element carries', 'elements carry')
      + ' no world time, only an entry time, which is not history and is '
      + 'not drawn here.' : '');
  drawDensity();
}

function posFromAsOf() {
  const span = state.timeSpan;
  if (!span || !state.proj.as_of) return 1000;
  const t = Date.parse(state.proj.as_of);
  if (!Number.isFinite(t)) return 1000;
  return Math.round(clamp((t - span.min) / (span.max - span.min), 0, 1) * 1000);
}

/** While the thumb moves: the picture follows at every pause, the metered metrics do not, so a
 *  short scrub cannot spend the analyst's whole budget. */
export function onScrubInput() {
  if (!scrubUsable()) return;
  const span = state.timeSpan;
  const v = Number($('tl-range').value);
  if (v >= 1000) {
    state.proj.as_of = null;
  } else {
    const t = span.min + (span.max - span.min) * (v / 1000);
    state.proj.as_of = new Date(t).toISOString();
  }
  renderScrubber(false);       // instant label + playhead, no waiting on I/O
  renderAsOfHeader();
  clearTimeout(scrubTimer);
  scrubTimer = setTimeout(() => { refreshSociogram({ metrics: false }); }, 200);
}

/** The thumb is let go (or a key moved it): one full refresh, metrics
 *  included, for the position it came to rest at. */
export function onScrubCommit() {
  if (!scrubUsable()) return;
  clearTimeout(scrubTimer);
  refreshSociogram();
}

export function resetAsOf() {
  if (!state.proj.as_of) return;
  state.proj.as_of = null;
  renderScrubber(true);
  renderAsOfHeader();
  refreshSociogram();
}

export function resizeDensity() {
  const dpr = window.devicePixelRatio || 1;
  const w = tlCanvas.clientWidth, h = tlCanvas.clientHeight;
  if (!w || !h) return;
  tlCanvas.width = Math.round(w * dpr);
  tlCanvas.height = Math.round(h * dpr);
  tlCtx.setTransform(dpr, 0, 0, dpr, 0, 0);
  drawDensity();
}

/** A bar's height for `count` against the busiest bucket. Square root, not linear: linearly one
 *  tall bucket flattens the others to the 2px floor, and a month of 14 reads as a month of 1. */
function densityBarHeight(count, peak, room) {
  if (!count || !peak) return 0;
  return Math.max(2, Math.sqrt(count / peak) * room);
}

const PLAYHEAD_CARET = 4;      // half-width of the caret over the strip, px

/** Collection-volume marks plus the playhead. Drawn, not styled — the CSP
 *  leaves no inline style to size a bar with, and pixels are more honest here
 *  anyway. */
export function drawDensity() {
  const w = tlCanvas.clientWidth, h = tlCanvas.clientHeight;
  if (!w || !h) return;
  tlCtx.clearRect(0, 0, w, h);
  tlCtx.fillStyle = PAINT.surface2;
  tlCtx.fillRect(0, 0, w, h);

  const span = state.timeSpan;
  if (!span || span.max <= span.min) {
    tlCtx.strokeStyle = PAINT.grid;
    tlCtx.lineWidth = 1;
    tlCtx.beginPath();
    tlCtx.moveTo(0, h - 0.5);
    tlCtx.lineTo(w, h - 0.5);
    tlCtx.stroke();
    return;
  }

  const buckets = Math.max(24, Math.min(120, Math.floor(w / 6)));
  const counts = new Array(buckets).fill(0);
  for (const t of state.timePoints) {
    const f = (t - span.min) / (span.max - span.min);
    if (f < 0 || f > 1) continue;
    counts[Math.min(buckets - 1, Math.floor(f * buckets))] += 1;
  }
  let peak = 0;
  for (const c of counts) if (c > peak) peak = c;
  const bw = w / buckets;
  // Room below the caret, so the tallest bar never runs under it.
  const room = h - PLAYHEAD_CARET - 3;
  tlCtx.fillStyle = PAINT.accentDim;
  for (let i = 0; i < buckets; i += 1) {
    if (!counts[i]) continue;
    const bh = densityBarHeight(counts[i], peak, room);
    tlCtx.fillRect(i * bw + 0.5, h - bh, Math.max(1, bw - 1), bh);
  }
  tlCtx.strokeStyle = PAINT.grid;
  tlCtx.lineWidth = 1;
  tlCtx.beginPath();
  tlCtx.moveTo(0, h - 0.5);
  tlCtx.lineTo(w, h - 0.5);
  tlCtx.stroke();

  /* A 1px line under a caret, so the mark that says "now" does not hide the bar drawn at now: a
     bar is bw - 1 wide, and a 1px line leaves it readable on both sides. */
  const x = Math.round(clamp((posFromAsOf() / 1000) * w, PLAYHEAD_CARET,
                             w - PLAYHEAD_CARET)) - 0.5;
  const colour = state.proj.as_of ? PAINT.alert : PAINT.accent;
  tlCtx.strokeStyle = colour;
  tlCtx.lineWidth = 1;
  tlCtx.beginPath();
  tlCtx.moveTo(x, PLAYHEAD_CARET);
  tlCtx.lineTo(x, h);
  tlCtx.stroke();
  tlCtx.fillStyle = colour;
  tlCtx.beginPath();
  tlCtx.moveTo(x - PLAYHEAD_CARET, 0);
  tlCtx.lineTo(x + PLAYHEAD_CARET, 0);
  tlCtx.lineTo(x, PLAYHEAD_CARET + 1);
  tlCtx.closePath();
  tlCtx.fill();
}
