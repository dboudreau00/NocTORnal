/* The sociogram canvas: palette, layout, drawing, labels and the size key. */

import {
  $, METRIC_LABEL, agree, clamp, countOf, edgeTypeName, fmtTime, hueClass, nodeShapeOf, num,
  onCaseSwitch, setMsg, show, state,
} from './core.js';
import { banner } from './failures.js';
import { CASE_STATES_SHUT, caseReadOnly, selectTab } from './cases.js';
import { reloadAll, resetAsOf } from './projection.js';
import { leaveLayout, pinScopeIds, syncLayoutFromSim } from './sociogram_input.js';
import { labelOf, selectEdge } from './inspector.js';
import { AN_SIZE_KEYS, analysisSizeRaw } from './analytics_view.js';

/* ── sociogram ─────────────────────────────────────────────────────────
 * A spring/repulsion layout on <canvas> in world coordinates with a separate view transform, so
 * pan, zoom and the saved layout do not depend on the window size.
 *
 * The encoding rules (docs/06), which do not bend:
 *   node size    chosen centrality metric (the select says which)
 *   node colour  node type: the body, and a type ring inset inside the disc
 *   node opacity confidence and nothing else: the body takes the theme's
 *                --canvas-node-body-* step, ring and core take --conf-*, at every
 *                radius. No tie in the projection = the LOW step.
 *   node shape   body + core = evidenced; hollow (--void inside the ring, no core)
 *                = rests on no exhibit
 *   state rings  outside the node, 3px clear: proposal waiting in Triage, selected,
 *                pinned, path anchor, ego centre (STATE_RINGS)
 *   edge colour  sign: green positive, red negative, grey neutral
 *   edge width   weight, log-scaled over the projection's own range
 *   edge style   solid = asserted, dashed = inferred (invariant 4)
 *   edge bead    a hollow bead at the midpoint = rests on no exhibit
 *   parallel     two ties on one pair bow apart, so each can be seen and hit
 */

export const canvas = $('graph-canvas');

const ctx = canvas.getContext('2d');

export const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

export const cssVar = (name) =>
  getComputedStyle(document.documentElement).getPropertyValue(name).trim();

export const PAINT = {};

/* The constant part of the ground (--void plus the key light), painted
   once per canvas size into an offscreen canvas and blitted each frame.
   See buildGround. */
const GROUND = { canvas: null };

/* Painters below read PAINT directly with no literal fallback: a token that does not resolve
   must be a visible, reported fault. `cssVar` returns '' for an undefined custom property, so
   an empty string is the whole signal. */
function paintIsComplete() {
  const missing = [];
  for (const [k, v] of Object.entries(PAINT)) {
    if (typeof v === 'string' && v === '') missing.push(k);
    if (typeof v === 'number' && !Number.isFinite(v)) missing.push(k);
  }
  for (const [k, v] of Object.entries(PAINT.hues || {})) {
    if (v === '') missing.push('hues.' + k);
  }
  for (const [k, v] of Object.entries(PAINT.conf || {})) {
    if (!Number.isFinite(v)) missing.push('conf.' + k);
  }
  for (const [k, v] of Object.entries(PAINT.body || {})) {
    if (!Number.isFinite(v)) missing.push('body.' + k);
  }
  if (missing.length) {
    console.error('theme tokens did not resolve: ' + missing.join(', ') +
                  '. The canvas will paint with the browser default, '
                  + 'which is the intended loud failure.');
  }
  return missing.length === 0;
}

export function loadPaint() {
  PAINT.void = cssVar('--void');
  PAINT.surface2 = cssVar('--surface-2');
  PAINT.hairline = cssVar('--hairline');
  PAINT.grid = cssVar('--chart-grid');
  PAINT.canvasGrid = cssVar('--canvas-grid');
  PAINT.canvasLit = cssVar('--canvas-lit');
  PAINT.canvasVignette = cssVar('--canvas-vignette');
  PAINT.canvasVignetteOut = cssVar('--canvas-vignette-out');
  PAINT.pos = cssVar('--sign-positive');
  PAINT.neg = cssVar('--sign-negative');
  PAINT.neu = cssVar('--sign-neutral');
  PAINT.accent = cssVar('--accent');
  PAINT.accentDim = cssVar('--accent-dim');
  PAINT.accentGlow = cssVar('--accent-glow');
  PAINT.alert = cssVar('--alert');
  PAINT.label = cssVar('--text-secondary');
  PAINT.dim = cssVar('--text-tertiary');
  PAINT.bright = cssVar('--text-primary');
  PAINT.monoFont = '10px ' + (cssVar('--mono') || 'monospace');
  /* Sociogram labels: 11px, the bottom of docs/06's type scale, and mono because a handle is an
     identifier analysts compare character by character. */
  PAINT.labelFont = '11px ' + (cssVar('--mono') || 'monospace');
  PAINT.signFont = '600 13px ' + (cssVar('--mono') || 'monospace');
  /* Label strength is a theme number for the same reason the confidence
     steps are: test_theme_contract composites it and holds it to 4.5:1. */
  PAINT.labelAlpha = parseFloat(cssVar('--canvas-label-alpha'));
  /* Confidence is opacity (docs/06), and the three steps are theme tokens, so the canvas reads
     the same numbers the DOM's `.conf-*` rules apply. */
  PAINT.conf = {
    HIGH: parseFloat(cssVar('--conf-high')),
    MODERATE: parseFloat(cssVar('--conf-moderate')),
    LOW: parseFloat(cssVar('--conf-low')),
  };
  /* The node body's alpha, one per confidence step, also from the theme: steps in their own
     right, not a multiplier, so apparent certainty never moves with size or zoom. theme.css
     holds HIGH against LOW to 2:1 for every node hue. */
  PAINT.body = {
    HIGH: parseFloat(cssVar('--canvas-node-body-high')),
    MODERATE: parseFloat(cssVar('--canvas-node-body-moderate')),
    LOW: parseFloat(cssVar('--canvas-node-body-low')),
  };
  /* The lit body and the halo mix a type hue toward these two. */
  PAINT.lightRgb = hexParts(PAINT.bright);
  PAINT.voidRgb = hexParts(PAINT.void);
  HALO_CACHE.clear();
  PAINT.hues = {};
  for (const h of ['actor-persona', 'actor-person', 'actor-group',
                   'artefact-infra', 'artefact-finance', 'artefact-malware',
                   'context']) {
    PAINT.hues[h] = cssVar('--' + h);
  }
  paintIsComplete();
  buildGround();
  if (state.graph) state.graph.labelW = new Map();
}

/** Swap what the canvas is showing. Positions survive: a node already on
 *  screen keeps its coordinates, so entering and leaving a focus does not
 *  rearrange the entities that were in both pictures. */
export function setRendered(nodes, edges, options) {
  const o = options || {};
  const prevGraph = state.graph;
  const prev = prevGraph ? prevGraph.index : null;
  const count = Math.max(1, nodes.length);
  const ring = 90 + count * 4;
  const simNodes = nodes.map((n, i) => {
    const old = prev && prev.get(n.id);
    const saved = state.layout.get(n.id);
    const a = (i / count) * Math.PI * 2;
    let x, y, pinned = false;
    if (old) { x = old.x; y = old.y; pinned = old.pinned; }
    else if (saved) { x = Number(saved.x); y = Number(saved.y);
                      pinned = !!saved.is_pinned; }
    else { x = Math.cos(a) * ring; y = Math.sin(a) * ring; }
    if (!Number.isFinite(x)) x = Math.cos(a) * ring;
    if (!Number.isFinite(y)) y = Math.sin(a) * ring;
    return { id: n.id, ref: n, deg: 0, x: x, y: y, vx: 0, vy: 0,
             pinned: pinned, sx: 0, sy: 0, sr: 6, shape: nodeShapeOf(n.node_type) };
  });
  const index = new Map(simNodes.map((n) => [n.id, n]));
  const links = [];
  const pairs = new Map();
  /* The observed weight range, not 0..max(1, heaviest): weights may be 0..1 ratios, and a floor
     of 1 would squeeze every width into one pixel. */
  let minWeight = Infinity, maxWeight = -Infinity;
  for (const e of edges) {
    const a = index.get(e.src_node_id), b = index.get(e.dst_node_id);
    if (!a || !b) continue;             // endpoint above the caller's clearance
    a.deg += 1; b.deg += 1;
    const wgt = Math.max(0, Number(e.weight) || 0);
    if (wgt < minWeight) minWeight = wgt;
    if (wgt > maxWeight) maxWeight = wgt;
    /* p and q are the pair in a fixed order, whatever the tie's
       direction, so a reciprocal A->B and B->A bow to opposite sides
       rather than both to the same one. */
    const fwd = String(a.id) < String(b.id);
    const link = { ref: e, a: a, b: b, p: fwd ? a : b, q: fwd ? b : a, bend: 0 };
    links.push(link);
    if (a !== b) {
      const k = pairKey(a.id, b.id);
      if (!pairs.has(k)) pairs.set(k, []);
      pairs.get(k).push(link);
    }
  }
  /* Parallel ties: the model records disagreement as separate edges, and as straight lines
     between the same centres only one could be seen or clicked. Each tie on a pair gets its own
     bow, centred on the chord. */
  for (const group of pairs.values()) {
    if (group.length < 2) continue;
    group.forEach((l, i) => { l.bend = i - (group.length - 1) / 2; l.pair = group; });
  }
  if (!Number.isFinite(minWeight)) { minWeight = 0; maxWeight = 0; }
  /* Entities with no tie in THIS projection. They are laid out on a shelf
     beside the connected graph (shelveIsolates) instead of being flung
     outward by repulsion, which is what put OP-NIGHTJAR-26's 46 wallets
     and hosts 3,000 units from everything else. */
  const loose = simNodes.filter((n) => n.deg === 0)
    .sort((x, y) => String(x.ref.node_type).localeCompare(String(y.ref.node_type))
      || String(x.ref.label || '').localeCompare(String(y.ref.label || '')));
  /* `revealed` is carried over, not reset: it records which selection the view was brought to,
     and a re-render is not a new selection, so it must not pan back to an entity the analyst
     panned away from. */
  state.graph = { nodes: simNodes, links: links, index: index,
                  minWeight: minWeight, maxWeight: maxWeight,
                  live: simNodes.filter((n) => n.deg > 0), loose: loose,
                  shelf: null, labelW: new Map(),
                  revealed: prevGraph ? prevGraph.revealed : null,
                  labelsDrawn: 0, labelsWanted: 0, settled: false,
                  alpha: 1, drag: null, raf: 0 };
  shelveIsolates(state.graph);
  renderGraphEmpty();
  syncCanvasControls();
  /* keepView means "the analyst is still looking at the same thing": a path highlight or an ego
     refresh must not move the viewport. Otherwise a view that is still the fit stays the fit, so
     entities a projection change moves onto the shelf stay in view. Once the analyst pans or
     zooms (takeView), no render re-fits; the canvas note counts what is outside instead. */
  if (o.keepView) state.needFit = false;
  else if (state.viewFitted) state.needFit = true;
  resizeGraph();
  settle();
}

export function stopGraph() {
  if (state.graph && state.graph.raf) cancelAnimationFrame(state.graph.raf);
  state.graph = null;
}

/** What an empty canvas says, and the one thing that would fill it. An entity is in the
 *  projection whatever its ties, so only the as-of position, live provenance or clearance can
 *  empty the picture of a case that has entities, and each is named with its own way out. */
export function renderGraphEmpty() {
  const box = $('graph-empty');
  if (!box) return;
  const g = state.graph;
  const empty = !!g && !g.nodes.length && !!state.caseId;
  show(box, empty);
  if (!empty) return;
  const text = $('graph-empty-text'), act = $('graph-empty-act');
  const status = state.caseRec ? state.caseRec.status : '';
  const inCase = state.nodes.length;
  /* The entity list is clearance-filtered like the picture, so an empty list is not an empty
     case. The server's disclosure decides what may be said: withheld (count or presence),
     nothing withheld, or, where the case discloses nothing (no `withheld` key), a sentence that
     is true either way. */
  const w = state.withheld;
  const hidden = !!(w && w.incomplete);
  const none = w ? 'This case has no entities'
                 : 'There are no entities to show in this case';
  let say = '', label = '', run = null;
  if (!inCase && hidden) {
    // Nothing to press: a clearance is not the analyst's to change.
    say = (typeof w.nodes === 'number' && w.nodes > 0
      ? countOf(w.nodes, 'entity', 'entities') + ' in this case '
        + agree(w.nodes, 'is', 'are') + ' above your clearance, and none is within it,'
      : 'Every entity in this case is above your clearance,')
      + ' so nothing is drawn.';
  } else if (!inCase) {
    if (!status || status === 'ACTIVE') {
      say = none + ' yet.';
      label = 'Add the first entity';
      run = () => { selectTab('add-node'); $('node-label').focus(); };
    } else if (CASE_STATES_SHUT.has(status)) {
      say = none + ', and it is ' + status
        + ', so it is not open for new material.';
    } else {
      say = none + ' yet. It is ' + status + ': '
        + (status === 'DRAFT' ? 'move it to ACTIVE before working it.'
          : 'reactivate it before adding material.');
      // The status control in the case bar, which is where that happens.
      const statusBtn = $('btn-case-status');
      if (statusBtn && !statusBtn.hidden) {
        label = 'Change status…';   // as the case-state strip words it
        run = () => statusBtn.click();
      }
    }
  } else if (state.proj.as_of) {
    say = 'None of this case\'s ' + countOf(inCase, 'entity', 'entities')
      + ' existed at ' + fmtTime(state.proj.as_of) + ', the as-of position.';
    label = 'as-of: now';
    run = resetAsOf;
  } else {
    say = 'This case lists ' + countOf(inCase, 'entity', 'entities')
      + ' and none is in this projection: '
      + (hidden ? 'some are above your clearance, and ' : '')
      + 'an entity whose every claim is retracted or superseded leaves the '
      + 'picture.';
    label = 'Reload graph';
    run = reloadAll;
  }
  text.textContent = say;
  act.textContent = label;
  act.onclick = run;
  show(act, !!run);
}

/* -- layout simulation ------------------------------------------------- */

function repel(a, b) {
  let dx = a.x - b.x, dy = a.y - b.y;
  let d2 = dx * dx + dy * dy;
  if (d2 < 1) { dx = Math.random() - 0.5; dy = Math.random() - 0.5; d2 = 1; }
  const d = Math.sqrt(d2);
  const f = Math.min(4000 / d2, 4);
  a.vx += (dx / d) * f;
  a.vy += (dy / d) * f;
}

/** Exact O(n²) repulsion below the threshold, a uniform-grid approximation
 *  above it. docs/03 is blunt that past a few hundred nodes you should be
 *  filtering, not waiting — but a slow canvas is still worse than an
 *  approximate one. */
function gridRepel(ns) {
  const cell = 110;
  const buckets = new Map();
  for (const n of ns) {
    const k = Math.floor(n.x / cell) + ',' + Math.floor(n.y / cell);
    let b = buckets.get(k);
    if (!b) { b = []; buckets.set(k, b); }
    b.push(n);
  }
  for (const n of ns) {
    const cx = Math.floor(n.x / cell), cy = Math.floor(n.y / cell);
    for (let dx = -1; dx <= 1; dx += 1) {
      for (let dy = -1; dy <= 1; dy += 1) {
        const b = buckets.get((cx + dx) + ',' + (cy + dy));
        if (!b) continue;
        for (const o of b) { if (o !== n) repel(n, o); }
      }
    }
  }
}

export function step() {
  const g = state.graph;
  if (!g) return;
  /* Only the connected entities are simulated. The unconnected ones sit
     on the shelf, and repulsion from them would push the graph about for
     no structural reason. */
  const ns = g.live;
  if (ns.length > 320) {
    gridRepel(ns);
  } else {
    for (let i = 0; i < ns.length; i += 1) {
      for (let j = i + 1; j < ns.length; j += 1) {
        repel(ns[i], ns[j]);
        repel(ns[j], ns[i]);
      }
    }
  }
  for (const l of g.links) {
    const dx = l.b.x - l.a.x, dy = l.b.y - l.a.y;
    const d = Math.max(1, Math.hypot(dx, dy));
    const f = (d - 130) * 0.02;
    const ux = (dx / d) * f, uy = (dy / d) * f;
    l.a.vx += ux; l.a.vy += uy;
    l.b.vx -= ux; l.b.vy -= uy;
  }
  for (const n of ns) {
    n.vx += (0 - n.x) * 0.004;
    n.vy += (0 - n.y) * 0.004;
    n.vx *= 0.84; n.vy *= 0.84;
    /* A pinned node is the analyst's decision and the simulation does not get
       to overrule it — that is the whole point of pinning. */
    if (n.pinned || n === g.drag) { n.vx = 0; n.vy = 0; continue; }
    n.x = clamp(n.x + n.vx * g.alpha, -8000, 8000);
    n.y = clamp(n.y + n.vy * g.alpha, -8000, 8000);
  }
  g.alpha = Math.max(0.03, g.alpha * 0.985);
}

/* ── layout worker (docs/02) ───────────────────────────────────────────
 * ForceAtlas2 with Barnes-Hut runs off the main thread, so a large case settles without
 * freezing the interface; the main-thread spring simulation stays for drag, which wants an
 * immediate local response. The worker is a same-origin script, so it satisfies
 * `script-src 'self'` without a bundler, which is why it is hand-written rather than
 * graphology's (adopting a build step is a decision of its own, docs/14). */

const LAYOUT_WORKER_MIN_NODES = 60;   // below this the main loop is fine

function startWorkerLayout() {
  const g = state.graph;
  if (!g || !window.Worker) return false;
  /* The worker lays out the connected entities only: ForceAtlas2's gravity is constant in
     distance, so an entity with no tie has nothing to balance the whole graph's repulsion and
     drifts until the iteration cap, too far for Fit to frame. */
  const live = g.live;
  if (live.length < LAYOUT_WORKER_MIN_NODES) return false;
  try {
    stopWorkerLayout();
    state.layoutWorker = new Worker('layout-worker.js');
  } catch (_e) {
    // A blocked or unavailable worker must degrade to the old path, not
    // leave the analyst with a graph that never lays out.
    state.layoutWorker = null;
    return false;
  }
  const index = new Map(live.map((n, i) => [n.id, i]));
  const links = [];
  for (const l of g.links) {
    const a = index.get(l.a.id), b = index.get(l.b.id);
    if (a === undefined || b === undefined || a === b) continue;
    links.push({ a: a, b: b, w: 1 });
  }
  const degree = new Array(live.length).fill(0);
  for (const l of links) { degree[l.a] += 1; degree[l.b] += 1; }

  /* The worker posts progress dozens of times a run, and a repaint per message would freeze the
     interface anyway. Positions are applied at once (they are cheap) and the repaint is
     coalesced onto an animation frame, so the browser draws at most once per frame. */
  state.layoutWorker.onerror = (err) => {
    // A worker that dies silently leaves the graph in its scattered initial
    // positions with no explanation. Fall back to the main-thread loop.
    stopWorkerLayout();
    setMsg($('layout-status'), '');
    banner('Layout worker failed',
           'Falling back to the in-page layout, which is slower on large '
           + 'graphs. ' + ((err && err.message) || ''), 'warn');
    if (!reduceMotion && !g.raf) g.raf = requestAnimationFrame(frame);
  };
  state.layoutWorker.onmessage = (e) => {
    const msg = e.data;
    const pos = new Float32Array(msg.positions);
    const cur = state.graph;
    if (!cur || cur !== g) return;      // the case changed under us
    for (let i = 0; i < live.length; i += 1) {
      const n = live[i];
      if (n.pinned || n === cur.drag) continue;
      n.x = pos[i * 2];
      n.y = pos[i * 2 + 1];
      n.vx = 0; n.vy = 0;
    }
    shelveIsolates(cur);
    /* Fit on every report until the layout is done, not on the first, which arrives before
       ForceAtlas2 has expanded the graph. An analyst gesture clears needFit and stops this. */
    if (state.needFit) frameAll();
    if (!state.layoutPaint) {
      state.layoutPaint = requestAnimationFrame(() => {
        state.layoutPaint = 0;
        draw();
      });
    }
    /* Reaching the iteration cap is a normal outcome on a big graph, not a
       failure: the picture is usable, it simply had not stopped moving. Say
       that plainly rather than in the language of an error. */
    setMsg($('layout-status'), msg.type === 'done'
      ? (msg.settled ? '' : 'layout good enough; still drifting slightly when it stopped')
      : 'laying out ' + Math.round(100 * msg.iteration / msg.maxIterations) + '%');
    if (msg.type === 'done') {
      stopWorkerLayout();
      cur.settled = true;
      if (state.needFit && frameAll()) state.needFit = false;
      syncLayoutFromSim();
      draw();                    // one guaranteed repaint at the final state
    }
  };
  state.layoutWorker.postMessage({
    type: 'start',
    nodes: live.map((n, i) => ({
      x: n.x, y: n.y, degree: degree[i], pinned: !!n.pinned,
    })),
    links: links,
    // 800 is where a mid-size graph actually converges rather than
    // stopping mid-expansion; big graphs trade some of that for time.
    iterations: live.length > 1500 ? 300 : 800,
  });
  return true;
}

export function stopWorkerLayout() {
  if (state.layoutWorker) {
    state.layoutWorker.terminate();
    state.layoutWorker = null;
  }
  if (state.layoutPaint) {
    cancelAnimationFrame(state.layoutPaint);
    state.layoutPaint = 0;
  }
}

/** Run the layout. With prefers-reduced-motion the graph settles instantly. */
export function settle() {
  const g = state.graph;
  if (!g) return;
  g.alpha = 1;
  g.settled = false;
  // Big graph: hand it to the worker and let the interface stay responsive.
  if (!reduceMotion && startWorkerLayout()) return;
  if (reduceMotion) {
    for (let i = 0; i < 320; i += 1) step();
    shelveIsolates(g);
    g.settled = true;
    if (state.needFit && frameAll()) state.needFit = false;
    draw();
    return;
  }
  if (!g.raf) g.raf = requestAnimationFrame(frame);
}

export function frame() {
  const g = state.graph;
  if (!g) return;
  /* Cleared first: a draw that throws must not leave a stale id in g.raf, or every
     `if (!g.raf)` restart guard skips for the rest of the session. */
  g.raf = 0;
  step();
  // Not while a hand is on a node: the shelf would slide under the drag.
  if (!g.drag) shelveIsolates(g);
  if (state.needFit && g.alpha < 0.35) frameAll();
  const running = g.alpha > 0.05 || !!g.drag;
  if (!running) g.settled = true;
  if (!running && state.needFit && frameAll()) state.needFit = false;
  if (running) g.raf = requestAnimationFrame(frame);
  else syncLayoutFromSim();
  draw();
}

/* -- view transform ---------------------------------------------------- */

export function toWorld(sx, sy) {
  const v = state.view;
  return { x: (sx - v.tx) / v.scale, y: (sy - v.ty) / v.scale };
}

/* Zoom limits. The zoom-out floor follows the last fit, so zooming out always reaches at least
   the whole graph. */
const ZOOM_MIN = 0.12;

export const ZOOM_MAX = 6;

const FIT_MAX = 2;

const FIT_MIN = 0.005;

/** The margin Fit leaves around the graph, in px, in proportion to the canvas so a short laptop
 *  canvas is not spent on margin. One function, because the reveal test (inView) must never be
 *  stricter: an entity Fit put on the canvas is on it, and selecting it must not move the view. */
function fitPad(w, h) { return clamp(Math.min(w, h) * 0.1, 24, 70); }

/** Fit's margins: fitPad on every side, and at the top and the bottom at least the band the
 *  canvas chrome covers plus the largest node radius, so no entity Fit places sits under a chip,
 *  a button or the names pill. Never narrower than fitPad, which keeps inView's cap true; the
 *  chrome never takes more than half the height, so a very short canvas still has room. */
function fitMargins(w, h) {
  const pad = fitPad(w, h);
  const c = chromeBoxes();
  let top = Math.max(pad, c.top ? c.top + NODE_R_MAX : 0);
  let bottom = Math.max(pad, c.bottom ? c.bottom + NODE_R_MAX : 0);
  const room = h / 2;
  if (top + bottom > room) {
    const k = room / (top + bottom);
    top = Math.max(pad, top * k);
    bottom = Math.max(pad, bottom * k);
  }
  return { side: pad, top: top, bottom: bottom };
}

/** The analyst has taken the view: the layout stops fitting it now, and
 *  later renders stop re-fitting it (see setRendered). Every pan and zoom
 *  goes through here. Dragging a node does not: that is a statement about
 *  where the node goes, not about what the view should show. */
export function takeView() {
  state.needFit = false;
  state.viewFitted = false;
}

export function zoomAt(sx, sy, factor) {
  const v = state.view;
  const w = toWorld(sx, sy);
  v.scale = clamp(v.scale * factor, state.zoomFloor || ZOOM_MIN, ZOOM_MAX);
  v.tx = sx - w.x * v.scale;
  v.ty = sy - w.y * v.scale;
  takeView();
  draw();
}

/** Frame every entity, the shelf included, without painting. Returns
 *  false when the canvas has no size yet (a hidden pane), so the caller
 *  keeps needFit and the fit happens when the pane is shown. */
function frameAll() {
  const g = state.graph;
  const w = canvas.clientWidth, h = canvas.clientHeight;
  if (!w || !h) return false;
  state.viewFitted = true;
  if (!g || !g.nodes.length) {
    state.view = { scale: 1, tx: w / 2, ty: h / 2 };
    return true;
  }
  let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
  for (const n of g.nodes) {
    if (n.x < minX) minX = n.x;
    if (n.x > maxX) maxX = n.x;
    if (n.y < minY) minY = n.y;
    if (n.y > maxY) maxY = n.y;
  }
  const m = fitMargins(w, h);
  const bw = Math.max(1, maxX - minX), bh = Math.max(1, maxY - minY);
  const fit = Math.min((w - m.side * 2) / bw, (h - m.top - m.bottom) / bh);
  const scale = clamp(fit, FIT_MIN, FIT_MAX);
  state.view.scale = scale;
  state.view.tx = w / 2 - ((minX + maxX) / 2) * scale;
  // Centred in the band between the head and foot margins.
  state.view.ty = m.top + (h - m.top - m.bottom) / 2 - ((minY + maxY) / 2) * scale;
  state.zoomFloor = Math.min(ZOOM_MIN, scale * 0.5);
  return true;
}

export function fitView() {
  const g = state.graph;
  if (!frameAll()) {
    const w = canvas.clientWidth || 800, h = canvas.clientHeight || 600;
    if (!g || !g.nodes.length) state.view = { scale: 1, tx: w / 2, ty: h / 2 };
  }
  draw();
}

/** Pan so an entity is on screen. Called from draw() when the selection changes, which covers
 *  every way a selection arrives (arrow keys, the palette, search hits, the entity table). Pans
 *  only; the zoom is the analyst's. Returns false when the canvas has no size yet, so the reveal
 *  is retried once it has. */
function revealNode(n) { return revealPoint(n.x, n.y, (n.sr || 0) + 2); }

/** Is a world point on the canvas, `r` px clear of every edge? For an entity `r` is its drawn
 *  radius, so "shown" means its whole disc is on the canvas, and a disc cut by the edge counts as
 *  off. Capped at fitPad less a pixel, never stricter than Fit's padding, so every centre Fit
 *  placed passes and selecting it does not re-centre the view. */
function inView(x, y, w, h, r) {
  const v = state.view;
  const sx = x * v.scale + v.tx, sy = y * v.scale + v.ty;
  const m = Math.max(0, Math.min(r || 0, fitPad(w, h) - 1));
  return sx >= m && sx <= w - m && sy >= m && sy <= h - m;
}

function revealPoint(x, y, r) {
  const w = canvas.clientWidth, h = canvas.clientHeight;
  if (!w || !h) return false;
  if (inView(x, y, w, h, r)) return true;
  state.view.tx = w / 2 - x * state.view.scale;
  state.view.ty = h / 2 - y * state.view.scale;
  takeView();
  return true;
}

/** Bring a tie into view, but only when no part of it is on the canvas.
 *  A click lands on the visible stretch of a long tie, and panning to a
 *  midpoint that happens to be off screen would move the view out from
 *  under the pointer. */
function revealLink(l) {
  const w = canvas.clientWidth, h = canvas.clientHeight;
  if (!w || !h) return false;
  for (let i = 0; i <= 4; i += 1) {
    const t = i / 4;
    if (inView(l.a.x + (l.b.x - l.a.x) * t, l.a.y + (l.b.y - l.a.y) * t, w, h, 0)) {
      return true;
    }
  }
  return revealPoint((l.a.x + l.b.x) / 2, (l.a.y + l.b.y) / 2, 0);
}

/** Keyboard pan: the arrow keys with Shift. A mouse can drag the canvas
 *  and the keyboard had no equivalent at all. A fifth of the canvas per
 *  press, the same proportion at any window size. */
export function panView(dx, dy) {
  state.view.tx += dx;
  state.view.ty += dy;
  takeView();
  draw();
}

/* ── the shelf ─────────────────────────────────────────────────────────
 * Entities with no tie in the current projection, in a labelled block to the right of the
 * connected graph, grouped by type and then by label, rather than flung to the edges of the
 * world by the layout. Pinned ones stay where the analyst put them. When nothing is connected
 * the whole projection is the shelf, laid out in reading order. */
const SHELF_ROWS = 18;        // rows beside a connected graph before a new column

const SHELF_CELL_MIN = 90;    // world units between shelved entities

const SHELF_CELL_ALONE = 130; // spacing when nothing is connected at all

export function shelveIsolates(g) {
  if (!g) return;
  const loose = g.loose.filter((n) => !n.pinned && n !== g.drag);
  if (!loose.length) { g.shelf = null; return; }
  const onShelf = new Set(loose);
  let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
  for (const n of g.nodes) {
    if (onShelf.has(n)) continue;
    if (n.x < minX) minX = n.x;
    if (n.x > maxX) maxX = n.x;
    if (n.y < minY) minY = n.y;
    if (n.y > maxY) maxY = n.y;
  }
  const alone = !Number.isFinite(minX);
  let cell, rows, cols, x0, y0;
  if (alone) {
    cell = SHELF_CELL_ALONE;
    const w = canvas.clientWidth || 800, h = canvas.clientHeight || 400;
    cols = Math.max(1, Math.ceil(Math.sqrt(loose.length * (w / h))));
    rows = Math.ceil(loose.length / cols);
    x0 = -((cols - 1) * cell) / 2;
    y0 = -((rows - 1) * cell) / 2;
  } else {
    const coreH = Math.max(1, maxY - minY);
    cell = Math.max(SHELF_CELL_MIN, coreH / SHELF_ROWS);
    // As tall as the graph, and never flatter than square: a small graph
    // with many unconnected entities would otherwise get a long thin strip
    // that Fit then has to shrink everything to hold.
    rows = clamp(Math.max(Math.floor(coreH / cell) + 1,
                          Math.ceil(Math.sqrt(loose.length))), 1, loose.length);
    cols = Math.ceil(loose.length / rows);
    rows = Math.ceil(loose.length / cols);
    x0 = maxX + cell * 2;
    y0 = (minY + maxY) / 2 - ((rows - 1) * cell) / 2;
  }
  loose.forEach((n, i) => {
    // Reading order when the shelf is the whole picture, columns beside a graph.
    const c = alone ? i % cols : Math.floor(i / rows);
    const r = alone ? Math.floor(i / cols) : i % rows;
    n.x = x0 + c * cell;
    n.y = y0 + r * cell;
    n.vx = 0; n.vy = 0;
  });
  g.shelf = { x: x0, y: y0, count: loose.length, alone: alone };
}

export function resizeGraph() {
  const dpr = window.devicePixelRatio || 1;
  const w = canvas.clientWidth, h = canvas.clientHeight;
  if (!w || !h) return;
  const prev = state.viewport;
  // Nothing changed: bail before touching canvas.width, which CLEARS the
  // canvas and forces a full repaint even when assigned an identical value.
  // This is what makes it safe to call from both the observer and the
  // window listener, and on every tab switch.
  if (prev && prev.w === w && prev.h === h && prev.dpr === dpr) {
    /* Same size, but work may have queued while the pane was hidden and the canvas had no size:
       a fit the layout finished without, or a selection made on another tab that could not be
       revealed. Showing the pane is the moment for both. */
    const g = state.graph;
    if (!g) return;
    const fit = state.needFit && g.settled;
    if (fit && frameAll()) state.needFit = false;
    if (fit || state.selection !== g.revealed) draw();
    return;
  }

  canvas.width = Math.round(w * dpr);
  canvas.height = Math.round(h * dpr);
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  // The chrome rows wrap with the canvas's width.
  canvasChrome.stale = true;

  if (!Number.isFinite(state.view.tx) || !Number.isFinite(state.view.ty)) {
    state.view.tx = w / 2;
    state.view.ty = h / 2;
  } else if (prev && (prev.w !== w || prev.h !== h)) {
    /* Keep whatever the analyst was looking at in the middle: since screen = world * scale + t,
     * that means shifting t by half the size change. A view the analyst has panned or zoomed is
     * not re-fitted, and zoom is untouched: analysts build a spatial memory of their network
     * (docs/03), and a window resize is not a request to rearrange the case.
     */
    state.view.tx += (w - prev.w) / 2;
    state.view.ty += (h - prev.h) / 2;
  }
  state.viewport = { w: w, h: h, dpr: dpr };
  buildGround();
  /* Two cases re-fit here: a layout that finished while the pane was hidden kept needFit for
     this moment, and a view that is still the fit stays the fit as the chrome around the pane
     wraps. Neither moves a node, so the analyst's spatial memory is untouched. */
  const g = state.graph;
  if ((state.needFit || state.viewFitted) && g && g.settled && frameAll()) {
    state.needFit = false;
  }
  draw();
}

/* -- the encodings ----------------------------------------------------- */

/** The value behind node size: the chosen metric, or the ties drawn when
 *  the metrics are not on screen. Raw, never negative. */
function sizeRaw(n) {
  /* The analysis run's metrics, offered after a run. */
  if (AN_SIZE_KEYS.has(state.sizeMetric)) return analysisSizeRaw(n);
  if (!state.metrics) return n.deg;
  const row = state.metricById.get(n.id);
  const v = row ? Number(row[state.sizeMetric]) : 0;
  return Number.isFinite(v) ? Math.max(0, v) : 0;
}

/* Node radius at 100% zoom, px. */
const NODE_R_MIN = 6;          // the floor: small enough to rank, big enough to hit

const NODE_R_MAX = 19;

const NODE_R_FLAT = 9;         // when there is nothing to compare

/** Node area in proportion to the metric, anchored at zero: radius = R_MAX * sqrt(value /
 *  largest), so 18 ties is 3.6 times the ink of 5. Size is the only channel for "who matters",
 *  so it is not compressed further. The domain is the connected entities: an unconnected one is
 *  on the shelf and sits at the floor. */
function sizeDomain(g) {
  let hi = 0;
  for (const n of g.live) {
    const v = sizeRaw(n);
    if (v > hi) hi = v;
  }
  return hi;
}

function sizeScale() {
  const hi = sizeDomain(state.graph);
  return (n) => {
    if (!(hi > 0)) return NODE_R_FLAT;
    return clamp(NODE_R_MAX * Math.sqrt(sizeRaw(n) / hi), NODE_R_MIN, NODE_R_MAX);
  };
}

function edgeColour(sign) {
  return sign > 0 ? PAINT.pos : (sign < 0 ? PAINT.neg : PAINT.neu);
}

function confAlpha(confidence) {
  /* The theme's steps, read once in loadPaint. No confidence recorded:
     full opacity, never a fake one. An unknown grade is the same, and a
     token that did not resolve is reported by paintIsComplete rather
     than papered over here with a literal. */
  const a = PAINT.conf && PAINT.conf[confidence];
  return Number.isFinite(a) ? a : 1;
}

/** The confidence step a node is drawn at: the best among its ties in this projection. A node
 *  with no tie that meets the filter is drawn at the lowest step, never the highest, or raising
 *  the floor would make entities look surer. Nothing vouches for it here, and the inspector
 *  says so in words. */
function nodeStep(id) {
  const c = state.nodeConf.get(id);
  return PAINT.conf && Number.isFinite(PAINT.conf[c]) ? c : 'LOW';
}

/** The opacity the canvas gives a node's ring and core. The inspector
 *  quotes this number, so the two can never disagree. */
export function nodeConfAlpha(id) { return confAlpha(nodeStep(id)); }

/** The body's alpha for a confidence step, a theme token per step. */
function bodyAlpha(step) {
  const a = PAINT.body && PAINT.body[step];
  return Number.isFinite(a) ? a : confAlpha(step);
}

/** The has_evidence flag lives on the row (n.ref), which is what the API sends; the sim node
 *  does not carry it. */
function nodeUnevidenced(n) {
  return state.showProvenance && n.ref.has_evidence === false;
}

function edgeUnevidenced(e) {
  return state.showProvenance && e.has_evidence === false;
}

function nodeColour(n) {
  return PAINT.hues[hueClass(n.ref.node_type).slice(4)] || PAINT.hues.context;
}

/* Edge width, in px. t runs over the projection's own lightest-to-heaviest range, log-scaled,
   so the lightest tie on screen is EDGE_W_MIN and the heaviest EDGE_W_MAX. When every tie
   weighs the same there is nothing to compare, and all draw at the middle of the ramp. */
const EDGE_W_MIN = 0.9;

const EDGE_W_MAX = 2.8;

export function edgeWidth(e) {
  const g = state.graph;
  const lo = Math.log1p(g ? g.minWeight : 0), hi = Math.log1p(g ? g.maxWeight : 0);
  const w = Math.max(0, Number(e.weight) || 0);
  const t = hi > lo ? clamp((Math.log1p(w) - lo) / (hi - lo), 0, 1) : 0.5;
  return EDGE_W_MIN + t * (EDGE_W_MAX - EDGE_W_MIN);
}

export function syncScreen() {
  const g = state.graph;
  if (!g) return;
  const v = state.view;
  const zf = clamp(v.scale, 0.55, 1.6);
  const size = sizeScale();
  for (const n of g.nodes) {
    n.sx = n.x * v.scale + v.tx;
    n.sy = n.y * v.scale + v.ty;
    n.sr = size(n) * zf;
  }
}

export function pairKey(a, b) { return a < b ? a + '|' + b : b + '|' + a; }

/** What is emphasised, and therefore what is dimmed. Path focus wins over
 *  hover: an explicit question outranks the mouse happening to be somewhere. */
function focusSets() {
  const g = state.graph;
  if (!g) return null;
  /* An Analysis set shown on the graph is emphasised as a path is. */
  if (state.focus && state.focus.kind === 'set' && state.focus.lit) {
    return { mode: 'path', nodes: state.focus.lit, pairs: state.focus.pairs || new Set() };
  }
  if (state.pathIds && state.pathIds.length) {
    const nodes = new Set(state.pathIds);
    const pairs = new Set();
    for (let i = 0; i < state.pathIds.length - 1; i += 1) {
      pairs.add(pairKey(state.pathIds[i], state.pathIds[i + 1]));
    }
    return { mode: 'path', nodes: nodes, pairs: pairs };
  }
  if (state.hoverId && g.index.has(state.hoverId)) {
    const nodes = new Set([state.hoverId]);
    for (const l of g.links) {
      if (l.ref.src_node_id === state.hoverId) nodes.add(l.ref.dst_node_id);
      else if (l.ref.dst_node_id === state.hoverId) nodes.add(l.ref.src_node_id);
    }
    return { mode: 'hover', nodes: nodes, pairs: null };
  }
  return null;
}

export function edgeHidden(e) {
  return e.is_inferred && state.hideInferredHold;
}

/* ── the ground ─────────────────────────────────────────────────────────
 *
 * The sociogram's ground is a stage: --void at the edges, --canvas-lit in the middle, a vignette
 * drawing the corners back toward the dark, and a lattice of dots in world space so pan and zoom
 * have something to move against. All theme tokens, and test_theme_contract holds every mark to
 * its contrast floor at the brightest point, a lattice dot on the lit centre. The light and the
 * vignette depend only on the canvas size, so they are painted once per size into an offscreen
 * canvas (buildGround) and blitted each frame.
 *
 * The lattice spacing halves and doubles to stay inside GRID_MIN..GRID_MAX screen pixels, which
 * controls its density at every zoom, with no zoom threshold below which it vanishes. */
const GRID_WORLD = 80;      // world units between dots at 1x

const GRID_MIN = 22;        // screen px: below this, double the spacing

const GRID_MAX = 128;       // screen px: above this, halve it

const GRID_DOT = 2;         // px: the side of one dot

function buildGround() {
  const bw = canvas.width, bh = canvas.height;
  if (!bw || !bh || !PAINT.void) { GROUND.canvas = null; return; }
  const gc = GROUND.canvas || document.createElement('canvas');
  gc.width = bw;
  gc.height = bh;
  const gx = gc.getContext('2d');
  gx.fillStyle = PAINT.void;
  gx.fillRect(0, 0, bw, bh);
  /* A gradient stop that is not a colour throws, where fillStyle quietly ignores it, and a throw
     here would blank the canvas on every frame. An empty token skips that layer (paintIsComplete
     has already reported it); one present but unparseable is caught here. */
  const cx = bw / 2, cy = bh * 0.46, far = Math.hypot(bw, bh) * 0.6;
  if (PAINT.canvasLit) {
    try {
      const lit = gx.createRadialGradient(cx, cy, 0, cx, cy, far);
      lit.addColorStop(0, PAINT.canvasLit);
      lit.addColorStop(1, PAINT.void);
      gx.fillStyle = lit;
      gx.fillRect(0, 0, bw, bh);
    } catch (err) {
      console.error('canvas light skipped: ' + err.message);
    }
  }
  if (PAINT.canvasVignette && PAINT.canvasVignetteOut) {
    try {
      const rim = gx.createRadialGradient(cx, cy, far * 0.5, cx, cy, far * 1.1);
      rim.addColorStop(0, PAINT.canvasVignetteOut);
      rim.addColorStop(1, PAINT.canvasVignette);
      gx.fillStyle = rim;
      gx.fillRect(0, 0, bw, bh);
    } catch (err) {
      console.error('canvas vignette skipped: ' + err.message);
    }
  }
  GROUND.canvas = gc;
}

function paintGround(w, h) {
  const gc = GROUND.canvas;
  if (gc && gc.width === canvas.width && gc.height === canvas.height) {
    ctx.save();
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.globalAlpha = 1;
    ctx.drawImage(gc, 0, 0);
    ctx.restore();
  } else {
    ctx.globalAlpha = 1;
    ctx.fillStyle = PAINT.void;
    ctx.fillRect(0, 0, w, h);
  }
  paintGrid(w, h);
}

/* One path of small squares, filled once: a fill covers the union once, which is the case
   test_theme_contract models. */
function paintGrid(w, h) {
  const v = state.view;
  if (!v || !(v.scale > 0) || !PAINT.canvasGrid) return;
  let step = GRID_WORLD * v.scale;
  while (step < GRID_MIN) step *= 2;
  while (step > GRID_MAX) step /= 2;
  // Anchored to world coordinates: the first dot on screen is wherever
  // world 0 lands, modulo the step.
  const ox = ((v.tx % step) + step) % step;
  const oy = ((v.ty % step) + step) % step;
  const half = GRID_DOT / 2;
  ctx.beginPath();
  for (let x = ox; x < w; x += step) {
    for (let y = oy; y < h; y += step) ctx.rect(Math.round(x) - half, Math.round(y) - half, GRID_DOT, GRID_DOT);
  }
  ctx.globalAlpha = 1;
  ctx.fillStyle = PAINT.canvasGrid;
  ctx.fill();
}

/* ── node geometry ──────────────────────────────────────────────────────
 * A node is a translucent body in its type hue, a type ring inset inside the disc, and a small
 * solid core, with one treatment at every radius: ring width and core size are fractions of r,
 * so a node's apparent certainty never moves with its size or the zoom. */
const NODE_RING_FRAC = 0.2;    // type ring width as a fraction of r

const NODE_RING_W_MIN = 0.75;  // px

const NODE_RING_W_MAX = 1.5;   // px

const NODE_CORE_FRAC = 0.3;    // core radius as a fraction of r

/* Hover and path focus: everything outside the question recedes to one
   level whatever its confidence, and plainly is not part of the answer. */
const NODE_DIM_ALPHA = 0.1;

const NODE_DIM_BODY = 0.05;

const EDGE_DIM_ALPHA = 0.08;

const RING_DIM_ALPHA = 0.14;

/* State rings, outside the node: [offset from r, width], innermost first. The type ring is
   inset, so its outer edge is r, and the first state ring's inner edge sits 3.25px beyond it,
   so a pending review never reads as part of a type hue close to --alert.
   test_sociogram_canvas holds the gaps. */
const STATE_RINGS = {
  proposal: [4, 1.5],
  selected: [6.5, 2],
  pinned: [9, 1.5],
  anchor: [11.5, 1.5],
  ego: [14, 1],
};

/* No exhibit behind a tie: a hollow bead at its midpoint, a --void disc ringed in the tie's own
   colour at the tie's own confidence. Not a fade, which would take the opacity channel from
   confidence, and not a dash, which means inferred: a shape, the same as the hollow entity. */
const BEAD_R = 2.2;            // px beyond half the line width

const BEAD_R_SIGN = 7;         // wide enough to hold the + / - mark

/* Where along a tie its sign mark may sit, nearest the midpoint first: two ties that cross at
   their middles then carry their marks apart. */
const SIGN_SLOTS = [0.5, 0.42, 0.58, 0.34, 0.66];

/* Parallel ties bow apart by this much at the apex, per step. */
const PARALLEL_GAP = 9;

/* Labels. */
const LABEL_H = 13;            // line box of the 11px face

const LABEL_GAP = 4;           // px between a node's outermost ring and its label

const LABEL_PAD = 3;           // clear space kept round every label

const LABEL_PLATE_X = 3;       // the plate reaches this far either side of the text

const LABEL_PLATE_R = 4;       // and is rounded by this

const LABEL_CELL = 64;         // spatial hash cell, px

const LABEL_CHARS = 24;        // longer handles are cut with an ellipsis

const EDGE_LABEL_SCALE = 1.9;  // edge types only this close in

/** Screen geometry of a tie: its ends, its midpoint, and for a parallel tie
 *  the control point of its bow. The midpoint is ON the curve, so the sign
 *  mark, the bead and the label sit on the line they belong to. */
export function linkGeom(l) {
  const ax = l.a.sx, ay = l.a.sy, bx = l.b.sx, by = l.b.sy;
  const mx = (ax + bx) / 2, my = (ay + by) / 2;
  if (!l.bend) {
    return { ax: ax, ay: ay, bx: bx, by: by, mx: mx, my: my, cx: null, cy: null };
  }
  const dx = l.q.sx - l.p.sx, dy = l.q.sy - l.p.sy;
  const len = Math.hypot(dx, dy) || 1;
  const off = l.bend * PARALLEL_GAP;
  const nx = (-dy / len) * off, ny = (dx / len) * off;
  // A quadratic's midpoint is halfway to its control point, so the control
  // point sits at twice the apex offset.
  return { ax: ax, ay: ay, bx: bx, by: by, mx: mx + nx, my: my + ny,
           cx: mx + nx * 2, cy: my + ny * 2 };
}

/** The point at `t` (0 to 1) along a tie, on the line that is drawn. */
function linkPoint(geo, t) {
  const u = 1 - t;
  if (geo.cx === null) return [u * geo.ax + t * geo.bx, u * geo.ay + t * geo.by];
  return [u * u * geo.ax + 2 * u * t * geo.cx + t * t * geo.bx,
          u * u * geo.ay + 2 * u * t * geo.cy + t * t * geo.by];
}

/** Where a tie's sign mark goes: the first slot clear of every node and of every mark already
 *  placed, or null when the tie is too short or too crowded to carry one at this zoom. */
function signSpot(geo, taken) {
  const box = BEAD_R_SIGN * 2;
  for (const t of SIGN_SLOTS) {
    const p = linkPoint(geo, t);
    if (!taken.hits(p[0] - BEAD_R_SIGN, p[1] - BEAD_R_SIGN, box, box, null)) return p;
  }
  return null;
}

function traceLink(geo) {
  ctx.beginPath();
  ctx.moveTo(geo.ax, geo.ay);
  if (geo.cx === null) ctx.lineTo(geo.bx, geo.by);
  else ctx.quadraticCurveTo(geo.cx, geo.cy, geo.bx, geo.by);
}

function canvasDisc(x, y, r) {
  ctx.beginPath();
  ctx.arc(x, y, Math.max(0, r), 0, Math.PI * 2);
}

/* The square and the diamond (SHAPE_BY_TYPE), sized so their rounded
   corners reach only 3% past r: the state rings are laid out from r and
   keep their gaps whatever the shape. About 80% of the disc's area, so a
   victim or an event still reads at its metric's size. */
const SHAPE_HALF_FRAC = 0.8;     // half the square's side, as a fraction of r

const SHAPE_CORNER_FRAC = 0.3;   // corner radius, as a fraction of that half

/* An assessed person's second ring, inside the type ring and outside the
   core. */
const NODE_INNER_RING_FRAC = 0.62;

/* The ego centre is two thin rings, this far apart: selected is one solid ring and the path
   anchor one dashed ring, and three accent rings told apart by radius alone cannot be read. */
const EGO_SECOND = 2.5;

/** A rounded quadrilateral through `pts`, corners of radius `c`. */
function roundedQuad(pts, c) {
  ctx.beginPath();
  const last = pts[pts.length - 1];
  ctx.moveTo((last[0] + pts[0][0]) / 2, (last[1] + pts[0][1]) / 2);
  for (let i = 0; i < pts.length; i += 1) {
    const p = pts[i], q = pts[(i + 1) % pts.length];
    ctx.arcTo(p[0], p[1], q[0], q[1], c);
  }
  ctx.closePath();
}

/** Trace a node's outline at radius r, in its type's shape. */
function nodeOutline(shape, x, y, r) {
  if (shape !== 'square' && shape !== 'diamond') { canvasDisc(x, y, r); return; }
  const s = Math.max(0, r) * SHAPE_HALF_FRAC;
  const c = s * SHAPE_CORNER_FRAC;
  if (shape === 'square') {
    roundedQuad([[x - s, y - s], [x + s, y - s], [x + s, y + s], [x - s, y + s]], c);
  } else {
    const d = s * Math.SQRT2;
    roundedQuad([[x, y - d], [x + d, y], [x, y + d], [x - d, y]], c);
  }
}

/** One state ring, `extra` px beyond its place (the ego centre's second
 *  ring). Returns how far out from the centre it reaches. */
function stateRing(n, key, colour, dash, extra) {
  const spec = STATE_RINGS[key];
  const at = n.sr + spec[0] + (extra || 0);
  if (key === 'proposal') {
    /* On a --void backing, so the dashes never merge with a tie, a fill or the Group and Victim
       hue, which sits close to --alert. */
    const a = ctx.globalAlpha;
    canvasDisc(n.sx, n.sy, at);
    ctx.globalAlpha = 1;
    ctx.strokeStyle = PAINT.void;
    ctx.lineWidth = spec[1] + 2;
    ctx.stroke();
    ctx.globalAlpha = a;
  }
  canvasDisc(n.sx, n.sy, at);
  ctx.setLineDash(dash);
  ctx.strokeStyle = colour;
  ctx.lineWidth = spec[1];
  ctx.stroke();
  ctx.setLineDash([]);
  return at + spec[1] / 2;
}

/** Keep the selection on screen (see revealNode), but not while the layout is still fitting
 *  itself: the fit frames every entity anyway, and a pan would cancel it.
 *
 *  Keyed on the selection object, not its id: selectNode and selectEdge build a new object each
 *  time, so choosing the same entity again after panning it off brings it back, while a
 *  re-render keeps the object and does not pan (setRendered). A click is never a reason to
 *  move: the pointer handler raises `pickedOnCanvas` around its selection, which is recorded as
 *  already shown. A selection made while the pane is hidden cannot be revealed into a canvas
 *  with no size, so `revealed` stays behind and resizeGraph draws again when the pane shows. */
let pickedOnCanvas = false;

function followSelection(g) {
  if (state.needFit) return;
  const sel = state.selection;
  if (sel === g.revealed) return;
  if (pickedOnCanvas) { g.revealed = sel; return; }
  const n = sel && sel.kind === 'node' ? g.index.get(sel.id) : null;
  const l = sel && sel.kind === 'edge' ? linkOf(g, sel.id) : null;
  if (!n && !l) { g.revealed = sel; return; }
  if (n ? revealNode(n) : revealLink(l)) g.revealed = sel;
}

/** Run a selection the pointer made (see followSelection). */
export function pickOnCanvas(select) {
  pickedOnCanvas = true;
  try { select(); } finally { pickedOnCanvas = false; }
}

/** The drawn tie for an edge id, or null. */
export function linkOf(g, id) {
  for (const l of g.links) { if (l.ref.id === id) return l; }
  return null;
}

/** Ties by keyboard: [ and ] step through the ties of the selected entity, or, with a tie
 *  selected, of the entity whose ties are being stepped. Ordered by the other end, so the ties
 *  on one pair are neighbours, in the order they bow. */
function tiesOf(g, id) {
  const other = (l) => (l.a.id === id ? l.b : l.a);
  return g.links
    .filter((l) => !edgeHidden(l.ref) && (l.a.id === id || l.b.id === id))
    .sort((x, y) => String(other(x).ref.label || '')
      .localeCompare(String(other(y).ref.label || ''))
      || String(other(x).id).localeCompare(String(other(y).id))
      || x.bend - y.bend);
}

export function stepTie(g, dir) {
  const sel = state.selection;
  if (!sel) return;
  let anchor = null, cur = null;
  if (sel.kind === 'node') {
    anchor = sel.id;
  } else if (sel.kind === 'edge') {
    cur = linkOf(g, sel.id);
    if (!cur) return;
    const a = state.tieAnchor;
    anchor = a === cur.a.id || a === cur.b.id ? a : cur.a.id;
  }
  if (anchor === null || !g.index.has(anchor)) return;
  const ties = tiesOf(g, anchor);
  if (!ties.length) return;
  const at = cur ? ties.indexOf(cur) : -1;
  const next = at < 0 ? (dir > 0 ? 0 : ties.length - 1)
    : (at + dir + ties.length) % ties.length;
  state.tieAnchor = anchor;
  selectEdge(ties[next].ref.id);
}

/* ── depth ──────────────────────────────────────────────────────────────
 * A halo behind an evidenced node and a lit body in front of it, both derived from the node's type
 * hue at paint time: the theme names each hue once and cannot spell it at every strength. Opacity
 * is still confidence and nothing else, because both are drawn at the node's own step, and a
 * hollow node, which rests on no exhibit, gets neither. Past RICH_NODES entities the painter
 * falls back to the flat disc, so a large case stays smooth. */
const RICH_NODES = 1200;

const HALO_SCALE = 2.9;        // the halo's radius as a multiple of the node's

const HALO_CACHE = new Map();

function hexParts(hex) {
  const m = /^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(hex || '');
  return m ? [parseInt(m[1], 16), parseInt(m[2], 16), parseInt(m[3], 16)] : null;
}

/** A hex token at an alpha, as a canvas colour. A value that is not a hex comes back unchanged. */
function hueAlpha(hex, a) {
  const c = hexParts(hex);
  return c ? 'rgba(' + c[0] + ',' + c[1] + ',' + c[2] + ',' + a + ')' : hex;
}

/** A hex token moved `t` of the way toward `toward` ([r, g, b]). */
function hueMix(hex, toward, t) {
  const c = hexParts(hex);
  if (!c || !toward) return hex;
  return 'rgb(' + c.map((v, i) => Math.round(v + (toward[i] - v) * t)).join(',') + ')';
}

/** The soft light round a node, drawn once per hue and radius into a small canvas and blitted. */
function haloSprite(hue, r) {
  const rb = Math.max(4, Math.round(r));
  const key = hue + '|' + rb;
  let sprite = HALO_CACHE.get(key);
  if (sprite) return sprite;
  const size = Math.ceil(rb * HALO_SCALE * 2);
  const cv = document.createElement('canvas');
  cv.width = size;
  cv.height = size;
  const hx = cv.getContext('2d');
  const mid = size / 2;
  try {
    const g = hx.createRadialGradient(mid, mid, rb * 0.6, mid, mid, mid);
    g.addColorStop(0, hueAlpha(hue, 0.42));
    g.addColorStop(0.45, hueAlpha(hue, 0.15));
    g.addColorStop(1, hueAlpha(hue, 0));
    hx.fillStyle = g;
    hx.fillRect(0, 0, size, size);
  } catch (err) {
    console.error('node halo skipped: ' + err.message);
  }
  sprite = { cv: cv, size: size };
  HALO_CACHE.set(key, sprite);
  return sprite;
}

function paintHalo(x, y, hue, r) {
  const sprite = haloSprite(hue, r);
  ctx.drawImage(sprite.cv, x - sprite.size / 2, y - sprite.size / 2);
}

/** The node body lit from the upper left: a lighter spot, the hue, then the hue drawn toward the
 *  void at the rim. The ring and the core are drawn over it unchanged. */
function bodyGradient(x, y, r, hue) {
  try {
    const g = ctx.createRadialGradient(x - r * 0.32, y - r * 0.36, r * 0.04, x, y, r);
    g.addColorStop(0, hueMix(hue, PAINT.lightRgb, 0.5));
    g.addColorStop(0.55, hue);
    g.addColorStop(1, hueMix(hue, PAINT.voidRgb, 0.4));
    return g;
  } catch (err) {
    return hue;
  }
}

export function draw() {
  const g = state.graph;
  const w = canvas.clientWidth, h = canvas.clientHeight;
  // A frame nobody asked the chrome for: it may ask again (chromeChanged).
  if (!canvasChrome.nudging) canvasChrome.nudges = 0;
  paintGround(w, h);
  if (!g) {
    setGraphNote('');
    setCanvasText('graph-hold', '');
    syncCanvasControls();
    return;
  }
  followSelection(g);
  syncScreen();
  const sel = state.selection;
  const fs = focusSets();
  const scale = state.view.scale;
  // Marks a name may not be printed over: beads and sign marks here,
  // node discs in drawLabels.
  const marks = boxHash();
  const rich = g.live.length <= RICH_NODES;
  ctx.lineCap = 'round';
  /* What a sign mark may not sit on: every node, then every mark placed before it. */
  const taken = boxHash();
  for (const n of g.nodes) taken.add(n.sx - n.sr, n.sy - n.sr, n.sr * 2, n.sr * 2, null);
  const mids = [];

  /* edges */
  for (const l of g.links) {
    const e = l.ref;
    l.lit = false;
    if (edgeHidden(e)) continue;
    const on = sel && sel.kind === 'edge' && sel.id === e.id;
    let lit = true;
    if (fs) {
      lit = fs.mode === 'path'
        ? fs.pairs.has(pairKey(e.src_node_id, e.dst_node_id))
        : (e.src_node_id === state.hoverId || e.dst_node_id === state.hoverId);
    }
    l.lit = lit;
    const geo = linkGeom(l);
    l.geo = geo;
    /* Opacity is the tie's confidence and nothing else. */
    const alpha = lit ? confAlpha(e.confidence) : EDGE_DIM_ALPHA;
    const colour = on ? PAINT.accent : edgeColour(e.sign);
    const width = edgeWidth(e) + (on ? 1.5 : 0) +
                  (lit && fs && fs.mode === 'path' ? 1.5 : 0);
    /* The selected tie sits in a soft accent light, so it is found at a glance. */
    if (on) {
      ctx.globalAlpha = 1;
      ctx.strokeStyle = PAINT.accentGlow;
      ctx.lineWidth = width + 6;
      traceLink(geo);
      ctx.stroke();
    }
    ctx.globalAlpha = alpha;
    /* Invariant: solid = asserted, dashed = inferred. Never negotiable. */
    ctx.setLineDash(e.is_inferred ? [5, 4] : []);
    ctx.strokeStyle = colour;
    ctx.lineWidth = width;
    traceLink(geo);
    ctx.stroke();
    ctx.setLineDash([]);
    if (!lit || (e.sign === 0 && !edgeUnevidenced(e))) continue;
    /* The ties at the selection place their marks first, so what is being read keeps its signs
       where there is not room for all of them. */
    const near = on || (sel && sel.kind === 'node'
      && (sel.id === e.src_node_id || sel.id === e.dst_node_id));
    mids.push({ e: e, geo: geo, alpha: alpha, colour: colour, width: width, near: near,
                must: on || (fs && fs.mode === 'path') });
  }

  /* The marks, over every line. A + or - gives sign a second, achromatic channel beside its hue
     (red/green confusion would invert a vouch), at every zoom; not the dash pattern, which means
     inferred. A mark that finds no clear place is held back and counted beside the zoom. */
  let signs = 0, signsDrawn = 0;
  for (const m of mids.filter((x) => x.near).concat(mids.filter((x) => !x.near))) {
    const e = m.e, geo = m.geo, alpha = m.alpha, colour = m.colour, width = m.width;
    let signMark = false;
    if (e.sign !== 0) {
      signs += 1;
      const spot = signSpot(geo, taken);
      if (spot) { geo.mx = spot[0]; geo.my = spot[1]; }
      signMark = !!spot || m.must;
      if (signMark) signsDrawn += 1;
    }
    if (signMark && !edgeUnevidenced(e)) {
      /* An evidenced tie's mark has no bead: the ground behind it, and no ring. */
      canvasDisc(geo.mx, geo.my, BEAD_R_SIGN);
      ctx.globalAlpha = 1;
      ctx.fillStyle = PAINT.void;
      ctx.fill();
    }
    if (edgeUnevidenced(e)) {
      const br = signMark ? BEAD_R_SIGN : width / 2 + BEAD_R;
      marks.add(geo.mx - br, geo.my - br, br * 2, br * 2, null);
      canvasDisc(geo.mx, geo.my, br);
      ctx.globalAlpha = 1;
      ctx.fillStyle = PAINT.void;
      ctx.fill();
      ctx.globalAlpha = alpha;
      ctx.strokeStyle = colour;
      ctx.lineWidth = 1;
      ctx.stroke();
    }
    if (signMark) {
      marks.add(geo.mx - BEAD_R_SIGN, geo.my - BEAD_R_SIGN,
                BEAD_R_SIGN * 2, BEAD_R_SIGN * 2, null);
      taken.add(geo.mx - BEAD_R_SIGN, geo.my - BEAD_R_SIGN,
                BEAD_R_SIGN * 2, BEAD_R_SIGN * 2, null);
      ctx.globalAlpha = 1;
      ctx.fillStyle = edgeColour(e.sign);
      ctx.font = PAINT.signFont;
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText(e.sign > 0 ? '+' : '−', geo.mx, geo.my);
    }
  }
  ctx.setLineDash([]);
  g.signsWanted = signs;
  g.signsDrawn = signsDrawn;

  /* nodes */
  for (const n of g.nodes) {
    const lit = !fs || fs.nodes.has(n.id);
    const selected = sel && sel.kind === 'node' && sel.id === n.id;
    const r = n.sr;
    /* Node opacity is confidence (docs/06): the best among its ties in this projection
       (nodeStep), which the inspector also states in words. Body, ring and core all take their
       alpha from the step. */
    const conf = nodeStep(n.id);
    const base = lit ? confAlpha(conf) : NODE_DIM_ALPHA;
    const hue = nodeColour(n);
    const ringW = clamp(r * NODE_RING_FRAC, NODE_RING_W_MIN, NODE_RING_W_MAX);
    /* The type's outline (SHAPE_BY_TYPE): hue's second channel. */
    const shape = n.shape;
    /* Light behind the node: the selection's accent, and for an evidenced node its own hue at its
       own step. A hollow node rests on no exhibit and glows with nothing. */
    if (selected) {
      ctx.globalAlpha = 1;
      paintHalo(n.sx, n.sy, PAINT.accent, r + STATE_RINGS.selected[0]);
    }
    if (rich && !nodeUnevidenced(n)) {
      ctx.globalAlpha = base;
      paintHalo(n.sx, n.sy, hue, r);
    }
    if (nodeUnevidenced(n)) {
      /* An entity that rests on no exhibit is hollow: --void inside the ring, no body, no core,
         a whole interior that survives the small radii of a fitted view. It marks the absence
         of evidence on purpose, so a case with no exhibits looks unfinished rather than calm. */
      nodeOutline(shape, n.sx, n.sy, r);
      ctx.globalAlpha = 1;
      ctx.fillStyle = PAINT.void;
      ctx.fill();
    } else {
      nodeOutline(shape, n.sx, n.sy, r);
      ctx.globalAlpha = lit ? bodyAlpha(conf) : NODE_DIM_BODY;
      ctx.fillStyle = rich ? bodyGradient(n.sx, n.sy, r, hue) : hue;
      ctx.fill();
      canvasDisc(n.sx, n.sy, r * NODE_CORE_FRAC);
      ctx.globalAlpha = base;
      ctx.fillStyle = hue;
      ctx.fill();
    }
    /* The type ring, inset: its outer edge is r, whatever the shape. */
    nodeOutline(shape, n.sx, n.sy, r - ringW / 2);
    ctx.globalAlpha = base;
    ctx.strokeStyle = hue;
    ctx.lineWidth = ringW;
    ctx.stroke();
    if (shape === 'double') {
      canvasDisc(n.sx, n.sy, r * NODE_INNER_RING_FRAC);
      ctx.lineWidth = Math.max(NODE_RING_W_MIN, ringW * 0.75);
      ctx.stroke();
    }

    /* State rings: a proposal waiting in Triage or a tie to review,
       selected, pinned, path anchor, ego centre, at increasing radii so
       all of them can be true at once and still be read. */
    ctx.globalAlpha = lit ? 1 : RING_DIM_ALPHA;
    let reach = r;
    if (state.nodeProposed.get(n.id) || state.nodeUnreviewed.get(n.id)) {
      reach = stateRing(n, 'proposal', PAINT.alert, [3, 3]);
    }
    if (selected) reach = stateRing(n, 'selected', PAINT.accent, []);
    if (n.pinned) reach = stateRing(n, 'pinned', PAINT.label, [1, 3]);
    if (state.pathAnchor === n.id) {
      reach = stateRing(n, 'anchor', PAINT.accent, [2, 4]);
    }
    if (state.focus && state.focus.kind === 'ego' && state.focus.id === n.id) {
      stateRing(n, 'ego', PAINT.accentDim, []);
      reach = stateRing(n, 'ego', PAINT.accentDim, [], EGO_SECOND);
    }
    n.reach = reach;
  }
  ctx.globalAlpha = 1;
  drawLabels(g, fs, sel, w, h, scale >= EDGE_LABEL_SCALE, marks);
  ctx.globalAlpha = 1;
  noteView(g, w, h);
}

/* ── labels ─────────────────────────────────────────────────────────────
 * One pass after every node, each label placed only where it overprints nothing, so no two
 * handles fuse into one. What the analyst points at or has selected is always named; then the
 * largest nodes by the size metric, each tried below, above, right and left of its node and
 * skipped if every spot would cover a node, a bead, a sign mark or another label. Every name
 * sits on a --void plate (placeText), which is why test_theme_contract measures label contrast
 * against --void. */
function labelText(n) {
  const raw = n.ref.label || '';
  return raw.length > LABEL_CHARS ? raw.slice(0, LABEL_CHARS - 1) + '…' : raw;
}

function labelWidth(g, text) {
  let tw = g.labelW.get(text);
  if (tw === undefined) {
    tw = ctx.measureText(text).width;
    g.labelW.set(text, tw);
  }
  return tw;
}

/** A uniform spatial hash of screen boxes, so each label is tested only
 *  against what is near it. */
function boxHash() {
  const cells = new Map();
  const visit = (x, y, bw, bh, fn) => {
    const x0 = Math.floor(x / LABEL_CELL), x1 = Math.floor((x + bw) / LABEL_CELL);
    const y0 = Math.floor(y / LABEL_CELL), y1 = Math.floor((y + bh) / LABEL_CELL);
    for (let cx = x0; cx <= x1; cx += 1) {
      for (let cy = y0; cy <= y1; cy += 1) {
        if (fn(cx + ',' + cy)) return true;
      }
    }
    return false;
  };
  return {
    add: (x, y, bw, bh, owner) => {
      const box = [x, y, x + bw, y + bh, owner];
      visit(x, y, bw, bh, (k) => {
        let c = cells.get(k);
        if (!c) { c = []; cells.set(k, c); }
        c.push(box);
        return false;
      });
    },
    hits: (x, y, bw, bh, self) => visit(x, y, bw, bh, (k) => {
      const c = cells.get(k);
      if (!c) return false;
      for (const b of c) {
        if (b[4] && b[4] === self) continue;
        if (x < b[2] && x + bw > b[0] && y < b[3] && y + bh > b[1]) return true;
      }
      return false;
    }),
  };
}

/* Each name sits on a --void plate, not a halo, which lets a tie crossing a gap read as an
   underscore in a handle. The plate covers only plain lengths of tie: nodes, beads and sign
   marks are obstacles the placement avoids. */
function placeText(hash, text, tw, x, y, colour, alpha) {
  hash.add(x - LABEL_PAD, y - LABEL_PAD, tw + LABEL_PAD * 2, LABEL_H + LABEL_PAD * 2, null);
  labelPlate(x - LABEL_PLATE_X, y - 1, tw + LABEL_PLATE_X * 2, LABEL_H + 1);
  ctx.globalAlpha = alpha;
  ctx.fillStyle = colour;
  ctx.fillText(text, x, y + 1);
}

/** The plate under a name: --void, rounded, with a hairline edge. */
function labelPlate(x, y, pw, ph) {
  ctx.beginPath();
  if (ctx.roundRect) ctx.roundRect(x, y, pw, ph, LABEL_PLATE_R);
  else ctx.rect(x, y, pw, ph);
  ctx.globalAlpha = 1;
  ctx.fillStyle = PAINT.void;
  ctx.fill();
  ctx.strokeStyle = PAINT.hairline;
  ctx.lineWidth = 1;
  ctx.stroke();
}

/* The canvas's own chrome: the status chips and layout buttons along the top, the note, the
   names pill and the zoom cluster along the foot. Every visible plate is an obstacle no name is
   placed under (a plate over part of a handle can leave a different plausible handle), and Fit
   keeps entities clear of them. Measuring forces a layout, so the boxes are cached in canvas px
   and measured again only when the chrome changed (watchCanvasChrome) or the canvas resized. */
const CHROME_PLATES = '.canvas-head .cs-chip, .canvas-head .btn, '
  + '.canvas-foot .canvas-note, .canvas-foot .cs-note, .canvas-foot .btn, '
  + '.canvas-foot .zoom-level';

/** Redraws the chrome may ask for in a row. A plate's width can depend on
 *  the frame it describes (the names pill says how many names fit), so a
 *  pathological case could otherwise ask for a frame on every frame. */
const CHROME_NUDGES = 2;

/** A chain of nudges is frames that follow each other. A chrome change that arrives longer than
 *  this after the last nudge (a response landing seconds later) starts a new chain, so a later
 *  chip never stays over a name until the next pan or hover. */
const CHROME_CHAIN_MS = 250;

/* Not `chrome`: app.js is a classic script, so a top-level `const` is a global binding, and
   Chromium builds that define window.chrome as non-configurable reject the whole file before a
   line of it runs. test_no_top_level_binding_takes_a_name_the_browser_reserves holds it. */
const canvasChrome = { boxes: [], top: 0, bottom: 0, stale: true,
                       raf: 0, nudges: 0, nudging: false, nudgedAt: 0 };

/** The visible plates, [x, y, w, h] in canvas px, and how far the head
 *  row reaches down (`top`) and the foot row up (`bottom`). While the
 *  graph pane is hidden the canvas has no box, so the last measure stands
 *  and stays stale until the pane is shown. */
function chromeBoxes() {
  if (!canvasChrome.stale) return canvasChrome;
  const cr = canvas.getBoundingClientRect();
  if (!cr.width || !cr.height) return canvasChrome;
  canvasChrome.stale = false;
  canvasChrome.boxes = [];
  canvasChrome.top = 0;
  canvasChrome.bottom = 0;
  for (const plate of document.querySelectorAll(CHROME_PLATES)) {
    const r = plate.getBoundingClientRect();
    if (!r.width || !r.height) continue;            // hidden
    const x = r.left - cr.left, y = r.top - cr.top;
    canvasChrome.boxes.push([x, y, r.width, r.height]);
    if (plate.closest('.canvas-head')) canvasChrome.top = Math.max(canvasChrome.top, y + r.height);
    else canvasChrome.bottom = Math.max(canvasChrome.bottom, cr.height - y);
  }
  return canvasChrome;
}

/** Does a box overlap any plate? */
function underChrome(plates, x, y, bw, bh) {
  for (const b of plates) {
    if (x < b[0] + b[2] && x + bw > b[0] && y < b[1] + b[3] && y + bh > b[1]) return true;
  }
  return false;
}

function sameBoxes(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    for (let k = 0; k < 4; k += 1) {
      if (Math.abs(a[i][k] - b[i][k]) > 0.5) return false;
    }
  }
  return true;
}

/** The chrome changed (a chip appeared, a count grew a digit): measure again, and when a plate
 *  moved or changed size, draw once more so no name stays under it. Most such writes land after
 *  the frame that placed the names. */
function chromeChanged() {
  const was = canvasChrome.boxes;
  canvasChrome.stale = true;
  const now = chromeBoxes();
  if (now.stale || sameBoxes(was, now.boxes)) return;
  if (canvasChrome.raf) return;
  if (canvasChrome.nudges
      && performance.now() - canvasChrome.nudgedAt > CHROME_CHAIN_MS) canvasChrome.nudges = 0;
  if (canvasChrome.nudges >= CHROME_NUDGES) return;
  canvasChrome.nudges += 1;
  canvasChrome.raf = requestAnimationFrame(() => {
    canvasChrome.raf = 0;
    canvasChrome.nudging = true;
    try { draw(); } finally {
      canvasChrome.nudging = false;
      canvasChrome.nudgedAt = performance.now();
    }
  });
}

/** Watch the two chrome rows for anything that could move a plate. Once,
 *  from initCanvas. */
export function watchCanvasChrome() {
  if (typeof MutationObserver !== 'function') return;
  const watch = new MutationObserver(chromeChanged);
  for (const row of document.querySelectorAll('.canvas-head, .canvas-foot')) {
    watch.observe(row, { subtree: true, childList: true, characterData: true,
                         attributes: true, attributeFilter: ['hidden', 'class'] });
  }
  state.chromeWatch = watch;       // retained, as the canvas's ResizeObserver is
}

function drawLabels(g, fs, sel, w, h, withEdges, hash) {
  const hot = new Set();
  if (sel && sel.kind === 'node') hot.add(sel.id);
  if (state.hoverId) hot.add(state.hoverId);
  const cands = [];
  for (const n of g.nodes) {
    if (fs && !fs.nodes.has(n.id)) continue;
    const k = n.reach || n.sr;
    if (n.sx < -k || n.sy < -k || n.sx > w + k || n.sy > h + k) continue;
    hash.add(n.sx - k, n.sy - k, k * 2, k * 2, n);
    if (n.sx >= 0 && n.sy >= 0 && n.sx <= w && n.sy <= h) cands.push(n);
  }
  /* The chrome's plates are obstacles like any node. */
  const plates = chromeBoxes().boxes;
  for (const b of plates) hash.add(b[0], b[1], b[2], b[3], null);
  ctx.font = PAINT.labelFont;
  ctx.textAlign = 'left';
  ctx.textBaseline = 'top';

  /* The shelf names a region, so it is placed before any handle can take
     its spot. Not under the chrome: a caption cut by a chip says less
     than none. */
  const first = g.shelf ? g.loose.find((n) => !n.pinned) : null;
  if (first && first.sx >= 0 && first.sx <= w) {
    /* When the confidence floor is what emptied the picture, the caption says so, or 'HIGH
       only' on a case with no HIGH tie looks like a case with no ties at all. */
    const floor = state.proj && state.proj.min_confidence;
    const graded = floor === 'HIGH' ? 'graded HIGH'
      : (floor === 'MODERATE' ? 'graded MODERATE or above' : '');
    const text = g.shelf.alone
      ? (graded ? 'no tie in this projection is ' + graded : 'no ties in this projection')
      : g.shelf.count + ' with no tie here';
    const tw = labelWidth(g, text);
    const x = clamp(first.sx - first.sr, LABEL_PLATE_X, Math.max(LABEL_PLATE_X, w - tw - LABEL_PLATE_X));
    const y = first.sy - (first.reach || first.sr) - LABEL_GAP - LABEL_H;
    if (y >= 0 && y + LABEL_H <= h && !underChrome(plates, x, y, tw, LABEL_H)) {
      placeText(hash, text, tw, x, y, PAINT.dim, 1);
    }
  }

  // Stable sort: equal-sized nodes keep the projection's own order.
  cands.sort((a, b) => ((hot.has(b.id) ? 1 : 0) - (hot.has(a.id) ? 1 : 0))
    || (b.sr - a.sr));
  let drawn = 0, wanted = 0;
  for (const n of cands) {
    const text = labelText(n);
    if (!text) continue;
    wanted += 1;
    const tw = labelWidth(g, text);
    const d = (n.reach || n.sr) + LABEL_GAP;
    const spots = [
      n.sx - tw / 2, n.sy + d,                 // below
      n.sx - tw / 2, n.sy - d - LABEL_H,       // above
      n.sx + d, n.sy - LABEL_H / 2,            // right
      n.sx - d - tw, n.sy - LABEL_H / 2,       // left
    ];
    const isHot = hot.has(n.id);
    let at = -1;
    for (let i = 0; i < spots.length; i += 2) {
      const x = spots[i], y = spots[i + 1];
      if (x < 0 || y < 0 || x + tw > w || y + LABEL_H > h) continue;
      if (hash.hits(x - LABEL_PAD, y - LABEL_PAD, tw + LABEL_PAD * 2,
                    LABEL_H + LABEL_PAD * 2, n)) continue;
      at = i;
      break;
    }
    /* What the analyst is pointing at is always named, over whatever it has to cover, but not
       under the chrome while any spot on the canvas is clear of it. */
    if (at < 0 && isHot) {
      at = 0;
      for (let i = 0; i < spots.length; i += 2) {
        const x = spots[i], y = spots[i + 1];
        if (x < 0 || y < 0 || x + tw > w || y + LABEL_H > h) continue;
        if (!underChrome(plates, x, y, tw, LABEL_H)) { at = i; break; }
      }
    }
    if (at < 0) continue;
    placeText(hash, text, tw, spots[at], spots[at + 1],
              isHot ? PAINT.bright : PAINT.label, isHot ? 1 : PAINT.labelAlpha);
    /* The names pill counts names that can be READ: one the chrome covers
       is not among them. */
    if (!underChrome(plates, spots[at], spots[at + 1], tw, LABEL_H)) drawn += 1;
  }
  g.labelsDrawn = drawn;
  g.labelsWanted = wanted;

  /* Edge types, only close in and only where they fit: a name outranks a
     relationship type, which the inspector gives in full anyway. */
  if (!withEdges) return;
  for (const l of g.links) {
    if (!l.lit || !l.geo) continue;
    /* The display name, not the key. */
    const text = l.ref.edge_type ? edgeTypeName(l.ref.edge_type) : '';
    if (!text) continue;
    const tw = labelWidth(g, text);
    const x = l.geo.mx - tw / 2, y = l.geo.my - 9 - LABEL_H / 2;
    if (x < 0 || y < 0 || x + tw > w || y + LABEL_H > h) continue;
    if (hash.hits(x - LABEL_PAD, y - LABEL_PAD, tw + LABEL_PAD * 2,
                  LABEL_H + LABEL_PAD * 2, null)) continue;
    placeText(hash, text, tw, x, y, PAINT.dim, 1);
  }
}

/* What the canvas is not showing, said in words: the count of entities outside the view, once
   the analyst has zoomed or panned away from the fit, and how many names were held back to
   avoid overprinting, beside the zoom level that brings them back. */
function noteView(g, w, h) {
  if (!w || !h) return;
  let off = 0;
  for (const n of g.nodes) {
    if (n.sx < 0 || n.sy < 0 || n.sx > w || n.sy > h) off += 1;
  }
  const notes = [];
  if (off) {
    notes.push(off + ' of ' + g.nodes.length +
               ' entities outside the view: 0 or Fit shows all');
  }
  /* A tie with a twin on the same pair says so, on the canvas where the twin is drawn, so a
     dispute is not read as a vouch. */
  const sel = state.selection;
  const link = sel && sel.kind === 'edge' ? linkOf(g, sel.id) : null;
  if (link && link.pair) {
    notes.push('tie ' + (link.pair.indexOf(link) + 1) + ' of ' + link.pair.length +
               ' between these two: [ and ] step through them');
  }
  setCanvasText('graph-note', notes.join('. '));
  const held = [];
  if (g.labelsWanted > g.labelsDrawn) {
    held.push('names: ' + g.labelsDrawn + ' of ' + g.labelsWanted);
  }
  if (g.signsWanted > g.signsDrawn) {
    held.push('signs: ' + g.signsDrawn + ' of ' + g.signsWanted);
  }
  setCanvasText('legend-names', held.length ? held.join(', ') + ', zoom in for more' : '');
  noteZoom();
  noteHold(g);
  noteSizeKey(g);
  syncCanvasControls();
}

/* The zoom level, on the canvas: names, sign marks and tie types find room or lose it with it. */
function noteZoom() {
  setCanvasText('zoom-level', Math.round(state.view.scale * 100) + '%');
}

/* Space held: say so while it is held, with what it took away, or with no inferred tie drawn
   it seems to do nothing. */
function noteHold(g) {
  let text = '';
  if (state.hideInferredHold) {
    let n = 0;
    for (const l of g.links) if (l.ref.is_inferred) n += 1;
    text = n ? countOf(n, 'inferred tie', 'inferred ties') + ' hidden: release Space to show '
               + agree(n, 'it', 'them')
      : (state.proj.include_inferred ? 'No inferred tie is drawn, so Space hides nothing'
        : 'Inferred ties are already left out of this projection');
  }
  setCanvasText('graph-hold', text);
}

/* The size key: two circles drawn at the radius the canvas gives them at this zoom, with their
   values, so the scale can be read off the screen. Redrawn only when what it shows changes,
   since noteView runs on every frame of a pan. */
const SIZE_KEY_ROOM = 14;      // the largest circle the key has room for, px

let sizeKeyShown = '';

/** Draws the size key again from nothing, for the moment its panel is opened. */
export function redrawSizeKey(g) {
  sizeKeyShown = '';
  noteSizeKey(g);
}

/** A round reference value below `hi`: 1, 2 or 5 times a power of ten,
 *  near a quarter of it, whole for a whole-number metric. */
function sizeKeyRef(hi, whole) {
  const q = hi / 4;
  if (!(q > 0)) return null;
  const pow = Math.pow(10, Math.floor(Math.log10(q)));
  let ref = pow;
  for (const m of [2, 5, 10]) {
    if (Math.abs(Math.log(m * pow / q)) < Math.abs(Math.log(ref / q))) ref = m * pow;
  }
  if (whole) ref = Math.max(1, Math.round(ref));
  return ref < hi ? ref : null;
}

function noteSizeKey(g) {
  const cv = $('size-key');
  if (!cv) return;
  const hi = sizeDomain(g);
  /* An analysis run's metric is neither a whole count nor the ties drawn, metrics call or not. */
  const an = AN_SIZE_KEYS.has(state.sizeMetric);
  const whole = !an && (!state.metrics || state.sizeMetric === 'degree'
    || state.sizeMetric === 'k_core');
  const zf = clamp(state.view.scale, 0.55, 1.6);
  const key = hi + '|' + zf.toFixed(3) + '|' + whole + '|' + cv.clientWidth;
  if (key === sizeKeyShown) return;
  sizeKeyShown = key;
  show(cv, hi > 0);
  if (!(hi > 0)) return;
  const dpr = window.devicePixelRatio || 1;
  const cw = cv.clientWidth, ch = cv.clientHeight;
  if (!cw || !ch) { sizeKeyShown = ''; return; }
  cv.width = Math.round(cw * dpr);
  cv.height = Math.round(ch * dpr);
  const kx = cv.getContext('2d');
  kx.setTransform(dpr, 0, 0, dpr, 0, 0);
  kx.clearRect(0, 0, cw, ch);
  // Zoomed far in, the circles are scaled down together, so their ratio,
  // which is what the key is for, still holds.
  const k = Math.min(1, SIZE_KEY_ROOM / (NODE_R_MAX * zf));
  const fmt = (v) => (whole ? String(Math.round(v)) : num(v, 2));
  const ref = sizeKeyRef(hi, whole);
  const marks = [];
  if (ref !== null) {
    marks.push([ref, clamp(NODE_R_MAX * Math.sqrt(ref / hi), NODE_R_MIN, NODE_R_MAX)]);
  }
  marks.push([hi, NODE_R_MAX]);
  kx.font = PAINT.monoFont;
  kx.textBaseline = 'middle';
  kx.lineWidth = 1;
  let x = 1;
  for (const [value, r] of marks) {
    const rr = r * zf * k;
    kx.beginPath();
    kx.arc(x + rr, ch / 2, rr, 0, Math.PI * 2);
    kx.strokeStyle = PAINT.label;
    kx.stroke();
    const t = fmt(value);
    kx.fillStyle = PAINT.label;
    kx.fillText(t, x + rr * 2 + 3, ch / 2);
    x += rr * 2 + 3 + kx.measureText(t).width + 8;
  }
  cv.title = 'Size key at the current zoom' + (k < 1 ? ', scaled down to fit' : '')
    + ': a node\'s AREA is in proportion to its '
    + (state.metrics || an ? (METRIC_LABEL.get(state.sizeMetric) || state.sizeMetric)
      : 'count of ties drawn') + ', from zero.';
}

function setDisabled(id, off) {
  const b = $(id);
  if (b && b.disabled !== off) b.disabled = off;
}

/** The canvas's own buttons, kept true to what is drawn: nothing to fit or save when nothing is
 *  drawn, no pins to clear when nothing is pinned, and an unsaved arrangement marked on Save
 *  layout. */
export function syncCanvasControls() {
  const g = state.graph;
  const none = !g || !g.nodes.length;
  setDisabled('btn-fit', none);
  setDisabled('btn-relayout', none);
  setDisabled('btn-save-layout', none);
  setDisabled('btn-zoom-in', none || state.view.scale >= ZOOM_MAX);
  setDisabled('btn-zoom-out', none || state.view.scale <= (state.zoomFloor || ZOOM_MIN));
  const pins = none ? 0 : pinScopeIds().length;
  setDisabled('btn-clear-pins', !pins);
  const clearTitle = pins
    ? 'Unpin ' + countOf(pins, 'entity', 'entities')
      + (state.focus ? ' in this focus' : ' in this case') + ', after a confirmation'
    : 'Nothing is pinned';
  const clearBtn = $('btn-clear-pins');
  if (clearBtn && clearBtn.title !== clearTitle) clearBtn.title = clearTitle;

  const save = $('btn-save-layout');
  /* Never on a read-only case: its Save layout is off, and a dot would promise a save nothing
     can make. */
  const dirty = caseReadOnly() ? 0 : state.layoutDirty.size;
  if (save) {
    if (save.classList.contains('dirty') !== dirty > 0) save.classList.toggle('dirty', dirty > 0);
    const t = dirty
      ? countOf(dirty, 'entity', 'entities') + ' moved or pinned since the layout '
        + 'was last saved. Save stores every position and pin for your next visit.'
      : 'Store every position and pin, so the canvas looks like this on your next visit.';
    if (save.title !== t) {
      save.title = t;
      save.setAttribute('aria-label', dirty ? 'Save layout (unsaved changes)' : 'Save layout');
    }
  }

  /* The selected entity's own pin, so one pin can be undone without clearing every other. */
  const sel = state.selection;
  const n = !none && sel && sel.kind === 'node' ? g.index.get(sel.id) : null;
  const pinBtn = $('btn-pin');
  if (pinBtn) {
    const want = n ? (n.pinned ? 'Unpin' : 'Pin') : '';
    setCanvasText('btn-pin', want);
    const t = n ? (n.pinned ? 'Unpin ' : 'Pin ') + labelOf(n.id)
      + (n.pinned ? ': it goes back under the layout' : ' where it is') + ' (U)' : '';
    if (pinBtn.title !== t) pinBtn.title = t;
  }
}

/** Only touches the DOM when the text changes, because draw() calls it on
 *  every frame of a pan. */
function setCanvasText(id, text) {
  const box = $(id);
  if (!box) return;
  if (box.textContent !== text) box.textContent = text;
  if (box.hidden !== !text) show(box, !!text);
}

function setGraphNote(text) { setCanvasText('graph-note', text); }

/** Registers what this module hooks into the case switch, once every module is loaded. */
export function registerSociogram() {
  /* What the canvas holds for the case being left, dealt with before the reset below drops the
     graph (resets run in the order they register). Unsaved hand placements live only in memory,
     so they are saved to the case they were made in, and a banner says so. The metrics cache and
     a pending metrics retry are that case's too. */
  onCaseSwitch(() => {
    if (state.caseId && ((state.layoutDirty.size && state.graph) || state.layoutCarry)) {
      leaveLayout();
    }
    state.layoutDirty = new Set();
    state.metricsCache = new Map();
    clearTimeout(state.metricsRetry);
    state.metricsRetry = 0;
    state.metricsDown = null;
    state.hideInferredHold = false;
  });

  /* The previous case's graph goes the moment the case changes: kept, resizeGraph would spend the
     new case's fit on it, and it would stand under the new case's header while that loads. It
     takes a sociogram number as well: refreshSociogram, enterEgo, enterPath and reapplyFocus are
     guarded by state.graphSeq alone, so a /graph reply still out at the switch would otherwise
     repaint the cleared canvas with the previous case. */
  onCaseSwitch(() => {
    stopWorkerLayout();
    stopGraph();
    state.graphSeq = (state.graphSeq || 0) + 1;
    state.needFit = true;
    state.viewFitted = false;
    state.zoomFloor = null;
    state.tieAnchor = null;
    setCanvasText('graph-note', '');
    setCanvasText('legend-names', '');
    draw();
  });
}
