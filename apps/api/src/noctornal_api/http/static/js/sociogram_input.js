/* Canvas hit testing, pointer and keyboard handling, saved layouts and pins. */

import { $, agree, caseChanged, caseToken, clamp, countOf, el, setMsg, state } from './core.js';
import { api, cpath, fail, signedIn } from './api.js';
import { banner, failureReason } from './failures.js';
import { caseReadOnly } from './cases.js';
import {
  enterEgo, enterPath, leaveFocusOrAnchor, renderFocusFlag, resizeDensity,
} from './projection.js';
import {
  canvas, draw, edgeHidden, edgeWidth, fitView, frame, linkGeom, linkOf, panView, pickOnCanvas,
  reduceMotion, resizeGraph, settle, shelveIsolates, step, stepTie, stopWorkerLayout,
  syncCanvasControls, syncScreen, takeView, toWorld, watchCanvasChrome, zoomAt,
} from './sociogram.js';
import {
  labelOf, renderInspector, sayGraph, saySelection, selectEdge, selectNode,
} from './inspector.js';
import { caseCodeNow } from './pgp.js';

/* ── hit testing ──────────────────────────────────────────────────────── */

function canvasPoint(event) {
  const r = canvas.getBoundingClientRect();
  return { x: event.clientX - r.left, y: event.clientY - r.top };
}

function nodeAt(p) {
  const g = state.graph;
  if (!g) return null;
  syncScreen();
  let best = null, bestD = Infinity;
  for (const n of g.nodes) {
    const d = Math.hypot(n.sx - p.x, n.sy - p.y);
    if (d < n.sr + 6 && d < bestD) { best = n; bestD = d; }
  }
  return best;
}

function segDist(px, py, x1, y1, x2, y2) {
  const dx = x2 - x1, dy = y2 - y1;
  const len2 = dx * dx + dy * dy;
  const t = len2 === 0 ? 0 : clamp(((px - x1) * dx + (py - y1) * dy) / len2, 0, 1);
  return Math.hypot(px - (x1 + t * dx), py - (y1 + t * dy));
}

/** Distance from a point to a tie as drawn: the chord, or the bow of a
 *  parallel tie walked as sixteen short segments. */
function linkDist(p, geo) {
  if (geo.cx === null) return segDist(p.x, p.y, geo.ax, geo.ay, geo.bx, geo.by);
  let d = Infinity, px = geo.ax, py = geo.ay;
  for (let i = 1; i <= 16; i += 1) {
    const t = i / 16, u = 1 - t;
    const x = u * u * geo.ax + 2 * u * t * geo.cx + t * t * geo.bx;
    const y = u * u * geo.ay + 2 * u * t * geo.cy + t * t * geo.by;
    d = Math.min(d, segDist(p.x, p.y, px, py, x, y));
    px = x;
    py = y;
  }
  return d;
}

/** The tie under the pointer: the nearest one within reach, not the first in list order, so a
 *  parallel tie can be hit. `<=` so that of two ties at the same distance the later-drawn one,
 *  the one on top, wins. */
function edgeAt(p) {
  const g = state.graph;
  if (!g) return null;
  syncScreen();
  let best = null, bestD = Infinity;
  for (const l of g.links) {
    if (edgeHidden(l.ref)) continue;
    const d = linkDist(p, linkGeom(l));
    const reach = Math.max(6, edgeWidth(l.ref) / 2 + 3);
    if (d < reach && d <= bestD) { best = l.ref; bestD = d; }
  }
  return best;
}

/* ── canvas interaction (docs/06's interaction model) ──────────────────── */

export function initCanvas() {
  let mode = null;              // 'pan' | 'drag'
  let downAt = null, downView = null, moved = false;

  canvas.addEventListener('pointerdown', (e) => {
    const g = state.graph;
    if (!g || e.button !== 0) return;
    canvas.focus();
    const p = canvasPoint(e);
    downAt = p;
    moved = false;
    const n = nodeAt(p);
    if (n) {
      mode = 'drag';
      g.drag = n;
      yieldLayoutToDrag();
      if (!reduceMotion && !g.raf) g.raf = requestAnimationFrame(frame);
    } else {
      mode = 'pan';
      downView = { tx: state.view.tx, ty: state.view.ty };
    }
    /* Capture keeps the gesture alive outside the canvas. Not every pointer
       type allows it, and losing it must not cost us the gesture. */
    try { canvas.setPointerCapture(e.pointerId); } catch (_e) { /* optional */ }
  });

  canvas.addEventListener('pointermove', (e) => {
    const g = state.graph;
    if (!g) return;
    const p = canvasPoint(e);
    if (downAt && Math.hypot(p.x - downAt.x, p.y - downAt.y) > 3) moved = true;

    if (mode === 'drag' && g.drag) {
      /* Inside the click threshold a node neither moves nor pins: one test decides both, so a
         pin is never stored without the unsaved mark. */
      if (!moved) return;
      const w = toWorld(p.x, p.y);
      g.drag.x = w.x; g.drag.y = w.y;
      g.drag.vx = 0; g.drag.vy = 0;
      /* Dragging a node pins it: an analyst who positioned something meant it (docs/03). The
         placement is unsaved until Save layout or a case switch. On a read-only case the move is
         this view's alone: nothing can store it, so nothing marks it unsaved. */
      g.drag.pinned = true;
      if (!caseReadOnly()) state.layoutDirty.add(g.drag.id);
      g.alpha = Math.max(g.alpha, 0.35);
      // A hand on the canvas ends the layout's auto-fit.
      state.needFit = false;
      if (reduceMotion) draw();
      return;
    }
    if (mode === 'pan' && downView) {
      state.view.tx = downView.tx + (p.x - downAt.x);
      state.view.ty = downView.ty + (p.y - downAt.y);
      if (moved) takeView();
      draw();
      return;
    }
    /* Hover: dim everything beyond the neighbourhood, no tooltip delay. */
    const hit = nodeAt(p);
    const id = hit ? hit.id : null;
    if (id !== state.hoverId) {
      state.hoverId = id;
      draw();
    }
  });

  canvas.addEventListener('pointerup', (e) => {
    const g = state.graph;
    if (!g) return;
    const p = canvasPoint(e);
    const wasDrag = mode === 'drag';
    if (g.drag) {
      /* The pin and its unsaved mark were set together in pointermove,
         past the click threshold; a click leaves both alone. */
      g.drag = null;
      syncLayoutFromSim();
    }
    mode = null;
    downView = null;
    try { canvas.releasePointerCapture(e.pointerId); } catch (_e) { /* already gone */ }
    if (moved) { draw(); return; }

    const n = nodeAt(p);
    if (n) {
      if (e.shiftKey) {
        if (!state.pathAnchor || state.pathAnchor === n.id) {
          state.pathAnchor = n.id;
          pickOnCanvas(() => selectNode(n.id));
          renderFocusFlag();
        } else {
          enterPath(state.pathAnchor, n.id);
        }
        return;
      }
      pickOnCanvas(() => selectNode(n.id));
      return;
    }
    if (wasDrag) { draw(); return; }
    const edge = edgeAt(p);
    if (edge) { pickOnCanvas(() => selectEdge(edge.id)); return; }
    state.selection = null;
    renderInspector();
    draw();
  });

  canvas.addEventListener('pointercancel', () => {
    const g = state.graph;
    if (g && g.drag) { g.drag = null; syncLayoutFromSim(); }
    mode = null;
    downView = null;
  });

  canvas.addEventListener('pointerleave', () => {
    if (state.hoverId) { state.hoverId = null; draw(); }
  });

  canvas.addEventListener('dblclick', (e) => {
    e.preventDefault();
    const n = nodeAt(canvasPoint(e));
    if (n) enterEgo(n.id, 1);
  });

  /* Scroll zoom. Not passive: the page must not scroll instead. */
  canvas.addEventListener('wheel', (e) => {
    if (!state.graph) return;
    e.preventDefault();
    const p = canvasPoint(e);
    zoomAt(p.x, p.y, e.deltaY < 0 ? 1.12 : 1 / 1.12);
  }, { passive: false });

  canvas.addEventListener('keydown', onCanvasKey);
  /* Space held, from the whole graph tab (see spacePeeks). The release is
     honoured wherever it lands, so a hold can never outlive the key. */
  document.addEventListener('keydown', onSpaceDown);
  document.addEventListener('keyup', (e) => {
    if ((e.key === ' ' || e.key === 'Spacebar') && state.hideInferredHold) {
      state.hideInferredHold = false;
      draw();
      sayGraph('Inferred ties shown again');
    }
  });
  /* Losing focus mid-hold would otherwise leave inferred edges hidden with
     nothing on screen explaining why. */
  window.addEventListener('blur', () => {
    if (state.hideInferredHold) { state.hideInferredHold = false; draw(); }
  });
  wireCanvasControls();
  watchCanvasChrome();

  /* Two paths, both installed on purpose. The observer is retained on state: an anonymous
   * ResizeObserver can be collected and silently stop delivering. The window listener covers
   * what the observer misses: a callback lost while the tab was in the background, and a
   * device-pixel-ratio change on another monitor, which leaves the CSS size alone.
   * resizeGraph() no-ops when nothing changed, so running both is free. */
  const onResize = () => {
    if (state.tab === 'graph') { resizeGraph(); resizeDensity(); }
  };
  if ('ResizeObserver' in window) {
    state.canvasObserver = new ResizeObserver(onResize);
    state.canvasObserver.observe(canvas.parentElement);
  }
  window.addEventListener('resize', onResize);
}

/** May a held Space hide inferred ties, with focus on `t`?
 *
 *  Answered for the whole graph tab, like onTriageKey for triage, except where Space already
 *  means something: a place to type, and a control a keyboard user tabbed to. A pointer on a
 *  projection, timeline or canvas control hands focus back to the canvas (wireCanvasControls).
 *  The timeline slider peeks and keeps its focus for the arrow keys; the inspector's text and
 *  headings peek while its buttons and fields keep their Space; and the rail's Graph tab peeks
 *  while selected, since pressing it again does nothing. */
function spacePeeks(t) {
  if (state.tab !== 'graph' || !state.graph || !signedIn()) return false;
  if (!t || t === document.body || t === document.documentElement || t === canvas) {
    return true;
  }
  if (t.id === 'tab-graph' && t.getAttribute('aria-selected') === 'true') return true;
  if (!t.closest || !t.closest('#pane-graph, #inspector')) return false;
  if (t.closest('[role="dialog"], [aria-modal="true"]')) return false;
  if (t.isContentEditable) return false;
  if (t.tagName === 'INPUT' && t.type === 'range') return true;
  if (/^(INPUT|TEXTAREA|SELECT|BUTTON|A|SUMMARY|OPTION)$/.test(t.tagName)) return false;
  const role = t.getAttribute('role') || '';
  return !/^(button|link|checkbox|radio|switch|tab|menuitem|option|combobox|textbox|slider|spinbutton)$/.test(role);
}

function onSpaceDown(e) {
  if (e.key !== ' ' && e.key !== 'Spacebar') return;
  if (e.ctrlKey || e.metaKey || e.altKey) return;
  if (!spacePeeks(e.target)) return;
  /* Held, not toggled: one key answers "what do I actually KNOW?" and
     releasing it puts the inference back. preventDefault also stops the
     pane scrolling under the key. */
  e.preventDefault();
  if (!state.hideInferredHold) {
    state.hideInferredHold = true;
    draw();
    sayGraph('Inferred ties hidden while Space is held');
  }
}

/** Unsaved hand placements when the page is left: the browser asks
 *  first. A case switch saves them instead (saveLayoutOnLeave), because a
 *  switch cannot be held open for a question. */
function guardLayout(e) {
  if ((!state.layoutDirty.size && !state.layoutCarry) || !state.caseId) return;
  if (caseReadOnly()) return;        // nothing there could be saved to ask about
  e.preventDefault();
  e.returnValue = '';
}

/** The canvas's own controls: the zoom cluster, the selection's pin, and
 *  focus handed back to the canvas after a pointer uses the projection bar
 *  (see spacePeeks). */
function wireCanvasControls() {
  const centre = (f) => () => zoomAt(canvas.clientWidth / 2, canvas.clientHeight / 2, f);
  $('btn-zoom-in').addEventListener('click', centre(1.2));
  $('btn-zoom-out').addEventListener('click', centre(1 / 1.2));
  $('btn-pin').addEventListener('click', () => {
    const sel = state.selection;
    if (sel && sel.kind === 'node') togglePin(sel.id);
  });
  window.addEventListener('beforeunload', guardLayout);

  /* A pointer on a projection, timeline or canvas control: once it has done its job, focus goes
     back to the canvas, where Space and the canvas keys live. Only a pointer: a keyboard user
     who tabbed to a control keeps it, and a click with detail 0 is a key press on a button. The
     timeline slider keeps the focus, since Space peeks from there (spacePeeks). */
  const zones = [document.querySelector('.proj-bar'), $('scrubber'),
                 ...document.querySelectorAll('.canvas-tools')];
  let byPointer = false;
  const keeps = (t) => !!t && t.tagName === 'INPUT' && t.type === 'range';
  const back = (e) => {
    if (!byPointer) return;
    byPointer = false;
    if (e && keeps(e.target)) return;
    if (state.tab === 'graph') canvas.focus({ preventScroll: true });
  };
  for (const zone of zones) {
    if (!zone) continue;
    zone.addEventListener('pointerdown', () => { byPointer = true; });
    zone.addEventListener('keydown', () => { byPointer = false; });
    zone.addEventListener('change', back);
    zone.addEventListener('click', (e) => {
      // A select's own click opens it; its change hands focus back.
      if (e.target && e.target.tagName === 'SELECT') return;
      if (e.detail > 0 && e.target && e.target.closest('button, input')) back(e);
    });
  }
}

/** Pin an entity where it is, or let it go back under the layout: one pin at a time, so a stray
 *  drag can be undone without Clear pins. */
export function togglePin(id) {
  const g = state.graph;
  const n = g && g.index.get(id);
  if (!n) return;
  n.pinned = !n.pinned;
  n.vx = 0; n.vy = 0;
  state.layout.set(n.id, { node_id: n.id, x: n.x, y: n.y, is_pinned: n.pinned });
  if (!caseReadOnly()) state.layoutDirty.add(n.id);   // as a drag does, in pointermove
  if (!n.pinned) {
    // Let the layout take it back, gently: a reheat, not a re-layout.
    g.alpha = Math.max(g.alpha, 0.3);
    g.settled = false;
    if (reduceMotion) {
      for (let i = 0; i < 60; i += 1) step();
      shelveIsolates(g);
      g.settled = true;
    } else if (!g.raf) {
      g.raf = requestAnimationFrame(frame);
    }
  }
  draw();
}

function onCanvasKey(e) {
  const g = state.graph;
  if (!g || !g.nodes.length) return;
  const ids = g.nodes.map((n) => n.id);
  const cur = state.selection && state.selection.kind === 'node'
    ? ids.indexOf(state.selection.id) : -1;

  /* Shift with an arrow pans, a fifth of the canvas per press, in the direction the view
     travels, as a scrollbar would. A plain arrow steps the selection, and draw() brings that
     entity into view. */
  const PAN_KEYS = { ArrowLeft: [1, 0], ArrowRight: [-1, 0],
                     ArrowUp: [0, 1], ArrowDown: [0, -1] };
  if (e.shiftKey && PAN_KEYS[e.key]) {
    e.preventDefault();
    const d = PAN_KEYS[e.key];
    panView(d[0] * canvas.clientWidth / 5, d[1] * canvas.clientHeight / 5);
    return;
  }

  /* Each key that changes what is selected or shown says so through `sayGraph`. */
  if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {
    e.preventDefault();
    selectNode(ids[(cur + 1 + ids.length) % ids.length]);
    saySelection();
  } else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
    e.preventDefault();
    selectNode(ids[(cur - 1 + ids.length) % ids.length]);
    saySelection();
  } else if ((e.key === 'u' || e.key === 'U') && !e.ctrlKey && !e.metaKey && !e.altKey) {
    /* The selection's own pin (togglePin). Space is answered for the
       whole graph tab by onSpaceDown, not here. */
    e.preventDefault();
    if (cur >= 0) togglePin(ids[cur]);
  } else if (e.key === 'Enter') {
    e.preventDefault();
    if (cur >= 0) enterEgo(ids[cur], 1).then(sayFocusMode);
  } else if (e.key === 'p' || e.key === 'P') {
    e.preventDefault();
    if (cur < 0) return;
    if (!state.pathAnchor || state.pathAnchor === ids[cur]) {
      state.pathAnchor = ids[cur];
      renderFocusFlag();
      draw();
      sayGraph('Path anchor set on ' + labelOf(ids[cur])
        + '. Select another entity and press P to trace the path.');
    } else {
      enterPath(state.pathAnchor, ids[cur]).then(sayFocusMode);
    }
  } else if (e.key === '+' || e.key === '=') {
    e.preventDefault();
    zoomAt(canvas.clientWidth / 2, canvas.clientHeight / 2, 1.2);
  } else if (e.key === '-' || e.key === '_') {
    e.preventDefault();
    zoomAt(canvas.clientWidth / 2, canvas.clientHeight / 2, 1 / 1.2);
  } else if (e.key === '0') {
    e.preventDefault();
    fitView();
  } else if (e.key === ']' || e.key === '[') {
    e.preventDefault();
    stepTie(g, e.key === ']' ? 1 : -1);
    saySelection();
  } else if (e.key === 'Home') {
    /* Back to the selection, entity or tie, wherever the view has been
       panned to. */
    e.preventDefault();
    const sel = state.selection;
    const l = sel && sel.kind === 'edge' ? linkOf(g, sel.id) : null;
    const n = cur >= 0 ? g.nodes[cur] : null;
    const x = n ? n.x : (l ? (l.a.x + l.b.x) / 2 : null);
    const y = n ? n.y : (l ? (l.a.y + l.b.y) / 2 : null);
    if (x !== null) {
      panView(canvas.clientWidth / 2 - (x * state.view.scale + state.view.tx),
            canvas.clientHeight / 2 - (y * state.view.scale + state.view.ty));
    }
  } else if (e.key === 'Escape') {
    e.preventDefault();
    if (state.focus || state.pathAnchor) {
      const was = state.focus ? 'Back to the full projection'
        : 'Path anchor cleared';
      leaveFocusOrAnchor();
      sayGraph(was);
      return;
    }
    state.selection = null;
    renderInspector();
    draw();
    sayGraph('Selection cleared');
  }
}

/** The focus flag's sentence, once an ego or a path is on screen. */
function sayFocusMode() {
  const text = $('focus-text');
  if (state.focus && text && text.textContent) sayGraph(text.textContent);
}

/* ── layout persistence and pinning ────────────────────────────────────
 * docs/03: analysts build a spatial memory of their network, and reshuffling
 * it on every load destroys real analytic value. */

export async function loadLayout() {
  /* openCase checks caseChanged only after this returns, and this assigns state.layout itself,
     so a reply for a case the analyst has left writes nothing (it would replace the new case's
     saved positions) and its failure raises no banner. */
  const token = caseToken();
  try {
    const rows = await api(cpath('/graph/layout'));
    if (caseChanged(token)) return;
    state.layout = new Map((rows || []).map((r) => [String(r.node_id), r]));
  } catch (err) {
    if (caseChanged(token)) return;
    state.layout = new Map();
    fail(err);
  }
  /* The same case read again (leaveLayout): its unsaved placements go back over the layout just
     loaded and stay marked unsaved, unless the case came back read-only (a status change to
     CLOSED re-opens it), where nothing can store them, so they are this view's alone and
     unmarked. */
  const carry = state.layoutCarry;
  if (carry && carry.caseId === state.caseId) {
    state.layoutCarry = null;
    const keep = !caseReadOnly();
    for (const p of carry.positions) {
      const id = String(p.node_id);
      state.layout.set(id, { ...p, node_id: id });
      if (keep) state.layoutDirty.add(id);
    }
  }
}

/** Positions of nodes NOT currently rendered are left alone, so saving from
 *  inside an ego focus cannot wipe the rest of the case's layout. */
/** A drag means the analyst is placing something by hand, and a worker
 *  still writing positions would fight them for it. The hand wins. */
function yieldLayoutToDrag() {
  if (state.layoutWorker) {
    stopWorkerLayout();
    setMsg($('layout-status'), '');
  }
}

export function syncLayoutFromSim() {
  const g = state.graph;
  if (!g) return;
  for (const n of g.nodes) {
    state.layout.set(n.id, { node_id: n.id, x: n.x, y: n.y,
                             is_pinned: !!n.pinned });
  }
}

/** Every stored position, as the layout endpoint takes them. */
function layoutPositions() {
  return Array.from(state.layout.values()).map((p) => ({
    node_id: p.node_id,
    x: Number(p.x) || 0,
    y: Number(p.y) || 0,
    is_pinned: !!p.is_pinned,
  }));
}

export async function saveLayout() {
  if (!state.caseId) return;
  syncLayoutFromSim();
  const positions = layoutPositions();
  if (!positions.length) {
    banner('Nothing to save', 'There are no positions on the canvas yet.', 'warn');
    return;
  }
  const btn = $('btn-save-layout');
  btn.disabled = true;
  const token = caseToken();
  try {
    await api(cpath('/graph/layout'), { method: 'PUT',
                                        json: { positions: positions } });
    if (!caseChanged(token)) state.layoutDirty = new Set();
    const pinned = positions.filter((p) => p.is_pinned).length;
    banner('Layout saved', countOf(positions.length, 'position', 'positions')
      + ' stored, ' + pinned +
      ' pinned. This is what the canvas will look like on your next visit.',
      'warn');
  } catch (err) {
    fail(err);
  } finally {
    btn.disabled = false;
    syncCanvasControls();
  }
}

/** Hand placements not yet saved, as the case is reset. Called by the case-switch registration
 *  before the canvas reset drops the graph, so `state.caseId` is still the case being left.
 *
 *  Where the analyst is going is known only after the resets (openCase and showCaseList set
 *  `state.caseId` straight after them, before either awaits), so the choice waits one
 *  microtask. Somewhere else: the placements are saved to the case they were made in, with a
 *  message, because a switch cannot be held open for a question. The same case read again (a
 *  title edit or a status change re-opens it): nothing is saved behind the analyst's back; the
 *  placements ride over the re-read still unsaved, and loadLayout puts them back with their dot. */
export function leaveLayout() {
  /* A read-only case refuses a layout write, so placements made or carried there are the view's
     alone: nothing is stored as the analyst leaves, and no refusal follows them out. */
  if (caseReadOnly()) { state.layoutCarry = null; return; }
  const left = state.caseId;
  const code = caseCodeNow() || 'the case you left';
  const held = state.layoutCarry && state.layoutCarry.caseId === left
    ? state.layoutCarry.positions : [];
  state.layoutCarry = null;
  const dirty = new Map(held.map((p) => [String(p.node_id), p]));
  let positions = held;
  if (state.graph && state.layoutDirty.size) {
    syncLayoutFromSim();
    positions = layoutPositions();
    for (const p of positions) {
      if (state.layoutDirty.has(String(p.node_id))) dirty.set(String(p.node_id), p);
    }
  }
  if (!dirty.size) return;
  Promise.resolve().then(() => {
    if (state.caseId === left) {
      state.layoutCarry = { caseId: left, positions: Array.from(dirty.values()) };
    } else {
      saveLayoutOnLeave(left, code, positions, dirty.size);
    }
  });
}

/** A case switch with hand placements unsaved: store them in the case they
 *  were made in, and say so. The case id is the one leaveLayout captured
 *  before the switch; the request never carries the next one. */
function saveLayoutOnLeave(caseId, code, positions, moved) {
  if (!positions.length) return;
  api('/cases/' + caseId + '/graph/layout',
      { method: 'PUT', json: { positions: positions } })
    .then(() => {
      banner('Layout of ' + code + ' saved',
        countOf(moved, 'entity', 'entities') + ' you moved or pinned there '
        + agree(moved, 'was', 'were') + ' not saved yet, so '
        + agree(moved, 'it was', 'they were') + ' saved as you left.', 'warn');
    })
    .catch((err) => {
      banner('Layout of ' + code + ' not saved',
        'The positions you placed there by hand were not stored ('
        + failureReason(err) + ').');
    });
}

/** A status change about to make the case read-only (CLOSED, ARCHIVED, PURGED) while hand
 *  placements are unsaved: store them first, while the case still takes a layout write, and say
 *  so. Called by submitStatus before it sends the change. It never throws: the status change is
 *  what the analyst asked for, so a failed save is reported and the change goes ahead. */
export async function saveLayoutBeforeShut(to) {
  if (!state.caseId || !state.graph || caseReadOnly()) return;
  if (!caseReadOnly({ status: to }) || !state.layoutDirty.size) return;
  const caseId = state.caseId;
  const code = caseCodeNow() || 'the case';
  const moved = state.layoutDirty.size;
  const token = caseToken();
  syncLayoutFromSim();
  try {
    await api('/cases/' + caseId + '/graph/layout',
              { method: 'PUT', json: { positions: layoutPositions() } });
    if (!caseChanged(token)) state.layoutDirty = new Set();
    /* Said before the change is sent, so it must hold if the change is then refused: the layout
       was saved either way, and "once the case is CLOSED" stays true whether or not it gets
       there. */
    banner('Layout of ' + code + ' saved',
      countOf(moved, 'entity', 'entities') + ' you moved or pinned '
      + agree(moved, 'was', 'were') + ' not saved yet, so '
      + agree(moved, 'it was', 'they were') + ' saved before the change to '
      + to + ' was sent. Once the case is ' + to + ', its layout is read-only.', 'warn');
  } catch (err) {
    banner('Layout of ' + code + ' not saved',
      'The positions you placed by hand were not stored ('
      + failureReason(err) + '). Once the case is ' + to
      + ' they cannot be, so this arrangement will not be kept.');
  }
}

/** What Clear pins acts on: inside a focus, the pinned entities on
 *  screen and nothing else; otherwise every pin in the case, drawn or not. */
export function pinScopeIds() {
  const g = state.graph;
  const ids = new Set();
  if (g) for (const n of g.nodes) if (n.pinned) ids.add(n.id);
  if (state.focus) return Array.from(ids);
  for (const [id, p] of state.layout) {
    const drawn = g && g.index.get(id);
    if (drawn ? drawn.pinned : p.is_pinned) ids.add(id);
  }
  return Array.from(ids);
}

/** Unpin, after a confirmation that says how many, with an Undo. Scoped to the focus when there
 *  is one, it stores only the pins it cleared, and the banner that reports it can restore every
 *  one of them. */
export async function clearPins() {
  const ids = pinScopeIds();
  if (!ids.length) {
    banner('No pins to clear', 'Nothing is pinned' +
      (state.focus ? ' in this focus.' : ' in this case.'), 'warn');
    return;
  }
  const where = state.focus ? ' in this focus' : ' in this case';
  if (!window.confirm('Unpin ' + countOf(ids.length, 'entity', 'entities') + where
      + '?\n\nThey go back under the layout and will move. The message that '
      + 'follows can put them back.')) return;
  const g = state.graph;
  const caseId = state.caseId;
  const token = caseToken();
  const before = ids.map((id) => {
    const n = g && g.index.get(id);
    const p = state.layout.get(id) || {};
    return { node_id: id, x: n ? n.x : Number(p.x) || 0,
             y: n ? n.y : Number(p.y) || 0, is_pinned: true };
  });
  for (const p of before) {
    const n = g && g.index.get(p.node_id);
    if (n) n.pinned = false;
    state.layout.set(p.node_id, { node_id: p.node_id, x: p.x, y: p.y, is_pinned: false });
    state.layoutDirty.delete(p.node_id);
  }
  settle();
  draw();
  /* Persist the unpinning too: a pin that comes back on reload was hidden, not cleared. Only
     these positions: the rest of the stored layout is not this action's to rewrite. On a
     read-only case the pins clear for this view only, and Undo puts them back in this view. */
  const store = !caseReadOnly();
  try {
    if (store) {
      await api('/cases/' + caseId + '/graph/layout', { method: 'PUT',
        json: { positions: before.map((p) => ({ node_id: p.node_id, x: p.x,
                                                y: p.y, is_pinned: false })) } });
    }
  } catch (err) { fail(err); return; }
  /* Sticky: the card carries the only Undo, which the confirmation promised, so it must not
     expire after BANNER_EXPIRE_MS. A second identical clear is counted on the card already up,
     so the card keeps every clear it counts and its one Undo puts them back newest first. */
  const b = banner('Pins cleared', countOf(ids.length, 'entity is', 'entities are')
    + ' back under the layout' + (store ? '.'
      : ' in this view only. The case is read-only, so its saved layout is '
        + 'unchanged.'), 'warn', { sticky: true });
  (b._pinClears || (b._pinClears = [])).push({ caseId, token, before, store });
  if (b.querySelector('.pins-undo')) return;
  const undo = el('button', 'btn small pins-undo', 'Undo');
  undo.type = 'button';
  undo.addEventListener('click', async () => {
    b.remove();
    for (const c of b._pinClears.slice().reverse()) {
      await restorePins(c.caseId, c.token, c.before, c.store);
    }
  });
  b.querySelector('.banner-text').appendChild(undo);
}

/** Clear pins' Undo: every cleared pin back where it was, stored in the
 *  case it came from even if the analyst has since moved on. `store`
 *  false: they were cleared on a read-only case, whose saved layout never
 *  lost them, so only this view is put back. */
async function restorePins(caseId, token, before, store = true) {
  if (!caseChanged(token)) {
    const g = state.graph;
    for (const p of before) {
      const n = g && g.index.get(p.node_id);
      if (n) { n.x = p.x; n.y = p.y; n.vx = 0; n.vy = 0; n.pinned = true; }
      state.layout.set(p.node_id, { ...p });
    }
    draw();
  }
  if (!store) return;
  try {
    await api('/cases/' + caseId + '/graph/layout',
              { method: 'PUT', json: { positions: before } });
    banner('Pins restored', countOf(before.length, 'entity is', 'entities are')
      + ' pinned where ' + agree(before.length, 'it was', 'they were') + ' again.', 'warn');
  } catch (err) { fail(err); }
}
