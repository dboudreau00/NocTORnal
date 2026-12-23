/* The command palette and the keyboard help. */

import {
  $, ApiError, CONFIDENCE, SIZE_METRICS, agree, caseChanged, caseToken, clamp, clear, countOf, el,
  fmtTime, onCaseSwitch, setMsg, show, state, typeName, visibleText,
} from './core.js';
import { api, cpath, fail, signedIn } from './api.js';
import { caseControlOff, openCase, selectTab } from './cases.js';
import {
  enterEgo, exitFocus, reloadAll, resetAsOf, setIncludeInferred, setMinConfidence, setPreset,
  setSizeMetric,
} from './projection.js';
import { fitView, settle } from './sociogram.js';
import { clearPins, saveLayout, togglePin } from './sociogram_input.js';
import { nameReason, searchCaseFor } from './search.js';
import { jumpToEntity, labelOf, viaLine } from './inspector.js';
import {
  adminViewName, canAdmin, canConfirmAuthority, canCountersign, canReview, showAdmin,
} from './admin.js';

/* ── command palette (⌘K / Ctrl+K) ─────────────────────────────────────
 * docs/06: "Power users will live here." Everything reachable from a control
 * on screen is reachable from a keystroke, and nothing here does anything the
 * UI cannot also do — a palette that hides capabilities is a trap. */

/* Every pane in the rail, in rail order; `test_ui_invariants` holds it to the `data-tab` set in
   index.html, in order. The name is the rail's own caption (test_search_ui_invariants holds
   each to it) and the third field the other words an analyst reaches for. */
const TAB_NAMES = [
  ['graph', 'Graph', 'sociogram, network, canvas'],
  ['entities', 'Entities', 'entity list, table'],
  ['evidence', 'Evidence', 'exhibits, custody'],
  ['search', 'Search', 'full-text, find'],
  ['triage', 'Triage', 'proposals, review queue'],
  ['inbox', 'Inbox', 'notifications'],
  ['feeds', 'Feeds', 'ingest, collection, sources, dead letters'],
  ['analytics', 'Analysis', 'brokerage, communities, key player'],
  ['ach', 'ACH', 'competing hypotheses'],
  ['report', 'Report', 'export, disclosure, redaction'],
  ['comms', 'Comms', 'channels, contact blocks, messages'],
  ['samples', 'Lab', 'malware samples'],
  ['deception', 'Deception', 'phishing, BEC, vishing'],
  ['governance', 'Records', 'retention, legal holds, purge, break-glass, audit'],
  ['admin', 'Admin', 'accounts, roles, readiness, two-person controls'],
  ['add-node', 'Add entity', 'new entity, create'],
  ['add-edge', 'Add link', 'add relationship, new tie, connect'],
];

function buildPaletteItems() {
  const items = [];
  const inCase = !!state.caseId;

  if (!inCase) {
    for (const c of state.cases) {
      items.push({ kind: 'Case', label: c.code + ': ' + c.title,
                   hint: c.status, run: () => openCase(c.id) });
    }
    /* Deployment-wide: offered with no case open, to the accounts the header offers it to. */
    if (canAdmin || canReview || canCountersign
        || canConfirmAuthority) {
      items.push({ kind: 'View', label: 'Go to ' + adminViewName(),
                   hint: canAdmin ? 'accounts and readiness'
                                  : 'the security officer queue',
                   run: showAdmin });
    }
    return items;
  }

  for (const [key, label, also] of TAB_NAMES) {
    if (caseControlOff('tab-' + key)) continue;
    /* "Go to Search" puts the caret in the box, which is what anyone
       going there is about to need. */
    items.push({ kind: 'View', label: 'Go to ' + label, hint: also,
                 run: () => {
                   selectTab(key);
                   if (key === 'search') $('search-q').focus();
                 } });
  }
  /* Hints in the analyst's words, not the API's. */
  for (const p of state.presets) {
    items.push({
      kind: 'Projection',
      label: 'Projection: ' + p.label +
             (p.key === state.proj.preset ? '  (current)' : ''),
      hint: p.description,
      run: () => setPreset(p.key),
    });
  }
  for (const [key, label] of SIZE_METRICS) {
    items.push({
      kind: 'Size',
      label: 'Size entities by ' + label
        + (key === state.sizeMetric ? '  (current)' : ''),
      hint: state.metrics ? 'measured over this view' : 'metrics unavailable',
      run: () => setSizeMetric(key),
    });
  }
  items.push({
    kind: 'Projection',
    label: state.proj.include_inferred ? 'Exclude inferred relationships'
                                       : 'Include inferred relationships',
    hint: 'redraws the view',
    run: () => setIncludeInferred(!state.proj.include_inferred),
  });
  for (const c of CONFIDENCE) {
    items.push({ kind: 'Projection', label: 'Minimum confidence: ' + c,
                 hint: c === state.proj.min_confidence ? 'current' : '',
                 run: () => setMinConfidence(c) });
  }
  if (!caseControlOff('btn-save-layout')) {
    items.push({ kind: 'Layout', label: 'Save layout',
                 hint: 'keeps where the entities sit', run: saveLayout });
  }
  items.push({ kind: 'Layout', label: 'Clear pins',
               hint: state.focus ? 'unpin this focus, after a confirmation'
                                 : 'unpin the case, after a confirmation',
               run: clearPins });
  if (state.selection && state.selection.kind === 'node' && state.graph
      && state.graph.index.has(state.selection.id)) {
    const id = state.selection.id;
    const pinned = state.graph.index.get(id).pinned;
    items.push({ kind: 'Layout', label: (pinned ? 'Unpin ' : 'Pin ') + labelOf(id),
                 hint: 'U on the canvas', run: () => togglePin(id) });
  }
  items.push({ kind: 'Layout', label: 'Re-layout', hint: 'lays the graph out again',
               run: () => { settle(); } });
  items.push({ kind: 'Layout', label: 'Fit view', hint: 'zoom to the graph',
               run: fitView });
  items.push({ kind: 'Graph', label: 'Reload graph',
               hint: 'reads the case again', run: reloadAll });
  if (state.proj.as_of) {
    items.push({ kind: 'Timeline', label: 'Reset as-of to now',
                 hint: fmtTime(state.proj.as_of), run: resetAsOf });
  }
  if (state.focus) {
    items.push({ kind: 'Focus', label: 'Leave focus mode',
                 hint: 'back to the full projection', run: exitFocus });
  }
  if (state.selection && state.selection.kind === 'node') {
    const id = state.selection.id;
    items.push({ kind: 'Focus', label: 'Ego network of ' + labelOf(id),
                 hint: 'depth 1', run: () => enterEgo(id, 1) });
    items.push({ kind: 'Focus', label: 'Ego network of ' + labelOf(id),
                 hint: 'depth 2', run: () => enterEgo(id, 2) });
  }
  for (const n of state.nodes) {
    items.push({
      kind: 'Entity', nodeId: n.id, label: n.label, hint: typeName(n.node_type),
      run: () => jumpToEntity(n.id),
    });
  }
  return items;
}

/* The palette's first screen puts jumping to an entity first (docs/06): the entities looked at
   most recently, the commands for the selection, one row that expands into the panes, then
   everything else. Typing searches the whole list. */
const RECENT_ENTITIES = 6;

const FIRST_SCREEN_ENTITIES = 8;

let recentEntities = [];

/** Called by selectNode: every way of selecting an entity counts. */
export function noteRecentEntity(id) {
  recentEntities = [id].concat(recentEntities.filter((x) => x !== id))
    .slice(0, RECENT_ENTITIES);
}

function paletteFirstScreen(all) {
  if (!state.caseId) return all.slice(0, 200);
  const byId = new Map(all.filter((it) => it.kind === 'Entity')
    .map((it) => [it.nodeId, it]));
  const recent = recentEntities.map((id) => byId.get(id)).filter(Boolean)
    .map((it) => Object.assign({}, it, { hint: 'recent · ' + it.hint }));
  const shown = new Set(recent.map((it) => it.nodeId));
  const views = all.filter((it) => it.kind === 'View');
  const out = recent.concat(all.filter((it) => it.kind === 'Focus'));
  if (views.length) {
    out.push({ kind: 'View', label: 'Go to a pane…',
               hint: countOf(views.length, 'pane', 'panes') + ', listed by name',
               expand: 'go to ' });
  }
  /* A first handful of entities before the commands, so the first screen
     shows that names can be typed even before anything was looked at; the
     rest follow the commands, which a long case would otherwise push past
     the 200-row cap. */
  const entities = all.filter((it) => it.kind === 'Entity' && !shown.has(it.nodeId));
  return out.concat(
    entities.slice(0, FIRST_SCREEN_ENTITIES),
    all.filter((it) => !['View', 'Focus', 'Entity'].includes(it.kind)),
    entities.slice(FIRST_SCREEN_ENTITIES),
  ).slice(0, 200);
}

/** The last row whenever a case is open and something is typed: the same text as a full search,
 *  in the pane. The palette matches names; the pane also reads exhibits, collected documents and
 *  claims. */
function paletteSearchRow(raw) {
  return { kind: 'Search', label: 'Search this case for "' + raw + '"',
           hint: 'entities, evidence, documents and assertions',
           run: () => searchCaseFor(raw) };
}

/* Server matches in the palette. Names are matched in memory at once, but a wallet, a Jabber id
   or an email lives in the selector table, which only the server can search. Input that could
   be a selector (three characters or more with no spaces, or a value behind its type label:
   PAL_SEL_LABELLED), or a spaced query no command row matches (`palSelectorQuery`), is also
   sent, once it settles, to `/search/nodes`, the Search pane's Entities route, so the palette
   finds at least what the pane finds. Cached per query for one opening and at most
   PAL_SEL_TTL_MS, so an empty answer does not stick, and dropped on a case switch; a command
   such as "fit view" never spends the search meter the Search pane shares. */
const PAL_SEL_DELAY_MS = 250;

const PAL_SEL_LIMIT = 20;

const PAL_SEL_TTL_MS = 30000;

function freshPalSel() {
  return { token: caseToken(), results: new Map(), inflight: new Set(),
           pending: '', timer: null, wanted: '' };
}

let palSel = freshPalSel();

export function resetPalSel() {
  clearTimeout(palSel.timer);
  palSel = freshPalSel();
}

/* Also a value pasted behind its one-word type label ("ICQ: 123456789", "IMEI 490154203237518"),
   which the server reads as that type's value (curation.type_label): a label followed by a
   colon, or by a value holding a digit. Two-word commands ("Save layout", "Fit view") are
   neither, so they never spend the search meter. */
const PAL_SEL_LABELLED = /^[A-Za-z][\w-]*(?::\s*\S{3,}|\s+(?=\S*\d)\S{3,})$/;

function palSelectorQuery(raw, commandMatched) {
  if (!state.caseId || raw.length < 3) return '';
  return !/\s/.test(raw) || PAL_SEL_LABELLED.test(raw) || commandMatched === false
    ? raw : '';
}

/** The in-memory rows a query matches: every term somewhere in the kind,
 *  the label or the hint. */
function paletteMatches(all, raw) {
  const terms = raw ? raw.toLowerCase().split(/\s+/) : [];
  if (!terms.length) return paletteFirstScreen(all);
  return all.filter((it) => {
    const hay = (it.kind + ' ' + it.label + ' ' + (it.hint || '')).toLowerCase();
    return terms.every((t) => hay.includes(t));
  }).slice(0, 200);
}

/** Whether any row but an entity matches: a spaced query that names a
 *  command is a command, and never spends the search meter. */
function commandMatched(matches) {
  return matches.some((it) => it.kind !== 'Entity');
}

/* An answer the palette may still show without asking again: not a
   failure (a 429 from the shared meter clears in seconds, and the next
   keystroke should ask again) and not older than PAL_SEL_TTL_MS. */
function palSelFresh(entry) {
  return !!entry && !entry.error && Date.now() - entry.at < PAL_SEL_TTL_MS;
}

function schedulePaletteSelectors(sq) {
  clearTimeout(palSel.timer);
  palSel.timer = null;
  palSel.pending = '';
  if (!sq || palSel.token !== caseToken()) return;
  if (palSelFresh(palSel.results.get(sq))) return;
  palSel.pending = sq;
  if (palSel.inflight.has(sq)) return;      // its reply will render
  palSel.timer = setTimeout(() => { fetchPaletteSelectors(sq); }, PAL_SEL_DELAY_MS);
}

async function fetchPaletteSelectors(sq) {
  const token = caseToken();
  const mine = palSel;
  mine.inflight.add(sq);
  let entry;
  try {
    const page = await api(cpath('/search/nodes?with_total=true&limit='
      + PAL_SEL_LIMIT + '&q=' + encodeURIComponent(sq)));
    entry = { hits: page.hits || [], total: page.total || 0, at: Date.now() };
  } catch (err) {
    /* Said in the palette, not in a banner: the names above it are still
       searched, and a banner per keystroke would bury the workspace. A 401
       has already ended the session in `_fetch`. */
    entry = { error: err instanceof ApiError ? (err.detail || err.title) : 'unavailable',
              at: Date.now() };
  }
  mine.inflight.delete(sq);
  if (caseChanged(token) || palSel !== mine) return;
  palSel.results.set(sq, entry);
  if (palSel.pending === sq) palSel.pending = '';
  if (state.paletteOpen && palSel.wanted === sq) renderPalette();
}

/* Appends the selector matches for `sq` to `matches` (skipping an entity
   the names already matched) and returns the status line to show. */
function addSelectorMatches(matches, sq) {
  if (!sq || palSel.token !== caseToken()) return '';
  if (palSel.pending === sq) return 'Searching attributes and selector values…';
  const entry = palSel.results.get(sq);
  if (!entry) return '';
  if (entry.error) return 'Entity search failed: ' + entry.error;
  const listed = new Set(matches.map((it) => it.nodeId).filter(Boolean));
  for (const hit of entry.hits) {
    if (listed.has(hit.id)) continue;
    /* The same reason line the Search pane prints (viaLine, which de-fangs the selector value
       and the merged record's name), or the pane's nameReason for a hit whose words are spread
       over several attributes; a name match needs no reason beside the name, so it shows the
       type. */
    matches.push({
      kind: 'Entity', nodeId: hit.id, label: visibleText(hit.label),
      hint: viaLine(hit, sq)
        || (hit.in_label ? typeName(hit.node_type) : nameReason(hit)),
      run: () => jumpToEntity(hit.id),
    });
  }
  return entry.total > entry.hits.length
    ? entry.hits.length + ' of ' + entry.total + ' matching entities '
      + agree(entry.hits.length, 'is', 'are')
      + ' listed. The Search row lists them all.'
    : '';
}

function openPalette() {
  if (state.paletteOpen) return;
  state.paletteOpen = true;
  state.paletteReturn = document.activeElement;
  state.paletteIndex = 0;
  /* Each opening asks the server afresh: what the last one learned about
     the selector table may no longer be true (see PAL_SEL_TTL_MS). */
  resetPalSel();
  show($('palette-scrim'), true);
  const input = $('palette-input');
  input.value = '';
  renderPalette();
  input.focus();
}

export function closePalette() {
  if (!state.paletteOpen) return;
  state.paletteOpen = false;
  show($('palette-scrim'), false);
  const back = state.paletteReturn;
  state.paletteReturn = null;
  /* Focus goes back where it came from — losing it to <body> strands a
     keyboard user at the top of the document. */
  if (back && typeof back.focus === 'function' && document.contains(back)) {
    back.focus();
  }
}

function renderPalette() {
  const raw = $('palette-input').value.trim();
  const matches = paletteMatches(buildPaletteItems(), raw);
  const sq = palSelectorQuery(raw, commandMatched(matches));
  palSel.wanted = sq;
  const remote = addSelectorMatches(matches, sq);
  if (state.caseId && raw) matches.push(paletteSearchRow(raw));

  state.paletteItems = matches;
  state.paletteIndex = clamp(state.paletteIndex, 0, Math.max(0, matches.length - 1));

  const list = $('palette-list');
  clear(list);
  matches.forEach((it, i) => {
    const li = el('li', 'pal-opt');
    li.id = 'pal-opt-' + i;
    li.setAttribute('role', 'option');
    li.setAttribute('aria-selected', i === state.paletteIndex ? 'true' : 'false');
    li.appendChild(el('span', 'pal-kind', it.kind));
    li.appendChild(el('span', 'pal-label', it.label));
    if (it.hint) li.appendChild(el('span', 'pal-hint', it.hint));
    li.addEventListener('mousedown', (e) => {
      e.preventDefault();                 // keep focus in the input
      runPaletteItem(i);
    });
    list.appendChild(li);
  });
  /* "Nothing matches." waits for the selector lookup: said while it is
     still running, it is the premature answer this lookup exists to fix.
     In a case it cannot be said at all now, since the Search row is always
     there; it is still the answer when no case is open. */
  const waiting = palSel.pending !== '' && palSel.pending === sq;
  show($('palette-empty'), matches.length === 0 && !waiting);
  setMsg($('palette-remote'), remote);

  const active = list.children[state.paletteIndex];
  $('palette-input').setAttribute('aria-activedescendant',
    active ? active.id : '');
  if (active) active.scrollIntoView({ block: 'nearest' });
}

function movePalette(delta) {
  if (!state.paletteItems.length) return;
  const n = state.paletteItems.length;
  state.paletteIndex = (state.paletteIndex + delta + n) % n;
  renderPalette();
}

function runPaletteItem(index) {
  const it = state.paletteItems[index];
  if (!it) return;
  /* "Go to a pane…" opens the pane rows in place rather than closing. */
  if (it.expand) {
    const input = $('palette-input');
    input.value = it.expand;
    state.paletteIndex = 0;
    renderPalette();
    input.focus();
    input.setSelectionRange(input.value.length, input.value.length);
    return;
  }
  closePalette();
  try {
    const out = it.run();
    if (out && typeof out.catch === 'function') out.catch(fail);
  } catch (err) { fail(err); }
}

export function initPalette() {
  const input = $('palette-input');
  input.addEventListener('input', () => {
    state.paletteIndex = 0;
    const raw = input.value.trim();
    schedulePaletteSelectors(palSelectorQuery(raw,
      commandMatched(paletteMatches(buildPaletteItems(), raw))));
    renderPalette();
  });
  input.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown') { e.preventDefault(); movePalette(1); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); movePalette(-1); }
    else if (e.key === 'Home') { e.preventDefault(); state.paletteIndex = 0; renderPalette(); }
    else if (e.key === 'End') {
      e.preventDefault();
      state.paletteIndex = Math.max(0, state.paletteItems.length - 1);
      renderPalette();
    } else if (e.key === 'Enter') { e.preventDefault(); runPaletteItem(state.paletteIndex); }
    else if (e.key === 'Escape') { e.preventDefault(); closePalette(); }
    else if (e.key === 'Tab') { e.preventDefault(); }   // focus stays trapped
  });
  $('palette-scrim').addEventListener('mousedown', (e) => {
    if (e.target === $('palette-scrim')) closePalette();
  });
  $('btn-palette').addEventListener('click', openPalette);

  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && (e.key === 'k' || e.key === 'K')) {
      e.preventDefault();
      if (state.paletteOpen) closePalette();
      else if (signedIn()) openPalette();
      return;
    }
    /* `?` opens the keyboard sheet — but NOT while the caret is in a
       field, or an analyst typing a case note gets a modal instead of a
       question mark. `isContentEditable` covers the rich inputs; the tag
       check covers the rest. */
    if (e.key === '?' && !e.ctrlKey && !e.metaKey && !e.altKey) {
      const t = e.target;
      const typing = t && (t.isContentEditable
        || ['INPUT', 'TEXTAREA', 'SELECT'].includes(t.tagName));
      if (!typing && signedIn()) { e.preventDefault(); toggleKeys(); }
      return;
    }
    if (e.key === 'Escape' && !$('keys-scrim').hidden) {
      e.preventDefault();
      toggleKeys(false);
    }
    /* Alt+1..9 jumps to a pane. Alt, not a bare digit (typed into every field) or Ctrl+digit
       (the browser's tab switcher); and not while typing in a field, so Alt+2 in a note does not
       move the analyst out of what they are writing. */
    if (e.altKey && !e.ctrlKey && !e.metaKey && /^[1-9]$/.test(e.key)) {
      const t = e.target;
      const typing = t && (t.isContentEditable
        || ['INPUT', 'TEXTAREA', 'SELECT'].includes(t.tagName));
      if (typing || !signedIn()) return;
      const tabs = Array.from(
        document.querySelectorAll('.rail-btn[data-tab]:not([hidden])'));
      const target = tabs[Number(e.key) - 1];
      if (target) { e.preventDefault(); selectTab(target.dataset.tab); }
    }
  });
  $('keys-close').addEventListener('click', () => toggleKeys(false));
  $('keys-scrim').addEventListener('mousedown', (e) => {
    if (e.target === $('keys-scrim')) toggleKeys(false);
  });

  /* macOS reads ⌘; everywhere else that glyph is noise. */
  const mac = /Mac|iPhone|iPad/i.test(navigator.platform || navigator.userAgent || '');
  /* The KEY CAP, not the button: the button also holds an icon and a
     label, and assigning textContent to it would delete both. */
  $('palette-key').textContent = mac ? '⌘K' : 'Ctrl K';
  $('keys-palette').textContent = mac ? '⌘K' : 'Ctrl K';
  /* And the key in the Shortcuts panel, so it agrees with the header chip. */
  $('canvas-keys-palette').textContent = mac ? '⌘K' : 'Ctrl K';
}

/** Show or hide the keyboard sheet. `on` omitted means toggle. */
function toggleKeys(on) {
  const scrim = $('keys-scrim');
  const next = on === undefined ? scrim.hidden : on;
  show(scrim, next);
  /* Focus follows the dialog, and returns. A modal that steals focus and
     does not give it back strands a keyboard user on the body element. */
  if (next) $('keys-close').focus();
  else if (state.tab) {
    const tab = $('tab-' + state.tab);
    if (tab) tab.focus();
  }
}

/** Registers what this module hooks into the case switch, once every module is loaded. */
export function registerPalette() {
  onCaseSwitch(() => { recentEntities = []; });

  onCaseSwitch(() => {
    resetPalSel();
  });
}
