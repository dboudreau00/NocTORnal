/* Constants, the shared state object, DOM helpers, formatting and banners. */

export const API = '/api/v1';

/* The readable half of the cookie pair and the header it is copied into: `deps.py`'s
   CSRF_COOKIE and CSRF_HEADER, held to each other by `test_ui_invariants`. The session cookie's
   name is deliberately absent: it is HttpOnly, and a script that names it is trying to read it. */
export const CSRF_COOKIE = '__Host-csrf';

export const CSRF_HEADER = 'x-csrf-token';

/* The analyst a request is sent for, and the title of the server's refusal when the browser's
   session is someone else's: `deps.py`'s EXPECTED_USER_HEADER and ANOTHER_ACCOUNT_TITLE, held to
   each other by `test_a_tab_never_acts_as_an_account_it_does_not_show`. */
export const EXPECTED_USER_HEADER = 'x-expected-user';

export const ANOTHER_ACCOUNT_REFUSED = 'Signed in as another account';

/* Where the previous build kept the bearer token. Named only so boot()
   can remove a token a tab open across the upgrade still holds. */
export const LEGACY_TOKEN_STORAGE = 'noctornal.token';

/* ── vocabularies ─────────────────────────────────────────────────────── */

export const TLP = ['CLEAR', 'GREEN', 'AMBER', 'AMBER_STRICT', 'RED'];

export const BASES = [
  ['DIRECT_OBSERVATION', 'Direct observation'],
  ['THIRD_PARTY_REPORT', 'Third-party report'],
  ['ANALYST_INFERENCE', 'Analyst inference'],
  ['AUTOMATED_INFERENCE', 'Automated inference'],
  ['SELF_CLAIM', 'Self claim'],
  ['LEGAL_PROCESS', 'Legal process'],
];

export const INFERENCE_BASES = ['ANALYST_INFERENCE', 'AUTOMATED_INFERENCE'];

/* Admiralty System — source reliability A-F, information credibility 1-6. */
export const RELIABILITY = {
  A: 'Completely reliable', B: 'Usually reliable', C: 'Fairly reliable',
  D: 'Not usually reliable', E: 'Unreliable', F: 'Reliability cannot be judged',
};

export const CREDIBILITY = {
  '1': 'Confirmed by other sources', '2': 'Probably true', '3': 'Possibly true',
  '4': 'Doubtful', '5': 'Improbable', '6': 'Truth cannot be judged',
};

/* ICD 203 analytic confidence. */
export const CONFIDENCE = ['LOW', 'MODERATE', 'HIGH'];

export const CONF_RANK = { LOW: 0, MODERATE: 1, HIGH: 2 };

/* The four metrics /graph/metrics returns. Betweenness, Burt's constraint and effective size are
   global, computed by the Analysis pane's run, so they join the control only while a run is on
   that pane, captioned with it (syncAnalysisSizeOptions); offered without one, the number would
   be invented. */
export const SIZE_METRICS = [
  ['degree', 'Degree'],
  ['weighted_degree', 'Weighted degree'],
  ['k_core', 'k-core'],
  ['clustering', 'Clustering'],
];

export const METRIC_LABEL = new Map(SIZE_METRICS);

/* What each metric measures, said once in the select's hover text and the legend rather than in
   every option, which would widen the Node size select and wrap the projection bar. */
export const METRIC_GLOSS = new Map([
  ['degree', 'how many others it is tied to: activity, visibility'],
  ['weighted_degree', 'the total strength of its ties'],
  ['k_core', 'how deep it sits in the durable core'],
  ['clustering', 'how closed its neighbourhood is'],
]);

/* The /ontology endpoint returns only ACTOR/ARTEFACT/CONTEXT categories, but
   docs/06 defines seven hues. Map the type key to the closest hue by meaning
   and fall back on the category for keys added after this build. */
const HUE_BY_TYPE = {
  IDENTITY: 'actor-persona',
  PERSON: 'actor-person',
  GROUP: 'actor-group', SUBGROUP: 'actor-group', ORGANISATION: 'actor-group',
  VICTIM: 'actor-group',
  WALLET: 'artefact-finance', TRANSACTION: 'artefact-finance',
  MALWARE: 'artefact-malware', SAMPLE: 'artefact-malware',
  BUILDER: 'artefact-malware', TOOL: 'artefact-malware',
};

const HUE_BY_CATEGORY = { ACTOR: 'actor-group', ARTEFACT: 'artefact-infra',
                          CONTEXT: 'context' };

/* Node outline, a second channel for type beside hue, which does not survive every eye or every
 * pairing (a victim sharing the Group hue reads as a crew; Persona and Person nearly merge under
 * deuteranopia):
 *
 *   square   a victim: a target, not an actor, whatever hue it shares
 *   diamond  context (events, incidents, places): a thing that happened, not an entity
 *   double   an assessed person: a second ring inside the type ring
 *   disc     everything else
 *
 * Shape is by type only: confidence stays opacity, evidence stays hollow or filled, and every
 * shape can be hollow. test_theme_contract holds every hue pair that collapses under a common
 * colour-vision deficiency to differing shapes. */
const SHAPE_BY_TYPE = { VICTIM: 'square', PERSON: 'double' };

const SHAPE_BY_HUE = { context: 'diamond' };

export function nodeShapeOf(nodeType) {
  if (SHAPE_BY_TYPE[nodeType]) return SHAPE_BY_TYPE[nodeType];
  return SHAPE_BY_HUE[hueClass(nodeType).slice(4)] || 'disc';
}

/* Sociogram page size: 800 is the default, not the ceiling (`routers/graphview.py` accepts up to
 * 5000). The analyst raises it, because the cost is real: layout is a Barnes-Hut FA2 in a
 * worker, and 5,000 nodes on a laptop is a different experience from 800. The steps are offered
 * where the truncation is reported.
 */
const NODE_PAGE = 800;

export const NODE_PAGE_STEPS = [800, 2000, 5000];   // 5000 is the server's own cap

/* ── state ────────────────────────────────────────────────────────────── */

export const state = {
  /* The bearer token, IN MEMORY ONLY and only when this page saw it (a
     login response or a #token= hand-off). Null after a reload: the
     session then lives in the HttpOnly cookie, which this script cannot
     and need not read. See the header comment for the two uses. */
  token: null,
  userId: null,
  cases: [],
  caseId: null,
  caseRec: null,
  tab: 'graph',
  ontology: { node_types: [], edge_types: [] },
  nodeTypeMeta: new Map(),   // key -> {display_name, category}
  nodes: [],                 // whole case, unprojected (entity list, pickers)
  edges: [],                 // whole case, unprojected
  evidence: [],
  evidencePolicy: null,      // GET /cases/{id}/evidence/policy, read once
  selection: null,           // {kind:'node'|'edge', id}
  includeRetracted: false,
  inspSeq: 0,
  booting: true,

  /* projection */
  presets: [],
  presetMap: new Map(),
  proj: { preset: 'all', include_inferred: true, min_confidence: 'LOW',
          as_of: null },
  projMeta: null,            // the `projection` object the API echoed back
  projTruncated: false,
  /* The sociogram node ceiling in force right now. Starts at the
     default and is raised by the analyst from the truncation notice;
     never lowered automatically, because silently shrinking a view
     somebody widened on purpose is how a picture becomes a lie. */
  nodeLimit: NODE_PAGE,
  withheld: null,
  gnodes: [],                // projection nodes
  gedges: [],                // projection edges
  nodeConf: new Map(),       // node id -> best confidence of its ties
  nodeTies: new Map(),       // node id -> tie count in the projection
  /* node id -> proposals about it waiting in triage, from the queue's own `pending_by_node`. */
  nodeProposed: new Map(),
  /* node id -> incident ties whose review is still PROPOSED, counted by indexProjection. The
     same ring as nodeProposed, cleared under the tie's Review rather than in Triage. */
  nodeUnreviewed: new Map(),
  graphSeq: 0,

  /* triage: machine suggestions awaiting a human. */
  triage: [],
  triageCounts: {},
  triageIndex: 0,
  /* The proposal the keys act on, by id: a live reload re-sorts the queue under the index. */
  triageId: null,
  /* Why this case takes no capture (its compartments), from the queue read; '' when it takes
     one, null until read. */
  captureRefused: null,
  /* What a capture here is stored under at the least, {classification, compartments}, from the
     queue read; null until read. */
  captureLabels: null,
  triageAcceptAt: {},        // proposal id -> label chosen on its card
  triageSources: {},         // proposal id -> its opened capture window
  /* An approval request a notification's Open was for, focused once the Dual control list draws. */
  approvalTarget: null,
  /* case id -> {triage, signatures} for this person (/notifications/waiting), null until read. */
  waiting: null,
  inboxUrgent: 0,            // urgent notifications not yet acknowledged

  layoutWorker: null,       // ForceAtlas2 off the main thread (U1)
  layoutPaint: 0,            // pending rAF, so repaints coalesce

  /* E2: mark the elements that rest on no exhibit. On by default -- an
     unevidenced case SHOULD look unfinished until it is evidenced. */
  showProvenance: true,

  /* analysis: global structural metrics, computed on demand because they are a batch operation,
     not a live one. Held per case and per projection: changing either invalidates them. */
  analytics: null,
  analyticsKpp: null,
  /* The query the results on screen were computed under, and whether the graph still hashes as
     it did then: see analyticsAfterGraphRefresh. */
  analyticsQuery: '',
  analyticsAt: null,
  analyticsCurrency: null,
  analyticsById: new Map(),
  analyticsCommunityNo: null,
  analyticsSort: null,
  analyticsCommunity: '',
  analyticsLeadsAll: {},
  /* Metric history is per-node and, unlike the suite, NOT per-projection:
     the series spans every completed run in the case. So a projection
     change does not invalidate it — but a case change does, and so does
     picking a different actor. */
  analyticsHistory: null,
  analyticsHistoryNode: null,
  analyticsHistoryLabel: '',
  analyticsHistoryMetric: 'betweenness',
  /* The caller's own user id, from /admin/users, so the pane can grey out
     self-footguns the server refuses anyway. */
  adminYou: null,

  /* metrics */
  metrics: null,
  metricById: new Map(),
  ranks: null,               // metric key -> Map(node id -> rank)
  rankTotal: 0,
  metricsNote: '',
  metricsWarned: false,
  /* Why the metrics are not on screen: null, or {why, retryIn} (seconds, 0 for no retry) after a
     refused call. Read by the canvas status line. */
  metricsDown: null,
  metricsRetry: 0,           // the pending retry's timer id
  /* Metrics already fetched this case, keyed by the projection AND a
     fingerprint of the subgraph it returned, so a projection the analyst
     returns to costs no metered call and a changed graph is never served
     an old answer. Cleared on a case switch. */
  metricsCache: new Map(),
  sizeMetric: 'degree',

  /* focus mode */
  focus: null,               // {kind:'ego', id, depth} | {kind:'path', ...}
  pathAnchor: null,
  pathIds: null,
  hoverId: null,
  hideInferredHold: false,

  /* canvas. tx/ty start NaN so "never positioned" is distinguishable from
     "panned to exactly the origin". */
  graph: null,               // the simulation: {nodes, links, index, ...}
  view: { scale: 1, tx: NaN, ty: NaN },
  viewport: null,            // last canvas size + dpr, to recentre on resize
  canvasObserver: null,      // retained: an anonymous one can be collected
  needFit: true,
  layout: new Map(),         // node id -> {x, y, is_pinned}
  /* Hand placements not yet saved: entity ids moved or pinned since the layout was last loaded or
     saved. Drives the dot on Save layout and the leave guards. */
  layoutDirty: new Set(),
  /* Unsaved placements riding over a re-read of the same case
     (leaveLayout), until loadLayout puts them back. */
  layoutCarry: null,

  /* timeline */
  timeSpan: null,            // {min, max} in ms
  timePoints: [],            // element arrival times, for the density strip
  timeUndated: 0,            // elements with no world time, said not drawn

  /* deep links, read from the URL fragment at boot and consumed once */
  deepLinkTab: null,
  deepLinkCase: null,
  /* null = not probed, false = refused (stop asking). Latched so ordinary
     tab-switching does not write an AUTHZ_DENIED row per navigation into
     an append-only audit log. */
  quarantineVisible: null,

  /* palette */
  paletteOpen: false,
  paletteItems: [],
  paletteIndex: 0,
  paletteReturn: null,

  /* ACH. `ach` is the last matrix the server returned; it names evidence rows by label only, so
     the basis and grading behind each assertion, from the `/assertions` reads, are kept here by
     assertion id for the stance chooser to show what a cell rests on. */
  ach: null,
  assertionMeta: new Map(),  // assertion id -> {basis, reliability, ...}
  achPick: [],               // live assertions of the selected element
};

/* ── DOM helpers ──────────────────────────────────────────────────────── */

export const $ = (id) => document.getElementById(id);

export function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined && text !== null) n.textContent = String(text);
  return n;
}

export function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }

/** A disclosure for what is read once and not on every visit: the summary stays in view, the content opens on request. */
export function moreDetails(label, content) {
  const box = el('details', 'more');
  box.appendChild(el('summary', null, label));
  box.appendChild(content);
  return box;
}

/** Splits a long note the server wrote into the first sentence, which stays in view, and the rest, which opens on
 *  request. A note that fits the limit, or has no sentence break to cut at, stays whole. */
export function splitLead(text, limit) {
  const t = String(text === null || text === undefined ? '' : text).replace(/\s+/g, ' ').trim();
  if (t.length <= (limit === undefined ? 240 : limit)) return { lead: t, rest: '' };
  const m = /^(.{20,}?[.!?])\s+(?=[A-Z0-9"'(])/.exec(t);
  return m ? { lead: m[1], rest: t.slice(m[0].length) } : { lead: t, rest: '' };
}

/* ── what is read once: the "i" bubble and the panels ────────────────────
 * An explanation that is not needed on every visit sits behind a small "i". It opens on hover or
 * focus and stays open on a press (touch and keyboard have no hover); Esc, a press elsewhere or a
 * scroll closes it. The words come from `data-tip`, or from the element named by `data-tip-from`
 * when they change with the page, and reach a screen reader as the button's description. */
const tipBubble = { node: null, owner: null, pinned: false };

/** A small "i" that explains on hover, focus or press. `text` is plain words, never markup. */
export function infoTip(text, label) {
  const b = el('button', 'info', 'i');
  b.type = 'button';
  b.dataset.tip = String(text);
  b.setAttribute('aria-label', label || 'More about this');
  b.setAttribute('aria-description', String(text));
  return b;
}

function tipText(owner) {
  const from = owner.dataset.tipFrom ? $(owner.dataset.tipFrom) : null;
  return (from ? from.textContent : owner.dataset.tip || '').replace(/\s+/g, ' ').trim();
}

function showTip(owner) {
  const text = tipText(owner);
  if (!text) return;
  let n = tipBubble.node;
  if (!n) {
    n = el('div', 'tip-bubble');
    n.id = 'tip-bubble';
    n.setAttribute('role', 'tooltip');
    n.hidden = true;
    document.body.appendChild(n);
    tipBubble.node = n;
  }
  n.textContent = text;
  n.hidden = false;
  /* Above the control when there is room, below it when not, and kept inside the window. */
  const r = owner.getBoundingClientRect();
  const w = n.offsetWidth, h = n.offsetHeight;
  const above = r.top >= h + 12;
  n.style.left = Math.round(clamp(r.left + r.width / 2 - w / 2, 8,
                                  Math.max(8, window.innerWidth - w - 8))) + 'px';
  n.style.top = Math.round(above ? r.top - h - 8 : r.bottom + 8) + 'px';
  tipBubble.owner = owner;
}

function hideTip() {
  if (!tipBubble.owner) return;
  tipBubble.node.hidden = true;
  tipBubble.owner.removeAttribute('aria-expanded');
  tipBubble.owner = null;
  tipBubble.pinned = false;
}

export function wireTips() {
  const ownerOf = (t) => (t instanceof Element ? t.closest('.info, .info-link') : null);
  for (const b of document.querySelectorAll('.info[data-tip]')) {
    b.setAttribute('aria-description', b.dataset.tip);
  }
  document.addEventListener('mouseover', (e) => {
    const o = ownerOf(e.target);
    if (o && !tipBubble.pinned) showTip(o);
  });
  document.addEventListener('mouseout', (e) => {
    const o = ownerOf(e.target);
    if (o && !tipBubble.pinned && !o.contains(e.relatedTarget)) hideTip();
  });
  document.addEventListener('focusin', (e) => {
    const o = ownerOf(e.target);
    if (o && !tipBubble.pinned) showTip(o);
  });
  document.addEventListener('focusout', (e) => {
    if (ownerOf(e.target) && !tipBubble.pinned) hideTip();
  });
  document.addEventListener('click', (e) => {
    const o = ownerOf(e.target);
    if (!o) { if (tipBubble.pinned) hideTip(); return; }
    const same = tipBubble.pinned && tipBubble.owner === o;
    hideTip();
    if (same) return;
    showTip(o);
    tipBubble.pinned = true;
    o.setAttribute('aria-expanded', 'true');
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && tipBubble.owner) hideTip();
  });
  window.addEventListener('scroll', hideTip, true);
  window.addEventListener('resize', hideTip);
}

/* A help line marked `fold` keeps its words and its element, and the console tucks it behind an
 * "i" on the heading it explains: the nearest heading before it, among its siblings or inside the
 * sibling before it, then the same one level up. A line with no heading to hang on, or marked
 * `data-fold="inline"`, gets a quiet "About this" where it stood; `data-tip-for` names the element
 * to hang on instead. The bubble reads the line when it opens, so a line a script rewrites stays
 * current, and the "i" is hidden while the line is empty. */
const FOLD_HEADS = 'h1, h2, h3, h4, .pane-title, .h-sm, .h-md, .h-xs, legend, .label, .eyebrow';

let foldSeq = 0;

const foldWatch = new MutationObserver((changes) => {
  for (const c of changes) {
    const at = c.target.nodeType === 1 ? c.target : c.target.parentElement;
    syncFold(at && at.closest('.tip-src'));
  }
});

function foldAnchor(p) {
  if (p.dataset.fold === 'inline') return null;
  if (p.dataset.tipFor) return $(p.dataset.tipFor);
  /* Never past the pane or sub-pane the line is in, and never out of a disclosure: a heading in
     another view is not what this line explains. */
  const fence = p.closest('.pane, [role="tabpanel"], .subpane');
  for (let node = p, hops = 0; node && node !== fence && hops < 4; node = node.parentElement, hops += 1) {
    if (node !== p && node.tagName === 'DETAILS') return null;
    for (let prev = node.previousElementSibling, steps = 0; prev && steps < 8;
         prev = prev.previousElementSibling, steps += 1) {
      if (prev.matches(FOLD_HEADS)) return prev;
      const inner = prev.querySelectorAll(FOLD_HEADS);
      if (inner.length) return inner[inner.length - 1];
    }
  }
  return null;
}

function syncFold(p) {
  if (!p || !p.foldButton) return;
  p.foldButton.hidden = !p.textContent.trim();
}

export function foldHelp(root) {
  for (const p of (root || document).querySelectorAll('.help.fold, .hint.fold')) {
    if (p.foldButton) continue;
    const anchor = foldAnchor(p);
    if (!p.id) { foldSeq += 1; p.id = 'fold-' + foldSeq; }
    /* With no heading to hang on, a quiet "About this" stands where the line was. */
    const b = anchor ? el('button', 'info', 'i') : el('button', 'info-link');
    if (!anchor) {
      b.appendChild(el('span', 'info-glyph', 'i'));
      b.appendChild(document.createTextNode('About this'));
    }
    b.type = 'button';
    b.dataset.tipFrom = p.id;
    b.setAttribute('aria-describedby', p.id);
    if (anchor) {
      b.setAttribute('aria-label', 'More about ' + anchor.textContent.trim().slice(0, 40));
      anchor.appendChild(b);
    } else {
      p.parentNode.insertBefore(b, p);
    }
    p.classList.add('tip-src');
    p.foldButton = b;
    syncFold(p);
    foldWatch.observe(p, { childList: true, characterData: true, subtree: true });
  }
}

/** Make an identifier click-to-copy: a <button>, because it is an action and must be keyboard
 *  reachable.
 *
 *  `copyValue`, when given, is copied instead of the node's text. A defanged URL is copied
 *  defanged: a re-fanged one on the clipboard is a working link one careless paste away from a
 *  browser, the hazard the defanging exists to prevent.
 */
export function copyable(node, copyValue, label) {
  const value = copyValue === undefined || copyValue === null
    ? node.textContent : String(copyValue);
  if (!value) return node;
  const wrap = el('span', 'copyable');
  wrap.appendChild(node);
  const btn = el('button', 'copy-btn', '⎘');
  btn.type = 'button';
  btn.title = 'Copy ' + (label || 'to clipboard');
  btn.setAttribute('aria-label', btn.title);
  btn.addEventListener('click', (e) => {
    e.stopPropagation();          /* never select the row underneath */
    copyText(value, btn);
  });
  wrap.appendChild(btn);
  return wrap;
}

/** Trailing debounce. Used for the comms normalise preview: one request
 *  per pause in typing, not one per keystroke. */
export function debounce(fn, ms) {
  let timer = null;
  return function debounced(...args) {
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => { timer = null; fn.apply(this, args); }, ms);
  };
}

export function show(node, on) { node.hidden = !on; }

/* Unicode characters that change what a string looks like without changing what it is:
 * rendered faithfully, "harmless<RLO>fdp.exe" shows as "harmlessexe.pdf". Bidi overrides
 * (U+202A to U+202E, U+2066 to U+2069, U+200E, U+200F, U+061C), the zero-width family (U+200B to
 * U+200D, U+FEFF) and the C0/C1 controls.
 *
 * Not confusables: a Latin letter against its Cyrillic look-alike needs a script-mixing check,
 * and in this domain's Russian-language venues a rule that flagged Cyrillic would fire on almost
 * every handle.
 *
 * Written as escape sequences on purpose: literal invisible characters are unreadable and are
 * silently mangled by anything that normalises or re-encodes, which would remove the defence
 * with no visible diff. The escapes are also the only form a test can assert on.
 */
const _DECEPTIVE = new RegExp(
  '['
  + '\\u061C'                                 // Arabic letter mark
  + '\\u200B-\\u200F'                         // ZWSP/ZWNJ/ZWJ, LRM, RLM
  + '\\u202A-\\u202E'                         // LRE RLE PDF LRO RLO
  + '\\u2060-\\u2064'                         // word joiner, invisible ops
  + '\\u2066-\\u2069'                         // LRI RLI FSI PDI
  + '\\uFEFF'                                 // BOM / ZWNBSP
  + '\\u0000-\\u0008\\u000B\\u000C\\u000E-\\u001F'   // C0 controls
  + '\\u007F-\\u009F'                         // DEL and C1 controls
  + ']', 'g');

/** Make deceptive characters visible instead of effective, on every string an attacker chose
 *  (filenames, handles, source notes, dead-letter fragments). `dir="ltr"` and
 *  `unicode-bidi: isolate` set the base direction but leave an explicit override in force; this
 *  substitution removes the character before it reaches the DOM.
 */
export function visibleText(s) {
  if (s === null || s === undefined) return '';
  return String(s).replace(_DECEPTIVE, (ch) =>
    '‹U+' + ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')
    + '›');
}

/** Replace a record's `label` with its safe rendering, keeping the original as `label_raw`.
 *  Applied where graph data lands, not at each of the two dozen render sites, so the defence
 *  holds at all of them.
 */
export function withSafeLabel(row) {
  if (!row || typeof row.label !== 'string') return row;
  const safe = visibleText(row.label);
  if (safe === row.label) return row;
  return Object.assign({}, row, { label: safe, label_raw: row.label });
}

/** Every key that carries a human-chosen name in an analytics response. */
const _LABEL_KEYS = new Set(['label', 'source_label', 'target_label']);

/** `withSafeLabel` for a nested payload: the analytics suite carries names several levels down
 *  (`removal_set[]`, `cut_vertices[]`, `triads[].nodes[]` and others), out of the flat helper's
 *  reach. Applied at the boundary rather than at each draw, so no render site is forgotten.
 */
export function safeLabelsDeep(value) {
  if (Array.isArray(value)) return value.map(safeLabelsDeep);
  if (!value || typeof value !== 'object') return value;
  const out = {};
  for (const key of Object.keys(value)) {
    const v = value[key];
    if (_LABEL_KEYS.has(key) && typeof v === 'string') {
      const safe = visibleText(v);
      out[key] = safe;
      /* Keep the original under `_raw`, as withSafeLabel does: the exact
         bytes matter when the question is what the subject actually wrote. */
      if (safe !== v) out[key + '_raw'] = v;
    } else {
      out[key] = safeLabelsDeep(v);
    }
  }
  return out;
}

export function setMsg(node, text) {
  node.textContent = text || '';
  node.hidden = !text;
}

export function opts(select, pairs, selected) {
  clear(select);
  for (const [value, label] of pairs) {
    const o = el('option', null, label);
    o.value = value;
    if (value === selected) o.selected = true;
    select.appendChild(o);
  }
}

export function clamp(v, lo, hi) { return v < lo ? lo : (v > hi ? hi : v); }

export function hueClass(nodeType) {
  const meta = state.nodeTypeMeta.get(nodeType);
  const hue = HUE_BY_TYPE[nodeType] ||
              HUE_BY_CATEGORY[meta ? meta.category : ''] || 'context';
  return 'hue-' + hue;
}

/* Letters a code is made of that stay capitals when it is read out. */
const CODE_CAPITALS = new Set(['ach', 'api', 'db', 'dsn', 'id', 'ioc', 'kek', 'mfa', 'pgp', 'smtp', 'sso',
  'tls', 'tlp', 'totp', 'ui', 'url', 'wkd', 'yara']);

/** A server's code as a person would say it: CHAT_EXPORT is "Chat export" and smtp_configured is
 *  "SMTP configured". For titles; the code itself stays in the hover text and in what is sent. */
export function plainName(code) {
  const words = String(code || '').toLowerCase().split(/[_\s]+/).filter(Boolean)
    .map((w) => (CODE_CAPITALS.has(w) ? w.toUpperCase() : w));
  const line = words.join(' ');
  return line.charAt(0).toUpperCase() + line.slice(1);
}

export function typeName(key) {
  const meta = state.nodeTypeMeta.get(key);
  return meta ? meta.display_name : key;
}

/* The entity types whose label is an identifier somebody compares character by character, not a
   name written in words. docs/06: every one of them renders monospace, in every pane. */
const IDENTIFIER_TYPES = new Set(['IDENTITY', 'SELECTOR', 'COMMS_ACCOUNT', 'DEVICE', 'WALLET',
  'CHANNEL', 'SAMPLE', 'INFRA', 'TRANSACTION']);

/** The class an entity's label takes: `ident` for an identifier, nothing for a name. */
export function labelClass(nodeType) {
  return IDENTIFIER_TYPES.has(nodeType) ? 'ident' : '';
}

/** A relationship type's display name from the ontology, as typeName is an entity type's. The
 *  raw key stands in only when the ontology has not loaded or does not know it. */
export function edgeTypeName(key) {
  const types = state.ontology && state.ontology.edge_types;
  const meta = types ? types.find((t) => t.key === key) : null;
  return meta && meta.display_name ? meta.display_name : String(key || '');
}

export function tlpChip(value) {
  return el('span', 'chip tlp-' + value, value);
}

/* ── dates: one zone, said out loud ────────────────────────────────────
 *
 * Every time on screen is UTC and carries the word "UTC", and every day-precision value is a
 * calendar date with no clock. The entry forms store a picked day as midnight UTC
 * (`intervalFrom`), so local-zone formatting would show the wrong day on a value that is
 * evidence. No browser locale anywhere, which would also decide M/D against D/M.
 */
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun',
                'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

/** What a missing time reads as. A word, not a dash: a dash in a date
 *  column reads as a rendering fault as often as it reads as "none". */
const NO_TIME = 'not recorded';

/** What any other missing value in a fact or a cell reads as, for the same reason: the copy
 *  rule allows no dashes in anything a reader sees. */
export const NO_VALUE = 'not recorded';

export function pad2(n) { return String(n).padStart(2, '0'); }

/** An instant, in UTC, labelled: "YYYY-MM-DD HH:MM UTC". */
export function fmtTime(iso, withSeconds) {
  if (!iso) return NO_TIME;
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  const clock = pad2(d.getUTCHours()) + ':' + pad2(d.getUTCMinutes())
    + (withSeconds ? ':' + pad2(d.getUTCSeconds()) : '');
  return d.getUTCFullYear() + '-' + pad2(d.getUTCMonth() + 1) + '-'
    + pad2(d.getUTCDate()) + ' ' + clock + ' UTC';
}

/** A calendar day: "14 Dec 2025".
 *
 *  A bare "YYYY-MM-DD" is formatted from its own digits and never goes through `Date`, which
 *  reads it as midnight UTC, so any local-zone formatting west of Greenwich gives the day
 *  before. An instant (or epoch milliseconds, which the timeline passes) gives its UTC day. */
export function fmtDate(value) {
  if (value === null || value === undefined || value === '') return NO_TIME;
  const bare = typeof value === 'string'
    && /^(\d{4})-(\d{2})-(\d{2})$/.exec(value);
  if (bare) {
    const m = Number(bare[2]);
    if (m < 1 || m > 12) return value;
    return Number(bare[3]) + ' ' + MONTHS[m - 1] + ' ' + bare[1];
  }
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return String(value);
  return d.getUTCDate() + ' ' + MONTHS[d.getUTCMonth()] + ' '
    + d.getUTCFullYear();
}

/** A stored value that may be day-precision: a day when it sits on a UTC day boundary, an
 *  instant otherwise.
 *
 *  `intervalFrom` writes `valid_from` as 00:00:00Z and an inclusive `valid_to` as 23:59:59Z,
 *  and seeded `observed_at` values are midnight UTC, so "00:00 UTC" there would be false
 *  precision. An observation at exactly midnight loses only its clock time, never its day: the
 *  "Observed at" field is read as UTC (`observedAtUtc`), so a typed 00:00 is 00:00Z that day. */
export function fmtWhen(iso) {
  if (!iso) return NO_TIME;
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  const h = d.getUTCHours(), m = d.getUTCMinutes(), s = d.getUTCSeconds();
  const boundary = (h === 0 && m === 0 && s === 0)
    || (h === 23 && m === 59 && s === 59);
  return boundary ? fmtDate(iso) : fmtTime(iso);
}

/** A validity interval as one phrase, both ends shown, so a tie ended with `valid_to` (as the
 *  Retire dialog advises) never reads as open. */
export function fmtInterval(from, to) {
  if (!from && !to) return 'no validity interval recorded';
  if (from && to) return 'valid ' + fmtWhen(from) + ' to ' + fmtWhen(to);
  if (from) return 'valid from ' + fmtWhen(from) + ', no end recorded';
  return 'valid until ' + fmtWhen(to) + ', no start recorded';
}

/** The density timeline's axis labels. Kept as a name because the graph
 *  region calls it; it is now the same UTC day as everything else. */
export function fmtDay(ms) { return fmtDate(ms); }

/* The placeholders below say what is missing rather than printing a dash: a size or a hash the
   record does not carry, an account or element with no id, a number that did not arrive as one. */
export function fmtBytes(n) {
  if (!Number.isFinite(n)) return 'size ' + NO_VALUE;
  const u = ['B', 'KiB', 'MiB', 'GiB'];
  let i = 0, v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i += 1; }
  return (i === 0 ? v : v.toFixed(1)) + ' ' + u[i];
}

export function shortHash(h) { return h ? h.slice(0, 16) + '…' : NO_VALUE; }

export function shortId(id) { return id ? id.slice(0, 8) : 'unknown'; }

export function num(v, dp) {
  const n = Number(v);
  if (!Number.isFinite(n)) return 'not computed';
  return dp === undefined ? String(n) : n.toFixed(dp);
}

export function ordinal(n) {
  const s = ['th', 'st', 'nd', 'rd'];
  const v = n % 100;
  return n + (s[(v - 20) % 10] || s[v] || s[0]);
}

/* ── API layer ────────────────────────────────────────────────────────── */

export class ApiError extends Error {
  constructor(status, title, detail) {
    super(title);
    this.status = status;
    this.title = title;
    this.detail = detail || '';
  }
}

/* ── case-switch resets ───────────────────────────────────────────────── */

/* Every pane that shows case-scoped data registers a reset here, in its own region of this
 * file, and both ways of leaving a case run them all, so no pane shows the previous case's
 * results under the new case's header.
 *
 * `state.caseSeq` increments on every switch. An async read takes a token before it awaits and
 * drops its result when `caseChanged(token)` says so: comparing `state.caseId` alone misses
 * A -> B -> A, where the stale reply from the first visit lands on the second. */
const CASE_SWITCH_RESETS = [];

export function onCaseSwitch(fn) { CASE_SWITCH_RESETS.push(fn); }

export function runCaseSwitchResets() {
  state.caseSeq = (state.caseSeq || 0) + 1;
  for (const fn of CASE_SWITCH_RESETS) {
    /* One pane's broken reset must not leave every later pane showing
       the old case, which is the failure this exists to prevent. */
    try { fn(); } catch (err) { console.error('case-switch reset failed', err); }
  }
}

export function caseToken() { return state.caseSeq || 0; }

export function caseChanged(token) { return token !== (state.caseSeq || 0); }

/** "1 day", "730 days": a retention period whose count is known. */
export function dayCount(n) {
  return countOf(n, 'day', 'days');
}

/** A count and its noun in agreement: "1 item of evidence", "3 items of
 *  evidence". The number is known when the line is written, so the noun is chosen for it. */
export function countOf(n, one, many) {
  return n + ' ' + (Number(n) === 1 ? one : many);
}

/** The word alone, chosen by the count as countOf chooses it: for a verb
 *  ("1 check needs", "3 checks need"), or for a noun whose count is
 *  printed some other way (grouped by toLocaleString, where "1.000" would
 *  read as one). countOf keeps its own copy of the rule because tests run
 *  it standalone. */
export function agree(n, one, many) {
  return Number(n) === 1 ? one : many;
}

export async function copyText(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
    const was = btn.textContent;
    btn.textContent = 'Copied';
    btn.classList.add('is-ok');
    setTimeout(() => { btn.textContent = was; btn.classList.remove('is-ok'); },
      1200);
  } catch (_e) {
    btn.textContent = 'Ctrl+C';
  }
}
