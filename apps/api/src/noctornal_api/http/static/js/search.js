/* Case search, the matching mode and similar-wording search. */

import {
  $, ApiError, agree, caseChanged, caseToken, clear, countOf, edgeTypeName, el, fmtTime, hueClass,
  labelClass, onCaseSwitch, setMsg, show, state, typeName, visibleText,
} from './core.js';
import { api, cpath, fail } from './api.js';
import { closeClause, refusalText } from './failures.js';
import { listWords, selectTab } from './cases.js';
import { focusEvidence } from './evidence.js';
import {
  edgeById, jumpToEntity, relTieCache, selectEdge, showCardWhenLoaded, viaLine,
} from './inspector.js';
import { basisName } from './claims.js';
import { resetPalSel } from './palette.js';
import { clearDeceptionSearch, searchDeceptionRecords } from './deception.js';

/* ── search ───────────────────────────────────────────────────────────── */

/* The first page, and the server's cap (`le=200` in routers/search.py).
   The pane asks for the first page and offers the rest on request rather
   than drawing two hundred buttons for every query. */
const SEARCH_FIRST = 50;

const SEARCH_MAX = 200;

/* Every search and every case switch takes a new number. A reply for an
   older number belongs to a query the analyst has replaced, or to a case
   they have left, and is dropped rather than drawn. */
let searchSeq = 0;

/* Per column: the box it fills, what a hit is called, how a hit is drawn, what to say when
   nothing matched, and what to say when the caller may not search that kind at all. The empty
   text suggests the next move, because a bare "No matches." reads as "this is not in the case".
   Each column reads its own route, so each has its own total and its own "show more". */
const SEARCH_COLUMNS = {
  nodes: {
    box: 'search-nodes', one: 'entity', many: 'entities',
    none: 'No entities match. Try a shorter fragment of the name, handle '
      + 'or selector value.',
    row: (hit, q) => hitButton(hit, q, 'nodes', () => jumpToEntity(hit.id)),
  },
  evidence: {
    box: 'search-evidence', one: 'exhibit', many: 'exhibits',
    none: 'No exhibits match. Try one word of the title, or a shorter '
      + 'fragment of it.',
    refused: 'Searching exhibits needs evidence.read on this case.',
    row: (hit, q) => hitButton(hit, q, 'evidence', () => focusEvidence(hit.id)),
  },
  documents: {
    box: 'search-documents', one: 'document', many: 'documents',
    none: 'No collected documents match. Documents are every source\'s, '
      + 'not only this case\'s, so a match here may belong to another case '
      + 'as well.',
    row: (hit) => documentHit(hit),
  },
  assertions: {
    box: 'search-assertions', one: 'assertion', many: 'assertions',
    none: 'No live assertions match. Try a word of a rationale, part of '
      + 'the title of an exhibit a claim cites, or a grading such as C3.',
    row: (hit) => assertionHit(hit),
  },
};

const SEARCH_KINDS = Object.keys(SEARCH_COLUMNS);

function searchPath(kind, q, limit) {
  return cpath('/search/' + kind + '?with_total=true&limit=' + limit
    + '&q=' + encodeURIComponent(q));
}

export async function runSearch(event) {
  event.preventDefault();
  const q = $('search-q').value.trim();
  if (!q) return;
  // A similarity mode compares passages, by POST.
  const mode = searchMode();
  if (mode !== 'text') { runSimilarSearch(q, mode); return; }
  const token = caseToken();
  const seq = ++searchSeq;
  for (const kind of SEARCH_KINDS) {
    const box = $(SEARCH_COLUMNS[kind].box);
    clear(box);
    box.appendChild(el('p', 'help', 'Searching…'));
  }
  /* The case the results belong to, named on screen, so a screenshot or a
     shared screen says which case file they came from. */
  const code = state.caseRec ? state.caseRec.code : 'this case';
  setMsg($('search-scope'), 'Results for "' + visibleText(q) + '" in ' + code + '.');
  /* CR18: allSettled, so one column's failure does not blank the others.
     The calls share the `search` rate-limit meter and race it, so a 429 on
     one is ordinary. Before CR18 it cleared every box and reported a
     single error, losing results that had already arrived. */
  /* Deception records: their own block and staleness (Deception section). */
  searchDeceptionRecords(q).catch(fail);
  const settled = await Promise.allSettled(
    SEARCH_KINDS.map((kind) => api(searchPath(kind, q, SEARCH_FIRST))));
  if (caseChanged(token) || seq !== searchSeq) return;
  SEARCH_KINDS.forEach((kind, i) => {
    showSearchColumn($(SEARCH_COLUMNS[kind].box), kind, settled[i], q);
  });
}

/** Put a query into the Search pane and run it: the command palette's "Search this case for"
 *  row. The palette jumps to names, and a miss there is not a miss here. */
export function searchCaseFor(q) {
  selectTab('search');
  const box = $('search-q');
  box.value = q;
  box.focus();
  runSearch({ preventDefault() {} });
}

function showSearchColumn(box, kind, settled, q) {
  if (settled.status === 'fulfilled') renderHits(box, kind, settled.value, q);
  else if (SEARCH_COLUMNS[kind].refused && settled.reason instanceof ApiError
           && settled.reason.status === 403) {
    notSearched(box, refusalText(settled.reason, SEARCH_COLUMNS[kind].refused));
  } else searchProblem(box, settled.reason);
}

/* A kind the caller may not search says so in its column, never "No matches.": "nothing here"
   and "you were not allowed to look" need opposite responses. */
function notSearched(box, why) {
  clear(box);
  box.appendChild(el('p', 'empty not-searched', 'Not searched. ' + why));
}

/* A failed column says so in the column. An empty box after "Searching…"
   reads as "no matches", which is the one wrong answer a search pane can
   give without anyone noticing. */
function searchProblem(box, err) {
  clear(box);
  const why = err instanceof ApiError ? (err.detail || err.title) : '';
  box.appendChild(el('p', 'form-error',
    why ? 'Search failed: ' + why : 'Search failed.'));
  if (!(err instanceof ApiError && err.status >= 400 && err.status < 500)) fail(err);
}

function renderHits(box, kind, page, q) {
  const column = SEARCH_COLUMNS[kind];
  clear(box);
  /* The server's own sentence, which names the roles that read the kind
     (routers/search.py `not_searched`). */
  if (page && page.not_searched) {
    box.appendChild(el('p', 'empty not-searched', page.not_searched));
    return;
  }
  const hits = (page && page.hits) || [];
  const total = page && Number.isFinite(page.total) ? page.total : hits.length;
  if (!hits.length) { box.appendChild(el('p', 'empty', column.none)); return; }
  /* A partial list says so, or it reads as every entity matching the term. */
  box.appendChild(el('p', 'hit-count', hits.length < total
    ? 'Showing ' + hits.length + ' of ' + total + ' ' + column.many
      + ', best match first.'
    : total + ' ' + (total === 1 ? column.one : column.many) + '.'));
  const rows = document.createDocumentFragment();
  for (const hit of hits) rows.appendChild(column.row(hit, q));
  box.appendChild(rows);
  if (hits.length >= total) return;
  if (hits.length < SEARCH_MAX) {
    const more = el('button', 'btn small hit-more',
      'Show ' + (Math.min(total, SEARCH_MAX) === total ? 'all ' : 'the first ')
      + Math.min(total, SEARCH_MAX));
    more.type = 'button';
    more.addEventListener('click', () => moreHits(box, kind, q, more));
    box.appendChild(more);
  } else {
    box.appendChild(el('p', 'help', 'The server returns at most ' + SEARCH_MAX
      + '. Narrow the query to reach the rest.'));
  }
}

async function moreHits(box, kind, q, button) {
  const token = caseToken();
  const seq = searchSeq;
  button.disabled = true;
  button.textContent = 'Loading…';
  let settled;
  try {
    settled = { status: 'fulfilled', value: await api(searchPath(kind, q, SEARCH_MAX)) };
  } catch (err) {
    settled = { status: 'rejected', reason: err };
  }
  if (caseChanged(token) || seq !== searchSeq) return;
  showSearchColumn(box, kind, settled, q);
}

/* A hit row carries the type and TLP chips the inspector draws and a line saying what matched.
   The rank is not shown, since a bare decimal beside a name reads as a confidence; it only
   orders the list ("best match first"). */
function hitButton(hit, q, kind, onPick) {
  const b = el('button', 'hit');
  b.type = 'button';
  const main = el('span', 'hit-main');
  /* Search hits do not pass through `withSafeLabel` at landing, as the bulk loads do
     (loadCaseGraph), so the label and the selector value are made safe here: this is where an
     analyst clicks a name to decide which entity they are looking at. */
  main.appendChild(el('span', 'hit-label ' + labelClass(hit.node_type), visibleText(hit.label)));
  const via = kind === 'evidence' ? exhibitReason(hit)
    : (viaLine(hit, q) || nameReason(hit));
  main.appendChild(el('span', 'hit-via', via));
  b.appendChild(main);
  b.appendChild(hitChips(hit));
  b.addEventListener('click', onPick);
  return b;
}

/** The chips on a hit: an entity's type (in its hue, as on the canvas)
 *  and the TLP of whatever the hit is. */
function hitChips(hit) {
  const chips = el('span', 'hit-chips');
  if (hit.node_type) {
    chips.appendChild(el('span', 'chip type-chip ' + hueClass(hit.node_type),
      typeName(hit.node_type)));
  }
  if (hit.classification) {
    chips.appendChild(el('span', 'chip tlp-' + hit.classification,
      'TLP:' + hit.classification));
  }
  // A document's compartments, as labelChips draws a row's (L1).
  for (const c of hit.compartments || []) {
    chips.appendChild(el('span', 'chip compartment', visibleText(c)));
  }
  return chips;
}

/** Why an entity is here when no selector, merged record or attribute says so (see viaLine): its
 *  own name, or, for a query whose words are spread over several parts, each part that holds one,
 *  as the server names them (`attributes`, `label_part`). The last line is for a server that
 *  names no part, and claims neither. */
export function nameReason(hit) {
  if (hit.in_label) return 'via the name';
  const keys = (hit.attributes || []).map((k) => visibleText(k));
  if (keys.length) {
    return 'via ' + (hit.label_part ? 'the name and ' : '')
      + (keys.length === 1 ? 'attribute ' : 'attributes ') + listWords(keys);
  }
  return 'via its name or attributes';
}

/** Why an exhibit is here: its title, or the words inside it. */
function exhibitReason(hit) {
  return hit.in_label ? 'via the title' : 'via the description or extracted text';
}

/** A collected document. Not a button: there is nothing to open. The
 *  excerpt is what was collected, and the source URL is neither linked
 *  nor shown here, because following it from an analyst's own browser is
 *  the visit the collector exists to make instead (docs/19). */
function documentHit(d, noSimilar) {
  const card = el('div', 'hit hit-static');
  const main = el('span', 'hit-main');
  main.appendChild(el('span', 'hit-label', visibleText(d.label || 'Untitled document')));
  const where = [];
  if (d.source_name) where.push(visibleText(d.source_name));
  if (d.author_handle) where.push('by ' + visibleText(d.author_handle));
  where.push(d.posted_at ? 'posted ' + fmtTime(d.posted_at) : 'posting time not recorded');
  main.appendChild(el('span', 'hit-via', where.join(' · ')));
  if (d.excerpt) main.appendChild(el('span', 'hit-excerpt', visibleText(d.excerpt)));
  // Documents like this one, but not inside a Similar panel.
  if (!noSimilar) main.appendChild(similarControl('document', d.id));
  card.appendChild(main);
  card.appendChild(hitChips(d));
  return card;
}

/* What part of a claim matched (routers/search.py `matched_in`). */
function assertionReason(a) {
  if (a.matched_in === 'grading') return 'via the grading ' + a.grading;
  if (a.matched_in === 'rationale') return 'via the rationale';
  if (a.matched_in === 'exhibit') {
    return 'via the cited exhibit ' + visibleText(a.exhibit_title || '');
  }
  if (a.matched_in === 'reference') {
    return 'via the reference ' + visibleText(a.external_ref || '');
  }
  return 'via the claimed value';
}

/** A live claim, named by the element it holds up. A click opens that
 *  element and scrolls the inspector to the claim's card. */
function assertionHit(a) {
  const b = el('button', 'hit');
  b.type = 'button';
  const main = el('span', 'hit-main');
  const on = a.element_kind === 'edge'
    ? visibleText(a.element_label) + ' (' + edgeTypeName(a.edge_type) + ')'
    : visibleText(a.element_label);
  main.appendChild(el('span', 'hit-label', on));
  if (a.rationale) main.appendChild(el('span', 'hit-excerpt', visibleText(a.rationale)));
  main.appendChild(el('span', 'hit-via',
    basisName(a.basis) + ', ' + assertionReason(a)));
  b.appendChild(main);
  const chips = el('span', 'hit-chips');
  const grade = el('span', 'chip', a.grading);
  grade.title = 'Admiralty grading: source reliability ' + a.grading.charAt(0)
    + ', information credibility ' + a.grading.slice(1);
  chips.appendChild(grade);
  const conf = el('span', 'chip', a.confidence + ' confidence');
  conf.title = 'The confidence this claim was recorded at (ICD 203)';
  chips.appendChild(conf);
  chips.appendChild(el('span', 'chip tlp-' + a.classification,
    'TLP:' + a.classification));
  b.appendChild(chips);
  b.addEventListener('click', () => { openAssertionHit(a); });
  return b;
}

/** Open the element a claim holds up and bring its card into view. A tie
 *  beyond the first page of ties the console holds is fetched first, as
 *  the inspector's Relationships list fetches one (relTieCache). */
async function openAssertionHit(a) {
  const token = caseToken();
  if (a.element_kind === 'node') {
    jumpToEntity(a.element_id);
  } else {
    if (!edgeById(a.element_id) && !relTieCache.has(a.element_id)
        && a.src_node_id) {
      try {
        const list = await api(cpath('/edges?limit=2000&include_inferred=true'
          + '&node_id=' + encodeURIComponent(a.src_node_id)));
        if (caseChanged(token)) return;
        for (const x of list) relTieCache.set(x.id, x);
      } catch (err) {
        if (caseChanged(token)) return;
        fail(err);
        return;
      }
    }
    selectEdge(a.element_id);
    selectTab('graph');
  }
  const key = a.element_kind + ':' + a.element_id;
  showCardWhenLoaded(a.id, key, token, 0);
}

/* ── Similarity: the Match modes and the Similar panels ──────────────────
 *
 * Similar wording compares character patterns on this host; similar meaning asks an operator's
 * model server. Both are POSTs with the text in the body, so a pasted passage never enters a URL
 * or a log line (routers/similarity.py). The number the server returns is never printed: a hit
 * shows its band or its position and what the two texts share, because a bare 0.87 is either
 * over-trusted or ignored (docs/13). Beside every answer stands the sentence that similar text
 * is not the same author (invariant 2).
 */

const EMB = { status: null };

const NOT_THE_SAME_AUTHOR = 'Similar text is not the same author: one advert is '
  + 'reposted by many personas, and one author writes in many ways.';

const MIN_WORDING_CHARS = 20;

/** What this deployment offers, read once a session exists and again
 *  after an Administration, Embeddings action. Never throws: with no
 *  answer the modes stay hidden and a Similar button says what the server
 *  says when pressed. */
export async function loadEmbeddingStatus(force) {
  if (EMB.status && !force) return EMB.status;
  try {
    EMB.status = await api('/embeddings/status');
  } catch (_err) {
    EMB.status = null;
  }
  paintSearchModes();
  return EMB.status;
}

/** The Match mode chosen in the Search pane: text, wording or meaning. */
function searchMode() {
  const on = document.querySelector('input[name="search-mode"]:checked');
  return on ? on.value : 'text';
}

/** Show each similarity mode only when it can answer, and say what the
 *  modes do, with where the model is, in words. A mode that went away
 *  while chosen falls back to Exact words. */
function paintSearchModes() {
  const w = EMB.status ? EMB.status.wording : null;
  const m = EMB.status ? EMB.status.meaning : null;
  show($('search-mode-wording'), !!(w && w.query_available));
  show($('search-mode-meaning'), !!(m && m.query_available));
  const chosen = document.querySelector('input[name="search-mode"]:checked');
  if (chosen && chosen.closest('label').hidden) {
    document.querySelector('input[name="search-mode"][value="text"]').checked = true;
  }
  const parts = [];
  if (w && w.query_available) {
    parts.push('Similar wording compares character patterns, so it finds reposts, '
      + 'light edits and the same passage in another alphabet or spelling.');
  }
  if (m && m.query_available) {
    parts.push('Similar meaning asks the model ' + (m.endpoint_label || 'endpoint')
      + ' which texts say something alike in other words.');
  }
  if (parts.length) parts.push('Neither says who wrote them.');
  const help = $('search-similar-help');
  help.textContent = parts.join(' ');
  show(help, parts.length > 0);
}

/** The three columns similarity reads, each from its own POST route. */
const SIMILAR_COLUMNS = {
  documents: { path: '/search/documents/similar',
               one: 'collected document', many: 'collected documents',
               none: 'No collected document is close enough to show.' },
  evidence: { path: '/search/evidence/similar', one: 'exhibit', many: 'exhibits',
              none: 'No exhibit is close enough to show.' },
  assertions: { path: '/search/assertions/similar', one: 'live claim',
                many: 'live claims',
                none: 'No live claim is close enough to show.' },
};

async function runSimilarSearch(q, mode) {
  const token = caseToken();
  const seq = ++searchSeq;
  const code = state.caseRec ? state.caseRec.code : 'this case';
  setMsg($('search-scope'), (mode === 'wording' ? 'Similar wording' : 'Similar meaning')
    + ' to the passage typed, in ' + code + '.');
  notSearched($('search-nodes'),
    'Similarity compares text. Entities are found by Exact words.');
  notSearched($('search-deception'),
    'Deception records are found by Exact words.');
  const kinds = Object.keys(SIMILAR_COLUMNS);
  if (mode === 'wording' && q.length < MIN_WORDING_CHARS) {
    for (const kind of kinds) {
      notSearched($(SEARCH_COLUMNS[kind].box), 'Similar wording compares passages: '
        + 'type or paste at least 20 characters, or use Exact words.');
    }
    return;
  }
  for (const kind of kinds) {
    const box = $(SEARCH_COLUMNS[kind].box);
    clear(box);
    box.appendChild(el('p', 'help', 'Comparing…'));
  }
  const settled = await Promise.allSettled(kinds.map((kind) =>
    api(cpath(SIMILAR_COLUMNS[kind].path), { method: 'POST',
      json: { q: q, mode: mode, limit: 50 } })));
  if (caseChanged(token) || seq !== searchSeq) return;
  kinds.forEach((kind, i) => {
    const box = $(SEARCH_COLUMNS[kind].box);
    const got = settled[i];
    if (got.status === 'fulfilled') { similarHits(box, kind, got.value, mode); return; }
    const err = got.reason;
    if (err instanceof ApiError && err.status === 403 && SEARCH_COLUMNS[kind].refused) {
      notSearched(box, refusalText(err, SEARCH_COLUMNS[kind].refused));
    } else if (err instanceof ApiError && (err.status === 409 || err.status === 422)) {
      clear(box);
      box.appendChild(el('p', 'empty not-searched', err.detail || err.title));
    } else {
      searchProblem(box, err);
    }
  });
}

/** One similarity column: the hits in their order, what was compared,
 *  and the standing sentence. */
function similarHits(box, kind, page, mode) {
  const column = SIMILAR_COLUMNS[kind];
  clear(box);
  if (page && page.not_searched) {
    box.appendChild(el('p', 'empty not-searched', page.not_searched));
    return;
  }
  if (kind === 'evidence' && page && page.note) {
    box.appendChild(el('p', 'help', page.note));
  }
  const hits = (page && page.hits) || [];
  if (!hits.length) {
    box.appendChild(el('p', 'empty', column.none));
  } else {
    box.appendChild(el('p', 'hit-count', countOf(hits.length, column.one, column.many)
      + (mode === 'wording' ? ', closest wording first.' : ', nearest in meaning first.')));
  }
  for (const hit of hits) box.appendChild(similarHitCard(kind, hit, mode));
  const cover = similarCoverageLine(page ? page.coverage : null, column);
  if (cover) box.appendChild(cover);
  box.appendChild(el('p', 'help similar-note', NOT_THE_SAME_AUTHOR));
}

/** A similarity hit: the kind's own row, with its band or position and
 *  what the two texts share. Never the number. */
function similarHitCard(kind, hit, mode, inPanel) {
  let card;
  if (kind === 'documents') {
    card = documentHit(hit, inPanel);
  } else if (kind === 'evidence') {
    card = el('button', 'hit');
    card.type = 'button';
    const main = el('span', 'hit-main');
    main.appendChild(el('span', 'hit-label', visibleText(hit.label || 'Untitled exhibit')));
    if (hit.description) {
      main.appendChild(el('span', 'hit-excerpt', visibleText(hit.description)));
    }
    card.appendChild(main);
    card.appendChild(hitChips(hit));
    card.addEventListener('click', () => focusEvidence(hit.id));
  } else {
    card = assertionHit(hit);
    const via = card.querySelector('.hit-via');
    if (via) via.textContent = basisName(hit.basis);
  }
  const main = card.querySelector('.hit-main');
  const shared = sharedTermsLine(hit);
  if (shared && main) main.appendChild(shared);
  const chips = card.querySelector('.hit-chips');
  if (chips) chips.insertBefore(bandChip(hit, mode), chips.firstChild);
  return card;
}

function bandChip(hit, mode) {
  if (mode === 'wording') {
    const chip = el('span', 'chip band-chip', hit.band || 'similar');
    chip.title = 'How much of the wording the two texts share: near duplicate, '
      + 'much of the same wording, or some shared wording.';
    return chip;
  }
  const chip = el('span', 'chip band-chip', 'Position ' + hit.position);
  chip.title = 'Its place in the list the model ranked by meaning. Read what they '
    + 'share before relying on it.';
  return chip;
}

/** "Both mention vendor42@exploit.im. Shared phrase: "pay bank transfer".
 *  Shared words: escrow, fullz." Or null when they share nothing named. */
function sharedTermsLine(hit) {
  const parts = [];
  const selectors = (hit.shared_selectors || []).map((s) => visibleText(s.value));
  if (selectors.length) parts.push('Both mention ' + listWords(selectors) + '.');
  const phrases = (hit.shared_phrases || []).map((p) => '"' + visibleText(p) + '"');
  if (phrases.length) {
    parts.push(agree(phrases.length, 'Shared phrase', 'Shared phrases') + ': '
      + phrases.join(', ') + '.');
  }
  const words = (hit.shared_words || []).map((w) => visibleText(w));
  if (words.length) parts.push('Shared words: ' + words.join(', ') + '.');
  return parts.length ? el('span', 'shared-terms', parts.join(' ')) : null;
}

export function grouped(n) {
  return Number(n || 0).toLocaleString('en-GB');
}

/** "Compared with 12,030 of the 12,041 collected documents you can read.
 *  9 wait to be embedded and 2 are withheld from the model endpoint by
 *  their label." Figures at the reader's own labels, from the server. */
export function similarCoverageLine(cov, column) {
  if (!cov) return null;
  if (!cov.readable) {
    return el('p', 'coverage-line', 'There are no ' + column.many + ' you can read '
      + 'to compare.');
  }
  let text = 'Compared with ' + grouped(cov.embedded) + ' of the '
    + grouped(cov.readable) + ' ' + agree(cov.readable, column.one, column.many)
    + ' you can read.';
  const more = [];
  if (cov.pending) {
    more.push(grouped(cov.pending) + ' ' + agree(cov.pending, 'waits', 'wait')
      + ' to be embedded');
  }
  if (cov.failed) {
    more.push(grouped(cov.failed) + ' failed and ' + agree(cov.failed, 'is', 'are')
      + ' tried again');
  }
  if (cov.withheld) {
    more.push(grouped(cov.withheld) + ' ' + agree(cov.withheld, 'is', 'are')
      + ' withheld from the model endpoint by ' + agree(cov.withheld, 'its', 'their')
      + ' label or content');
  }
  if (cov.excluded) {
    more.push(grouped(cov.excluded) + ' ' + agree(cov.excluded, 'is', 'are')
      + ' victim data, which is never embedded');
  }
  if (cov.empty) {
    more.push(grouped(cov.empty) + ' ' + agree(cov.empty, 'has', 'have')
      + ' nothing to compare');
  }
  /* A claim whose row is owed to material it cites that this reader cannot read is counted
     here, with no reason, because any reason would describe that material. */
  if (cov.not_compared) {
    more.push(grouped(cov.not_compared) + ' cannot be compared');
  }
  if (more.length) text += ' ' + closeClause(listWords(more));
  return el('p', 'coverage-line', text);
}

/** Which similarity an item can be compared by here. */
function similarSpaces() {
  const s = EMB.status;
  const out = [];
  if (!s || (s.wording && s.wording.similar_available)) out.push('wording');
  if (s && s.meaning && s.meaning.similar_available) out.push('meaning');
  return out;
}

const SIMILAR_NOUNS = { document: 'Documents', evidence: 'Exhibits',
                        assertion: 'Claims' };

/** A Similar button and the panel it opens under its item. `kind` is
 *  document, evidence or assertion. Hidden when nothing here can compare
 *  it. */
export function similarControl(kind, id) {
  const wrap = el('div', 'similar-control');
  const btn = el('button', 'btn ghost small', 'Similar');
  btn.type = 'button';
  btn.title = 'Items worded or meaning something alike. Similar text is not the '
    + 'same author.';
  btn.setAttribute('aria-expanded', 'false');
  const panel = el('div', 'similar-panel');
  panel.hidden = true;
  panel.setAttribute('role', 'region');
  panel.setAttribute('aria-label', 'Similar ' + SIMILAR_NOUNS[kind].toLowerCase());
  btn.addEventListener('click', (e) => {
    e.stopPropagation();
    if (!panel.hidden) {
      show(panel, false);
      btn.setAttribute('aria-expanded', 'false');
      return;
    }
    btn.setAttribute('aria-expanded', 'true');
    loadSimilarPanel(kind, id, panel, { space: similarSpaces()[0] || 'wording',
                                        versions: false });
  });
  show(btn, similarSpaces().length > 0);
  wrap.appendChild(btn);
  wrap.appendChild(panel);
  return wrap;
}

/** Fill a Similar panel: its heading, a switch when both modes can
 *  compare the item, the hits, the earlier versions of a document on
 *  request, what was compared, and the standing sentence. A refusal is
 *  the server's sentence, in the panel. */
async function loadSimilarPanel(kind, id, panel, opts) {
  const token = caseToken();
  clear(panel);
  panel.appendChild(el('p', 'help', 'Comparing…'));
  show(panel, true);
  let body;
  try {
    body = await api(kind === 'document'
      ? '/collection/documents/' + encodeURIComponent(id) + '/similar'
      : cpath('/' + (kind === 'evidence' ? 'evidence' : 'assertions') + '/'
        + encodeURIComponent(id) + '/similar'), { method: 'POST',
      json: { space: opts.space, limit: 10, include_versions: !!opts.versions } });
  } catch (err) {
    if (kind !== 'document' && caseChanged(token)) return;
    clear(panel);
    panel.appendChild(el('p', err instanceof ApiError && err.status === 409
      ? 'empty not-searched' : 'form-error',
      refusalText(err, 'Similar items could not be read.')));
    return;
  }
  if (kind !== 'document' && caseChanged(token)) return;
  clear(panel);
  panel.appendChild(el('h3', 'h-sm', SIMILAR_NOUNS[kind] + ' with similar '
    + (opts.space === 'wording' ? 'wording' : 'meaning')));
  const spaces = similarSpaces();
  if (spaces.length > 1) {
    const sw = el('div', 'similar-switch');
    sw.setAttribute('role', 'radiogroup');
    sw.setAttribute('aria-label', 'Compare by');
    const name = 'similar-space-' + kind + '-' + id;
    for (const space of spaces) {
      const label = el('label', 'search-mode-opt');
      const radio = el('input');
      radio.type = 'radio';
      radio.name = name;
      radio.value = space;
      radio.checked = space === opts.space;
      radio.addEventListener('change', () => loadSimilarPanel(kind, id, panel,
        { space: space, versions: opts.versions }));
      label.appendChild(radio);
      label.appendChild(document.createTextNode(space === 'wording'
        ? ' Similar wording' : ' Similar meaning'));
      sw.appendChild(label);
    }
    panel.appendChild(sw);
  }
  if (body.query_embedded_now) {
    panel.appendChild(el('p', 'help', 'Embedded just now to compare it.'));
  }
  const hits = body.hits || [];
  const columnKind = kind === 'document' ? 'documents'
    : kind === 'evidence' ? 'evidence' : 'assertions';
  if (!hits.length) panel.appendChild(el('p', 'empty', SIMILAR_COLUMNS[columnKind].none));
  for (const hit of hits) {
    panel.appendChild(similarHitCard(columnKind, hit, opts.space, true));
  }
  if (kind === 'document') {
    const label = el('label', 'search-mode-opt');
    const box = el('input');
    box.type = 'checkbox';
    box.checked = !!opts.versions;
    box.addEventListener('change', () => loadSimilarPanel(kind, id, panel,
      { space: opts.space, versions: box.checked }));
    label.appendChild(box);
    label.appendChild(document.createTextNode(' Show earlier versions'));
    panel.appendChild(label);
  }
  if (kind === 'evidence' && body.note) panel.appendChild(el('p', 'help', body.note));
  const cover = similarCoverageLine(body.coverage, SIMILAR_COLUMNS[columnKind]);
  if (cover) panel.appendChild(cover);
  panel.appendChild(el('p', 'help similar-note', NOT_THE_SAME_AUTHOR));
}

/* The Search pane, and the palette's selector lookup, read under the
 * ceiling too: /search/nodes, /search/evidence and /search/selectors all
 * honour a grant on their case. So when the grant changes, a search still in flight is
 * retired, the one on screen is asked again under the new ceiling, and the palette's short
 * cache goes. */
export function refreshSearchForGlass() {
  searchSeq += 1;
  resetPalSel();
  const q = $('search-q').value.trim();
  if (q && $('search-scope').textContent) {
    runSearch({ preventDefault() {} });
    return;
  }
  clear($('search-nodes'));
  clear($('search-evidence'));
  clearDeceptionSearch();
  setMsg($('search-scope'), '');
}

/** Registers what this module hooks into the case switch, once every module is loaded. */
export function registerSearch() {
  /* A case switch clears the query and the hits: they belong to the case being left. */
  onCaseSwitch(() => {
    searchSeq += 1;
    $('search-q').value = '';
    clear($('search-nodes'));
    clear($('search-evidence'));
    clear($('search-documents'));
    clear($('search-assertions'));
    setMsg($('search-scope'), '');
  });

  onCaseSwitch(() => { loadEmbeddingStatus(); });
}
