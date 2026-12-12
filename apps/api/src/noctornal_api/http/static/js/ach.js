/* Analysis of competing hypotheses. */

import {
  $, ApiError, BASES, CREDIBILITY, RELIABILITY, agree, caseChanged, caseToken, clear, countOf, el,
  fmtTime, onCaseSwitch, opts, setMsg, shortId, show, state, visibleText, withSafeLabel,
} from './core.js';
import { api, cpath, fail, inlineProblem } from './api.js';
import {
  clearLoadFailure, closeClause, listPending, listRefused, refusalText, roleWords, showEmptyState,
  showLoadFailure,
} from './failures.js';
import { selectTab } from './cases.js';
import { edgeById, labelOf, selectEdge, selectNode } from './inspector.js';
import { ASSERT_PAGE } from './claims.js';
import { fact } from './shared.js';

/* --- ACH (docs/13 tier 2) ----------------------------------------------
 *
 * The ranking is by INCONSISTENCY, ascending. That is the whole method and
 * it is counter-intuitive enough that the UI has to say so before it shows
 * a number: the hypothesis that survives is the one with the least
 * evidence AGAINST it, not the most for it. Ranking by support ranks
 * whichever theory the team has been collecting for longest, which is the
 * bias ACH exists to defeat. So `refute_first` is given equal billing with
 * `least_inconsistent`: a matrix that only says which hypothesis is winning
 * gets read as a scoreboard.
 *
 * Each hypothesis is numbered by the order it was written, never by rank, so "H2" means the
 * same theory before and after a save.
 */

const STANCE_CLASS = {
  '-2': 'st-cc', '-1': 'st-c', '0': 'st-n', '1': 'st-s', '2': 'st-ss',
};

/* The stances the router accepts: `StanceBody.stance` is `Field(ge=-2,
   le=2)` in routers/ach.py and `ach.STANCE_LABEL` names the same five.
   Named ONCE here so `test_ui_invariants` can hold the three copies to
   each other; the wording on screen comes from the response's
   `stance_scale`, so the label is the service's and not a fourth copy. */
const ACH_STANCES = [-2, -1, 0, 1, 2];

/* The statuses the router's `set_status` accepts, with what each one
   does to the matrix and the report. REJECTED and SUPERSEDED leave the
   ranking; REJECTED stays in the report, SUPERSEDED does not (reports.py
   prints every status but SUPERSEDED). */
const ACH_STATUS = [
  ['PROPOSED', 'Proposed', 'Put it back in play',
   'A live competitor with no verdict on it.'],
  ['ACCEPTED', 'Accepted', 'Accept it',
   'The team works from it. The matrix still ranks it against the rest: '
   + 'ACH eliminates, it does not prove.'],
  ['DISPUTED', 'Disputed', 'Mark it disputed',
   'Contested within the team. Still a live competitor.'],
  ['REJECTED', 'Rejected', 'Reject it',
   'Ruled out. It leaves the ranking and stays in the record and the '
   + 'report with the reason, because what was ruled out is a finding.'],
  ['SUPERSEDED', 'Superseded', 'Mark it superseded',
   'Replaced, for example by a better worded hypothesis. It leaves the '
   + 'ranking and the report and stays in the record.'],
];

const ACH_STATUS_CHIP = {
  PROPOSED: 'subtle', ACCEPTED: '', DISPUTED: 'warn', REJECTED: 'subtle',
  SUPERSEDED: 'subtle',
};

export async function loadAch() {
  if (!state.caseId) return;
  const q = $('ach-rejected').checked ? '?include_rejected=true' : '';
  const token = caseToken();
  listPending('ach-ranking', 'ach-empty');
  let body;
  try {
    body = await api(cpath('/ach') + q);
  } catch (err) {
    if (caseChanged(token)) return;
    if (err instanceof ApiError && err.status === 403) {
      clear($('ach-ranking'));
      listRefused('ach-empty', roleWords(
        'An ACH matrix is an analytical product with a conclusion in it, '
        + 'so reading one needs report.generate, not only access to the '
        + 'case.'));
      return;
    }
    /* The previous matrix must not stand as this case's conclusions. */
    state.ach = null;
    clear($('ach-ranking'));
    clear($('ach-matrix'));
    clear($('ach-warnings'));
    $('ach-counts').textContent = '';
    showLoadFailure('ach-empty', "This case's ACH matrix", err, loadAch);
    fail(err);
    return;
  }
  if (caseChanged(token)) return;
  clearLoadFailure('ach-empty');
  /* The line's own words, not the refusal an earlier read left in it. */
  showEmptyState('ach-empty', body.hypotheses.length === 0);
  state.ach = body;
  rememberAchEvidence(body);
  $('ach-method').textContent = body.method || '';
  $('ach-method-box').hidden = !body.method;
  renderAchWarnings(body);
  renderAchRanking(body);
  renderAchMatrix(body);
  const live = body.hypotheses.filter((h) => !h.retired).length;
  const out = body.hypotheses.length - live;
  const replaced = body.evidence.filter((e) => e.stale).length;
  $('ach-counts').textContent =
    countOf(live, 'hypothesis', 'hypotheses')
    + (out ? ' (and ' + out + ' ruled out)' : '') + ' · '
    + countOf(body.evidence.length, 'item of evidence', 'items of evidence')
    + (replaced ? ' (' + replaced + ' replaced)' : '');
}

function renderAchWarnings(body) {
  const box = $('ach-warnings');
  clear(box);
  const withheld = achWithheldText(body.withheld);
  if (withheld) box.appendChild(el('p', 'help warn', withheld));
  for (const w of body.warnings || []) {
    box.appendChild(el('p', 'help warn', w));
  }
}

/** What the matrix left out for this reader, in words, or '' when nothing
 *  was or the case says nothing about it.
 *
 *  Without it a withheld cell reads as blank, and a hypothesis can look least inconsistent
 *  because the evidence against it is above the reader. The server decides what may be said,
 *  as it does for the graph's INCOMPLETE chip: nothing (no key), that something was, or how
 *  many items. Never which, never where. Pure. */
function achWithheldText(w) {
  if (!w || !w.incomplete) return '';
  const n = Number(w.evidence);
  const what = Number.isFinite(n) && n > 0
    ? countOf(n, 'item of evidence', 'items of evidence') + ' in this case\'s '
      + 'matrix ' + agree(n, 'rests', 'rest')
    : 'Some of the evidence in this case\'s matrix rests';
  const it = Number.isFinite(n) && n > 0 ? agree(n, 'It is', 'They are') : 'It is';
  return what + ' on material above your clearance or outside your '
    + 'compartments. ' + it + ' left out of every cell and every score here, '
    + 'so a blank cell may be one you cannot see, and a hypothesis may have '
    + 'more against it than this matrix shows.';
}

/** A hypothesis's key: "H" and the number the router gives it from the
 *  order the case's hypotheses were written. Never the rank, which a save can reorder under
 *  the analyst scoring it. */
function achKey(h) {
  return 'H' + h.number;
}

/** The matrix's columns: every hypothesis shown, in number order, so a
 *  column stays where it is whatever the ranking does. */
function achColumns(body) {
  return (body.hypotheses || []).slice()
    .sort((a, b) => (a.number || 0) - (b.number || 0));
}

/** A weighted score as the ranking prints it. Two decimals, because at one a C3 stance's 0.49
 *  reads "0.5" and an F6 one's 0.04 reads "0.0", the same mark as a hypothesis with nothing
 *  against it. */
function achNum(x) {
  const n = Number(x) || 0;
  if (n > 0 && n < 0.005) return 'under 0.01';
  return n.toFixed(2);
}

function renderAchRanking(body) {
  const box = $('ach-ranking');
  clear(box);
  show($('ach-empty'), body.hypotheses.length === 0);
  if (!body.hypotheses.length) return;

  let ruledOut = false;
  for (const h of body.hypotheses) {
    if (h.retired && !ruledOut) {
      ruledOut = true;
      box.appendChild(el('h3', 'h-xs ach-retired-head',
        'Ruled out: shown for the record, not ranked'));
    }
    box.appendChild(achCard(h, body));
  }

  /* `refute_first` is an assertion id, not a hypothesis id (ach.py: "the most diagnostic item
     that some live hypothesis has not yet been scored against"). It is said here, under the
     ranking it could change, and marked on its row in the matrix. */
  const next = achNextTest(body);
  if (next) {
    const line = el('p', 'help ach-next');
    line.appendChild(el('span', 'chip warn', 'next test'));
    /* An unfinished row's diagnosticity is unknown, so it is not called "the most diagnostic
       item". */
    line.appendChild(document.createTextNode(' Score ' + next.label
      + ' against ' + achAnd(next.missing) + '. ' + (next.is_incomplete
        ? 'Its row is unfinished.'
        : 'It is the most diagnostic item with a blank cell.')));
    /* One click to the first blank cell. `case-write`: it opens the stance chooser for a write
       a read-only case refuses. The line itself stays: it is analysis. */
    const go = el('button', 'btn small ach-next-go case-write', 'Score it now');
    go.type = 'button';
    go.addEventListener('click', () => openStanceChooser(
      { assertion_id: next.assertion_id, label: next.label },
      next.first, undefined, go));
    line.appendChild(document.createTextNode(' '));
    line.appendChild(go);
    box.appendChild(line);
  }
}

/** "H2", "H2 and H3", "H1, H2 and H3". */
function achAnd(keys) {
  return keys.length > 1
    ? keys.slice(0, -1).join(', ') + ' and ' + keys[keys.length - 1]
    : (keys[0] || '');
}

/** One ranking card: the inconsistency LABELLED as evidence against, the
 *  column key, the status and confidence, and the verbs. */
function achCard(h, body) {
  const card = el('div', 'card row-card' + (h.retired ? ' ach-retired' : ''));
  const head = el('div', 'row-head');
  /* Inconsistency first and in the score slot, because that is what the list is ordered by.
     `against`, not the shared `hot`: `hot` is the accent of the "least inconsistent" chip and
     the "strongly consistent" cells, while evidence against is the matrix's red. And it says
     so in a word, since a bare number in red still reads as a score to beat. */
  const score = el('span', 'score ach-score'
    + (h.inconsistency > 0 ? ' against' : ''),
  'against ' + achNum(h.inconsistency));
  score.title = 'Inconsistency: the weighted evidence AGAINST this '
    + 'hypothesis. Lower survives. This is what the ranking uses.';
  head.appendChild(score);
  /* The matrix heads its columns with the same key, and a column header's statement is only
     in its tooltip, which a printed or captured page never shows. */
  const key = el('span', 'ach-hkey', achKey(h));
  key.setAttribute('aria-label', 'Column ' + achKey(h) + ' in the matrix');
  head.appendChild(key);
  head.appendChild(el('span', 'row-title', h.statement));
  if (String(h.id) === body.least_inconsistent) {
    const chip = el('span', 'chip ok', 'least inconsistent');
    chip.title = 'Survives best. NOT "proven": ACH eliminates, it does '
      + 'not confirm.';
    head.appendChild(chip);
  }
  const status = h.status || (body.statuses || {})[String(h.id)] || 'PROPOSED';
  head.appendChild(el('span', 'chip ' + (ACH_STATUS_CHIP[status] || ''),
    status));
  card.appendChild(head);

  const facts = el('div', 'facts');
  facts.appendChild(fact('support', achNum(h.support), 'muted'));
  facts.appendChild(fact('assessed', h.assessed));
  if (h.unassessed) {
    const f = fact('NOT assessed', h.unassessed, 'warn');
    f.title = 'Evidence nobody has taken a position on against this '
      + 'hypothesis. An unassessed cell is not a neutral one.';
    facts.appendChild(f);
  }
  if (h.confidence) facts.appendChild(fact('confidence', h.confidence));
  card.appendChild(facts);
  if (h.status_note) {
    const word = (ACH_STATUS.find((s) => s[0] === status) || [0, status])[1];
    card.appendChild(el('p', 'why', word + ': ' + h.status_note
      + (h.status_by_name ? ' (' + h.status_by_name
        + (h.status_at ? ', ' + fmtTime(h.status_at) : '') + ')' : '')));
  }

  const actions = el('div', 'row-actions');
  /* `case-write`: both change the hypothesis, which a read-only case refuses, so
     applyCaseReadOnly turns them off. */
  const change = el('button', 'btn small case-write', 'Status…');
  change.type = 'button';
  change.setAttribute('aria-label', 'Change the status of ' + achKey(h));
  change.addEventListener('click', () => openHypothesisStatus(h, change));
  actions.appendChild(change);
  /* Rewording is for a live hypothesis nothing has been scored against:
     once a stance exists it was judged against these words, and a ruled
     out one is kept as it was ruled out. The router refuses both, so the
     button is not offered. */
  if (!h.assessed && !h.retired) {
    const reword = el('button', 'btn small case-write', 'Reword…');
    reword.type = 'button';
    reword.setAttribute('aria-label', 'Reword ' + achKey(h));
    reword.addEventListener('click', () => openHypothesisReword(h, reword));
    actions.appendChild(reword);
  }
  card.appendChild(actions);
  return card;
}

/** The evidence row `refute_first` names, its label made safe, with the
 *  keys of the live hypotheses it has not been scored against and the
 *  first of them; or null. */
function achNextTest(body) {
  if (!body || !body.refute_first) return null;
  const row = (body.evidence || []).find(
    (e) => String(e.assertion_id) === String(body.refute_first));
  if (!row) return null;
  const scored = new Set((body.cells || [])
    .filter((c) => String(c.assertion_id) === String(row.assertion_id))
    .map((c) => String(c.hypothesis_id)));
  const blank = achColumns(body)
    .filter((h) => !h.retired && !scored.has(String(h.id)));
  if (!blank.length) return null;
  return Object.assign({}, withSafeLabel(row), {
    label: achSubject(row), missing: blank.map(achKey), first: blank[0],
  });
}

/** What a row is about, as a reader would say it: the entity, or both ends of the tie and its
 *  type, since a tie's type alone does not tell identical rows apart. Every part is made
 *  visible, since a label is a handle an attacker chose. */
function achSubject(e) {
  if (e.kind === 'edge' && (e.src_label || e.dst_label)) {
    return visibleText(e.src_label) + ' → '
      + visibleText(e.edge_type_name || e.edge_type) + ' → '
      + visibleText(e.dst_label);
  }
  return visibleText(e.subject_label || e.label);
}

/** What the row's assertion claims: its rationale, or the attribute it
 *  sets; a sentence saying there is neither rather than a blank. */
function achClaim(e) {
  if (e.rationale) return visibleText(e.rationale);
  if (e.claim_path) {
    return visibleText(e.claim_path)
      + (e.claim_value ? ' = ' + visibleText(e.claim_value) : '');
  }
  return 'No rationale recorded on this assertion.';
}

/** Seed the assertion memory from the matrix's own rows, so the chooser
 *  shows what a cell rests on without the element having been opened
 *  first. The dialog said "Basis and Admiralty grading not loaded in this
 *  console" on every cold load. */
function rememberAchEvidence(body) {
  for (const e of body.evidence || []) {
    if (!e.basis) continue;
    rememberAssertion({ id: e.assertion_id, basis: e.basis,
      reliability: e.reliability, credibility: e.credibility,
      rationale: e.rationale ? visibleText(e.rationale) : null },
    achSubject(e));
  }
}

/** Open a row's element in the graph, where the inspector shows its
 *  assertions, exhibits and history. */
function achOpenElement(e) {
  if (e.kind === 'edge' && e.edge_id && edgeById(e.edge_id)) {
    selectEdge(e.edge_id);
  } else if (e.kind === 'edge' && e.src_node_id) {
    /* A tie beyond the loaded first page: its source is the nearest thing
       the inspector can open, and the tie is listed under it. */
    selectNode(e.src_node_id);
  } else if (e.node_id) {
    selectNode(e.node_id);
  } else {
    return;
  }
  selectTab('graph');
}

/** One cell of the grid, or undefined. */
function achCell(body, assertionId, hypothesisId) {
  return ((body || {}).cells || []).find(
    (c) => String(c.assertion_id) === String(assertionId)
      && String(c.hypothesis_id) === String(hypothesisId));
}

/** The grid. Evidence down, hypotheses across.
 *
 *  Every evidence x hypothesis cell is a button that opens the stance chooser, which writes
 *  through `PUT .../hypotheses/{hid}/stance`.
 */
function renderAchMatrix(body) {
  const box = $('ach-matrix');
  clear(box);
  renderAchHypothesisPicker(body);
  if (!body.hypotheses.length) return;
  if (!body.evidence.length) {
    /* Not silence. A grid that draws nothing is indistinguishable from a
       grid that failed to load, and with hypotheses on the page the
       honest statement is that nobody has scored anything yet. */
    box.appendChild(el('p', 'empty',
      'No evidence has been scored against these hypotheses yet. Score an '
      + 'assertion below to put the first row in the matrix.'));
    return;
  }

  const cellOf = new Map();
  for (const c of body.cells || []) {
    cellOf.set(c.assertion_id + '|' + c.hypothesis_id, c);
  }
  const cols = achColumns(body);

  const table = el('table', 'ach-table');
  const thead = el('thead');
  const hrow = el('tr');
  hrow.appendChild(el('th', 'ach-eh', 'Evidence'));
  /* Key AND statement in the header, in writing order. The statement was
     only in the tooltip, so mapping a column to its theory needed a hover
     that keyboard, touch and screen-reader users never get. */
  for (const h of cols) {
    const th = el('th', 'ach-hh' + (h.retired ? ' ach-hh-retired' : ''));
    th.setAttribute('scope', 'col');
    th.appendChild(el('span', 'ach-hh-key', achKey(h)));
    th.appendChild(el('span', 'ach-hh-text', h.statement));
    th.title = achKey(h) + ': ' + h.statement
      + (h.retired ? ' (' + h.status + ', not ranked)' : '');
    hrow.appendChild(th);
  }
  const dh = el('th', 'ach-eh', 'Diagnosticity');
  dh.title = 'How far the row separates the live hypotheses: the spread of '
    + 'its stances (0 to 4) times its source weight. 0 means it says the '
    + 'same thing about each.';
  hrow.appendChild(dh);
  thead.appendChild(hrow);
  table.appendChild(thead);

  const tbody = el('tbody');
  /* The evidence label is a node label or an edge type name the server
     picked for the row -- attacker-chosen in the IDENTITY case -- so it
     goes through the same boundary sanitiser as every other label. */
  for (const e of body.evidence.map(withSafeLabel)) {
    /* Three states, not two. "Settles nothing" and "we have not finished entering this row"
       both compute 0.00 and mean opposite things: one is a judgement about the evidence, the
       other is a gap in the matrix. */
    const tr = el('tr', e.stale ? 'row-stale' : (e.is_incomplete ? 'row-incomplete'
      : (e.is_diagnostic ? '' : 'not-diagnostic')));
    tr.appendChild(achEvidenceCell(e));
    const isNext = String(e.assertion_id) === String(body.refute_first);
    const blanks = [];
    for (const h of cols) {
      const cell = cellOf.get(e.assertion_id + '|' + h.id);
      const s = cell ? cell.stance : undefined;
      /* A blank a live hypothesis still needs is marked on an unfinished
         row and on the next test's row, so the gap is on the grid and not
         only in a sentence above it. */
      const gap = s === undefined && !h.retired && (e.is_incomplete || isNext);
      if (s === undefined && !h.retired) blanks.push(achKey(h));
      const td = el('td', 'ach-cell '
        + (s === undefined ? 'st-none' : (STANCE_CLASS[String(s)] || 'st-n'))
        + (gap ? ' st-gap' : ''));
      const text = s === undefined ? '·' : stanceText(s, body);
      if (e.stale) {
        /* Not a control: a stance on a replaced claim is kept and read, and takes no new score
           (the server refuses one). A span, not a disabled button, so reopening a closed case
           cannot switch it back on. */
        const span = el('span', 'ach-cell-text', text);
        span.title = (s === undefined ? 'Not assessed.' : achKey(h) + ': ' + text + '.')
          + ' This claim was replaced, so the stance is kept and counts for nothing.';
        td.appendChild(span);
        tr.appendChild(td);
        continue;
      }
      const btn = el('button', 'ach-cell-btn'
        + (cell && cell.note ? ' has-note' : ''), text);
      btn.type = 'button';
      /* So a save can put focus back on THIS cell after the re-render
         replaces it: the button that opened the chooser is gone by then. */
      btn.dataset.assertion = e.assertion_id;
      btn.dataset.hypothesis = String(h.id);
      btn.title = (s === undefined
        ? 'Not assessed. Not the same as neutral.'
        : (achKey(h) + ': ' + text + '.'
          + (cell.note ? ' Note: ' + closeClause(visibleText(cell.note)) : '')))
        + ' Click to score.';
      btn.setAttribute('aria-label',
        achSubject(e) + ' against ' + achKey(h) + ': '
        + (s === undefined ? 'not assessed' : text)
        + (cell && cell.note ? ', with a note' : '') + '. Change stance.');
      btn.addEventListener('click', () => openStanceChooser(
        { assertion_id: e.assertion_id, label: achSubject(e) }, h, s, btn));
      td.appendChild(btn);
      tr.appendChild(td);
    }
    /* A word, not a dash: the warning above counts these rows as "unfinished", and a lone
       glyph in a numeric column reads as "no value" rather than "not finished". */
    const diag = el('td', 'ach-diag', e.stale ? 'replaced'
      : (e.is_incomplete ? 'unfinished' : achNum(e.diagnosticity)));
    if (e.stale) {
      diag.title = 'The claim behind this row was replaced by a dated one. Its stances are '
        + 'kept in the record and count in no score. Score the claim that replaced it to '
        + 'bring the evidence back.';
    } else if (e.is_incomplete) {
      diag.title = achUnknownWhy(e, cols.filter((h) => !h.retired).length,
        blanks);
    } else if (!e.is_diagnostic) {
      diag.title = 'Says the same thing about every hypothesis, so it '
        + 'discriminates nothing and is left out of every score. Kept in '
        + 'the record rather than deleted.';
    } else {
      diag.title = 'Spread ' + e.spread + ' times source weight '
        + achNum(e.weight) + ' (' + (e.grade || 'ungraded') + ').';
    }
    if (isNext) {
      const chip = el('span', 'chip warn small', 'next test');
      /* An unfinished row is not "the most diagnostic": its diagnosticity is unknown. */
      chip.title = (e.is_incomplete
        ? 'An unfinished evidence row with a blank cell: '
        : 'The most diagnostic evidence row with a blank cell: ')
        + 'scoring it against ' + achAnd(blanks) + ' is the cheapest next '
        + 'test.';
      diag.appendChild(document.createTextNode(' '));
      diag.appendChild(chip);
    }
    tr.appendChild(diag);
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  box.appendChild(table);

  /* The key. "-2" means nothing without it, and a legend below a grid is
     read after the grid has already been misread. The weight is in it
     because every number in the ranking is stance times weight. */
  const key = el('p', 'help');
  key.textContent = 'Scale: '
    + Object.entries(body.stance_scale || {})
      .sort((a, b) => Number(a[0]) - Number(b[0]))
      .map(([k, v]) => k + ' = ' + v).join(' · ')
    + '.';
  box.appendChild(key);
}

/** The Evidence cell: what the row is about, as a control that opens it
 *  in the graph, and under it the grade, the weight and the claim. */
function achEvidenceCell(e) {
  const td = el('td', 'ach-el');
  const subject = achSubject(e);
  const name = el('button', 'ach-el-name', subject);
  name.type = 'button';
  name.title = 'Open ' + subject + ' in the graph';
  name.addEventListener('click', () => achOpenElement(e));
  td.appendChild(name);
  const claim = el('span', 'ach-el-claim');
  if (e.grade) {
    const grade = el('span', 'grading', e.grade);
    const meta = { reliability: e.reliability, credibility: e.credibility };
    grade.title = 'Admiralty ' + gradingText(meta) + '. Every cell in this '
      + 'row counts at weight ' + achNum(e.weight) + '.';
    claim.appendChild(grade);
    claim.appendChild(el('span', 'ach-el-weight', 'weight ' + achNum(e.weight)));
  }
  claim.appendChild(el('span', 'ach-el-why', achClaim(e)));
  if (e.stale) {
    const chip = el('span', 'chip subtle small', 'replaced');
    chip.title = 'A dated claim replaced this one. The stances are kept and not scored.';
    claim.appendChild(chip);
  }
  td.appendChild(claim);
  const basis = e.basis
    ? (BASES.find((b) => b[0] === e.basis) || [null, e.basis])[1] : '';
  td.title = subject + (basis ? ' · ' + basis : '')
    + (e.grade ? ' · Admiralty ' + e.grade : '') + ' · ' + achClaim(e);
  return td;
}

/** Why a row's diagnosticity reads "unfinished": too few cells to compare, or agreement so
 *  far with a hypothesis still blank, which could be the one it separates (ach.py does not
 *  treat two agreeing cells as a finished row). `blanks` names the blank columns, so the row
 *  says which hypothesis is owed a score. */
function achUnknownWhy(e, live, blanks) {
  const n = e.assessed_against || 0;
  const owed = blanks && blanks.length
    ? ' Still to score: ' + achAnd(blanks) + '.' : '';
  /* Every hypothesis ruled out: the rows are still sent, so the record of what ruled each one
     out stays on the grid, and "scored against no hypotheses" would deny the stances in its
     own row. */
  if (!live) {
    return 'UNKNOWN, not zero. No live hypothesis is left to score this item '
      + 'against: every one in the matrix has been ruled out, and its stances '
      + 'against them are kept for the record. Add or reinstate a hypothesis '
      + 'to score it again.';
  }
  if (n < 2) {
    return 'UNKNOWN, not zero. This item has been scored against '
      + (n === 1 ? 'only one hypothesis' : 'no hypotheses')
      + ', so whether it discriminates cannot be said yet. Finishing the '
      + 'row is the cheapest work available here.' + owed;
  }
  return 'UNKNOWN, not zero. This item has been scored against ' + n
    + ' of ' + live + ' hypotheses and says the same thing about each so '
    + 'far. The blank one could be the hypothesis it separates, so it is '
    + 'not called undiagnostic until the row is finished.' + owed;
}

/** The service's wording for a stance, from the response's `stance_scale`;
 *  the bare number only when the scale is missing. */
function stanceText(s, body) {
  const scale = (body || state.ach || {}).stance_scale || {};
  return scale[String(s)] || String(s);
}

/* --- what a cell rests on ----------------------------------------------
 *
 * Evidence in an ACH matrix is an assertion, not free text (routers/ach.py): every cell
 * inherits the Admiralty grading and the retraction status of the claim behind it. The
 * matrix response carries each row's basis, grading and rationale (`rememberAchEvidence`),
 * and the `/assertions` reads (inspector and scorer) add to the same memory. Where it is
 * still missing, the chooser says so: "grading unknown" and "ungraded" are different facts.
 */

export function rememberAssertion(a, ownerLabel) {
  if (!a || !a.id) return;
  state.assertionMeta.set(a.id, {
    basis: a.basis, reliability: a.reliability, credibility: a.credibility,
    rationale: a.rationale || null, owner: ownerLabel || null,
    live: !(a.retracted_at || a.superseded_at),
  });
}

/** The selected element's name, for the assertion memory and the scorer. */
export function selectionLabel() {
  const sel = state.selection;
  if (!sel) return '';
  if (sel.kind === 'node') return labelOf(sel.id);
  const e = edgeById(sel.id);
  return e ? (e.src_label + ' → ' + e.dst_label) : 'tie ' + shortId(sel.id);
}

function gradingText(meta) {
  return String(meta.reliability) + String(meta.credibility) + ' · '
    + (RELIABILITY[meta.reliability] || 'unknown reliability') + ', '
    + (CREDIBILITY[String(meta.credibility)] || 'unknown credibility');
}

function renderStanceBasis(box, assertionId) {
  clear(box);
  const meta = state.assertionMeta.get(assertionId);
  if (!meta) {
    box.appendChild(el('span', 'help warn',
      'Basis and Admiralty grading not loaded in this console. Open the '
      + 'element in the graph, or load its assertions in "Score an '
      + 'assertion", to see what this cell rests on.'));
    return;
  }
  const basis = (BASES.find((b) => b[0] === meta.basis) || [null, meta.basis])[1];
  box.appendChild(el('span', 'assert-basis', basis));
  const grade = el('span', 'grading',
    String(meta.reliability) + String(meta.credibility));
  grade.title = 'Admiralty grading: ' + gradingText(meta);
  box.appendChild(grade);
  box.appendChild(el('span', 'help', 'Admiralty ' + gradingText(meta)));
  if (meta.owner) box.appendChild(el('span', 'help', 'on ' + meta.owner));
  if (meta.rationale) box.appendChild(el('span', 'help', meta.rationale));
}

/* --- the stance chooser --------------------------------------------------
 *
 * One dialog for every cell and for a first score from the picker. The
 * five options are ACH_STANCES with the service's labels; the note is
 * offered, not demanded: `core.hypothesis_evidence.note` is nullable
 * (0007), `StanceBody.note` defaults to None and the service never reads
 * it, and a client that refuses what the server accepts is inventing a
 * rule the audit trail cannot see.
 *
 * The box opens holding the cell's note with who wrote it and when, and a save sends a note
 * only when it was edited, so re-saving a stance never erases its reasoning; the router keeps
 * the old text in the audit trail whenever one is replaced. "Clear" puts the cell back to
 * not assessed, which "neutral" does not.
 */

let _stanceCtx = null;   // {assertionId, label, hypothesis, current, back, note}

function openStanceChooser(evidence, hypothesis, current, returnFocus) {
  const cell = achCell(state.ach, evidence.assertion_id, hypothesis.id);
  _stanceCtx = {
    assertionId: evidence.assertion_id, label: evidence.label,
    hypothesis: hypothesis, current: current, back: returnFocus || null,
    note: (cell && cell.note) || '',
  };
  $('ach-stance-evidence').textContent = evidence.label;
  renderStanceBasis($('ach-stance-basis'), evidence.assertion_id);
  $('ach-stance-hypothesis').textContent =
    (hypothesis.number ? achKey(hypothesis) + ': ' : '') + hypothesis.statement;

  const fs = $('ach-stance-options');
  while (fs.lastChild && fs.lastChild.tagName !== 'LEGEND') {
    fs.removeChild(fs.lastChild);
  }
  for (const s of ACH_STANCES) {
    const lab = el('label', 'stance-option ' + (STANCE_CLASS[String(s)] || ''));
    const r = el('input');
    r.type = 'radio';
    r.name = 'ach-stance';
    r.value = String(s);
    if (current === s) r.checked = true;
    lab.appendChild(r);
    lab.appendChild(el('span', 'stance-k', (s > 0 ? '+' : '') + s));
    lab.appendChild(el('span', null, stanceText(s)));
    fs.appendChild(lab);
  }
  $('ach-stance-note').value = _stanceCtx.note;
  renderStanceNoteTrail($('ach-stance-trail'), cell);
  show($('ach-stance-clear'), current !== undefined);
  $('ach-stance-clear').disabled = false;
  setMsg($('ach-stance-msg'), '');
  $('ach-stance-save').disabled = false;
  show($('ach-stance-scrim'), true);
  const first = fs.querySelector('input:checked') || fs.querySelector('input');
  if (first) first.focus();
}

/** Who wrote the cell's note and when, and the notes it replaced. */
function renderStanceNoteTrail(box, cell) {
  clear(box);
  const note = cell && cell.note;
  const earlier = (cell && cell.earlier_notes) || [];
  show(box, !!(note || earlier.length));
  if (note) {
    box.appendChild(el('p', 'help', (cell.note_by_name
      ? 'Written by ' + cell.note_by_name
        + (cell.note_at ? ', ' + fmtTime(cell.note_at) : '') + '. '
      : 'Written before notes were attributed. ')
      + 'Saving keeps it unless you change it.'));
  }
  if (earlier.length) {
    const more = el('details', 'ach-earlier');
    more.appendChild(el('summary', null,
      countOf(earlier.length, 'earlier note', 'earlier notes')));
    const list = el('ul', 'ach-earlier-list');
    for (const v of earlier) {
      list.appendChild(el('li', null, visibleText(v.note)
        + (v.by ? ' (' + v.by + (v.at ? ', ' + fmtTime(v.at) : '') + ')' : '')));
    }
    more.appendChild(list);
    box.appendChild(more);
  }
}

export function closeStanceChooser() {
  show($('ach-stance-scrim'), false);
  const back = _stanceCtx && _stanceCtx.back;
  _stanceCtx = null;
  if (back && document.contains(back)) back.focus();
}

/** Tab stays inside a sheet while it is open; Escape closes it. */
function trapSheetKeys(e, form, close) {
  if (e.key === 'Escape') { e.preventDefault(); close(); return; }
  if (e.key !== 'Tab') return;
  const focusable = Array.from(form.querySelectorAll(
    'input, textarea, button, summary')).filter((n) => !n.disabled
      && !n.closest('[hidden]'));
  if (!focusable.length) return;
  const first = focusable[0], last = focusable[focusable.length - 1];
  if (e.shiftKey && document.activeElement === first) {
    e.preventDefault(); last.focus();
  } else if (!e.shiftKey && document.activeElement === last) {
    e.preventDefault(); first.focus();
  }
}

export function stanceChooserKeys(e) {
  trapSheetKeys(e, $('ach-stance-form'), closeStanceChooser);
}

/** After a save or a clear the grid is re-rendered, so the focus the
 *  chooser put back landed on a detached button and fell to <body>. Find
 *  the same cell in the new grid; a keyboard user scoring a row must not
 *  be thrown back to the top of the page after every save. */
function refocusAchCell(assertionId, hypothesisId) {
  const again = document.querySelector(
    '.ach-cell-btn[data-assertion="' + assertionId + '"]'
    + '[data-hypothesis="' + hypothesisId + '"]');
  if (again) again.focus();
}

export async function saveStance(event) {
  event.preventDefault();
  const ctx = _stanceCtx;
  if (!ctx) return;
  const msg = $('ach-stance-msg');
  const picked = $('ach-stance-options').querySelector('input:checked');
  if (!picked) { setMsg(msg, 'Choose a stance.'); return; }
  const note = $('ach-stance-note').value.trim();
  const payload = { assertion_id: ctx.assertionId, stance: Number(picked.value) };
  /* The note travels only when it was edited: left out, the router keeps
     the one on the cell, so a stance can be changed without retyping (or
     losing) the reasoning behind it. Emptying the box is an edit, and
     clears it. */
  if (note !== ctx.note.trim()) Object.assign(payload, { note: note || null });
  $('ach-stance-save').disabled = true;
  try {
    await api(cpath('/ach/hypotheses/' + ctx.hypothesis.id + '/stance'), {
      method: 'PUT', json: payload,
    });
    closeStanceChooser();
    /* Re-read rather than patch the cell: the ranking, the diagnosticity
       column and the service's warnings all move with one stance, and
       loadAch renders the warnings through the pane's existing path. */
    await loadAch();
    refocusAchCell(ctx.assertionId, ctx.hypothesis.id);
  } catch (err) {
    showAchRefusal(msg, err, 'Scoring needs the same permission as '
      + 'preparing a report.');
  } finally {
    $('ach-stance-save').disabled = false;
  }
}

/** Back to NOT ASSESSED. The router keeps the stance and its note in the
 *  audit trail, so nothing leaves the record. */
export async function clearStance() {
  const ctx = _stanceCtx;
  if (!ctx || ctx.current === undefined) return;
  const msg = $('ach-stance-msg');
  $('ach-stance-clear').disabled = true;
  try {
    await api(cpath('/ach/hypotheses/' + ctx.hypothesis.id + '/stance/'
      + encodeURIComponent(ctx.assertionId)), { method: 'DELETE' });
    closeStanceChooser();
    await loadAch();
    refocusAchCell(ctx.assertionId, ctx.hypothesis.id);
  } catch (err) {
    showAchRefusal(msg, err, 'Scoring needs the same permission as '
      + 'preparing a report.');
  } finally {
    $('ach-stance-clear').disabled = false;
  }
}

/** A refused write, said where it was attempted and said once. A 403 carries what it needs; a
 *  400 or 409 is a rule, and its own sentence says which, with no permission appended to it.
 *  Anything else is a banner. */
export function showAchRefusal(box, err, needs) {
  if (err instanceof ApiError && err.status === 403) {
    setMsg(box, refusalText(err, needs));
  } else if (err instanceof ApiError && err.status >= 400 && err.status < 500) {
    setMsg(box, closeClause(err.detail || err.title));
  } else {
    setMsg(box, '');
    fail(err);
  }
}

/* --- decisions: hypothesis status and wording, assumption reviews ------
 *
 * One sheet for every judgement on this pane that deserves a sentence:
 * rejecting or reopening a hypothesis, rewording one, refuting, reopening
 * or withdrawing an assumption. Cancel, Escape and a click outside close it and do nothing.
 *
 * spec: { title, subject, options?: [[value, label, help]], what(v),
 *         noteLabel(v), noteRequired(v), note?, go(v), danger(v),
 *         needs, run(v, note) -> Promise, back }
 */

let _decideCtx = null;

export function openAchDecision(spec) {
  _decideCtx = spec;
  $('ach-decide-title').textContent = spec.title;
  $('ach-decide-subject').textContent = spec.subject || '';
  show($('ach-decide-subject'), !!spec.subject);
  const fs = $('ach-decide-options');
  while (fs.lastChild && fs.lastChild.tagName !== 'LEGEND') {
    fs.removeChild(fs.lastChild);
  }
  const options = spec.options || [];
  for (const [value, label, help] of options) {
    const lab = el('label', 'stance-option');
    const r = el('input');
    r.type = 'radio';
    r.name = 'ach-decide';
    r.value = value;
    r.addEventListener('change', syncAchDecision);
    lab.appendChild(r);
    lab.appendChild(el('span', 'stance-k decide-k', label));
    lab.appendChild(el('span', 'help', help));
    fs.appendChild(lab);
  }
  show(fs, options.length > 0);
  $('ach-decide-note').value = spec.note || '';
  setMsg($('ach-decide-msg'), '');
  $('ach-decide-go').disabled = false;
  syncAchDecision();
  show($('ach-decide-scrim'), true);
  const first = fs.querySelector('input') || $('ach-decide-note');
  first.focus();
}

/** The choice, or null while a status sheet has none picked. */
function achDecisionChoice() {
  if (!_decideCtx) return null;
  if (!(_decideCtx.options || []).length) return _decideCtx.value || '';
  const r = $('ach-decide-options').querySelector('input:checked');
  return r ? r.value : null;
}

/** The sheet's words follow the choice: what it does, what the note is
 *  for and whether it is required, and what the button will do. */
function syncAchDecision() {
  const spec = _decideCtx;
  if (!spec) return;
  const v = achDecisionChoice();
  const picked = v !== null;
  $('ach-decide-what').textContent = picked && spec.what ? spec.what(v) : '';
  show($('ach-decide-what'), picked && !!(spec.what && spec.what(v)));
  $('ach-decide-note-label').textContent = spec.noteLabel(picked ? v : null);
  $('ach-decide-go').textContent = picked ? spec.go(v) : 'Choose one';
  $('ach-decide-go').className = 'btn '
    + (picked && spec.danger && spec.danger(v) ? 'danger' : 'primary');
}

export function closeAchDecision() {
  show($('ach-decide-scrim'), false);
  const back = _decideCtx && _decideCtx.back;
  _decideCtx = null;
  if (back && document.contains(back)) back.focus();
}

export async function submitAchDecision(event) {
  event.preventDefault();
  const spec = _decideCtx;
  if (!spec) return;
  const msg = $('ach-decide-msg');
  const v = achDecisionChoice();
  if (v === null) { setMsg(msg, 'Choose one first.'); return; }
  const note = $('ach-decide-note').value.trim();
  if (spec.noteRequired(v) && !note) {
    setMsg(msg, 'Write the note first. ' + spec.noteLabel(v));
    $('ach-decide-note').focus();
    return;
  }
  const token = caseToken();
  $('ach-decide-go').disabled = true;
  try {
    await spec.run(v, note);
    if (caseChanged(token)) return;
    closeAchDecision();
  } catch (err) {
    if (caseChanged(token)) return;
    showAchRefusal(msg, err, spec.needs);
  } finally {
    $('ach-decide-go').disabled = false;
  }
}

export function achDecisionKeys(e) {
  trapSheetKeys(e, $('ach-decide-form'), closeAchDecision);
}

/** Accept, reject, dispute, supersede, or back to proposed: the router's
 *  `set_status`, with the reason it asks for. */
function openHypothesisStatus(h, back) {
  const was = h.status || 'PROPOSED';
  const status = (v) => ACH_STATUS.find((s) => s[0] === v) || [v, v, v, ''];
  openAchDecision({
    title: 'Change the status of ' + achKey(h),
    subject: h.statement,
    options: ACH_STATUS.filter((s) => s[0] !== was)
      .map((s) => [s[0], s[1], s[3]]),
    what: () => '',
    /* Where the note goes, said as the server does it: the report prints the reason recorded
       with each hypothesis's current status, and leaves a SUPERSEDED one out altogether. */
    noteLabel: (v) => {
      const kept = v === 'SUPERSEDED'
        ? 'kept in the record.' : 'kept with it and printed in the report.';
      if (v === 'REJECTED') return 'What rules it out? Required: ' + kept;
      if (was === 'REJECTED') {
        return 'Why does the rejection no longer stand? Required: ' + kept;
      }
      return 'Note (optional): ' + kept;
    },
    noteRequired: (v) => v === 'REJECTED' || was === 'REJECTED',
    go: (v) => status(v)[2],
    danger: (v) => v === 'REJECTED' || v === 'SUPERSEDED',
    needs: 'Changing a hypothesis needs the same permission as preparing '
      + 'a report.',
    run: async (v, note) => {
      await api(cpath('/ach/hypotheses/' + h.id + '/status'),
        { method: 'POST', json: { status: v, note: note || null } });
      await loadAch();
    },
    back: back,
  });
}

/** Correct the wording while nothing has been scored against it. */
function openHypothesisReword(h, back) {
  openAchDecision({
    title: 'Reword ' + achKey(h),
    subject: 'Nothing has been scored against it yet, so its wording can '
      + 'still change. Once a stance exists it was judged against these '
      + 'words, and a new wording is a new hypothesis.',
    value: 'REWORD',
    note: h.statement,
    what: () => '',
    noteLabel: () => 'Statement',
    noteRequired: () => true,
    go: () => 'Save the wording',
    danger: () => false,
    needs: 'Changing a hypothesis needs the same permission as preparing '
      + 'a report.',
    run: async (_, statement) => {
      await api(cpath('/ach/hypotheses/' + h.id),
        { method: 'PATCH', json: { statement: statement } });
      await loadAch();
    },
    back: back,
  });
}

/* --- putting a first row in the matrix ---------------------------------
 *
 * A cell exists only once an assertion has a stance against some
 * hypothesis, so a matrix with hypotheses and no evidence has nothing to
 * click. The scorer reads the live assertions of the element selected in
 * the graph (the same `/assertions` read the inspector makes) and opens
 * the chooser for one of them; after that first save the row is in the
 * grid and every other cell is a click.
 */

function assertionOptionLabel(a) {
  const basis = (BASES.find((b) => b[0] === a.basis) || [null, a.basis])[1];
  const why = a.rationale ? visibleText(a.rationale) : 'no rationale recorded';
  const short = why.length > 70 ? why.slice(0, 67) + '…' : why;
  return basis + ' · ' + a.reliability + a.credibility + ' · ' + short;
}

function renderAchHypothesisPicker(body) {
  const hyp = $('ach-evidence-hyp');
  const keep = hyp.value;
  /* In column order with the column's key, so "H2" here is "H2" on the
     grid and on the card. */
  const pairs = achColumns(body).filter((h) => !h.retired)
    .map((h) => [h.id, achKey(h) + ': ' + h.statement]);
  opts(hyp, pairs.length ? pairs : [['', 'Add a hypothesis first']],
       pairs.some((p) => p[0] === keep) ? keep : (pairs.length ? pairs[0][0] : ''));
  hyp.disabled = !pairs.length;
  updateAchScoreControls();
}

export function updateAchScoreControls() {
  $('ach-evidence-add').disabled =
    !($('ach-evidence-pick').value && $('ach-evidence-hyp').value);
}

/** The most pages the scorer reads for one element: 20,000 live claims, past which it says so. */
const ACH_PICK_MAX_PAGES = 20;

export async function loadAchEvidenceOfSelection() {
  const msg = $('ach-evidence-msg');
  setMsg(msg, '');
  const pick = $('ach-evidence-pick');
  const sel = state.selection;
  if (!sel) {
    setMsg(msg, 'Select an entity or a tie in the graph first. Its live '
      + 'assertions are the evidence this matrix can score.');
    return;
  }
  const base = cpath((sel.kind === 'node' ? '/nodes/' : '/edges/') + sel.id);
  /* One case's assertions, offered only in that case: a reply landing after a switch would
     fill the picker with the case left behind. */
  const token = caseToken();
  /* Every page, so a live claim past the first 1000 can be scored; capped, and said when it is. */
  let list = [];
  try {
    for (let page = 0; page < ACH_PICK_MAX_PAGES; page++) {
      const rows = await api(base + '/assertions?include_retracted=false&limit=' + ASSERT_PAGE
        + '&offset=' + list.length);
      if (caseChanged(token)) return;
      list = list.concat(rows || []);
      if (!rows || rows.length < ASSERT_PAGE) break;
    }
  } catch (err) {
    if (caseChanged(token)) return;
    inlineProblem(msg, err);
    return;
  }
  if (caseChanged(token)) return;
  const owner = selectionLabel();
  const live = list.filter((a) => !a.retracted_at && !a.superseded_at);
  for (const a of live) rememberAssertion(a, owner);
  state.achPick = live;
  const total = live.length && Number.isFinite(live[0].live_total) ? live[0].live_total : live.length;
  $('ach-evidence-of').textContent = owner + ' · ' + live.length
    + ' live assertion' + (live.length === 1 ? '' : 's')
    + (live.length < total ? ' (' + total + ' in all, the newest are listed)' : '');
  opts(pick, live.length
    ? live.map((a) => [a.id, assertionOptionLabel(a)])
    : [['', 'No live assertions on this element']],
  live.length ? live[0].id : '');
  pick.disabled = !live.length;
  updateAchScoreControls();
}

export function scorePickedAssertion() {
  const aid = $('ach-evidence-pick').value;
  const hid = $('ach-evidence-hyp').value;
  if (!aid || !hid || !state.ach) return;
  const h = (state.ach.hypotheses || []).find((x) => String(x.id) === hid);
  if (!h) return;
  const meta = state.assertionMeta.get(aid);
  const existing = achCell(state.ach, aid, hid);
  const row = (state.ach.evidence || []).find((e) => e.assertion_id === aid);
  const label = row ? achSubject(row)
    : ((meta && meta.owner) || 'assertion ' + shortId(aid));
  openStanceChooser({ assertion_id: aid, label: label }, h,
    existing ? existing.stance : undefined, $('ach-evidence-add'));
}

export async function addHypothesis() {
  const msg = $('ach-msg');
  setMsg(msg, '');
  const statement = $('ach-statement').value.trim();
  try {
    await api(cpath('/ach/hypotheses'), {
      method: 'POST',
      json: { statement, confidence: $('ach-confidence').value },
    });
    $('ach-statement').value = '';
    loadAch();
  } catch (err) { inlineProblem(msg, err); }
}

/** The scorer as the markup ships it: nothing loaded, nothing to score.
 *
 *  Run on a case switch, so one case's assertions never stay in the picker under the next
 *  case's header. The hypothesis picker goes too, since loadAch refills it only when the new
 *  case's matrix arrives, and a failed read would leave the old case's hypotheses. */
function resetAchScorer() {
  const pick = $('ach-evidence-pick');
  opts(pick, [['', 'Load the selected element\'s assertions first']], '');
  pick.disabled = true;
  const hyp = $('ach-evidence-hyp');
  opts(hyp, [['', 'Add a hypothesis first']], '');
  hyp.disabled = true;
  $('ach-evidence-of').textContent = '';
  setMsg($('ach-evidence-msg'), '');
  updateAchScoreControls();
}

/** Registers what this module hooks into the case switch, once every module is loaded. */
export function registerAch() {
  /* A sheet left open across a case switch would write into the new case
     with the old case's cell or hypothesis, and the scorer would offer the
     old case's assertion for it (u13). */
  onCaseSwitch(() => {
    if (_stanceCtx) closeStanceChooser();
    if (_decideCtx) closeAchDecision();
    resetAchScorer();
  });
}
