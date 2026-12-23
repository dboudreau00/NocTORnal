/* Reports. */

import {
  $, ApiError, caseChanged, caseToken, clear, countOf, edgeTypeName, el, fmtDate, fmtTime,
  labelClass, onCaseSwitch, setMsg, shortId, show, state, typeName, visibleText,
} from './core.js';
import { api, cpath, inlineProblem, signedIn } from './api.js';
import { fact, sectionNav } from './shared.js';
import { SESSION, confirmIdentity, stepUpStale } from './session.js';

/* --- Report (docs/08) ---------------------------------------------------
 *
 * Build and release are two controls because they are two decisions, and
 * one control that did both would be a single click between a case file
 * and somebody's inbox.
 *
 * The redaction statement is rendered FIRST and prominently, above the
 * document. A report that quietly omitted eleven nodes and said so in a
 * footer is a report somebody quotes as complete.
 *
 *  - The preview is the document: it lists the relationships, the legal basis, the
 *    assumptions with their authors' names and the hypothesis statements, and shows the
 *    exact text beneath.
 *  - A file comes out of the egress decision and nothing else: the only Save is the document
 *    the gate just cleared, offered only when its digest matches the preview's.
 *  - Nothing survives a change of case, or of the choices it was made with: any change to
 *    the target, hypotheses, destination, ceiling or note withdraws what depended on it.
 */

/** The /release answer the Save button would write, or null. Held apart
 *  from the preview because it is withdrawn more often: a new destination
 *  voids the verdict without voiding what was prepared. */
let reportCleared = null;

/* Generation counters for the two requests this pane makes. A reset withdraws what is on
   screen, and a Prepare or Check egress still in flight must not put it back afterwards, so
   every reset bumps its counter and a reply whose counter has moved on is dropped. The case
   token cannot do this job: the case did not change, the choices did. */
let reportGen = 0;

let verdictGen = 0;

/* Whether a Prepare or a Check egress is in flight, so the control that
   withdrew it can say so. Without a word the analyst sees a click that
   did nothing. */
let reportPending = false;

let verdictPending = false;

/** Withdraw the egress verdict and the Save it enabled. */
function resetReportVerdict() {
  verdictGen += 1;
  verdictPending = false;
  reportCleared = null;
  clear($('rep-release-out'));
  setMsg($('rep-release-msg'), '');
  show($('rep-download'), false);
}

/** Back to "nothing prepared". */
function resetReport() {
  reportGen += 1;
  reportPending = false;
  state.report = null;
  resetReportVerdict();
  setMsg($('rep-msg'), '');
  clear($('rep-redaction'));
  clear($('rep-body'));
  show($('rep-nav'), false);
  show($('rep-release-box'), false);
  show($('rep-empty'), true);
}

/** A change to the target or to Include hypotheses: what was prepared
 *  (or is being prepared) was made with the old value. */
export function withdrawReport() {
  const pending = reportPending || verdictPending;
  resetReport();
  if (pending) {
    setMsg($('rep-msg'), 'The target or Include hypotheses changed while a '
      + 'request was running, so its answer was set aside. Prepare again.');
  }
}

/** A change to the destination, ceiling or note: the verdict (given or
 *  still being asked for) was about the old one. */
export function withdrawReportVerdict() {
  const pending = verdictPending;
  resetReportVerdict();
  if (pending) {
    setMsg($('rep-release-msg'), 'The destination, ceiling or note changed '
      + 'while the check was running, so its answer was set aside. Check '
      + 'again.');
  }
}

export async function buildReport() {
  if (!state.caseId) return;
  const token = caseToken();
  resetReport();
  const gen = reportGen;
  reportPending = true;
  const params = {
    target_tlp: $('rep-tlp').value,
    include_hypotheses: $('rep-hypotheses').checked,
    /* The whole case, stated rather than implied. The builder has its own
       projection (asserted ties, no as-of), so the graph's current preset
       and as-of do NOT apply, and the preview says so. */
    preset: 'all',
  };
  const q = new URLSearchParams({
    target_tlp: params.target_tlp,
    include_hypotheses: params.include_hypotheses ? 'true' : 'false',
    preset: params.preset,
  });
  try {
    const body = await api(cpath('/report') + '?' + q.toString(),
      { method: 'POST' });
    /* A newer case, or a newer choice or Prepare, has withdrawn this. */
    if (caseChanged(token) || gen !== reportGen) return;
    reportPending = false;
    state.report = {
      body: body,
      params: params,
      caseId: state.caseId,
      caseCode: state.caseRec ? state.caseRec.code : shortId(state.caseId),
      graphAsOf: state.proj.as_of,
    };
    show($('rep-empty'), false);
    renderRedaction(state.report);
    renderReportBody(body);
    show($('rep-release-box'), true);
    sectionNav($('rep-nav'), [...$('rep-body').querySelectorAll('h2'), $('rep-release-title')]);
  } catch (err) {
    if (caseChanged(token) || gen !== reportGen) return;
    reportPending = false;
    inlineProblem($('rep-msg'), err);
  }
}

/** Save the document the egress gate cleared: the same bytes, under the name the server gave
 *  them (classification included, since a saved file loses everything that was only on the
 *  page). The anchor is appended before the click and the object URL revoked a moment later:
 *  a detached anchor, or a URL revoked in the same turn, silently never downloads in some
 *  browsers. */
export function saveClearedReport() {
  const cleared = reportCleared;
  if (!cleared || typeof cleared.document !== 'string') return;
  const blob = new Blob([cleared.document], { type: 'text/markdown' });
  const url = URL.createObjectURL(blob);
  const link = el('a');
  link.href = url;
  link.download = cleared.filename || 'report.md';
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** What was left OUT, and what the preview was made from. The most
 *  important card on the pane. */
function renderRedaction(prepared) {
  const box = $('rep-redaction');
  clear(box);
  const body = prepared.body;
  const r = body.redaction || {};
  const card = el('div', 'card row-card');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', 'Prepared at'));
  head.appendChild(el('span', 'chip tlp-' + (r.built_at_tlp || ''),
    r.built_at_tlp || '?'));
  card.appendChild(head);

  /* Which case, when, and from what. Without these a preview carried
     across a case switch looked exactly like one prepared here. */
  const made = el('div', 'facts');
  made.appendChild(fact('case', prepared.caseCode));
  made.appendChild(fact('prepared', fmtTime(body.generated_at)));
  /* What the builder reads: the case as it stands now (no as-of), its asserted social ties
     only (preset 'all', include_inferred=False in reports.py). Inferred ties and non-social
     types such as CONTROLS and USED are in the case and never in a report. */
  made.appendChild(fact('built from',
    'the case as it stands now, asserted social ties only'));
  /* Asked for is not the same as in the document: a case whose header is above the target
     keeps its hypotheses with it. */
  made.appendChild(fact('hypotheses',
    !prepared.params.include_hypotheses ? 'left out'
      : (r.hypotheses_withheld ? 'withheld with the case header'
        : 'included'),
    prepared.params.include_hypotheses && r.hypotheses_withheld ? 'warn' : ''));
  card.appendChild(made);
  if (prepared.graphAsOf) {
    card.appendChild(el('p', 'help warn',
      'The graph is showing the case as of ' + fmtTime(prepared.graphAsOf)
      + '. A report is always built from the case as it stands now, so this '
      + 'document can contain material the graph is not showing.'));
  }

  const facts = el('div', 'facts');
  const withheld = (r.nodes_withheld || 0) + (r.edges_withheld || 0)
    + (r.evidence_withheld || 0);
  /* The case's disclosure setting decides all three figures (docs/00 decision 179): the
     number under COUNT, whether there are some under PRESENCE, and under NONE nothing,
     because a "0" there would say what the case chose not to. A server that sends no setting
     counts. */
  const mode = r.disclosure || 'COUNT';
  if (mode !== 'NONE') {
    for (const [label, count, some] of [
      ['entities withheld', r.nodes_withheld, r.nodes_some_withheld],
      ['relationships withheld', r.edges_withheld, r.edges_some_withheld],
      ['exhibits withheld', r.evidence_withheld, r.evidence_some_withheld],
    ]) {
      facts.appendChild(fact(label,
        mode === 'COUNT' ? (count || 0) : (some ? 'some' : 'none'),
        count || some ? 'warn' : ''));
    }
  }
  /* Only when there is some: the matrix's scores leave these out. */
  if (r.hypothesis_evidence_withheld || r.hypothesis_evidence_some_withheld) {
    facts.appendChild(fact('hypothesis evidence withheld',
      r.hypothesis_evidence_withheld || 'some', 'warn'));
  }
  if (facts.childNodes.length) card.appendChild(facts);

  const anything = withheld || r.evidence_some_withheld
    || r.nodes_some_withheld || r.edges_some_withheld || r.header_withheld
    || r.assumptions_withheld || r.hypotheses_withheld
    || r.hypothesis_evidence_withheld || r.hypothesis_evidence_some_withheld;
  /* The statement is the document's own Markdown sentence, which bolds "Every figure below is
     computed over the redacted graph" with `**`, so it goes through withStrongRuns rather
     than showing the asterisks. */
  card.appendChild(withStrongRuns(el('p', anything ? 'why prose' : 'help'),
    r.statement || (withheld
      ? withheld + ' element(s) were withheld from this document.'
      : 'Nothing was withheld at this classification.')));
  box.appendChild(card);
}

/** Append `text` to `node`, with each `**run**` as a <strong> and the rest
 *  as text nodes. Markup is never parsed: the only thing read is the `**`
 *  pair, so a stray `<` in a statement is shown as a `<`. An unpaired `**`
 *  is left as written rather than guessed at. */
function withStrongRuns(node, text) {
  const parts = String(text || '').split('**');
  const paired = parts.length % 2 === 1;
  parts.forEach((part, i) => {
    if (!paired && i === parts.length - 1 && i % 2 === 1) {
      node.appendChild(document.createTextNode('**' + part));
    } else if (i % 2 === 1) {
      node.appendChild(el('strong', null, part));
    } else if (part) {
      node.appendChild(document.createTextNode(part));
    }
  });
  return node;
}

/** One named list in the preview, capped so a large case stays readable;
 *  the full text below always has everything. */
function reportList(box, title, rows, render, none) {
  box.appendChild(el('h2', 'h-sm', title + ' (' + rows.length + ')'));
  const list = el('div', 'hit-list');
  if (!rows.length) {
    list.appendChild(el('p', 'empty', none || 'None at this classification.'));
  }
  for (const row of rows.slice(0, 100)) list.appendChild(render(row));
  if (rows.length > 100) {
    list.appendChild(el('p', 'help',
      (rows.length - 100) + ' more are in the full text below.'));
  }
  box.appendChild(list);
}

/** A named list whose rows have the same parts, as a table: what stands behind a row is read down
 *  its last column. `cells(row)` gives each cell as text, or as [text, class], or as a node. */
function reportTable(box, title, heads, rows, cells) {
  if (!rows.length) { reportList(box, title, rows); return; }
  box.appendChild(el('h2', 'h-sm', title + ' (' + rows.length + ')'));
  const wrap = el('div', 'scroll-x');
  const table = el('table', 'table rep-table');
  const top = el('tr');
  for (const head of heads) {
    const th = el('th', null, head);
    th.scope = 'col';
    top.appendChild(th);
  }
  const thead = el('thead'), body = el('tbody');
  thead.appendChild(top);
  for (const row of rows.slice(0, 100)) {
    const tr = el('tr');
    for (const cell of cells(row)) {
      const td = el('td');
      if (cell instanceof Node) td.appendChild(cell);
      else {
        const [text, cls] = Array.isArray(cell) ? cell : [cell, ''];
        td.className = cls;
        td.textContent = visibleText(text);
      }
      tr.appendChild(td);
    }
    body.appendChild(tr);
  }
  table.appendChild(thead);
  table.appendChild(body);
  wrap.appendChild(table);
  box.appendChild(wrap);
  if (rows.length > 100) {
    box.appendChild(el('p', 'help', (rows.length - 100) + ' more are in the full text below.'));
  }
}

/** Whether an exhibit stands behind a row, said in words either way. */
function backedCell(row) {
  return row.has_evidence ? 'on an exhibit' : el('span', 'chip warn', 'not evidenced');
}

/** A preview row: the text, then any flags as chips. */
function reportRow(text, flags) {
  const row = el('div', 'entry-row');
  row.appendChild(el('span', null, visibleText(text)));
  for (const [label, cls] of flags || []) {
    row.appendChild(el('span', 'chip small' + (cls ? ' ' + cls : ''), label));
  }
  return row;
}

const REPORT_SIGN = { '1': 'positive', '-1': 'negative', '0': 'neutral' };

function renderReportBody(body) {
  const box = $('rep-body');
  clear(box);
  const summary = body.summary || {};
  const hyp = (body.hypotheses || {}).hypotheses || [];
  const counts = el('div', 'facts');
  for (const [label, value] of [
    ['entities', summary.entities],
    ['relationships', summary.relationships],
    ['exhibits', summary.exhibits],
    ['hypotheses', body.hypotheses && body.hypotheses.hypotheses
      ? hyp.length : null],
  ]) {
    if (value !== undefined && value !== null) {
      counts.appendChild(fact(label, value));
    }
  }
  if (summary.truncated) {
    const f = fact('', 'TRUNCATED', 'warn');
    f.title = 'The projection hit its size cap. This document does not '
      + 'describe the whole case.';
    counts.appendChild(f);
  }
  if (counts.childNodes.length) box.appendChild(counts);

  if (summary.computed_over) {
    /* A metric without its projection is not reproducible (docs/03), so
       the projection travels with the numbers rather than being implied
       by them. */
    box.appendChild(el('p', 'help', 'Computed over ' + visibleText(summary.computed_over)));
  }

  /* The authority the material was collected under: in the file, so on
     the screen. */
  const c = body.case || {};
  box.appendChild(el('h2', 'h-sm', 'Authority and retention'));
  const auth = el('div', 'facts');
  auth.appendChild(fact('legal basis', c.legal_basis));
  auth.appendChild(fact('authority', c.authority_ref || 'not recorded'));
  /* A withheld header sends its dates as null, and "not recorded" would say the case has
     none. The markdown prints the withheld mark for them (reports.WITHHELD_MARK), and so does
     this preview: the server already put that mark in legal_basis, so the two cannot drift. */
  const headerOut = !!(body.redaction && body.redaction.header_withheld);
  const headerDate = (v) => (headerOut && !v ? c.legal_basis : fmtDate(v));
  auth.appendChild(fact('retention until', headerDate(c.retention_until)));
  auth.appendChild(fact('next review', headerDate(c.review_due)));
  box.appendChild(auth);

  /* Named lists, so an analyst can see what survived the redaction, not only how much was
     removed; `visibleText` throughout, since these labels came from a forum and `textContent`
     leaves a bidi override in force. A relationship
     (`type`, `src`, `dst`) names its ends through the actor list, which always holds both:
     the projection admits a tie only when both ends are visible at this classification. */
  const labelOf = new Map((body.actors || []).map((a) => [a.id, a.label]));

  const assumptions = body.assumptions || [];
  const assumptionsWithheld = (body.redaction || {}).assumptions_withheld || 0;
  if (assumptions.length || !assumptionsWithheld) {
    reportList(box, 'Assumptions', assumptions, (a) => reportRow(
      a.statement + ' (' + a.status + ', made by ' + (a.made_by_name || '?')
      + ', ' + (a.reviewed_at ? 'reviewed' : 'not yet reviewed') + ')'),
      'None recorded against this case. The document says so, because a '
      + 'finding whose premises are unwritten is one its reader cannot '
      + 'challenge.');
  } else {
    box.appendChild(el('h2', 'h-sm', 'Assumptions'));
    box.appendChild(el('p', 'help warn', countOf(assumptionsWithheld,
      'recorded assumption', 'recorded assumptions')
      + ' withheld with the case header.'));
  }

  reportTable(box, 'Entities', ['Entity', 'Type', 'Classification', 'Evidence'], body.actors || [],
    (a) => [[a.label || a.id, labelClass(a.type)], typeName(a.type), a.classification, backedCell(a)]);
  reportTable(box, 'Relationships', ['From', 'To', 'Relationship', 'Sign', 'Confidence', 'Evidence'],
    body.relationships || [],
    (r) => [[labelOf.get(r.src) || shortId(r.src), 'ident'], [labelOf.get(r.dst) || shortId(r.dst), 'ident'],
      edgeTypeName(r.type), REPORT_SIGN[r.sign] || String(r.sign), r.confidence, backedCell(r)]);
  reportTable(box, 'Exhibits', ['Exhibit', 'SHA-256'], body.evidence || [],
    (e) => [e.title || e.id, [e.sha256 ? String(e.sha256).slice(0, 12) + '…' : 'none', 'ident']]);
  if (body.hypotheses && body.hypotheses.hypotheses) {
    /* The statements, not a count: they often name suspects, and they are in the file. With
       the status the document prints, so a ruled-out alternative reads as one. */
    const statuses = body.hypotheses.statuses || {};
    reportList(box, 'Competing hypotheses', hyp, (h) => reportRow(
      h.statement + ' (' + (statuses[String(h.id)] || 'status not recorded')
        + ', inconsistency ' + h.inconsistency + ', support '
        + h.support + ')'));
    for (const w of body.hypotheses.warnings || []) {
      box.appendChild(el('p', 'help warn', visibleText(w)));
    }
  } else if ((body.redaction || {}).hypotheses_withheld) {
    /* Said, as the document says it: a missing section reads as "no alternatives were
       considered". */
    box.appendChild(el('h2', 'h-sm', 'Competing hypotheses'));
    /* Agreed as the document's own line agrees ("_1 competing hypothesis withheld with the
       case header"). */
    box.appendChild(el('p', 'help warn',
      countOf(body.redaction.hypotheses_withheld, 'competing hypothesis',
        'competing hypotheses') + ' withheld with the case header.'));
  }

  if (typeof body.document === 'string') {
    const full = el('details', 'card rep-document');
    /* Exact apart from one line, and it says which: a saved copy is built again when it is
       cleared, so its "Generated" line carries that time. The digest leaves the line out,
       which is how Save knows the rest is unchanged. */
    full.appendChild(el('summary', null,
      'The full text as it would be saved (a saved copy\'s "Generated" line '
      + 'gives the time it was cleared)'));
    full.appendChild(el('pre', 'rep-document-text', visibleText(body.document)));
    box.appendChild(full);
  }
}

/* Check egress is the one path to a file, and `/report/release` is step-up gated: it needs a
   sign-in from the last 15 minutes. The sign-in is asked for in place, first when this tab
   knows the gate is shut and once more if the server says so, and the three kinds of 403
   (stale sign-in, missing role, egress refused) are told apart. */

/** True when `err` is the server asking for a fresh sign-in rather than
 *  judging the document or the caller's role. The route says this only
 *  when the sign-in is all that is missing (routers/reports.py
 *  `_require_export`), so a role a sign-in would not fix is never sent
 *  round the sheet again. */
function reportNeedsSignIn(err) {
  return err instanceof ApiError && err.status === 403
    && err.title !== 'Egress refused'
    && /re-authenticat/i.test(err.detail || '');
}

/** Ask for the sign-in `/report/release` needs, over the pane, which stays
 *  as it is. True when the check may go ahead. */
async function reportStepUp(msg, stale) {
  const ok = await confirmIdentity('Checking egress needs a sign-in from '
    + 'the last 15 minutes. The prepared preview stays as it is.');
  if (stale()) return false;
  if (!ok || !signedIn()) {
    verdictPending = false;
    setMsg(msg, 'Nothing was checked. Checking egress needs a sign-in from '
      + 'the last 15 minutes; press Check egress again to be asked for one.');
    return false;
  }
  return true;
}

/** A 403 that is not the gate's verdict on the document: the caller's
 *  session or role, which is said as that, never as an egress refusal. */
function reportAccessRefusal(err) {
  if (reportNeedsSignIn(err)) {
    return 'Not checked: the server still asks for a fresh sign-in ('
      + err.detail + '). Press Check egress again to be asked for one.';
  }
  return 'Not checked: ' + (err.detail || err.title) + '. Saving or sending '
    + 'a report needs the Lead investigator role on this case. The '
    + 'document itself was not '
    + 'judged; the refused request is in the audit log.';
}

export async function releaseReport() {
  const prepared = state.report;
  if (!prepared) return;
  const token = caseToken();
  const msg = $('rep-release-msg');
  const out = $('rep-release-out');
  resetReportVerdict();
  const gen = verdictGen;
  verdictPending = true;
  /* A reply is dropped when the case changed, when the preview it judged
     was withdrawn, or when the destination, ceiling or note it was asked
     about changed while it was in flight. */
  const stale = () => caseChanged(token) || state.report !== prepared
    || gen !== verdictGen;
  const send = () => api(cpath('/report/release'), {
    method: 'POST',
    json: {
      /* The PREVIEW's parameters, not whatever the controls now say:
         any change to them has already withdrawn the preview. */
      target_tlp: prepared.params.target_tlp,
      include_hypotheses: prepared.params.include_hypotheses,
      preset: prepared.params.preset,
      destination: $('rep-destination').value,
      destination_ceiling: $('rep-ceiling').value || null,
      recipient_note: $('rep-note').value.trim() || null,
    },
  });
  try {
    /* Asked FIRST when this tab knows the gate is shut: a request sent to
       be refused is an AUTHZ_DENIED row for nothing. */
    if (stepUpStale() && !(await reportStepUp(msg, stale))) return;
    let body;
    try {
      body = await send();
    } catch (err) {
      if (stale() || !reportNeedsSignIn(err)) throw err;
      /* The gate shut sooner than this tab knew (a clock, or a server
         that does not say): ask here and try once more. */
      SESSION.stepUpUntil = 0;
      if (!(await reportStepUp(msg, stale))) return;
      body = await send();
    }
    if (stale()) return;
    verdictPending = false;
    out.appendChild(el('p', 'form-ok',
      'May leave at ' + body.classification + ' to '
      + body.destination + '.'));
    out.appendChild(el('p', 'help', body.notice || ''));
    if (body.redaction) out.appendChild(el('p', 'why', body.redaction));
    if (body.content_digest !== prepared.body.content_digest) {
      /* The gate judged a fresh build, and something in the case changed
         since Prepare. Offering that file would hand over a document
         nobody has looked at, under a preview of a different one. */
      out.appendChild(el('p', 'form-error',
        'The case changed after this preview was prepared, so the document '
        + 'just cleared is not the one shown above. Prepare again, read it, '
        + 'and check again before saving anything.'));
      return;
    }
    if (body.destination === 'in_app') {
      out.appendChild(el('p', 'help',
        'In-app means the document stays inside the platform, so there is '
        + 'no file to save. To save it, check it again with the destination '
        + '"export".'));
      return;
    }
    reportCleared = body;
    $('rep-download').textContent = 'Save the cleared document ('
      + (body.filename || 'report.md') + ')';
    show($('rep-download'), true);
  } catch (err) {
    if (stale()) return;
    verdictPending = false;
    /* A refusal is the system working, so it is reported where the
       control is rather than as a banner, and the server's explanation
       is shown verbatim, because it names which rule stopped it. Only
       the gate's own verdict is an egress refusal: a stale sign-in or a
       role without report.export never reached the document. */
    if (err instanceof ApiError && err.status === 403
        && err.title === 'Egress refused') {
      out.appendChild(el('p', 'form-error', err.detail || err.title));
      out.appendChild(el('p', 'help',
        'Refused, and audited as loudly as a permission would be. An '
        + 'unrecorded refusal is indistinguishable from nobody having '
        + 'tried.'));
      return;
    }
    if (err instanceof ApiError && err.status === 403) {
      out.appendChild(el('p', 'form-error', reportAccessRefusal(err)));
      return;
    }
    inlineProblem(msg, err);
  }
}

/** Registers what this module hooks into the case switch, once every module is loaded. */
export function registerReport() {
  /* The preview, the verdict and the controls all belong to the case they were set in. The
     controls go back to their markup defaults as well: a target chosen on one case is a choice
     nobody made for the next. */
  onCaseSwitch(() => {
    resetReport();
    $('rep-tlp').value = 'AMBER';
    $('rep-hypotheses').checked = true;
    $('rep-destination').value = 'export';
    $('rep-ceiling').value = '';
    $('rep-note').value = '';
  });
}
