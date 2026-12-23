/* Claims in the inspector: metrics, assertions, retraction, dating, tie claims, corrections, tie review and the evidence linker. */

import {
  $, ApiError, BASES, CONF_RANK, CREDIBILITY, RELIABILITY, agree, caseChanged, caseToken, clear,
  copyable, countOf, el, fmtBytes, fmtTime, fmtWhen, moreDetails, num, onCaseSwitch, ordinal, setMsg, shortId,
  show, state, tlpChip, visibleText, withSafeLabel,
} from './core.js';
import { api, cpath, fail, inlineProblem } from './api.js';
import { banner, refusalText } from './failures.js';
import {
  indexProjection, invalidateAnalytics, refreshSociogram, reloadAll, viewWords,
} from './projection.js';
import { draw, nodeConfAlpha } from './sociogram.js';
import { buildEntityFilter, renderEntities } from './entities.js';
import { exhibitIdLine, focusEvidence, lockChip, reloadRegisterIfShown } from './evidence.js';
import { similarControl } from './search.js';
import {
  allTies, assertLoad, edgeById, fmtWindow, labelOf, nodeById, paintSeen, relTieCache,
  renderInspector,
} from './inspector.js';
import {
  assertionFrom, gradingOf, gradingProblem, observedAtUtc, rationaleProblem, resetGrading,
  selectorLeadWords, syncRationaleHint,
} from './create.js';
import { asSentence } from './comms.js';
import { lookupAllButton, lookupButton } from './lookups.js';
import { rememberAssertion, selectionLabel } from './ach.js';

/** The case's tag vocabulary, including the global taxonomy.
 *
 * Cleared first, and guarded on the case it is fetched for: `openCase` does not await it, so
 * otherwise the picker could offer the previous case's tags until this case's arrive, or a
 * slower reply for the previous case could land last and win. The router re-checks a tag
 * against the path's case and 404s, so neither could cause a cross-case write.
 */
export async function loadCaseTags() {
  state.caseTags = [];
  const forCase = state.caseId;
  let tags;
  try {
    tags = await api(cpath('/curation/tags'));
  } catch (err) {
    /* A missing vocabulary must not blank the inspector: the chips above
       come from the node's own tags and render fine without it. Only the
       picker degrades, and "New tag…" still works. */
    return;
  }
  if (state.caseId !== forCase) return;   // a newer case won the race
  state.caseTags = tags;
}

/** The metrics panel. Every number arrives with its rank, and the projection
 *  that produced it is named right underneath — docs/03: a metric without its
 *  parameters is not reproducible, and "0.0341" means nothing to anyone while
 *  "3rd of 214" means something to everyone. */
export function renderNodeMetrics(nodeId) {
  const box = $('insp-metrics');
  const scope = $('insp-metrics-scope');
  const projLine = $('insp-metrics-proj');
  clear(box);
  if ($('insp-metrics-dyad')) setMsg($('insp-metrics-dyad'), '');

  const inProjection = state.gnodes.some((n) => n.id === nodeId);
  const row = state.metricById.get(nodeId);

  if (!state.metrics) {
    scope.textContent = 'unavailable';
    box.appendChild(el('p', 'empty', state.metricsNote ||
      'Metrics could not be loaded for this projection.'));
    projLine.textContent = '';
    return;
  }
  if (!inProjection || !row) {
    scope.textContent = 'not in projection';
    box.appendChild(el('p', 'empty',
      'This entity is outside the current projection, so it has no numbers ' +
      'here. Widen the preset, lower the minimum confidence, or move the ' +
      'as-of position forward.'));
    projLine.textContent = projectionSentence();
    return;
  }

  /* The preset's name, as the dropdown says it, not its key ("all"). */
  const presetKey = state.projMeta ? state.projMeta.preset : state.proj.preset;
  const presetRow = (state.presets || []).find((x) => x.key === presetKey);
  scope.textContent = presetRow ? presetRow.label : presetKey;
  const ties = state.nodeTies.get(nodeId) || 0;
  const conf = state.nodeConf.get(nodeId);
  const proposed = state.nodeProposed.get(nodeId) || 0;

  /* "Positive ties" and "Negative ties", not "vouches": the rows count every tie of that sign,
     communication, membership and parallel ties included. The vouches are their own row, by
     direction, and the note under the grid says why the tie counts can exceed Degree. */
  const rows = [
    ['degree', 'Degree', num(row.degree), true],
    ['weighted_degree', 'Weighted degree', num(row.weighted_degree, 4), true],
    ['positive_degree', 'Positive ties', num(row.positive_degree), false],
    ['negative_degree', 'Negative ties', num(row.negative_degree), false],
    ['clustering', 'Clustering', num(row.clustering, 4), true],
    ['k_core', 'k-core', num(row.k_core), true],
  ];
  for (const [key, label, value, ranked] of rows) {
    const k = el('div', 'metric-k' + (key === state.sizeMetric ? ' on' : ''), label);
    if (key === state.sizeMetric) k.title = 'This is the metric driving node size.';
    box.appendChild(k);
    box.appendChild(el('div', 'metric-v', value));
    if (ranked && state.ranks && state.ranks[key]) {
      const r = state.ranks[key].get(nodeId);
      box.appendChild(el('div', 'metric-rank',
        r ? ordinal(r) + ' of ' + state.rankTotal : 'unranked'));
    } else if (key === 'positive_degree') {
      const t = el('div', 'metric-rank', 'every tie');
      t.title = 'Every positive tie at this entity in the projection, of any ' +
        'type (vouches, communication, membership, leadership), each parallel ' +
        'tie counted, both directions added.';
      box.appendChild(t);
    } else if (key === 'negative_degree') {
      const t = el('div', 'metric-rank', 'every tie');
      t.title = 'Rip reports, accusations, disputes and bans, each parallel ' +
        'tie counted. A node with many negative ties is not a well-connected ' +
        'node.';
      box.appendChild(t);
    } else {
      box.appendChild(el('div', 'metric-rank', ''));
    }
  }

  /* Vouches by direction: received is accumulated reputation, given is
     reputation staked, and the two mean opposite things, so they are never
     added together. */
  const vouches = vouchCounts(state.gedges, nodeId);
  box.appendChild(el('div', 'metric-k', 'Vouches received / given'));
  box.appendChild(el('div', 'metric-v', vouches.received + ' / ' + vouches.given));
  const vt = el('div', 'metric-rank', 'VOUCHED_FOR');
  vt.title = 'Only "vouched for" ties, in this projection. Received vouches ' +
    'are accumulated reputation; given vouches are reputation staked.';
  box.appendChild(vt);

  box.appendChild(el('div', 'metric-k', 'Ties in projection'));
  box.appendChild(el('div', 'metric-v', String(ties)));
  box.appendChild(el('div', 'metric-rank', ''));

  /* The word, never the canvas opacity as a number beside it: in a grid of real metrics a number
     reads as a likelihood, which ICD 203 confidence is not. The opacity is said in the tooltip,
     as the canvas encoding it is. */
  box.appendChild(el('div', 'metric-k', 'Best tie confidence'));
  box.appendChild(el('div', 'metric-v', conf || 'No confidence claimed'));
  const ct = el('div', 'metric-rank', conf ? 'of its ties' : '');
  ct.title = 'An entity carries no confidence of its own: this is the ' +
    'highest confidence among its ties in this view, and the canvas draws ' +
    'the entity at the matching opacity (' + nodeConfAlpha(nodeId).toFixed(2) +
    '). An entity with no tie that meets the filter claims no confidence ' +
    'and is drawn at the lowest step, because nothing here vouches for it.';
  box.appendChild(ct);

  if (proposed) {
    box.appendChild(el('div', 'metric-k', 'Proposals waiting in Triage'));
    box.appendChild(el('div', 'metric-v', String(proposed)));
    const pt = el('div', 'metric-rank', 'ringed');
    pt.title = 'Machines propose, analysts dispose. This entity is ringed on '
      + 'the canvas because ' + countOf(proposed, 'proposal', 'proposals')
      + ' about it (a claim to attach to it, or a tie to or from it) '
      + agree(proposed, 'is', 'are') + ' waiting in the Triage queue. '
      + 'Accepting, rejecting or deferring it there clears the ring.';
    box.appendChild(pt);
  }
  /* A tie at this entity still PROPOSED: the same ring, cleared under the tie's Review rather
     than in Triage, and the row names that control. */
  const unreviewed = state.nodeUnreviewed.get(nodeId) || 0;
  if (unreviewed) {
    box.appendChild(el('div', 'metric-k', 'Ties awaiting review'));
    box.appendChild(el('div', 'metric-v', String(unreviewed)));
    const ut = el('div', 'metric-rank', 'ringed');
    ut.title = 'Machines propose, analysts dispose. This entity is ringed on '
      + 'the canvas because ' + countOf(unreviewed, 'tie', 'ties') + ' at it '
      + agree(unreviewed, 'is', 'are') + ' still PROPOSED. Open '
      + agree(unreviewed, 'it', 'each') + ' from Relationships and '
      + 'Accept or Dispute it under Review.';
    box.appendChild(ut);
  }

  if ($('insp-metrics-dyad')) {
    setMsg($('insp-metrics-dyad'), dyadWords(row, state.metrics));
  }

  projLine.textContent = projectionSentence();
}

/** Vouches at one entity in the projection, by direction. Pure, for
 *  test_inspector_entry_ui.py. */
function vouchCounts(edges, nodeId) {
  let received = 0, given = 0;
  for (const e of edges || []) {
    if (e.edge_type !== 'VOUCHED_FOR') continue;
    if (e.dst_node_id === nodeId) received += 1;
    if (e.src_node_id === nodeId) given += 1;
  }
  return { received: received, given: given };
}

/** Why the tie counts can exceed Degree, when they do: Degree counts
 *  neighbours, the metrics' own dyad rule, and the tie counts count every
 *  tie. The API's `dyad_note` said this and was never shown. Pure. */
function dyadWords(row, metrics) {
  const ties = (Number(row.positive_degree) || 0) + (Number(row.negative_degree) || 0);
  const degree = Number(row.degree) || 0;
  if (ties <= degree) return '';
  const rule = metrics && metrics.dyad_note ? asSentence(metrics.dyad_note)
    : 'Metrics treat the graph as simple: parallel edges between the same '
      + 'pair count once.';
  return 'Degree counts neighbours (' + countOf(degree, 'neighbour', 'neighbours')
    + ' here). ' + rule + ' Positive and negative ties count every tie, '
    + 'parallel ones included, so together they can exceed Degree.';
}

function projectionSentence() {
  const p = state.projMeta || state.proj;
  /* In the readout's words (viewWords), not a third spelling of the same projection. */
  let line = 'Computed over this view. ' + viewWords(p);
  if (state.metrics) {
    line += ' · ' + countOf(state.metrics.node_count, 'entity', 'entities') + ', '
      + countOf(state.metrics.edge_count, 'relationship', 'relationships')
      + ', density ' + num(state.metrics.density, 4);
  }
  if (state.projTruncated) {
    line += ' · WARNING: the node page was truncated, so these numbers describe ' +
      'a slice of the case rather than all of it';
  }
  return line;
}

export async function loadMissingNode(id) {
  try {
    const n = await api(cpath('/nodes/' + id));
    /* CR14: same defence as the bulk paths, at the same boundary. This
       record feeds the inspector directly. */
    state.nodes.push(withSafeLabel(n));
    buildEntityFilter();
    renderEntities();
    renderInspector();
  } catch (err) {
    state.selection = null;
    renderInspector();
    fail(err);
  }
}

export async function loadInto(box, seq, fetcher, render) {
  clear(box);
  box.appendChild(el('p', 'help', 'Loading…'));
  try {
    const data = await fetcher();
    if (seq !== state.inspSeq) return;          // a newer selection won
    clear(box);
    render(box, data);
  } catch (err) {
    if (seq !== state.inspSeq) return;
    clear(box);
    box.appendChild(el('p', 'form-error', 'Could not load this section.'));
    fail(err);
  }
}

/* ── inspector: what each assertion claims, from what, by whom ─────────
 *
 * `GET .../assertions` returns the claim, the document and source, the author's name, the
 * exhibit's title (only when the reader may see it) and whether the row is a correction, so a
 * card says what was claimed and from what, and a correction never reads as a sighting.
 */

/** A claimed value, short enough for one line, de-fanged: an attribute
 *  claim's value can be a handle an attacker published. */
function claimValueText(v) {
  if (v === null || v === undefined) return 'nothing';
  if (typeof v === 'string') return '"' + visibleText(v) + '"';
  let s;
  try { s = JSON.stringify(v); } catch (_e) { s = String(v); }
  s = visibleText(s);
  return s.length > 160 ? s.slice(0, 159) + '…' : s;
}

/** What the assertion claims, as one line. */
function claimLine(a, kind) {
  if (a.is_correction) {
    const v = a.claim_value;
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      const keys = a.claim_path ? [a.claim_path] : Object.keys(v);
      // The end date reads as a date, not a raw timestamp. The form writes the end of a UTC day;
      // anything else is shown as recorded.
      const part = (k) => {
        if (k !== 'valid_to') return k + ' → ' + claimValueText(v[k]);
        if (v[k] === null || v[k] === undefined) return 'no end date';
        const when = String(v[k]);
        return 'valid until ' + (/T23:59:59/.test(when)
          ? when.slice(0, 10) : visibleText(when));
      };
      return 'Correction: ' + keys.map(part).join(', ');
    }
    return 'Correction: ' + (a.claim_path || 'value') + ' → ' + claimValueText(v);
  }
  if (a.claim_path) {
    return 'Claims ' + visibleText(a.claim_path) + ' is '
      + claimValueText(a.claim_value);
  }
  return 'Claims this ' + (kind === 'edge' ? 'tie' : 'entity') + ' as recorded';
}

export function basisName(basis) {
  return (BASES.find((b) => b[0] === basis) || [null, basis])[1];
}

/** The captured document and collection source an assertion came from,
 *  as card parts: by name when the server returned one (it returns names
 *  only under `collection.read` and the reader's clearance), always with
 *  the copyable id. Titles and forum names are attacker-chosen text, so
 *  they go through visibleText. */
function documentFacts(a) {
  const parts = [];
  if (a.document_id) {
    const named = typeof a.document_title === 'string';
    const text = named
      ? 'Document: ' + (a.document_title ? visibleText(a.document_title) : '(untitled)')
      : 'document ' + shortId(a.document_id);
    const doc = el('span', named ? 'small' : 'mono small', text);
    doc.title = named ? 'Captured document ' + a.document_id
      : 'Captured document ' + a.document_id + '. Its title needs '
        + 'collection.read and a clearance at or above its own.';
    parts.push(copyable(doc, a.document_id, 'captured document id'));
  }
  if (a.source_name) {
    parts.push(el('span', 'small', 'from ' + visibleText(a.source_name)));
  } else if (a.source_id) {
    parts.push(copyable(el('span', 'mono small',
      'source ' + shortId(a.source_id)), a.source_id, 'collection source id'));
  }
  return parts;
}

/** Why an assertion's card is not on screen, as a sentence that tells loading and a failed read
 *  apart from a card the checkbox hides. Pure, for test_inspector_evidence_ui.py. */
function assertionNotListedWords(assertionId, load, key, includeRetracted) {
  if (!load || load.key !== key || (load.all === null && !load.failed)) {
    return 'The Assertions section is still loading. Try again when it has '
      + 'loaded.';
  }
  if (load.failed) {
    return 'The Assertions section could not be loaded, so its cards cannot '
      + 'be shown. Select the element again to retry.';
  }
  const a = load.all.find((x) => x.id === assertionId);
  if (a && (a.retracted_at || a.superseded_at) && !includeRetracted) {
    return 'It is ' + (a.retracted_at ? 'retracted' : 'superseded') + ', so '
      + 'it is hidden. Tick Include retracted to list it.';
  }
  return 'It is not among the assertions read for this element. It may have '
    + 'changed since; select the element again to refresh.';
}

/** Scroll the inspector to one assertion's card and focus it, for the
 *  Evidence section's "which assertion backs this" link. */
export function focusAssertionCard(assertionId) {
  const card = $('assert-' + assertionId);
  if (!card) {
    const sel = state.selection;
    banner('Assertion not shown', assertionNotListedWords(assertionId,
      assertLoad, sel ? sel.kind + ':' + sel.id : null, state.includeRetracted),
    'info');
    return;
  }
  card.scrollIntoView({ block: 'nearest' });
  card.focus();
}

/** An Admiralty grade in words: "source fairly reliable, information
 *  possibly true". Pure, for test_inspector_entry_ui.py. */
function gradeWords(reliability, credibility) {
  const rel = String(reliability), cred = String(credibility);
  const r = RELIABILITY[rel], c = CREDIBILITY[cred];
  const source = !r ? 'source reliability not recorded'
    : (rel === 'F' ? 'source reliability cannot be judged'
      : 'source ' + r.toLowerCase());
  const info = !c ? 'information credibility not recorded'
    : (cred === '6' ? 'truth cannot be judged'
      : 'information ' + c.toLowerCase());
  return source + ', ' + info;
}

/** One page of an element's assertions, newest first: the server's own cap (`le=1000`). */
export const ASSERT_PAGE = 1000;

/** The Assertions section for what is read so far, with the way to read the next page when the
 *  last page came back full. */
export function paintAssertions(box, load, sel, seq) {
  renderAssertions(box, load.all);
  if (sel.kind === 'node') paintSeen(sel.id, load.all);
  if (load.more) box.appendChild(olderAssertionsControl(box, load, sel, seq));
}

/** "Load older assertions": the next page, appended to what is listed. A reply for a selection or
 *  a case that has moved on is dropped. */
function olderAssertionsControl(box, load, sel, seq) {
  const wrap = el('div', 'assert-more');
  wrap.appendChild(el('p', 'help', 'The newest ' + load.all.length + ' assertions are listed. '
    + 'There are more.'));
  const btn = el('button', 'btn small', 'Load older assertions');
  btn.type = 'button';
  btn.addEventListener('click', async () => {
    if (load.busy) return;
    load.busy = true;
    btn.disabled = true;
    const token = caseToken();
    try {
      const page = await api(load.base + '/assertions?include_retracted=true&limit='
        + ASSERT_PAGE + '&offset=' + load.all.length);
      if (seq !== state.inspSeq || caseChanged(token) || assertLoad !== load) return;
      load.all = load.all.concat(page);
      load.more = page.length >= ASSERT_PAGE;
      clear(box);
      paintAssertions(box, load, sel, seq);
    } catch (err) {
      btn.disabled = false;
      fail(err);
    } finally { load.busy = false; }
  });
  wrap.appendChild(btn);
  return wrap;
}

function renderAssertions(box, all) {
  /* `all` includes retracted rows (see renderInspector); the checkbox
     decides only what is shown here. */
  const list = state.includeRetracted ? all
    : all.filter((a) => !a.retracted_at && !a.superseded_at);
  const hidden = all.length - list.length;
  const kind = state.selection ? state.selection.kind : 'node';
  if (!list.length) {
    box.appendChild(el('p', 'empty',
      'No live assertions. Nothing here is a fact without one.'));
  }
  const owner = selectionLabel();
  for (const a of list) {
    rememberAssertion(a, owner);
    const dead = a.retracted_at || a.superseded_at;
    const card = el('div', 'assert' + (dead ? ' dead' : '')
      + (a.is_correction ? ' correction' : ''));
    /* Addressable, so the Evidence section can say WHICH assertion
       carries an exhibit and take the analyst to it. */
    card.id = 'assert-' + a.id;
    card.tabIndex = -1;
    const top = el('div', 'assert-top');
    /* A correction is headlined as one instead of with its recorded basis, because the headline
       is where a card is told apart from a sighting, and corrections older than
       gap-api-grade-required carry the API's default basis and grading, which nobody chose. The
       recorded basis stays in the meta line below, so nothing is hidden. */
    top.appendChild(el('span', 'assert-basis',
      a.is_correction ? 'Correction' : basisName(a.basis)));

    const grade = el('span', 'grading', String(a.reliability) + String(a.credibility));
    grade.title = 'Admiralty grading: ' + a.reliability + ', ' +
      (RELIABILITY[a.reliability] || 'unknown reliability') + ' · ' +
      a.credibility + ', ' + (CREDIBILITY[String(a.credibility)] ||
      'unknown credibility');
    top.appendChild(grade);

    /* "assertion confidence", beside the tie's own "tie confidence" in the header: two
       confidences on one panel with one label invite quoting the wrong one. */
    const conf = el('span', 'conf conf-' + a.confidence,
      'assertion confidence ' + a.confidence);
    conf.title = 'ICD 203 analytic confidence in this claim. A tie is drawn '
      + 'and filtered at the highest confidence among its live claims.';
    top.appendChild(conf);

    if (a.retracted_at) top.appendChild(el('span', 'chip bad', 'RETRACTED'));
    if (a.superseded_at) top.appendChild(el('span', 'chip stale', 'SUPERSEDED'));
    card.appendChild(top);
    /* The grade in words, printed: a title on a span nobody can focus never reaches keyboard and
       touch readers, or anyone reading a shared screen. */
    card.appendChild(el('div', 'assert-grade',
      gradeWords(a.reliability, a.credibility)));

    const claim = el('div', 'assert-claim', claimLine(a, kind));
    if (a.claim_value !== null && a.claim_value !== undefined) {
      let full;
      try { full = JSON.stringify(a.claim_value); } catch (_e) { full = ''; }
      claim.title = visibleText(full);
    }
    card.appendChild(claim);

    const rationale = el('div',
      'assert-rationale' + (a.rationale ? '' : ' none'),
      a.rationale ? visibleText(a.rationale) : 'No rationale recorded.');
    card.appendChild(rationale);

    /* Where the claim came from: the exhibit it cites (by title, one click from the exhibit), the
       captured document and the collection source, by name when the reader may see them (the
       Collected documents list's rule), always with the copyable id, since no pane opens a
       document by id. */
    if (a.evidence_id || a.document_id || a.source_id) {
      const src = el('div', 'assert-source');
      if (a.evidence_id) {
        if (a.evidence_title) {
          const ex = el('button', 'btn ghost small',
            'Exhibit: ' + visibleText(a.evidence_title));
          ex.type = 'button';
          ex.title = 'Show this exhibit in the Evidence pane';
          ex.addEventListener('click', () => focusEvidence(a.evidence_id));
          src.appendChild(ex);
        } else {
          /* The id was always returned; the title is withheld because the
             exhibit is above this reader's clearance. */
          src.appendChild(el('span', 'mono small',
            'exhibit ' + shortId(a.evidence_id) + ' (not visible to you)'));
        }
      }
      for (const part of documentFacts(a)) src.appendChild(part);
      card.appendChild(src);
    }

    const bits = ['recorded ' + fmtTime(a.recorded_at)];
    if (a.observed_at) bits.push('observed ' + fmtWhen(a.observed_at));
    bits.push('by ' + (a.created_by_name
      ? visibleText(a.created_by_name) : shortId(a.created_by)));
    if (a.is_correction) bits.push('recorded basis ' + basisName(a.basis));
    if (a.external_ref) bits.push('ref ' + visibleText(a.external_ref));
    if (a.retracted_at) bits.push('retracted ' + fmtTime(a.retracted_at));
    if (a.superseded_at) bits.push('superseded ' + fmtTime(a.superseded_at));
    /* Which claim replaced this one, and which this one replaced
       (migration 0131): the pair is readable from either card. */
    if (a.superseded_by) bits.push('replaced by claim ' + shortId(a.superseded_by));
    if (a.supersedes_id) bits.push('replaces claim ' + shortId(a.supersedes_id));
    const meta = el('div', 'assert-meta', bits.join(' · '));
    meta.title = 'author id ' + a.created_by;
    card.appendChild(meta);

    if (a.retraction_reason) {
      card.appendChild(el('div', 'assert-retraction',
        'Retracted: ' + a.retraction_reason));
    }

    /* E3. Retraction is the operation that makes the assertion model mean
       something: withdraw the last live claim behind an element and the
       element leaves the live graph, taking its degree and its edges with
       it, while the row survives in the table. */
    if (!dead) {
      const actions = el('div', 'assert-actions');
      const btn = el('button', 'btn small danger', 'Retract');
      btn.type = 'button';
      btn.title = 'Withdraw this claim. Nothing is deleted: the row is ' +
        'stamped and kept. But if this is the last live assertion behind ' +
        'the element, the element leaves the graph.';
      /* What else holds the element up, counted the way the projection counts, by the server over
         every page and whatever the checkbox shows. */
      const others = retractionOthers(a);
      btn.addEventListener('click',
        () => retractAssertion(a.id, others, a.is_correction));
      actions.appendChild(btn);
      /* Dating a claim that never had a date (docs/00 open question 11): only where there is
         none, and by supersession, never by writing the date onto the recorded claim. */
      if (!a.observed_at) {
        const dateBtn = el('button', 'btn small', 'Date this claim');
        dateBtn.type = 'button';
        dateBtn.title = dateClaimHelp();
        dateBtn.addEventListener('click', () => openDateClaimForm(a, card));
        actions.appendChild(dateBtn);
      }
      card.appendChild(actions);
    }
    // Live claims like this one. Outside .assert-actions, which a read-only case turns off:
    // comparing is a read.
    if (!dead) card.appendChild(similarControl('assertion', a.id));
    box.appendChild(card);
  }
  if (hidden) {
    box.appendChild(el('p', 'help', hidden + ' retracted or superseded '
      + 'assertion' + (hidden === 1 ? ' is' : 's are') + ' hidden. Tick '
      + 'Include retracted to list ' + (hidden === 1 ? 'it' : 'them') + '.'));
  }
}

/** What else holds an element up besides one live assertion, from the server's counts on that row:
 *  every live claim of the element, over every page, less this one. Pure. */
function retractionOthers(a) {
  return { count: Math.max(0, a.live_total - 1),
           edits: Math.max(0, a.live_corrections - (a.is_correction ? 1 : 0)) };
}

/** What retracting one assertion will do, in the words of what the code actually does. Pure, so
 *  test_inspector_evidence_ui.py can hold it to that. The projection's live-provenance leg is
 *  `retracted_at IS NULL` with no as-of term, so an element whose last support is retracted is
 *  gone at every as-of position.
 *
 *  `others`: {count, edits}, how many other live assertions the element has and how many of those
 *  are corrections (`retractionOthers`). `kind`: 'node' or 'edge'. `ties`: for an entity, how many
 *  ties the canvas draws at it. Returns {last, prompt, done}. */
function retractionWords(others, kind, ties, isCorrection) {
  const what = kind === 'edge' ? 'tie' : 'entity';
  const n = others.count;
  const last = n === 0;
  const onlyEdits = !last && others.edits === n;
  let prompt, done;
  if (last) {
    prompt = 'This is the LAST live assertion behind this ' + what + '. '
      + 'Retracting it removes the ' + what + ' from the graph'
      + (kind !== 'edge' && ties
        ? ', and the ' + ties + ' tie' + (ties === 1 ? '' : 's')
          + ' drawn at it leave' + (ties === 1 ? 's' : '') + ' the canvas with it'
        : '')
      + '. It stays out at every as-of position, earlier ones included, '
      + 'because the graph leaves out a retracted claim at every date. The '
      + 'assertion row and your reason are kept on record.';
    done = 'It was the last live claim, so the ' + what + ' has left the '
      + 'graph at every as-of position. The assertion row and its reason '
      + 'are kept on record.';
  } else if (onlyEdits) {
    /* Corrections count as live support in the projection. Said plainly,
       because "other assertions remain" would suggest another source still
       stands behind it when only edit notes do. */
    prompt = 'The ' + what + ' will stay in the graph, but only because '
      + n + ' correction' + (n === 1 ? '' : 's') + ' (edit note'
      + (n === 1 ? ') still counts as a live assertion' : 's) still count as '
        + 'live assertions') + ' behind it. No other claim supports it.';
    done = 'The ' + what + ' remains, held up only by ' + n + ' correction'
      + (n === 1 ? '' : 's') + '.';
  } else {
    prompt = n + ' other live assertion' + (n === 1 ? '' : 's') + ' remain'
      + (n === 1 ? 's' : '') + ', so the ' + what + ' stays in the graph.';
    done = 'The ' + what + ' remains: ' + n + ' other live assertion'
      + (n === 1 ? '' : 's') + ' still support' + (n === 1 ? 's' : '') + ' it.';
  }
  /* A correction gives its value back: the server restores each field it set to the newest live
     correction of that field, or to what the element held before its first correction.
     `isCorrection` is the card's flag. */
  if (isCorrection && !last) {
    prompt += ' This claim is a correction, so what it set goes back to the '
      + 'value the remaining claims support: the newest live correction of '
      + 'the same field, or what the ' + what + ' held before it was first '
      + 'corrected.';
    done += ' What the correction set has gone back to the value the '
      + 'remaining claims support.';
  }
  return { last: last, prompt: prompt, done: done };
}

async function retractAssertion(assertionId, others, isCorrection) {
  const sel = state.selection;
  const kind = sel ? sel.kind : 'node';
  const ties = sel && kind === 'node' ? (state.nodeTies.get(sel.id) || 0) : 0;
  const words = retractionWords(others, kind, ties, isCorrection);
  const reason = window.prompt(
    'Why is this claim being withdrawn? The reason is recorded permanently ' +
    'and cannot be edited.\n\n' + words.prompt);
  if (reason === null) return;
  if (!reason.trim()) {
    banner('Retraction needs a reason',
           'A withdrawn source without a recorded reason is not auditable.',
           'warn');
    return;
  }
  try {
    await api(cpath('/assertions/' + assertionId + '/retract'), {
      method: 'POST', json: { reason: reason.trim() },
    });
    /* The graph itself may have changed shape, so reload rather than
       patching the inspector: an element that just dissolved must not stay
       drawn on the canvas. */
    invalidateAnalytics();
    await reloadAll();
    banner('Assertion retracted', words.done, 'info');
  } catch (err) { fail(err); }
}

/* --- Inspector: date a claim that never had a date -----------------------
 *
 * Claims accepted from Triage by older releases carry no observation date, so First seen and
 * Last seen ignore them (docs/00 open question 11). Writing a date onto a recorded claim would
 * rewrite it (invariant 5), so the date is given by supersession: the analyst names the date and
 * why, and the server records a new claim that is the old one in every other respect, citing it,
 * and stamps the old one superseded; the old claim is kept as recorded. Offered only on a live
 * claim with no date, and, like Retract, inside `.assert-actions`, which a read-only case turns
 * off.
 */

/** The button's hover text. Pure. */
function dateClaimHelp() {
  return 'This claim has no observation date, so First seen and Last seen '
    + 'ignore it. Dating it records a new claim with the date and your '
    + 'reason, and marks this one superseded. Nothing is rewritten: this '
    + 'claim stays on record as it was.';
}

/** What stops the form being sent, as a sentence, or null. `observed` is the
 *  `datetime-local` value (read as UTC, like every observed-at field).
 *  Pure, for test_ui_date_claim.py. */
function dateClaimProblem(observed, rationale) {
  const at = observedAtUtc(observed);
  if (!at) return 'Give the date and time the claim was true, in UTC.';
  if (new Date(at).getTime() > Date.now()) {
    return 'A claim cannot have been observed later than now.';
  }
  if (!String(rationale || '').trim()) {
    return 'Say why this date is the one. It is recorded as the reason on '
      + 'the new claim.';
  }
  return null;
}

/** The request body. Only the date and the reason go: the new claim is the
 *  old one in every other column, and nothing here can change that. Pure. */
function dateClaimBody(observed, rationale) {
  return { observed_at: observedAtUtc(observed),
           rationale: String(rationale).trim() };
}

/** The banner after a claim is dated. Pure. */
function dateClaimDoneWords() {
  return 'The new claim carries the date and your reason. The old claim is '
    + 'superseded, not changed: it stays on record, and Include retracted '
    + 'lists it.';
}

/** Open the form on this claim's card. One form per card. */
function openDateClaimForm(a, card) {
  const open = card.querySelector('.date-claim');
  if (open) {
    open.querySelector('input').focus();
    return;
  }
  const form = el('form', 'row-form date-claim');
  form.noValidate = true;
  const whenField = el('label', 'field');
  const when = el('input');
  when.type = 'datetime-local';
  whenField.append(el('span', 'label', 'Observed at (UTC)'), when);
  const whyField = el('label', 'field grow');
  const why = el('input');
  why.type = 'text';
  why.autocomplete = 'off';
  whyField.append(el('span', 'label', 'Why this date'), why);
  const go = el('button', 'btn small', 'Record the date');
  go.type = 'submit';
  const cancel = el('button', 'btn ghost small', 'Cancel');
  cancel.type = 'button';
  const msg = el('p', 'msg bad');
  msg.setAttribute('role', 'alert');
  msg.hidden = true;
  form.append(whenField, whyField, go, cancel, msg);
  cancel.addEventListener('click', () => form.remove());
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    setMsg(msg, '');
    const problem = dateClaimProblem(when.value, why.value);
    if (problem) {
      setMsg(msg, problem);
      return;
    }
    go.disabled = true;
    try {
      await api(cpath('/assertions/' + a.id + '/supersede'), {
        method: 'POST', json: dateClaimBody(when.value, why.value),
      });
      invalidateAnalytics();
      await reloadAll();
      banner('Claim dated', dateClaimDoneWords(), 'info');
    } catch (err) {
      go.disabled = false;
      setMsg(msg, refusalText(err, 'The claim could not be dated.'));
    }
  });
  card.appendChild(form);
  when.focus();
}

/* ── inspector: add a claim about the selected tie ─────────────────────
 *
 * A tie's confidence is the highest grade among its live claims (migration 0064), so a
 * correction can raise a tie but not lower it past a claim that still stands: the server answers
 * 409 and names the remedy, "add the lower claim, then retract the higher one". This form is
 * that control. It is graded the way the create forms are (nothing chosen for the analyst,
 * `gradingProblem`, `rationaleProblem`, the exhibit picker), and it belongs to one tie and is
 * emptied when the selection or the case changes, so a claim typed for one tie can never be
 * recorded against the next. Nothing is superseded on the analyst's behalf: invariant 5 makes it
 * a retraction plus a new assertion, and the retraction carries a reason.
 */

/** Which tie the form's contents belong to, or null. */
const tieClaim = { edgeId: null };

/** What the Correct... dialogue says INSTEAD of sending a correction that
 *  would lower the tie, or null when the correction may go. `current` is
 *  the tie's confidence as last read, `wanted` the one asked for. Pure,
 *  for test_tie_claim_ui.py. */
function tieLoweringWords(current, wanted) {
  if (!(current in CONF_RANK) || !(wanted in CONF_RANK)) return null;
  if (CONF_RANK[wanted] >= CONF_RANK[current]) return null;
  return 'This tie is ' + current + ', the highest grade among its live '
    + 'claims, and a correction cannot lower it past a claim that still '
    + 'stands, so nothing was sent. To bring it down to ' + wanted + ' and '
    + 'keep it graded and evidenced: add a ' + wanted + ' claim with its '
    + 'own basis, grading and exhibit in the Add a claim form under the '
    + "tie's assertions (open now, with " + wanted + ' chosen), then '
    + 'retract each claim graded above ' + wanted + ', giving the reason.';
}

/** The banner after a claim is recorded: what the tie is now and, when
 *  the claim is below it, what lowers it. `claimed` is the new claim's
 *  grade, `tie` the tie's confidence as read back (null if unknown). Pure,
 *  for test_tie_claim_ui.py. */
function tieClaimDoneWords(claimed, tie, withExhibit) {
  const exhibit = withExhibit ? ' It carries its exhibit.' : '';
  if (!(tie in CONF_RANK) || !(claimed in CONF_RANK)
      || CONF_RANK[claimed] >= CONF_RANK[tie]) {
    return 'The tie is ' + (tie in CONF_RANK ? tie : claimed) + ' now, the '
      + 'highest grade among its live claims.' + exhibit;
  }
  return 'The tie stays ' + tie + ' while a claim graded above ' + claimed
    + ' stands. To bring it down, retract each such claim, giving the '
    + 'reason; this ' + claimed + ' claim then holds the tie on the graph '
    + 'with its own grading.' + exhibit;
}

/** Empty the form. `conf`, when given, is the one field chosen: the grade
 *  the analyst has just asked Correct... for, and nothing else. */
function resetTieClaim(conf) {
  resetGrading('claim', conf ? { conf: conf } : null);
  for (const id of ['claim-rationale', 'claim-ref', 'claim-observed']) {
    $(id).value = '';
  }
  $('claim-evidence').value = '';
  setMsg($('claim-error'), '');
}

function showTieClaimForm(open) {
  show($('claim-form'), open);
  show($('claim-open'), !open);
  $('claim-open').setAttribute('aria-expanded', open ? 'true' : 'false');
}

/** Called by renderInspector for every render: shown on a tie, and
 *  emptied whenever the selection is not the tie it was filled for. A
 *  re-render of the SAME tie (a reload, a projection change) keeps what
 *  the analyst has typed. */
export function syncTieClaim(sel) {
  const tie = !!sel && sel.kind === 'edge';
  show($('insp-claim'), tie);
  if (tie && tieClaim.edgeId === sel.id) return;
  tieClaim.edgeId = tie ? sel.id : null;
  resetTieClaim();
  showTieClaimForm(false);
}

/** Open the form on the selected tie, with `conf` chosen when given. */
function openTieClaim(conf) {
  const sel = state.selection;
  if (!sel || sel.kind !== 'edge') return;
  syncTieClaim(sel);
  if (conf) $('claim-conf').value = conf;
  showTieClaimForm(true);
  $('claim-form').scrollIntoView({ block: 'nearest' });
  $('claim-basis').focus();
}

async function addTieClaim(event) {
  event.preventDefault();
  const errBox = $('claim-error');
  setMsg(errBox, '');
  const sel = state.selection;
  const edgeId = tieClaim.edgeId;
  /* The form's contents belong to one tie; never send them for another. */
  if (!edgeId || !sel || sel.kind !== 'edge' || sel.id !== edgeId) return;
  const ungraded = gradingProblem('claim');
  if (ungraded) { setMsg(errBox, ungraded); return; }
  const assertion = assertionFrom('claim');
  const problem = rationaleProblem(assertion);
  if (problem) { setMsg(errBox, problem); return; }
  const token = caseToken();
  const go = $('claim-submit');
  go.disabled = true;
  try {
    await api(cpath('/edges/' + edgeId + '/assertions'), {
      method: 'POST', json: assertion,
    });
    if (caseChanged(token)) return;
    resetTieClaim();
    showTieClaimForm(false);
    /* The tie's confidence can have moved, and with it every projection
       run with a floor, so the analysis on screen is stale. */
    invalidateAnalytics();
    await reloadAll();
    if (caseChanged(token)) return;
    const e = edgeById(edgeId);
    const tie = e ? e.confidence : null;
    /* A claim below the tie leaves a step to take (retract each claim above it), so that banner
       stays until dismissed instead of passing mid-task. */
    banner('Claim recorded', tieClaimDoneWords(assertion.confidence,
      tie, !!assertion.evidence_id), 'info',
      { sticky: tie in CONF_RANK
        && CONF_RANK[assertion.confidence] < CONF_RANK[tie] });
  } catch (err) {
    if (caseChanged(token)) return;
    inlineProblem(errBox, err);
  } finally {
    go.disabled = false;
  }
}

/** The form's own wiring, from the inspector's (`wireElementActions`). */
export function wireTieClaim() {
  $('claim-open').addEventListener('click', () => openTieClaim(null));
  $('claim-cancel').addEventListener('click', () => {
    resetTieClaim();
    showTieClaimForm(false);
    $('claim-open').focus();
  });
  $('claim-form').addEventListener('submit', addTieClaim);
  $('claim-basis').addEventListener('change', () => syncRationaleHint('claim'));
}

/* ── inspector: correct the selected element ──────────────────────────
 *
 * A correction is a claim ("this is now called X" is a statement about the world, invariant 1),
 * and the API refuses a claim with no grading (a 422 naming the field). So this form is graded
 * the way the create forms and Add a claim are: nothing chosen for the analyst (`resetGrading`),
 * refused until all four are picked (`gradingProblem`), an inference must say why
 * (`rationaleProblem`), and the exhibit picker. On an entity it corrects the label. On a tie it
 * re-grades it: the correction's own grade is what moves the tie (migration 0064), so the form
 * asks for it once and sends it as both `confidence` and `assertion.confidence`. Like the claim
 * form it belongs to one element and is emptied when the selection or the case changes.
 */

/** The element the form's contents belong to, or none. */
const correction = { kind: null, id: null };

/** Empty the form. Nothing is graded for the analyst. */
function resetCorrection() {
  resetGrading('fix');
  for (const id of ['fix-label', 'fix-valid-to', 'fix-rationale', 'fix-ref',
                    'fix-observed']) {
    $(id).value = '';
  }
  $('fix-evidence').value = '';
  setMsg($('fix-error'), '');
}

function showCorrection(open) {
  show($('insp-fix'), open);
  const btn = $('btn-edit-element');
  if (btn) btn.setAttribute('aria-expanded', open ? 'true' : 'false');
}

/** Called by renderInspector for every render. A re-render of the SAME
 *  element keeps what the analyst has typed; any other selection empties
 *  and closes the form, so a correction typed for one element can never
 *  be recorded against the next. */
export function syncCorrection(sel) {
  if (sel && correction.kind === sel.kind && correction.id === sel.id) return;
  correction.kind = sel ? sel.kind : null;
  correction.id = sel ? sel.id : null;
  resetCorrection();
  showCorrection(false);
}

/** What the form says for an entity or a tie. `current` is the tie's
 *  confidence as last read (unused for an entity). Pure, for
 *  test_correction_form_ui.py. */
function correctionWords(kind, current) {
  /* The words cover the end date and what a retraction restores. */
  if (kind === 'node') {
    return {
      heading: 'Correct this entity',
      help: 'The corrected label is recorded as a claim with the basis and '
        + 'grading you choose, and the label it replaces stays in the audit '
        + 'record; retracting the correction puts it back. A date in Stopped '
        + 'being true on records when it ended without retiring it, so the '
        + 'as-of view still shows it before then. Nothing is graded for you.',
      conf: 'Confidence (ICD 203)',
    };
  }
  const now = current in CONF_RANK ? 'The tie is ' + current + ' now. ' : '';
  return {
    heading: 'Re-grade this tie',
    help: now + 'The confidence you choose is the grade of this correction, '
      + 'recorded as a claim with its own basis and grading, and a tie takes '
      + 'the highest grade among its live claims, so a correction can raise '
      + 'it. To lower it, add the lower claim under Assertions and retract '
      + 'the claims graded above it. A date in Stopped being true on records '
      + 'when the tie ended instead, graded as you choose, and leaves its '
      + 'confidence as it is. Nothing is graded for you.',
    conf: 'Tie confidence (ICD 203)',
  };
}

/** Correct...: open the form on the selected element, or bring the open
 *  one back into view. */
export function openCorrection() {
  const sel = state.selection;
  if (!sel) return;
  syncCorrection(sel);
  const node = sel.kind === 'node';
  const e = node ? null : (edgeById(sel.id) || relTieCache.get(sel.id) || null);
  const words = correctionWords(sel.kind, e ? e.confidence : null);
  $('fix-heading').textContent = words.heading;
  $('fix-help').textContent = words.help;
  $('fix-conf-label').textContent = words.conf;
  show($('fix-label-field'), node);
  if ($('insp-fix').hidden && node) {
    const n = nodeById(sel.id);
    $('fix-label').value = n ? n.label : '';
  }
  if ($('insp-fix').hidden) {
    /* The end date it holds now, so an unchanged field sends nothing and
       an emptied one clears it (`correctionEndDate`). */
    const held = node ? nodeById(sel.id) : e;
    $('fix-valid-to').value = held && held.valid_to
      ? new Date(held.valid_to).toISOString().slice(0, 10) : '';
  }
  showCorrection(true);
  $('fix-form').scrollIntoView({ block: 'nearest' });
  $(node ? 'fix-label' : 'fix-basis').focus();
}

/** The end date a correction sends, from the Stopped being true on field: undefined when it
 *  shows the date the element already holds (nothing to send), null when emptied (the end date
 *  is cleared), else the end of that UTC day, inclusive, as the create forms write `valid_to`
 *  (`intervalFrom`). `current` is the stored `valid_to`. Pure, for
 *  test_review_graph_valid_to_ui.py. */
function correctionEndDate(day, current) {
  const held = current ? new Date(current) : null;
  const was = held && !Number.isNaN(held.getTime())
    ? held.toISOString().slice(0, 10) : '';
  if ((day || '') === was) return undefined;
  if (!day) return null;
  const d = new Date(day + 'T23:59:59Z');
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString();
}

/** Move what the analyst entered here into the tie's Add a claim form, which is where a lower
 *  grade has to go: the grading and the reason travel rather than being typed again. Nothing is
 *  sent; the claim form waits for its own button. */
function carryCorrectionIntoTieClaim(conf) {
  openTieClaim(conf);
  resetGrading('claim', gradingOf('fix'));
  for (const field of ['rationale', 'evidence', 'observed', 'ref']) {
    $('claim-' + field).value = $('fix-' + field).value;
  }
  syncRationaleHint('claim');
  resetCorrection();
  showCorrection(false);
}

async function submitCorrection(event) {
  event.preventDefault();
  const errBox = $('fix-error');
  setMsg(errBox, '');
  const sel = state.selection;
  /* The form's contents belong to one element; never send them for another. */
  if (!sel || sel.kind !== correction.kind || sel.id !== correction.id) return;
  let body;
  /* The element as last read: its label and its end date, so an end date
     alone is sent without restating the label, and an unchanged date is
     not sent at all (graph-valid-to-cannot-be-set-after-creation). */
  const held = sel.kind === 'node' ? nodeById(sel.id)
    : (edgeById(sel.id) || relTieCache.get(sel.id) || null);
  const end = correctionEndDate($('fix-valid-to').value,
                                held ? held.valid_to : null);
  if (sel.kind === 'node') {
    const label = $('fix-label').value.trim();
    if (!label) {
      setMsg(errBox, 'A label cannot be blank.');
      $('fix-label').focus();
      return;
    }
    body = end !== undefined && held && label === held.label
      ? {} : { label: label };
  }
  const ungraded = gradingProblem('fix');
  if (ungraded) { setMsg(errBox, ungraded); return; }
  const assertion = assertionFrom('fix');
  const problem = rationaleProblem(assertion);
  if (problem) { setMsg(errBox, problem); $('fix-rationale').focus(); return; }
  if (sel.kind === 'edge' && end !== undefined) {
    /* An end date: the grading grades the date, and the tie's confidence
       is left where it is, as a weight correction leaves it. */
    body = {};
  } else if (sel.kind === 'edge') {
    /* Refused here, before anything is sent, when the re-grade would lower the tie: the server
       refuses that (409), since a correction cannot lower a tie past a claim that still stands.
       The claim form it opens is the remedy the server names, holding what was entered here. */
    const e = edgeById(sel.id) || relTieCache.get(sel.id) || null;
    const lowering = tieLoweringWords(e ? e.confidence : null,
                                      assertion.confidence);
    if (lowering) {
      carryCorrectionIntoTieClaim(assertion.confidence);
      /* Sticky: it names two steps, and the second (retract) comes after the claim form is
         filled in. */
      banner('Not corrected', lowering, 'warn', { sticky: true });
      return;
    }
    body = { confidence: assertion.confidence };
  }
  if (end !== undefined) body.valid_to = end;
  /* The whole claim, graded by the analyst: the original claim survives,
     so the sequence of assertions is the history of what this element has
     been called (invariant 1). */
  body.assertion = assertion;
  const token = caseToken();
  const go = $('fix-submit');
  go.disabled = true;
  try {
    const out = await api(cpath('/graph/' + (sel.kind === 'node' ? 'nodes/' : 'edges/')
                                + sel.id), { method: 'PATCH', json: body });
    if (caseChanged(token)) return;
    resetCorrection();
    showCorrection(false);
    /* A new label or a new grade changes what the analysis read, so the
       numbers on screen are stale, as after Add a claim. */
    invalidateAnalytics();
    await reloadAll();
    if (caseChanged(token)) return;
    renderInspector();
    banner('Correction recorded', body.confidence
      ? tieClaimDoneWords(assertion.confidence, out ? out.confidence : null,
                          !!assertion.evidence_id)
      : ['Recorded as a claim with the grading you chose.',
         body.label ? 'The label it replaces stays in the audit record.' : '',
         end === undefined ? ''
           : end ? 'The end date is recorded, and the as-of view still shows '
             + 'it before then.' : 'The end date is cleared.',
         /* The corrected label is a selector another entity holds. */
         out && out.selector_owner_id
           ? selectorLeadWords('selector value', labelOf(out.selector_owner_id))
           : '']
        .filter(Boolean).join(' '), 'info');
  } catch (err) {
    if (caseChanged(token)) return;
    inlineProblem(errBox, err);
  } finally {
    go.disabled = false;
  }
}

/** The form's own wiring, from the inspector's (`wireElementActions`). */
export function wireCorrection() {
  const edit = $('btn-edit-element');
  if (edit) edit.setAttribute('aria-controls', 'insp-fix');
  $('fix-cancel').addEventListener('click', () => {
    resetCorrection();
    showCorrection(false);
    if (edit) edit.focus();
  });
  $('fix-form').addEventListener('submit', submitCorrection);
  $('fix-basis').addEventListener('change', () => syncRationaleHint('fix'));
}

/* ── inspector: a tie's review ─────────────────────────────────────────
 *
 * The server bears a person's own tie ACCEPTED and a machine's PROPOSED, and
 * `POST .../graph/edges/{id}/review` (proposal.review, audited) moves it. This section is the
 * console half: the state in words, who decided it and why, and the verbs the state offers. A
 * review changes nothing the projection draws except the ring, so the change is applied to the
 * ties the console holds and the rings are recounted locally, rather than spending an analytics
 * read on a reload. */

/** What each review state means to the analyst reading it, and what
 *  clears the ring. Pure data, read by test_tie_review_ui.py. */
const REVIEW_WORDS = {
  /* "or nobody has reviewed it since it was entered": a tie a person
     entered before ties were born ACCEPTED is PROPOSED too, and must not
     be described as a machine's. */
  PROPOSED: 'Waiting for a person: a machine proposed this tie, a reviewer '
    + 'reopened it, or nobody has reviewed it since it was entered. Both of '
    + 'its ends carry the unreviewed proposal ring until someone accepts or '
    + 'disputes it here.',
  ACCEPTED: 'Reviewed and accepted, or entered by a person as their own '
    + 'claim, which is not a proposal. Nothing is waiting.',
  DISPUTED: 'A reviewer doubts this tie. It stays in the graph on its '
    + 'claims: if it is wrong, retract the claim it rests on, giving the '
    + 'reason, or retire the tie.',
};

/** The review verbs, as the buttons say them. */
const REVIEW_VERBS = [
  ['ACCEPTED', 'review-accept'],
  ['DISPUTED', 'review-dispute'],
  ['PROPOSED', 'review-reopen'],
];

/** Which tie the review section's note belongs to, or null. */
const tieReview = { edgeId: null };

/** Why a review cannot go yet, or null. A dispute and a reopening need a
 *  note, as the server insists; checked here first so the analyst is told
 *  before anything is sent. Pure, for test_tie_review_ui.py. */
function reviewNoteProblem(review, note) {
  if (note) return null;
  if (review === 'DISPUTED') {
    return 'Say what is doubted: a dispute needs a note, so the next reader '
      + 'can act on it.';
  }
  if (review === 'PROPOSED') {
    return 'Say why the earlier decision no longer stands: reopening a '
      + 'review needs a note.';
  }
  return null;
}

/** The line after a review is recorded. Pure. */
function reviewDoneWords(review) {
  if (review === 'ACCEPTED') {
    return 'Accepted, and recorded against your name. Its ends lose the '
      + 'unreviewed proposal ring unless another tie there is still waiting.';
  }
  if (review === 'DISPUTED') {
    return 'Disputed, with your note, and recorded against your name. The '
      + 'tie stays in the graph on its claims.';
  }
  return 'Reopened, with your note, and recorded against your name. Its '
    + 'ends carry the unreviewed proposal ring again.';
}

/** One recorded decision as a sentence: "ACCEPTED by Ana Analyst, YYYY-MM-DD HH:MM UTC (was
 *  PROPOSED): two captures agree". Pure. */
function reviewEventWords(ev) {
  const who = ev.by_name ? visibleText(ev.by_name) : shortId(ev.by);
  return ev.review + ' by ' + who + ', ' + fmtTime(ev.at)
    + (ev.previous ? ' (was ' + ev.previous + ')' : '')
    + (ev.note ? ': ' + visibleText(ev.note) : '.');
}

/** Where the state came from when nobody has reviewed the tie since it
 *  was entered. Pure. */
function reviewOriginWords(rec) {
  const who = rec.created_by_name ? visibleText(rec.created_by_name)
    : 'an account no longer named';
  if (rec.accepted_from_triage_by) {
    return 'Accepted from a Triage proposal by '
      + visibleText(rec.accepted_from_triage_by) + ', '
      + fmtTime(rec.accepted_from_triage_at) + '.';
  }
  return 'In this state since it was entered by ' + who + ', '
    + fmtTime(rec.created_at) + '. Nobody has reviewed it since.';
}

/** The chip, the sentence and the verbs for one state. */
function paintReviewState(review) {
  const chip = $('insp-review-state');
  chip.className = 'chip review-state review-' + review;
  chip.textContent = review;
  $('insp-review-says').textContent = REVIEW_WORDS[review]
    || 'This tie is in a review state the console does not describe.';
  for (const [verb, id] of REVIEW_VERBS) show($(id), verb !== review);
}

/** Called by renderInspector for every render: shown on a tie, hidden on
 *  an entity, and the note emptied whenever the tie changes, so a note
 *  written about one tie is never sent for the next. */
export function syncTieReview(sel, e, seq) {
  const tie = !!sel && sel.kind === 'edge' && !!e;
  show($('insp-review-sec'), tie);
  if (!tie) { tieReview.edgeId = null; return; }
  if (tieReview.edgeId !== sel.id) {
    tieReview.edgeId = sel.id;
    $('review-note').value = '';
    setMsg($('review-error'), '');
    setMsg($('review-ok'), '');
  }
  paintReviewState(e.review);
  loadInto($('insp-review-history'), seq,
    () => api(cpath('/graph/edges/' + sel.id + '/review')),
    (box, rec) => renderReviewHistory(box, rec, sel.id));
}

/** Who put the tie in its state, newest first. The record is also the
 *  freshest read of the state itself, so a review made by someone else
 *  since the case was loaded is painted, and the rings follow it. */
function renderReviewHistory(box, rec, edgeId) {
  if (rec && rec.review) {
    const held = allTies().get(edgeId);
    if (held && held.e.review !== rec.review) {
      applyTieReview(edgeId, rec.review);
      draw();
    }
    paintReviewState(rec.review);
  }
  const events = (rec && rec.history) || [];
  if (!events.length) {
    box.appendChild(el('p', 'assert-meta', reviewOriginWords(rec || {})));
    return;
  }
  for (const ev of events) {
    box.appendChild(el('p', 'assert-meta', reviewEventWords(ev)));
  }
}

/** Put one tie in `review` wherever the console holds it, and recount the
 *  rings. The projection's edges are what `indexProjection` counts and
 *  the canvas rings from. */
function applyTieReview(edgeId, review) {
  for (const list of [state.gedges, state.edges]) {
    for (const x of list) if (x.id === edgeId) x.review = review;
  }
  const cached = relTieCache.get(edgeId);
  if (cached) cached.review = review;
  indexProjection();
}

async function submitTieReview(review) {
  const sel = state.selection;
  const edgeId = tieReview.edgeId;
  /* The note belongs to one tie; never send it for another. */
  if (!edgeId || !sel || sel.kind !== 'edge' || sel.id !== edgeId) return;
  const errBox = $('review-error'), okBox = $('review-ok');
  setMsg(errBox, ''); setMsg(okBox, '');
  const note = $('review-note').value.trim();
  const problem = reviewNoteProblem(review, note);
  if (problem) { setMsg(errBox, problem); $('review-note').focus(); return; }
  const token = caseToken();
  const buttons = REVIEW_VERBS.map(([, id]) => $(id));
  for (const b of buttons) b.disabled = true;
  try {
    const out = await api(cpath('/graph/edges/' + edgeId + '/review'), {
      method: 'POST', json: { review: review, note: note || null },
    });
    if (caseChanged(token)) return;
    applyTieReview(edgeId, out.review);
    $('review-note').value = '';
    setMsg(okBox, reviewDoneWords(out.review));
    draw();
    renderInspector();
  } catch (err) {
    if (caseChanged(token)) return;
    if (err instanceof ApiError && err.status === 403) {
      setMsg(errBox, 'Reviewing a tie needs proposal.review, which the Lead '
        + 'investigator and the Reviewer hold on a case. Nothing was changed.');
    } else {
      inlineProblem(errBox, err);
    }
    /* A 409 says the tie moved under the analyst (someone else reviewed
       it, or retired it): read it again rather than leave a stale state. */
    if (err instanceof ApiError && err.status === 409) renderInspector();
  } finally {
    for (const b of buttons) b.disabled = false;
  }
}

/** The section's own wiring, from the inspector's (`wireElementActions`). */
export function wireTieReview() {
  for (const [verb, id] of REVIEW_VERBS) {
    $(id).addEventListener('click', () => submitTieReview(verb));
  }
  $('review-form').addEventListener('submit', (event) => event.preventDefault());
}

/* Attach an exhibit already in this case to the selected node or edge
 * (`POST /evidence/{id}/links`).
 *
 * The picker offers only exhibits from `state.evidence`, this case's own, already filtered by the
 * caller's clearance. The server re-checks the same-case constraint regardless
 * (routers/evidence.py: core.evidence_link has no same-case CHECK, unlike core.edge), so this is
 * convenience, never the control.
 */
function renderEvidenceLinker(box, sel) {
  if (!state.evidence.length) return;
  const already = new Set((state.linkedEvidenceIds || []));
  const free = state.evidence.filter((e) => !already.has(e.id));
  if (!free.length) return;

  const row = el('div', 'insp-linker');
  const pick = el('select', 'select small');
  pick.setAttribute('aria-label', 'Exhibit to link');
  /* An empty value, so the prompt is not itself sent: an option with no
     value attribute submits its text, and Link would have posted to
     "/evidence/Link an exhibit…/links". */
  const first = el('option', null, 'Link an exhibit…');
  first.value = '';
  pick.appendChild(first);
  for (const ev of free) {
    const o = el('option', null, ev.title);
    o.value = ev.id;
    pick.appendChild(o);
  }
  /* As the create forms' pickers say it (refreshEvidencePickers): past
     the index's bound, what is not offered is named. */
  const unlisted = (state.evidenceTotal || 0) - state.evidence.length;
  if (unlisted > 0) {
    const note = el('option', null, countOf(unlisted, 'older exhibit is',
      'older exhibits are') + ' not listed: this list stops at '
      + state.evidence.length);
    note.disabled = true;
    pick.appendChild(note);
  }
  /* What in the exhibit supports the element (`LinkBody.relevance`). Optional, because a
     screenshot of the handle itself needs no explaining. */
  const why = el('input', 'input small');
  why.type = 'text';
  why.maxLength = 500;
  why.placeholder = 'What in it supports this? (optional)';
  why.setAttribute('aria-label', 'What in the exhibit supports this (optional)');
  const go = el('button', 'btn small', 'Link');
  go.type = 'button';
  go.addEventListener('click', async () => {
    const evidenceId = pick.value;
    if (!evidenceId) return;
    go.disabled = true;
    const body = sel.kind === 'node' ? { node_id: sel.id } : { edge_id: sel.id };
    if (why.value.trim()) body.relevance = why.value.trim();
    try {
      /* `json:`, not `body:`: the api() helper only serialises `o.json`
         (or `o.form`), and a `body` key is silently ignored, so the POST
         would have gone out with no payload and come back 422. */
      await api(cpath('/evidence/' + evidenceId + '/links'), {
        method: 'POST', json: body,
      });
      /* Re-render the whole inspector rather than pushing the new row in by hand: the server
         decides what is visible, and a link drawn optimistically could show one the caller is
         not cleared to see. Then refresh the projection: a link makes the element evidenced, so
         its canvas mark and the coverage figure both change. */
      renderInspector();
      refreshSociogram();
      /* And the register, whose card would still say the exhibit backs nothing. */
      reloadRegisterIfShown();
    } catch (err) { fail(err); go.disabled = false; }
  });
  row.appendChild(pick);
  row.appendChild(why);
  row.appendChild(go);
  box.appendChild(row);
}

/** One route by which an exhibit is attached, as a sentence. */
function backingLine(b) {
  const who = b.by_name ? visibleText(b.by_name) : shortId(b.by);
  const line = el('div', 'ev-backing');
  if (b.kind === 'ASSERTION') {
    line.appendChild(el('span', null, 'Carried by the ' + basisName(b.basis)
      + ' assertion recorded ' + fmtTime(b.at) + ' by ' + who + '.'));
    const jump = el('button', 'btn ghost small', 'Show assertion');
    jump.type = 'button';
    jump.setAttribute('aria-label', 'Show the assertion that carries this exhibit');
    jump.addEventListener('click', () => focusAssertionCard(b.assertion_id));
    line.appendChild(jump);
  } else {
    let text = 'Linked directly ' + fmtTime(b.at) + ' by ' + who;
    if (b.relevance) text += ': ' + visibleText(b.relevance);
    if (b.page_ref) text += ' (at ' + visibleText(b.page_ref) + ')';
    line.appendChild(el('span', null, text + '.'));
  }
  return line;
}

/** The exhibits behind the selected element, and how each is attached: the server returns both
 *  routes, assertion-carried and linked, under the one rule (`projections.evidenced_sql`), and
 *  each exhibit says which assertion carries it or who linked it and why. */
export function renderLinkedEvidence(box, list) {
  /* Remembered so the picker can exclude what is already attached, by
     EITHER route: an exhibit a claim already carries was offered again. */
  state.linkedEvidenceIds = list.map((e) => e.id);
  const sel = state.selection;
  const what = sel && sel.kind === 'edge' ? 'tie' : 'entity';
  if (!list.some((e) => e.counts)) {
    box.appendChild(el('p', 'empty', 'No exhibit backs this ' + what + '. '
      + 'The canvas, the coverage figure and the report all count it as '
      + 'unevidenced.'));
  }
  for (const ev of list) {
    const item = el('div', 'sel-item' + (ev.counts ? '' : ' purged'));
    const top = el('div', 'ev-top');
    /* De-fanged like the Evidence pane's card: a title is typed text, and
       an exhibit's is often the attacker's subject line. */
    top.appendChild(el('span', 'ev-title', visibleText(ev.title)));
    top.appendChild(tlpChip(ev.classification));
    /* The same chips the Evidence pane's card draws, from the same function: the lock lapses on
       a date, and the whole digest is what custody attests. */
    const chips = [lockChip(ev)];
    if (ev.legal_hold) chips.push(['chip flag', 'LEGAL HOLD', 'Under a legal '
      + 'hold: nothing may destroy these bytes while it stands.']);
    if (ev.is_hostile_markup) chips.push(['chip warn', 'attacker markup',
      'Attacker-authored markup. Its bytes are never served from this origin; '
      + 'its card in Evidence produces it through the sample origin.']);
    if (ev.purged) chips.push(['chip bad', 'PURGED', 'Destroyed under the '
      + 'case\'s retention. The record, its digest and its custody stay.']);
    for (const c of chips) {
      if (!c) continue;
      const chip = el('span', c[0], c[1]);
      chip.title = c[2];
      top.appendChild(chip);
    }
    item.appendChild(top);
    /* The type and the size in view; the whole digest behind them, to select or copy. */
    item.appendChild(moreDetails(
      ev.media_type + ' · ' + fmtBytes(ev.byte_size) + ' · SHA-256',
      exhibitIdLine('SHA-256', ev.sha256, 'the SHA-256 digest')));
    for (const b of (ev.backing || [])) item.appendChild(backingLine(b));
    if (!ev.counts) {
      item.appendChild(el('p', 'help warn', 'Purged: the record says these '
        + 'bytes are gone, so this exhibit no longer counts as evidence.'));
    }
    const jump = el('button', 'btn small', 'Show in evidence');
    jump.type = 'button';
    jump.addEventListener('click', () => focusEvidence(ev.id));
    item.appendChild(jump);
    box.appendChild(item);
  }
  if (sel) renderEvidenceLinker(box, sel);
}

export function renderSelectors(box, list) {
  if (!list.length) {
    box.appendChild(el('p', 'empty', 'No selectors observed.'));
    return;
  }
  for (const s of list) {
    const item = el('div', 'sel-item');
    item.appendChild(el('div', 'label', s.selector_type));
    /* visibleText, not raw: textContent stops execution but not visual reordering, so a U+202E
       in an attacker-chosen identifier would render as a different value than the bytes the
       system correlated on, and two distinct selectors could render identically. */
    /* Copy the RAW value, not the de-fanged rendering: the raw form is
       what the next tool needs, and visibleText only changes how it
       looks. */
    item.appendChild(copyable(
      el('div', 'sel-val', visibleText(s.raw_value)), s.raw_value, 'selector'));
    if (s.norm_value && s.norm_value !== s.raw_value) {
      item.appendChild(copyable(
        el('div', 'mono small muted', 'normalised ' + visibleText(s.norm_value)),
        s.norm_value, 'normalised value'));
    }
    item.appendChild(el('div', 'ev-meta', selectorSeenWords(s)));
    lookupButton(item, s);
    box.appendChild(item);
  }
  lookupAllButton(box, list);
}

/** "observed 3 times, 27 Aug 2025 to 2 Jan 2026": the count with its window, from the selector
 *  row's two dates. Pure, for test_inspector_entry_ui.py. */
function selectorSeenWords(s) {
  const n = Number(s.observation_cnt);
  const count = 'observed ' + (n === 1 ? 'once' : countOf(n, 'time', 'times'));
  const first = s.first_seen, last = s.last_seen;
  if (!first && !last) return count + ', no observation date recorded';
  return count + ', ' + fmtWindow(first, last);
}

/** Registers what this module hooks into the case switch, once every module is loaded. */
export function registerClaims() {
  /* Emptied on a case switch and a sign-out too, not only when the next
     selection is drawn: a rationale typed about case A's tie must not sit in
     the page under case B, or for the next person at the tab. */
  onCaseSwitch(() => {
    tieClaim.edgeId = null;
    resetTieClaim();
    showTieClaimForm(false);
  });

  /* A draft about case A's element must not sit in the page under case B,
     or for the next person at the tab after a sign-out. */
  onCaseSwitch(() => {
    correction.kind = null;
    correction.id = null;
    resetCorrection();
    showCorrection(false);
  });

  /* A note typed about case A's tie must not sit in the page under case B. */
  onCaseSwitch(() => {
    tieReview.edgeId = null;
    $('review-note').value = '';
    setMsg($('review-error'), '');
    setMsg($('review-ok'), '');
  });
}
