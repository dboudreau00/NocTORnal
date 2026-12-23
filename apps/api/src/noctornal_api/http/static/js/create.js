/* The create forms: pickers, grading, endpoints, edge types, the node check and createNode and createEdge. */

import {
  $, BASES, CONFIDENCE, CREDIBILITY, INFERENCE_BASES, RELIABILITY, TLP, agree, caseChanged,
  caseToken, clear, countOf, debounce, el, labelClass, onCaseSwitch, opts, setMsg, show, state,
  typeName, visibleText, withSafeLabel,
} from './core.js';
import { api, cpath, inlineProblem } from './api.js';
import { failureReason } from './failures.js';
import { selectTab } from './cases.js';
import { reloadAll } from './projection.js';
import { labelOf, selectEdge, selectNode } from './inspector.js';
import { asSentence } from './comms.js';

/* ── create forms ─────────────────────────────────────────────────────── */

export function buildPickers() {
  /* Same case (a reopen after editing its title or status): the analyst's
     choices are put back. Another case: everything starts empty. */
  const same = adoptCaseInCreateForms();
  const tlpPairs = TLP.map((t) => [t, t]);
  /* An element may not be classified below its case (the server enforces a floor), so the
   * default is the case's own classification, always legal, and the options below it are
   * dropped: an analyst cannot choose a value the server will refuse. */
  const caseClass = state.caseRec ? state.caseRec.classification : 'AMBER';
  const floor = TLP.indexOf(caseClass);
  const legal = tlpPairs.filter(([t]) => TLP.indexOf(t) >= floor);
  for (const id of ['node-class', 'edge-class', 'ev-class']) {
    /* A choice survives a reopen only while it is still legal: the edit
       that caused the reopen may have raised the case, and with it the
       floor. */
    const kept = same && id !== 'ev-class' ? $(id).value : null;
    opts($(id), legal, legal.some(([t]) => t === kept) ? kept : caseClass);
  }
  /* The case form itself is unconstrained: a new case has no floor. */
  opts($('case-class'), tlpPairs, 'AMBER');
  opts($('node-type'),
    state.ontology.node_types.map((t) => [t.key, t.display_name + ' (' + t.key + ')']),
    same ? $('node-type').value : undefined);
  syncSelectorType(same ? $('node-sel-type').value : '');
  resetGrading('node', same ? gradingOf('node') : null);
  resetGrading('edge', same ? gradingOf('edge') : null);
}

/* What the two create forms remember between entries, and nothing else.
   Module-level rather than on `state` so the whole of it lives next to the
   code that reads it and is reset in one place (`resetCreateForms`). */
export const createForms = {
  /* The grading of the last claim each form recorded, offered back as an
     explicit "same grading" button and never applied on its own. */
  lastGrading: { node: null, edge: null },
  /* The relationship type the analyst CHOSE, as distinct from whatever the
     select happens to show. An endpoint change keeps it when it is still
     legal for the new pair and clears it, saying so, when it is not. */
  wantedType: '',
  /* Set when an endpoint change cleared the wanted type, so the note can
     say what happened instead of the type silently changing. */
  clearedType: '',
  /* The case everything above, and every typed field, belongs to. The
     case-switch reset runs before openCase has set the new case id, so it
     cannot tell a switch from a reopen of the same case; this is how
     `adoptCaseInCreateForms` tells, once the id is known. */
  caseId: null,
  /* The endpoints chosen when the reset emptied the entity lists, held
     until the case's entities arrive and restored only for the same case. */
  keptEnds: null,
  /* Entities the Link form was opened from that the case's entity page does not hold, by id:
     the page is the newest 1000, so in a large case a drawn entity may be missing from
     `state.nodes`. Kept here rather than pushed into `state.nodes`, which every reload rebuilds.
     Emptied for another case. */
  pinnedEnds: new Map(),
};

/* The four grading fields every claim carries, with how the refusal names each one. The forms
   open with nothing chosen and refuse to submit until all four are picked: ACH weights cells by
   Admiralty grade, the confidence filter acts on these values, and a disclosure reviewer cannot
   tell an untouched default from a considered grade. */
const GRADING_FIELDS = [
  ['basis', 'a basis'],
  ['conf', 'a confidence'],
  ['rel', 'a source reliability'],
  ['cred', 'an information credibility'],
];

/** `opts`, led by a disabled "Choose ..." option that is selected unless
 *  `selected` names a real value. Value "" makes a `required` select
 *  report :invalid until something is chosen, which is what greys it
 *  (app.css), and disabled means it cannot be chosen back. */
function optsWithPlaceholder(select, placeholder, pairs, selected) {
  opts(select, pairs, selected);
  const blank = el('option', null, placeholder);
  blank.value = '';
  blank.disabled = true;
  select.insertBefore(blank, select.firstChild);
  if (!pairs.some(([value]) => value === selected)) blank.selected = true;
}

/** "a, b and c", for sentences that name what is missing. */
function spokenList(items) {
  if (items.length < 2) return items.join('');
  return items.slice(0, -1).join(', ') + ' and ' + items[items.length - 1];
}

export function resetGrading(prefix, grading) {
  const g = grading || {};
  optsWithPlaceholder($(prefix + '-basis'), 'Choose a basis', BASES, g.basis);
  optsWithPlaceholder($(prefix + '-conf'), 'Choose a confidence',
    CONFIDENCE.map((c) => [c, c]), g.conf);
  optsWithPlaceholder($(prefix + '-rel'), 'Choose a reliability',
    Object.keys(RELIABILITY).map((k) => [k, k + ': ' + RELIABILITY[k]]), g.rel);
  optsWithPlaceholder($(prefix + '-cred'), 'Choose a credibility',
    Object.keys(CREDIBILITY).map((k) => [k, k + ': ' + CREDIBILITY[k]]), g.cred);
  syncRationaleHint(prefix);
  renderSameGrading(prefix);
}

export function gradingOf(prefix) {
  const out = {};
  for (const [field] of GRADING_FIELDS) out[field] = $(prefix + '-' + field).value;
  return out;
}

/** The refusal for an ungraded claim, or null. Focuses the first field
 *  still unchosen so the analyst lands where the work is. */
export function gradingProblem(prefix) {
  const missing = GRADING_FIELDS.filter(([field]) => !$(prefix + '-' + field).value);
  if (!missing.length) return null;
  $(prefix + '-' + missing[0][0]).focus();
  return 'Grade the claim before recording it: choose ' +
    spokenList(missing.map(([, what]) => what)) + '. Nothing is filled in ' +
    'for you, so an ungraded claim cannot pass for a graded one.';
}

/** The explicit way to reuse a grading for batch entry. The button names
 *  the grading it will apply, so it is never a silent default. */
function renderSameGrading(prefix) {
  const btn = $(prefix + '-same-grading');
  /* The tie inspector's claim form is graded through `resetGrading` too, and offers no "same
     grading": each claim about an existing tie is graded on its own. */
  if (!btn) return;
  const last = createForms.lastGrading[prefix];
  show(btn, !!last);
  if (!last) return;
  const basis = (BASES.find(([k]) => k === last.basis) || [null, last.basis])[1];
  btn.textContent = 'Same grading as the last entry: ' + basis + ', ' +
    last.rel + last.cred + ', ' + last.conf;
}

/* What the analyst typed or chose, as distinct from what the forms were
   built from. Kept across a reopen of the same case, dropped for another. */
const CREATE_FORM_TYPED = [
  'node-label', 'node-rationale', 'node-ref', 'node-observed',
  'node-valid-from', 'node-valid-to',
  'edge-src-filter', 'edge-dst-filter', 'edge-rationale', 'edge-ref',
  'edge-observed', 'edge-valid-from', 'edge-valid-to',
];

/** The registered case-switch reset. It drops only case-scoped data: the entity lists the
 *  endpoints were built from, and the messages about the last entry. The typed fields are
 *  judged by `adoptCaseInCreateForms` once the new case id is known, since openCase also runs
 *  this to reopen the same case after a title or status edit. */
function resetCreateForms() {
  /* Held only while the lists are live: the list view and openCase both
     run this, and the second run must not overwrite the choice the first
     one saved with the emptied lists' blank. */
  if ($('edge-src').options.length || $('edge-dst').options.length) {
    createForms.keptEnds = { src: $('edge-src').value, dst: $('edge-dst').value };
  }
  /* Dropped on EVERY switch, the same case's reopen included: a pinned
     record was read under the session that pinned it, and a sign-out
     runs this too. A kept end that was pinned is read again, under the
     session then signed in, by `buildEdgePickers`. */
  createForms.pinnedEnds.clear();
  for (const id of ['edge-src', 'edge-dst']) clear($(id));
  for (const id of ['node-error', 'node-ok', 'edge-error', 'edge-ok']) setMsg($(id), '');
}

/** Called by buildPickers once openCase has set the new case id. Another
 *  case gets empty forms: its entities are not the old ones, and a grading
 *  remembered from one case is not a reasonable offer in another. The same
 *  case gets back everything the analyst had entered. Returns which. */
function adoptCaseInCreateForms() {
  const same = createForms.caseId !== null && createForms.caseId === state.caseId;
  if (!same) {
    createForms.lastGrading = { node: null, edge: null };
    createForms.wantedType = '';
    createForms.clearedType = '';
    createForms.keptEnds = null;
    for (const id of CREATE_FORM_TYPED) $(id).value = '';
    /* A source kept for batch entry belongs to the case it was entered
       in, and so does the look-up the form last made. */
    for (const id of ['node-keep-source', 'edge-keep-source']) $(id).checked = false;
    resetNodeCheck();
  }
  createForms.caseId = state.caseId;
  return same;
}

/* The Link form's endpoints: each has a filter box (the palette's rule: every word must appear in
   the label or the type), the list is grouped by entity type and sorted by label, and both ends
   open unchosen, so look-alike labels are not picked by accident and the form never starts on a
   self-loop. */

function endpointMatches(node, terms) {
  if (!terms.length) return true;
  const hay = (node.label + ' ' + node.node_type + ' ' +
               typeName(node.node_type)).toLowerCase();
  return terms.every((t) => hay.includes(t));
}

function endpointTerms(which) {
  const q = $('edge-' + which + '-filter').value.trim().toLowerCase();
  return q ? q.split(/\s+/) : [];
}

/** Grouped by entity type in the ontology's order, sorted by label within
 *  a type, numerals compared as numbers. */
function sortEndpoints(list) {
  const order = new Map(state.ontology.node_types.map((t, i) => [t.key, i]));
  const rank = (n) => (order.has(n.node_type) ? order.get(n.node_type) : 1e6);
  return list.sort((a, b) =>
    (rank(a) - rank(b)) ||
    a.label.localeCompare(b.label, undefined, { numeric: true, sensitivity: 'base' }));
}

/** Every entity the endpoint pickers offer: the case's entity page, plus
 *  any end pinned because the page does not hold it (U12). */
function endpointPool() {
  const extra = [...createForms.pinnedEnds.values()]
    .filter((p) => !state.nodes.some((n) => n.id === p.id));
  return extra.length ? state.nodes.concat(extra) : state.nodes;
}

function endpointNode(id) {
  return id ? endpointPool().find((n) => n.id === id) || null : null;
}

/** Make `nodeId` one the pickers offer: the entity page first, then the sociogram's own record,
 *  then a read under this session's clearance. Returns null, or why it could not be offered.
 *  `token` is the case the caller started in: a reply for a case since left pins nothing. */
async function pinEndpoint(nodeId, token) {
  if (endpointNode(nodeId)) return null;
  const drawn = (state.gnodes || []).find((n) => n.id === nodeId);
  if (drawn) {
    createForms.pinnedEnds.set(nodeId, drawn);
    return null;
  }
  try {
    const n = withSafeLabel(await api(cpath('/nodes/' + nodeId)));
    if (!caseChanged(token)) createForms.pinnedEnds.set(nodeId, n);
    return null;
  } catch (err) {
    return failureReason(err);
  }
}

/** The entities that match one endpoint's filter, in display order. */
function endpointChoices(which) {
  const terms = endpointTerms(which);
  return sortEndpoints(endpointPool().filter((n) => endpointMatches(n, terms)));
}

/** Rebuild one endpoint select. `keepId`, when given, is the entity to
 *  leave chosen; otherwise the current choice is kept. */
export function buildEndpointSelect(which, keepId) {
  const select = $('edge-' + which);
  const keep = keepId !== undefined ? keepId : select.value;
  const terms = endpointTerms(which);
  const matches = endpointChoices(which);
  const pool = endpointPool();
  /* The chosen entity stays in the list even when the filter no longer
     matches it: narrowing the list must never change a choice already
     made. */
  const shown = sortEndpoints(pool.filter(
    (n) => n.id === keep || endpointMatches(n, terms)));
  clear(select);
  const blank = el('option', null,
    which === 'src' ? 'Choose the source entity' : 'Choose the target entity');
  blank.value = '';
  blank.disabled = true;
  select.appendChild(blank);
  let group = null, groupType = null;
  for (const n of shown) {
    if (n.node_type !== groupType) {
      groupType = n.node_type;
      group = el('optgroup');
      group.label = typeName(n.node_type) + ' (' + n.node_type + ')';
      select.appendChild(group);
    }
    /* The type by its display name, as the entity list and the inspector chip name it. The code
       stays in the group label above, which the filter's "a type such as WALLET" refers to. */
    const o = el('option', null,
      n.label + ' (' + typeName(n.node_type) + ')');
    o.value = n.id;
    group.appendChild(o);
  }
  if (keep && pool.some((n) => n.id === keep)) select.value = keep;
  else blank.selected = true;

  const total = pool.length;
  const count = $('edge-' + which + '-count');
  $('edge-' + which + '-filter').disabled = total === 0;
  if (total < 2) {
    /* Said once, under the source, beside the way out (Add an entity): with nothing to link,
       filtering is not the next step. */
    count.textContent = which !== 'src' ? ''
      : (total ? 'This case has one entity so far. '
               : 'This case has no entities yet. ') +
        'A relationship joins two, so add them first.';
    return;
  }
  count.textContent = !terms.length
    ? total + ' entities'
    : (!matches.length
      ? 'Nothing matches. Filter on part of a label, or on a type such as WALLET.'
      : matches.length + ' of ' + total + ' '
        + agree(matches.length, 'matches', 'match') + '. Enter picks ' +
        (matches.length === 1 ? 'it.' : 'the first.'));
}

export function buildEdgePickers() {
  /* After a reopen of the same case, the ends chosen before it; otherwise
     whatever the selects hold (nothing, after a switch). */
  const kept = createForms.keptEnds;
  createForms.keptEnds = null;
  buildEndpointSelect('src', kept ? kept.src : undefined);
  buildEndpointSelect('dst', kept ? kept.dst : undefined);
  const enough = endpointPool().length >= 2;
  show($('edge-need-entities'), !enough);
  show($('edge-swap'), enough);
  refreshEdgeTypes();
  /* A kept end the entity page does not hold was a pinned one, which the
     reset dropped: it is read again rather than lost without a word. */
  for (const which of ['src', 'dst']) {
    if (kept && kept[which] && !endpointNode(kept[which])) {
      restoreEndpoint(which, kept[which]);
    }
  }
}

/** Put a kept end back once it is pinned again, unless the analyst has
 *  chosen that end since; say so when it cannot be read. */
async function restoreEndpoint(which, nodeId) {
  const token = caseToken();
  const problem = await pinEndpoint(nodeId, token);
  if (caseChanged(token) || $('edge-' + which).value) return;
  if (problem) {
    setMsg($('edge-error'), 'The ' + (which === 'src' ? 'source' : 'target')
      + ' entity chosen before could not be read again (' + problem
      + '), so it is no longer chosen.');
    return;
  }
  buildEndpointSelect(which, nodeId);
  refreshEdgeTypes();
}

/** Open the Link form with one end already chosen, `which` being 'src' or 'dst', for the
 *  inspector's "Link from this..." and "Link to this...". The other end, the type and the
 *  grading stay unchosen. The entity is pinned first when the case's entity page does not hold
 *  it; if it cannot be read at all, the form says so instead of opening blank. */
export async function openLinkFormFrom(which, nodeId) {
  const token = caseToken();
  const problem = await pinEndpoint(nodeId, token);
  if (caseChanged(token)) return;
  $('edge-' + which + '-filter').value = '';
  buildEndpointSelect(which, nodeId);
  refreshEdgeTypes();
  setMsg($('edge-error'), problem
    ? 'The entity you started from could not be read (' + problem + '), '
      + 'so it is not chosen here.'
    : '');
  selectTab('add-edge');
  $('edge-' + (which === 'src' ? 'dst' : 'src') + '-filter').focus();
}

/** Enter in a filter box picks the first match, rather than submitting a
 *  form that is not finished. */
export function onEndpointFilterKey(which, event) {
  if (event.key !== 'Enter') return;
  /* Nothing typed, nothing to pick: the first entity of the whole list is not a choice anyone
     made. Enter then submits, as in any other field, and createEdge refuses an unfinished form
     with the reason. */
  if (!endpointTerms(which).length) return;
  event.preventDefault();
  const first = endpointChoices(which)[0];
  if (!first) return;
  $('edge-' + which).value = first.id;
  refreshEdgeTypes();
  $('edge-' + which).focus();
}

/** Swap the two ends, filters included: the control for the note's "nothing runs this way, N run
 *  the other way". */
export function swapEndpoints() {
  const s = $('edge-src').value, d = $('edge-dst').value;
  const fs = $('edge-src-filter').value, fd = $('edge-dst-filter').value;
  $('edge-src-filter').value = fd;
  $('edge-dst-filter').value = fs;
  buildEndpointSelect('src', d);
  buildEndpointSelect('dst', s);
  refreshEdgeTypes();
}

function legalEdgeTypes(srcType, dstType) {
  return state.ontology.edge_types.filter((t) =>
    (!t.src.length || t.src.includes(srcType)) &&
    (!t.dst.length || t.dst.includes(dstType)));
}

/* Grouped by sign, so a negative tie is never one careless press away
   from looking like any other choice. */
const SIGN_GROUPS = [
  [1, 'Positive ties'],
  [-1, 'Negative ties (accusation, dispute, rivalry)'],
  [0, 'Neutral or structural'],
];

function signWords(sign) {
  if (sign > 0) return 'a positive tie';
  if (sign < 0) return 'a NEGATIVE tie';
  return 'neutral (sign 0)';
}

/** Offer only the relationship types the ontology permits for the chosen endpoints, starting on
 *  "Choose a relationship type": with nothing selected the browser would pick the first type,
 *  which can be a negative tie such as ACCUSED_SCAM. A choice survives an endpoint change when
 *  it is still legal and is cleared aloud when not. */
export function refreshEdgeTypes() {
  const note = $('edge-type-note');
  const sel = $('edge-type');
  const src = endpointNode($('edge-src').value);
  const dst = endpointNode($('edge-dst').value);
  const placeholder = (text) => {
    optsWithPlaceholder(sel, text, []);
    sel.disabled = true;
  };
  /* A clearing is reported once, by the refresh that did it; a later
     endpoint change is a new state and must not repeat it about a pair it
     was never judged against. */
  createForms.clearedType = '';
  $('edge-type-count').textContent = '';
  if (!src || !dst) {
    /* The placeholder says it; a note under it would say it twice. */
    placeholder('Choose both entities first');
    note.textContent = '';
    return;
  }
  if (src.id === dst.id) {
    /* The wanted type is kept, not cleared: there is no pair to judge it
       against until the analyst picks a different entity. */
    placeholder('Choose two different entities');
    note.textContent = 'Source and target are the same entity. An entity ' +
      'cannot relate to itself: choose a different target.';
    return;
  }
  const legal = legalEdgeTypes(src.node_type, dst.node_type);
  const pair = src.node_type + ' → ' + dst.node_type;
  if (!legal.length) {
    placeholder('No type is permitted for this pair');
    const reverse = legalEdgeTypes(dst.node_type, src.node_type).length;
    note.textContent = 'No relationship type in the ontology runs ' + pair +
      '. ' + (reverse
        ? reverse + ' run the other way: use Swap source and target.'
        : 'None runs the other way either; model it through an ' +
          'intermediate entity.');
    return;
  }
  sel.disabled = false;
  const wanted = createForms.wantedType;
  const keep = legal.some((t) => t.key === wanted) ? wanted : '';
  if (wanted && !keep) {
    /* Cleared, and said so in the note: the alternative, some other type
       silently standing in, is the defect. */
    createForms.clearedType = wanted;
    createForms.wantedType = '';
  }
  clear(sel);
  const blank = el('option', null, 'Choose a relationship type');
  blank.value = '';
  blank.disabled = true;
  sel.appendChild(blank);
  for (const [sign, label] of SIGN_GROUPS) {
    const members = legal.filter((t) => Math.sign(t.default_sign) === sign)
      .sort((a, b) => a.display_name.localeCompare(b.display_name));
    if (!members.length) continue;
    const group = el('optgroup');
    group.label = label;
    for (const t of members) {
      const o = el('option', null, t.display_name + ' (' + t.key + ')');
      o.value = t.key;
      group.appendChild(o);
    }
    sel.appendChild(group);
  }
  if (keep) sel.value = keep;
  else blank.selected = true;
  describeEdgeType(legal.length, pair);
}

/** What the chosen type says, read both ways between the two ends the analyst picked:
 *  "harrow_skua2 accused ferric_auk98 of a scam. Read the other way: ferric_auk98 was accused by
 *  harrow_skua2." Then its sign and whether the social metrics count it. The reading checks the
 *  direction before the tie is committed, and is what a swap changes. Pure, for
 *  test_inspector_entry_ui.py. */
function edgeTypeWords(t, src, dst) {
  const s = src ? src.label : 'the source', d = dst ? dst.label : 'the target';
  let words = s + ' ' + t.display_name + ' ' + d + '.';
  if (t.inverse_name && t.inverse_name !== t.display_name) {
    words += ' Read the other way: ' + d + ' ' + t.inverse_name + ' ' + s + '.';
  }
  return words + ' It is ' + signWords(t.default_sign)
    + (t.is_social_tie ? ', counted as a social tie.'
      : ', not counted as a social tie, so the All ties view leaves it out.');
}

/** The note under the type select: what the chosen type means, or why
 *  there is none. Separate so a change of the type alone can re-say it.
 *  The permitted count is its own line and stays when a type is chosen. */
function describeEdgeType(permitted, pair) {
  const note = $('edge-type-note');
  $('edge-type-count').textContent = permitted + ' permitted for ' + pair + '.';
  const chosen = state.ontology.edge_types.find((t) => t.key === $('edge-type').value);
  if (chosen) {
    note.textContent = edgeTypeWords(chosen, endpointNode($('edge-src').value),
      endpointNode($('edge-dst').value));
    return;
  }
  const cleared = createForms.clearedType &&
    state.ontology.edge_types.find((t) => t.key === createForms.clearedType);
  note.textContent = cleared
    ? 'The type you chose, "' + cleared.display_name + '", is not permitted ' +
      'for ' + pair + ', so it was cleared. Choose again from the ' +
      permitted + ' that are.'
    : 'Choose one.';
}

export function onEdgeTypeChange() {
  createForms.wantedType = $('edge-type').value;
  createForms.clearedType = '';
  const src = endpointNode($('edge-src').value);
  const dst = endpointNode($('edge-dst').value);
  if (src && dst) {
    describeEdgeType(legalEdgeTypes(src.node_type, dst.node_type).length,
      src.node_type + ' → ' + dst.node_type);
  }
}

export function assertionFrom(prefix) {
  const basis = $(prefix + '-basis').value;
  const rationale = $(prefix + '-rationale').value.trim();
  const evidence = $(prefix + '-evidence').value;
  const observed = $(prefix + '-observed').value;
  const ref = $(prefix + '-ref').value.trim();
  return {
    basis: basis,
    reliability: $(prefix + '-rel').value,
    credibility: $(prefix + '-cred').value,
    confidence: $(prefix + '-conf').value,
    rationale: rationale || null,
    // E1: the exhibit travels with the claim.
    evidence_id: evidence || null,
    external_ref: ref || null,
    observed_at: observedAtUtc(observed),
  };
}

/** The "Observed at (UTC)" field's value as an instant. A `datetime-local` input has no zone and
 *  `new Date(value)` would read it in the browser's; the field is labelled UTC and read as UTC,
 *  so what is typed is what is shown. */
export function observedAtUtc(value) {
  if (!value) return null;
  const d = new Date(value + 'Z');
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

/** U3. A bare `<input type="date">` gives a local calendar day; the API
 *  wants an instant. Midnight UTC is the honest reading of "this was true
 *  from the 3rd of March": the graph records world time to the day, and
 *  pretending to know the hour would be false precision. */
function intervalFrom(prefix) {
  const from = $(prefix + '-valid-from').value;
  const to = $(prefix + '-valid-to').value;
  return {
    valid_from: from ? new Date(from + 'T00:00:00Z').toISOString() : null,
    // Inclusive end: "until 30 June" means the tie held through that day.
    valid_to: to ? new Date(to + 'T23:59:59Z').toISOString() : null,
  };
}

function intervalProblem(interval) {
  if (interval.valid_from && interval.valid_to &&
      interval.valid_to < interval.valid_from) {
    return 'The interval ends before it starts.';
  }
  return null;
}

/** E1. The exhibit picker is only useful if it is populated, so it is
 *  refreshed whenever the case's evidence list is. An empty list says so
 *  rather than showing a silently empty dropdown. */
export function refreshEvidencePickers() {
  const list = state.evidence || [];
  /* 'claim': the tie inspector's Add a claim form. */
  /* 'fix': the inspector's Correct form. */
  for (const prefix of ['node', 'edge', 'claim', 'fix']) {
    const select = $(prefix + '-evidence');
    if (!select) continue;
    const keep = select.value;
    const pairs = [['', list.length ? 'None' : 'No exhibits uploaded yet']];
    for (const ev of list) {
      pairs.push([ev.id, ev.title + '  (' + ev.media_type + ')']);
    }
    opts(select, pairs, keep);
    /* `state.evidence` is the whole index, not the pane's page; past the index's own bound the
       picker says what it is not offering. */
    const missing = (state.evidenceTotal || 0) - list.length;
    if (missing > 0) {
      const note = el('option', null, countOf(missing, 'older exhibit is',
        'older exhibits are') + ' not listed: this list stops at '
        + list.length);
      note.value = '';
      note.disabled = true;
      select.appendChild(note);
    }
  }
}

export function rationaleProblem(assertion) {
  if (INFERENCE_BASES.includes(assertion.basis) && !assertion.rationale) {
    return 'An inference must state its reasoning. Give a rationale, or choose ' +
      'a basis that reflects an observation or report.';
  }
  return null;
}

export function syncRationaleHint(prefix) {
  const needed = INFERENCE_BASES.includes($(prefix + '-basis').value);
  show($(prefix + '-rat-req'), needed);
}

/* ── Add entity: is it already here, and is it a selector? ─────────────
 *
 * Merging is the operation most likely to quietly corrupt a case (docs/01), so duplicates are
 * caught before they are made, and a selector entity's label must be normalised and indexed or
 * it never correlates with the same selector seen elsewhere. As the label is typed the form asks
 * the server (`POST .../graph/nodes/check`, a read): same-type entities whose label matches once
 * case and whitespace are folded, and for a selector type the canonical form, the ontology's
 * refusal, and who already holds it. A refusal blocks Create; a match asks for Open existing or
 * Create anyway; a create with a selector type records the selector against the new entity on
 * the server. */

/** Entity types whose label IS a selector value. */
const SELECTOR_ENTITY_TYPES = new Set(['SELECTOR', 'COMMS_ACCOUNT', 'WALLET']);

/** The selector types offered for each such entity type, in the
 *  ontology's order; a type the ontology no longer has is dropped. A
 *  SELECTOR entity may be any of them. */
const SELECTOR_TYPES_FOR = {
  WALLET: ['BTC_ADDR', 'ETH_ADDR', 'XMR_ADDR', 'TRON_ADDR'],
  COMMS_ACCOUNT: ['TELEGRAM_ID', 'TELEGRAM_USER', 'DISCORD_ID', 'JABBER',
    'SESSION_ID', 'ICQ', 'EMAIL', 'PHONE', 'TOX_PK', 'TOX_ID_FULL',
    'OMEMO_FPR', 'MATRIX_MXID', 'WIRE_HANDLE', 'WIRE_UUID', 'THREEMA_ID',
    'SIGNAL_ACI', 'BRIAR_LINK'],
};

/** The last check: what it was asked (`key`), what came back, and the
 *  key the analyst said "Create anyway" to. */
const nodeCheck = { key: null, result: null, failed: false, ack: null, seq: 0 };

function resetNodeCheck() {
  nodeCheck.key = null;
  nodeCheck.result = null;
  nodeCheck.failed = false;
  nodeCheck.ack = null;
  nodeCheck.seq += 1;
  const box = $('node-check');
  if (box) { clear(box); show(box, false); }
}

/** Case and runs of whitespace folded, as the server folds them. Pure. */
function foldLabel(s) {
  return String(s || '').trim().replace(/\s+/g, ' ').toLowerCase();
}

/** What the form holds now, as the check's key. */
function nodeCheckKey() {
  return [$('node-type').value, selectorTypeWanted() || '',
    foldLabel($('node-label').value)].join('|');
}

/** The picker's explicit "none of these" answer: a wallet on a chain, or an
 *  account on a platform, the ontology has no selector type for. Chosen on
 *  purpose, so the form never blocks a real entity it cannot index, and
 *  never skips the index by default. */
const NOT_INDEXED = 'not-indexed';

/** The selector type the create will send, or '' when the entity type is
 *  not a selector type or the analyst chose "none of these". */
function selectorTypeWanted() {
  const v = SELECTOR_ENTITY_TYPES.has($('node-type').value)
    ? $('node-sel-type').value : '';
  return v === NOT_INDEXED ? '' : v;
}

/** Whether the selector picker has an answer: a type, or "none of these". */
function selectorAnswered() {
  return !SELECTOR_ENTITY_TYPES.has($('node-type').value)
    || !!$('node-sel-type').value;
}

/** Show the selector picker for the three types it belongs to, offering
 *  that type's selectors; `keep` stays chosen when it is still offered. */
function syncSelectorType(keep) {
  const type = $('node-type').value;
  const needs = SELECTOR_ENTITY_TYPES.has(type);
  show($('node-sel-type-field'), needs);
  const all = state.ontology.selector_types || [];
  const allowed = SELECTOR_TYPES_FOR[type];
  const offered = allowed ? all.filter((s) => allowed.includes(s.key)) : all;
  const wanted = keep !== undefined ? keep : $('node-sel-type').value;
  const pairs = offered.map((s) => [s.key, s.display_name + ' (' + s.key + ')'])
    .concat([[NOT_INDEXED, 'None of these (not indexed, not checked)']]);
  optsWithPlaceholder($('node-sel-type'), 'Choose what kind of selector this is',
    pairs, pairs.some(([k]) => k === wanted) ? wanted : undefined);
  $('node-sel-type').required = needs;
}

/** Ask the server about what the form holds, unless it was just asked.
 *  Returns the result, or null when there is nothing to ask or the read
 *  failed (an advisory read that fails never blocks a create). */
async function runNodeCheck() {
  const key = nodeCheckKey();
  const label = $('node-label').value.trim();
  if (!label) { resetNodeCheck(); return null; }
  if (key === nodeCheck.key && (nodeCheck.result || nodeCheck.failed)) {
    return nodeCheck.result;
  }
  const seq = ++nodeCheck.seq;
  const token = caseToken();
  const selType = selectorTypeWanted();
  try {
    const result = await api(cpath('/graph/nodes/check'), {
      method: 'POST',
      json: { node_type: $('node-type').value, label: label,
              selector_type: selType || null },
    });
    if (caseChanged(token) || seq !== nodeCheck.seq) return nodeCheck.result;
    nodeCheck.key = key;
    nodeCheck.result = result;
    nodeCheck.failed = false;
  } catch (_err) {
    if (caseChanged(token) || seq !== nodeCheck.seq) return nodeCheck.result;
    nodeCheck.key = key;
    nodeCheck.result = null;
    nodeCheck.failed = true;
  }
  renderNodeCheck();
  return nodeCheck.result;
}

/** Why the form may not create yet, from the last check, or null. Pure
 *  over its arguments, for test_inspector_entry_ui.py. */
function nodeCheckProblem(result, unanswered, selType, acked) {
  if (unanswered) {
    return 'Choose what kind of selector this is, so it is indexed the way '
      + 'the same selector seen anywhere else is, or choose None of these.';
  }
  if (!result) return null;
  if (result.selector_refusal) {
    return 'Not a usable ' + selType + ': ' + asSentence(result.selector_refusal);
  }
  if (!acked && ((result.same_label || []).length || result.selector_owner)) {
    return 'This looks like an entity already in the case (named under the '
      + 'label). Open it, or press Create anyway if it is a different one.';
  }
  return null;
}

/** Paint the last check under the label. */
function renderNodeCheck() {
  const box = $('node-check');
  clear(box);
  const r = nodeCheck.result;
  const selType = selectorTypeWanted();
  if (nodeCheck.failed) {
    box.appendChild(el('p', 'help', 'Could not check whether this entity is '
      + 'already in the case. Search before creating it.'));
    show(box, true);
    return;
  }
  if (!r) {
    if (!selectorAnswered() && $('node-label').value.trim()) {
      box.appendChild(el('p', 'help', 'Choose the selector type to see how '
        + 'this will be indexed.'));
    }
    show(box, box.childNodes.length > 0);
    return;
  }
  if (r.selector_refusal) {
    box.appendChild(el('p', 'form-error', 'Not a usable ' + selType + ': '
      + asSentence(r.selector_refusal)));
  } else if (r.selector_norm) {
    box.appendChild(el('p', 'help', 'Indexed as ' + visibleText(r.selector_norm)
      + (r.selector_is_strong ? ', a strong selector: two entities holding '
        + 'it are a merge lead.' : '.')));
  }
  const matches = (r.same_label || []).slice();
  if (r.selector_owner && !matches.some((m) => m.id === r.selector_owner.id)) {
    matches.unshift(Object.assign({ holds: true }, r.selector_owner));
  }
  if (matches.length) {
    box.appendChild(el('p', 'help warn', matches.length === 1
      ? 'Already in this case:' : 'Already in this case, '
        + countOf(matches.length, 'match', 'matches') + ':'));
    for (const m of matches) {
      const row = el('div', 'node-check-row');
      row.appendChild(el('span', null, visibleText(m.label) + ' ('
        + typeName(m.node_type) + ')'
        + (m.holds || (r.selector_owner && r.selector_owner.id === m.id)
          ? ', holds this selector' : '')));
      const open = el('button', 'btn ghost small', 'Open existing');
      open.type = 'button';
      open.setAttribute('aria-label', 'Open the existing entity ' + visibleText(m.label));
      open.addEventListener('click', () => { selectNode(m.id); selectTab('graph'); });
      row.appendChild(open);
      box.appendChild(row);
    }
    const acked = nodeCheck.ack === nodeCheck.key;
    const anyway = el('button', 'btn small', acked
      ? 'Creating another one anyway' : 'Create anyway');
    anyway.type = 'button';
    anyway.setAttribute('aria-pressed', acked ? 'true' : 'false');
    anyway.addEventListener('click', () => {
      nodeCheck.ack = nodeCheck.ack === nodeCheck.key ? null : nodeCheck.key;
      renderNodeCheck();
    });
    box.appendChild(anyway);
  }
  show(box, box.childNodes.length > 0);
}

/** Re-ask after typing stops; clear at once when the form changes shape. */
const debouncedNodeCheck = debounce(() => { runNodeCheck(); }, 300);

function onNodeFormInput() {
  if (nodeCheckKey() !== nodeCheck.key) {
    nodeCheck.result = null;
    nodeCheck.failed = false;
    renderNodeCheck();
  }
  debouncedNodeCheck();
}

/** The form's own wiring for the check, from `wire()`'s create-form block. */
/* The line beside the Create button: what pressing it records, and how many of the four grades are
   still to be chosen. Said there because the button is a form away from where they are asked. */
const GRADES = ['basis', 'conf', 'rel', 'cred'];

function chosenText(id) {
  const sel = $(id);
  const opt = sel.selectedOptions && sel.selectedOptions[0];
  return sel.value && opt ? opt.textContent.replace(/\s*\([A-Z_]+\)\s*$/, '').trim() : '';
}

function paintCreateFoot(prefix) {
  const line = $(prefix + '-sum');
  clear(line);
  if (prefix === 'edge') {
    /* The pickers print the type after the name; here the name is enough. */
    const bare = (id) => chosenText(id).replace(/\s*\([^()]*\)$/, '');
    const src = bare('edge-src'), dst = bare('edge-dst');
    if (src && dst) {
      line.appendChild(el('span', 'ident', src + ' → ' + dst));
      const rest = [chosenText('edge-type'), $('edge-class').value].filter(Boolean).join(' · ');
      line.appendChild(el('span', 'muted', rest));
    }
  } else {
    const label = $('node-label').value.trim();
    if (label) {
      line.appendChild(el('span', labelClass($('node-type').value), visibleText(label)));
      line.appendChild(el('span', 'muted',
        [chosenText('node-type'), $('node-class').value].filter(Boolean).join(' · ')));
    }
  }
  const left = GRADES.filter((g) => !$(prefix + '-' + g).value).length;
  $(prefix + '-left').textContent = left ? countOf(left, 'grade', 'grades') + ' to choose' : '';
}

export function wireCreateFoot() {
  for (const prefix of ['node', 'edge']) {
    const form = $(prefix + '-form');
    /* After the form's own listeners: a filter or a swap changes a select without an event. */
    const later = () => setTimeout(() => paintCreateFoot(prefix), 0);
    for (const kind of ['input', 'change', 'click', 'reset']) form.addEventListener(kind, later);
    $('tab-add-' + (prefix === 'node' ? 'node' : 'edge')).addEventListener('click', later);
    later();
  }
}

export function wireNodeCheck() {
  $('node-label').addEventListener('input', onNodeFormInput);
  $('node-type').addEventListener('change', () => {
    syncSelectorType();
    onNodeFormInput();
  });
  $('node-sel-type').addEventListener('change', onNodeFormInput);
}

/** What an entry leaves for the next one. The rationale and the validity interval are about the
 *  element just made and always go. The exhibit, the observed time and the reference are the
 *  source and go together, unless the analyst ticked "Keep" for batch entry from one document,
 *  so the next claim is never filed against the wrong exhibit. */
function resetAfterCreate(prefix) {
  for (const f of ['rationale', 'valid-from', 'valid-to']) {
    $(prefix + '-' + f).value = '';
  }
  if (!$(prefix + '-keep-source').checked) {
    for (const f of ['evidence', 'observed', 'ref']) $(prefix + '-' + f).value = '';
  }
  setMsg($(prefix + '-error'), '');
  setMsg($(prefix + '-ok'), '');
}

/** A create pane's messages are about the entry made while the pane was open, so they go when it
 *  is left, or a stale "Created..." reads as already submitted. Watched on the pane itself rather
 *  than in `selectTab`, so every way of leaving counts, and on leaving rather than opening, so a
 *  message set as the pane opens (the inspector's "Link from this...") is still there to read. */
export function watchCreatePanes() {
  for (const prefix of ['node', 'edge']) {
    const pane = $('pane-add-' + prefix);
    if (!pane || typeof MutationObserver === 'undefined') continue;
    /* Open to hidden only: `selectTab` re-hides every other pane on each
       switch, and a message set while the pane was already hidden (a kept
       endpoint that could not be read again) has not been seen yet. */
    let wasOpen = !pane.hidden;
    new MutationObserver(() => {
      const open = !pane.hidden;
      if (wasOpen && !open) {
        setMsg($(prefix + '-error'), '');
        setMsg($(prefix + '-ok'), '');
      }
      wasOpen = open;
    }).observe(pane, { attributes: true, attributeFilter: ['hidden'] });
  }
}

/** The outcome, said where it survives the switch to the graph: the
 *  form's own status line was written and hidden in the same moment, so
 *  the one warning that a claim is undefended was never seen. Pure. */
function createdWords(kind, withExhibit, keptSource) {
  const what = kind === 'node' ? 'Entity created' : 'Relationship recorded';
  const said = withExhibit
    ? what + ', with its founding assertion and exhibit.'
    : what + ', with its founding assertion, and it has NO exhibit behind '
      + 'it yet: link one in the Evidence section below.';
  return said + (keptSource ? ' The exhibit, observed time and reference '
    + 'are kept for the next entry, as you asked.' : '');
}

/** A selector the new entity asked for that another entity already
 *  holds. Pure. */
function selectorHeldWords(selType, ownerLabel, strong) {
  return 'This ' + selType + ' was already recorded against ' + ownerLabel
    + ', so it stays there and the new entity does not hold it. Two '
    + 'entities with ' + (strong ? 'one strong selector are a merge lead: '
      : 'one selector may be one and the same: ')
    + 'compare them under Entity resolution below.';
}

/** Another entity this reader can see already holds a selector that a correction or an accepted
 *  proposal just asked for. The index keeps its first owner, so the two are a lead for Entity
 *  resolution. Pure. */
export function selectorLeadWords(selType, ownerLabel) {
  return 'This ' + selType + ' is already recorded against ' + ownerLabel
    + ', so it stays there and this entity does not hold it. Two entities '
    + 'with one selector may be one and the same: compare them under Entity '
    + 'resolution.';
}

/* ── what a create just made ───────────────────────────────────────────
 *
 * The outcome is about one element, and the inspector is open on that element as the form
 * closes, so it is said there, not in the banner stack over the inspector: under the element's
 * name, in the alert tone when the claim has no exhibit behind it, one at a time, and gone when
 * the analyst moves on, dismisses it or leaves the case. */

/** The last create's outcome, and the element it is about (`kind:id`).
 *  `seen` turns true once it has been shown on that element. */
const createdNote = { key: null, lines: [], warn: false, seen: false };

function noteCreated(kind, id, lines, warn) {
  createdNote.key = kind + ':' + id;
  createdNote.lines = lines;
  createdNote.warn = warn;
  createdNote.seen = false;
}

function dropCreatedNote() {
  createdNote.key = null;
  createdNote.lines = [];
  createdNote.warn = false;
  createdNote.seen = false;
}

/** What the notice does for a selection: 'show' on the element it is about; 'drop' once the
 *  analyst has moved on from it; 'wait' while it has not been shown yet, because the reload after
 *  a create repaints the old selection before the new element is selected. Pure, for
 *  test_inspector_entry_ui.py. */
function createdNoteFate(note, sel) {
  if (!note.key) return 'drop';
  if (sel && sel.kind + ':' + sel.id === note.key) return 'show';
  return note.seen ? 'drop' : 'wait';
}

/** Called by renderInspector on every render. */
export function syncCreatedNote(sel) {
  const fate = createdNoteFate(createdNote, sel);
  if (fate === 'drop') dropCreatedNote();
  const box = $('insp-created');
  show(box, fate === 'show');
  if (fate !== 'show') return;
  createdNote.seen = true;
  box.classList.toggle('warn', createdNote.warn);
  const text = $('insp-created-text');
  clear(text);
  for (const line of createdNote.lines) text.appendChild(el('p', null, line));
}

export function wireCreatedNote() {
  $('insp-created-close').addEventListener('click', () => {
    dropCreatedNote();
    show($('insp-created'), false);
  });
}

export async function createNode(event) {
  event.preventDefault();
  const errBox = $('node-error'), okBox = $('node-ok');
  setMsg(errBox, ''); setMsg(okBox, '');
  const label = $('node-label').value.trim();
  if (!label) { setMsg(errBox, 'An entity needs a label.'); return; }
  const selType = selectorTypeWanted();
  if (!selectorAnswered()) {
    setMsg(errBox, nodeCheckProblem(null, true, '', false));
    $('node-sel-type').focus();
    return;
  }
  const ungraded = gradingProblem('node');
  if (ungraded) { setMsg(errBox, ungraded); return; }
  const assertion = assertionFrom('node');
  const problem = rationaleProblem(assertion);
  if (problem) { setMsg(errBox, problem); return; }
  const interval = intervalFrom('node');
  const badInterval = intervalProblem(interval);
  if (badInterval) { setMsg(errBox, badInterval); return; }
  const token = caseToken();
  /* The check, fresh for exactly what is about to be sent. */
  const checked = await runNodeCheck();
  if (caseChanged(token)) return;
  const held = nodeCheckProblem(checked, false, selType,
    nodeCheck.ack === nodeCheckKey());
  if (held) { setMsg(errBox, held); return; }
  try {
    const out = await api(cpath('/nodes'), {
      method: 'POST',
      json: {
        node_type: $('node-type').value,
        label: label,
        classification: $('node-class').value,
        attrs: {},
        assertion: assertion,
        valid_from: interval.valid_from,
        valid_to: interval.valid_to,
        selector_type: selType || null,
      },
    });
    /* Written for a case the analyst has since left: the reload and the
       selection below would land in the wrong workspace. */
    if (caseChanged(token)) return;
    const kept = $('node-keep-source').checked;
    const said = [createdWords('node', !!assertion.evidence_id, kept)];
    if (out.selector_owner_id) {
      said.push(selectorHeldWords(selType, labelOf(out.selector_owner_id),
        out.selector_is_strong));
    }
    /* In the inspector, on the entity it made (see `createdNote`). */
    noteCreated('node', out.id, said,
      !assertion.evidence_id || !!out.selector_owner_id);
    $('node-label').value = '';
    resetNodeCheck();
    resetAfterCreate('node');
    /* The next entry is graded afresh, with this grading one explicit
       click away rather than silently carried over. */
    createForms.lastGrading.node = gradingOf('node');
    resetGrading('node');
    await reloadAll();
    if (caseChanged(token)) return;
    selectNode(out.id);
    selectTab('graph');
  } catch (err) {
    if (caseChanged(token)) return;
    inlineProblem(errBox, err);
  }
}

export async function createEdge(event) {
  event.preventDefault();
  const errBox = $('edge-error'), okBox = $('edge-ok');
  setMsg(errBox, ''); setMsg(okBox, '');
  const src = $('edge-src').value, dst = $('edge-dst').value;
  const edgeType = $('edge-type').value;
  if (!src || !dst) { setMsg(errBox, 'Choose both entities.'); return; }
  if (src === dst) {
    setMsg(errBox, 'Source and target are the same entity. An entity cannot ' +
      'relate to itself.');
    return;
  }
  if (!edgeType) {
    /* Two different refusals: a pair the ontology does not connect, and a type nobody has chosen
       yet (the form never chooses one itself, see refreshEdgeTypes). */
    const s = endpointNode(src);
    const d = endpointNode(dst);
    const none = s && d && !legalEdgeTypes(s.node_type, d.node_type).length;
    setMsg(errBox, none
      ? 'No relationship type is permitted between these two types.'
      : 'Choose a relationship type. None is chosen for you.');
    if (!none) $('edge-type').focus();
    return;
  }
  const ungraded = gradingProblem('edge');
  if (ungraded) { setMsg(errBox, ungraded); return; }
  const assertion = assertionFrom('edge');
  const problem = rationaleProblem(assertion);
  if (problem) { setMsg(errBox, problem); return; }
  const interval = intervalFrom('edge');
  const badInterval = intervalProblem(interval);
  if (badInterval) { setMsg(errBox, badInterval); return; }
  const token = caseToken();
  try {
    /* The confidence travels in `assertion` and only there: a tie's confidence is its highest
       live assertion's (migration 0064), so the grade chosen here is the one the canvas, the
       filter and the metrics read. */
    const out = await api(cpath('/edges'), {
      method: 'POST',
      json: {
        edge_type: edgeType,
        src_node_id: src,
        dst_node_id: dst,
        classification: $('edge-class').value,
        assertion: assertion,
        valid_from: interval.valid_from,
        valid_to: interval.valid_to,
      },
    });
    if (caseChanged(token)) return;
    noteCreated('edge', out.id, [createdWords('edge', !!assertion.evidence_id,
      $('edge-keep-source').checked)], !assertion.evidence_id);
    resetAfterCreate('edge');
    /* The next relationship starts from nothing: no endpoints, no type,
       no grading (one explicit click restores the grading). Leaving the
       last pair and type in place invites recording the next tie against
       the previous actor. */
    createForms.lastGrading.edge = gradingOf('edge');
    createForms.wantedType = '';
    $('edge-src-filter').value = '';
    $('edge-dst-filter').value = '';
    buildEndpointSelect('src', '');
    buildEndpointSelect('dst', '');
    refreshEdgeTypes();
    resetGrading('edge');
    await reloadAll();
    if (caseChanged(token)) return;
    selectEdge(out.id);
    selectTab('graph');
  } catch (err) {
    if (caseChanged(token)) return;
    inlineProblem(errBox, err);
  }
}

/** Registers what this module hooks into the case switch, once every module is loaded. */
export function registerCreate() {
  onCaseSwitch(resetCreateForms);

  onCaseSwitch(() => {
    dropCreatedNote();
    show($('insp-created'), false);
  });
}
