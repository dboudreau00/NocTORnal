/* The proposal triage queue and the capture form. */

import {
  $, ApiError, TLP, agree, caseChanged, caseToken, clear, copyable, countOf, el, fmtTime,
  moreDetails, num, onCaseSwitch, opts, setMsg, shortId, show, splitLead, state, typeName,
  visibleText,
} from './core.js';
import { api, cpath, fail, inlineProblem } from './api.js';
import {
  banner, clearLoadFailure, failureReason, listPending, refusalText, showEmptyState,
  showLoadFailure,
} from './failures.js';
import { CASE_READ_ONLY_TITLE, caseReadOnly } from './cases.js';
import { invalidateAnalytics, reloadAll } from './projection.js';
import { draw } from './sociogram.js';
import { labelOf } from './inspector.js';
import { caseCan } from './caseview.js';
import { renderNodeMetrics } from './claims.js';
import { selectorLeadWords } from './create.js';
import { refreshWaiting } from './inbox.js';
import { compartmentWords } from './shared.js';
import { paintFeedsBadge } from './ingest.js';
import { lookupAnswerToggle } from './lookups.js';
import { caseCodeNow } from './pgp.js';

/* =====================================================================
 * TRIAGE
 *
 * Every row is a suggestion that has not touched the graph; the only ways out are accept,
 * reject and defer. Each shows the text it came from, because a handle lifted out of a quoted
 * signature block looks like a real one until you see the sentence around it. The queue is
 * keyboard driven, so a long one does not take a hundred trips to the mouse (docs/09).
 * ===================================================================== */

export async function loadTriage() {
  if (!state.caseId) return;
  /* Loaded on every case open once the record is in, so the capture form is fitted to this
     case here: its levels now, whether it takes a capture at all once the queue says. */
  syncCaptureForm(state.caseRec);
  const wanted = $('triage-state').value;
  const token = caseToken();
  /* "Nothing awaiting review." only once the queue has answered. */
  listPending('triage-list', 'triage-empty');
  try {
    const data = await api(cpath('/proposals?state=' + wanted + '&limit=200'));
    if (caseChanged(token)) return;
    state.triage = data.proposals;
    state.triageCounts = data.counts || {};
    state.triageFailed = false;
    state.captureRefused = data.capture_refused || '';
    state.captureLabels = data.capture_labels || null;
    syncCaptureForm(state.caseRec, state.captureRefused, state.captureLabels);
    /* The canvas's proposal ring reads this queue, so the two cannot disagree about what is
       waiting. */
    state.nodeProposed = new Map(Object.entries(data.pending_by_node || {}));
    clearLoadFailure('triage-empty');
    renderTriage();
    redrawProposalRing();
  } catch (err) {
    if (caseChanged(token)) return;
    /* A failed load is marked as failed, not drawn as an empty queue: "Nothing awaiting
       review." and a hidden badge would say no work is waiting when nobody could look. */
    state.triage = [];
    state.triageCounts = {};
    state.triageFailed = true;
    renderTriage();
    showLoadFailure('triage-empty', 'The triage queue', err, loadTriage);
    if (!(err instanceof ApiError && err.status === 403)) fail(err);
  }
}

/** Repaint what the queue feeds outside this pane: the ring on the canvas
 *  and, for a selected entity, the inspector's count beside it. */
function redrawProposalRing() {
  if (!state.caseId) return;
  draw();
  const sel = state.selection;
  if (sel && sel.kind === 'node') renderNodeMetrics(sel.id);
}

/** The rail badge is the only thing that tells an analyst work is waiting,
 *  so it is refreshed with the case rather than only when the tab is open.
 *
 *  It counts approval requests this person could sign as well as proposals: both live in
 *  this pane, and a request whose notification has been read leaves no other trace. */
export function renderTriageBadge() {
  const badge = $('triage-badge');
  if (state.triageFailed) {
    /* Unknown is shown as unknown. A hidden badge reads as "nothing
       waiting", which the console did not find out. */
    badge.textContent = '?';
    show(badge, true);
    badge.title = 'The triage queue could not be read, so what is waiting '
      + 'is unknown.';
    return;
  }
  /* A read-only case's queue is a record, not work: accept, reject and defer all refuse there
     and nothing expires, so its count would badge the case for good. The server's Waiting
     counts leave it out the same way. */
  const proposed = caseReadOnly() ? 0 : (state.triageCounts || {}).PROPOSED || 0;
  const mine = (state.waiting || {})[state.caseId] || {};
  const sign = mine.signatures || 0;
  paintSignJump(sign);
  const waiting = proposed + sign;
  badge.textContent = waiting > 99 ? '99+' : String(waiting);
  show(badge, waiting > 0);
  badge.title = triageBadgeTitle(proposed, sign);
}

/** The other half of the badge's number, beside the queue's own count: the requests below that
 *  wait for this person's signature, and the way down to them. */
function paintSignJump(sign) {
  const jump = $('triage-sign');
  jump.textContent = countOf(sign, 'request', 'requests') + ' to sign ↓';
  show(jump, sign > 0);
}

/** Both work badges, after the case turned read-only under the console. Closing it here goes
 *  through openCase, which reloads both; closing it in another tab reaches only
 *  renderCaseState. Only the zeroing is done here: a reopen goes through openCase again. */
export function repaintWorkBadges() {
  if (!state.caseId) return;
  renderTriageBadge();
  if (caseReadOnly()) paintFeedsBadge(null);
}

function triageBadgeTitle(proposed, sign) {
  const parts = [countOf(proposed, 'suggestion', 'suggestions')
    + ' awaiting review'];
  if (sign) {
    parts.push(countOf(sign, 'request', 'requests') + ' awaiting your '
      + 'signature under Dual control');
  }
  return parts.join(', ');
}

/* Triage's own words for the review states. A parked item is stored as DISPUTED, which in
   this domain means contested evidence, so it is shown as "deferred". */
const TRIAGE_STATE_WORD = {
  PROPOSED: 'awaiting review', DISPUTED: 'deferred', ACCEPTED: 'accepted',
  REJECTED: 'rejected', SUPERSEDED: 'superseded',
};

const TRIAGE_EMPTY = {
  PROPOSED: 'Nothing awaiting review.',
  DISPUTED: 'Nothing deferred.',
  ACCEPTED: 'No accepted proposals yet.',
  REJECTED: 'No rejected proposals yet.',
};

function triageCountsLine(counts) {
  const c = counts || {};
  return ['PROPOSED', 'DISPUTED', 'ACCEPTED', 'REJECTED']
    .filter((k) => c[k])
    .map((k) => c[k] + ' ' + TRIAGE_STATE_WORD[k]).join(' · ');
}

/** What a closed card says it became: "Deferred: what would settle it". */
function triageOutcome(p) {
  const word = TRIAGE_STATE_WORD[p.state] || String(p.state).toLowerCase();
  const head = word.charAt(0).toUpperCase() + word.slice(1);
  return head + (p.review_note ? ': ' + visibleText(p.review_note) : '');
}

/** An entity a proposal names, by label and type, or a plain statement
 *  that this reader cannot see it. Never a bare UUID as a name. */
function triageRefName(p, id) {
  /* The server leaves out the id of an entity this reader may not see. */
  if (!id) return 'an entity not visible to you';
  const r = ((p && p.refs) || {})[id];
  if (r && r.label) return visibleText(r.label) + ' (' + typeName(r.node_type) + ')';
  return 'entity ' + shortId(id) + ', not visible to you';
}

/** The card's title: what accepting it would write.
 *
 *  An ATTRIBUTE payload is {node_id, claim_path, claim_value} and an EDGE joins two entities;
 *  both are written out, naming the entities the server resolved for this reader. Attaching a
 *  value to an identity without seeing either is the biggest source of false attribution
 *  (docs/10). */
function triageTitle(p) {
  const pl = (p && p.payload) || {};
  if (p.kind === 'ATTRIBUTE') {
    return triageRefName(p, pl.node_id) + ' gains '
      + visibleText(pl.claim_path || 'a claim');
  }
  if (p.kind === 'EDGE') {
    return triageRefName(p, pl.src_node_id) + ' → '
      + visibleText(pl.edge_type || 'tie') + ' → '
      + triageRefName(p, pl.dst_node_id);
  }
  return pl.label ? visibleText(pl.label) : 'unnamed suggestion';
}

/** The literal value an ATTRIBUTE would attach, as it will be stored. */
function triageClaimValue(p) {
  const v = ((p && p.payload) || {}).claim_value;
  if (v === undefined || v === null) return '';
  return typeof v === 'string' ? v : JSON.stringify(v);
}

/** The labels an Accept may write at: the proposal's own (its capture's,
 *  never below the case) and anything stricter. Nothing below it is
 *  offered, because the server refuses it. */
function triageAcceptLevels(p) {
  const from = TLP.indexOf(p.classification);
  return from < 0 ? TLP.slice() : TLP.slice(from);
}

function renderTriage() {
  const box = $('triage-list');
  /* Focus inside the list survives the rebuild: J and K move the cursor
     by re-rendering, and a focused card that vanished dropped the keys'
     target back to the body mid-queue. */
  const hadFocus = box.contains(document.activeElement);
  clear(box);
  const rows = state.triage || [];
  /* The cursor is a proposal, not a position: a live reload re-sorts the queue by score, and a
     bare index would let A, R and D act on a card the analyst never picked. It is found again
     by id on every rebuild; a card that has left the list falls back to the nearest one still
     listed. */
  const at = state.triageId == null ? -1
    : rows.findIndex((p) => p.id === state.triageId);
  state.triageIndex = at >= 0 ? at
    : Math.min(state.triageIndex || 0, Math.max(0, rows.length - 1));
  state.triageId = rows[state.triageIndex] ? rows[state.triageIndex].id : null;
  showEmptyState('triage-empty', rows.length === 0 && !state.triageFailed);
  const queue = $('triage-state').value;
  $('triage-empty').textContent = TRIAGE_EMPTY[queue] || TRIAGE_EMPTY.PROPOSED;
  setMsg($('triage-counts'), triageCountsLine(state.triageCounts));
  renderTriageBadge();
  /* An opened capture stays open across a rebuild (J and K, a live
     reload, a disposition elsewhere in the list) for as long as its card
     is listed; one that left the list is dropped with it. */
  const opened = state.triageSources || {};
  state.triageSources = {};
  for (const p of rows) {
    if (opened[p.id]) state.triageSources[p.id] = opened[p.id];
  }

  /* The list is the one place the letter keys act, and it says which suggestion they will act
     on: the active card is the group's active descendant, so a screen reader hears it as J
     and K move. */
  box.removeAttribute('aria-activedescendant');
  rows.forEach((p, i) => {
    const on = i === state.triageIndex;
    const card = el('div', 'triage-card' + (on ? ' on' : ''));
    card.tabIndex = -1;
    card.id = 'triage-card-' + i;
    card.dataset.id = p.id;
    if (on) {
      card.setAttribute('aria-current', 'true');
      box.setAttribute('aria-activedescendant', card.id);
    }

    const head = el('div', 'triage-head');
    head.appendChild(el('span', 'chip', p.kind));
    const title = el('strong', 'triage-label', triageTitle(p));
    head.appendChild(p.kind === 'NODE'
      ? copyable(title, (p.payload || {}).label, 'the value') : title);
    if (p.payload && p.payload.attrs && p.payload.attrs.selector_type) {
      head.appendChild(el('span', 'chip small', p.payload.attrs.selector_type));
    }
    /* The handling marking travels with the suggestion, as it does with every notification. */
    if (p.classification) {
      head.appendChild(el('span', 'chip tlp-' + p.classification,
        'TLP:' + p.classification));
    }
    /* The score says how often the PATTERN is wrong in prose, not how
       important the finding is. Labelling it "pattern confidence" stops it
       being read as "probability this matters". */
    if (p.score !== null && p.score !== undefined) {
      const s = el('span', 'muted small', 'pattern confidence ' + num(p.score, 2));
      s.title = 'How reliable this KIND of match is in running text, not how '
              + 'significant the finding is. It only orders the queue.';
      head.appendChild(s);
    }
    card.appendChild(head);

    const value = p.kind === 'ATTRIBUTE' ? triageClaimValue(p) : '';
    if (value) {
      const line = el('p', 'triage-claim');
      line.appendChild(el('span', 'muted small', 'value '));
      line.appendChild(copyable(el('code', 'mono', visibleText(value)), value,
        'the value'));
      card.appendChild(line);
    }
    /* A claim the server would refuse to attach says so where Accept would be. */
    if (p.accept_blocked && p.state === 'PROPOSED') {
      card.appendChild(el('p', 'msg warn triage-blocked',
        visibleText(p.accept_blocked) + ' Reject or defer it.'));
    }

    const why = splitLead(visibleText(p.rationale));
    card.appendChild(el('p', 'triage-why', why.lead));
    if (why.rest) card.appendChild(moreDetails('Why this was proposed', el('p', 'triage-why', why.rest)));
    card.appendChild(triageSourceLine(p));

    if (p.state === 'PROPOSED') {
      card.appendChild(triageActions(p));
    } else {
      card.appendChild(el('p', 'muted small', triageOutcome(p)));
    }
    card.addEventListener('click', () => pickTriageCard(i));
    box.appendChild(card);
  });
  if (hadFocus) {
    const on = box.children[state.triageIndex];
    if (on) on.focus({ preventScroll: true });
  } else if (enteringQueue && rows.length) enterQueue();
}

/* Pressing the Triage tab is going there to work the queue, so the keyboard goes to the card the
   letters act on. Arrowing along the rail only shows each pane and keeps the focus on the rail.
   Held until the cards are drawn when they are not here yet, and given up as soon as the focus
   is anywhere but on the tab. */
let enteringQueue = false;

function enterQueue() {
  const at = document.activeElement;
  enteringQueue = false;
  if (state.tab !== 'triage' || anyDialogOpen()) return;
  if (at && at !== document.body && at !== $('tab-triage')) return;
  const card = $('triage-list').children[state.triageIndex];
  if (card) card.focus({ preventScroll: true });
}

export function wireQueueEntry() {
  $('tab-triage').addEventListener('click', () => {
    enteringQueue = true;
    if ($('triage-list').children.length) enterQueue();
  });
  $('triage-sign').addEventListener('click', () => {
    const head = $('apr-heading');
    head.scrollIntoView({ block: 'start' });
    head.focus({ preventScroll: true });
  });
}

/** Make card i the one the keys act on, without rebuilding the list.
 *
 *  A rebuild would close an opened capture and drop any text selected in it, so a click only
 *  moves the highlight. */
function pickTriageCard(i) {
  state.triageIndex = i;
  /* Anchored by id, so a live reload keeps this card, not this place in the list. */
  const p = (state.triage || [])[i];
  state.triageId = p ? p.id : null;
  const box = $('triage-list');
  Array.from(box.children).forEach((c, j) => {
    c.classList.toggle('on', j === i);
    /* And the list says which card the keys act on, as a rebuild does. */
    if (j === i) {
      c.setAttribute('aria-current', 'true');
      box.setAttribute('aria-activedescendant', c.id);
    } else {
      c.removeAttribute('aria-current');
    }
  });
  /* The click has already focused the card (it is focusable), so the keys
     act on it. Focusing it again is only for a click the browser sent
     elsewhere, and never while text is selected: that is reading. */
  const sel = window.getSelection ? window.getSelection() : null;
  if (sel && !sel.isCollapsed) return;
  const card = box.children[i];
  if (card && document.activeElement !== card
      && !card.contains(document.activeElement)) {
    card.focus({ preventScroll: true });
  }
}

/** "from <capture title> · <extractor>", and a way to read the capture. */
function triageSourceLine(p) {
  const line = el('div', 'triage-source-line');
  const doc = p.document_id
    ? (p.document_title ? '"' + visibleText(p.document_title) + '"'
      : 'an untitled capture')
    : null;
  line.appendChild(el('span', 'muted small',
    'from ' + (doc ? doc + ' · ' : '') + visibleText(p.origin)));
  if (p.lookup) {
    // Raised from a lookup answer, which the reader may open.
    line.appendChild(el('span', 'muted small', 'from a lookup on '
      + visibleText(p.lookup.provider_name) + ', fetched '
      + fmtTime(p.lookup.fetched_at)));
    line.appendChild(lookupAnswerToggle(p.lookup.result_id));
  }
  if (p.document_id) {
    const open = el('button', 'btn ghost small', 'Open source');
    open.type = 'button';
    open.title = 'Show the captured text around this match, with the match '
      + 'marked.';
    const view = el('div', 'triage-source');
    view.hidden = true;
    /* Reopened from what was read, not fetched again, when the list is rebuilt under it. */
    const had = (state.triageSources || {})[p.id];
    if (had) {
      fillTriageSource(view, had);
      view.hidden = false;
      open.textContent = 'Hide source';
    }
    open.addEventListener('click', (e) => {
      e.stopPropagation();
      toggleTriageSource(p, open, view);
    });
    line.appendChild(open);
    line.appendChild(view);
  }
  return line;
}

function fillTriageSource(view, src) {
  clear(view);
  view.appendChild(el('p', 'muted small', triageSourceHeading(src)));
  view.appendChild(triageSourceText(src));
}

async function toggleTriageSource(p, btn, view) {
  if (!view.hidden) {
    show(view, false);
    btn.textContent = 'Open source';
    delete (state.triageSources || {})[p.id];
    return;
  }
  btn.disabled = true;
  const token = caseToken();
  try {
    const src = await api(cpath('/proposals/' + p.id + '/source'));
    if (caseChanged(token)) return;
    state.triageSources = state.triageSources || {};
    state.triageSources[p.id] = src;
    /* A live reload rebuilt the list while this was in flight: the card on
       screen is a new one, and the rebuild reopens it from the store. */
    if (!view.isConnected) { renderTriage(); return; }
    fillTriageSource(view, src);
    show(view, true);
    btn.textContent = 'Hide source';
  } catch (err) {
    if (caseChanged(token)) return;
    clear(view);
    view.appendChild(el('p', 'form-error', refusalText(err,
      'The captured document could not be read.')));
    show(view, true);
  } finally {
    btn.disabled = false;
  }
}

function triageSourceHeading(src) {
  const title = src.title ? '"' + visibleText(src.title) + '"' : 'Untitled capture';
  const keys = src.compartments || [];
  return title + ' · TLP:' + src.classification
    + (keys.length ? ' · ' + compartmentWords(keys) : '')
    + ' · captured ' + fmtTime(src.captured_at)
    + (src.purged ? ' · the text has been purged under retention' : '');
}

/** The window of captured text with the match marked. Built from text
 *  nodes and one <mark>, never markup: this is forum text an attacker
 *  wrote. */
function triageSourceText(src) {
  const pre = el('pre', 'triage-source-text');
  const text = visibleText(src.text || '');
  const lead = src.offset > 0 ? '…' : '';
  const tail = (src.offset + (src.text || '').length) < src.length ? '…' : '';
  const m = src.match;
  if (!m || src.purged) {
    pre.appendChild(document.createTextNode(lead + text + tail));
    return pre;
  }
  /* Offsets index the raw text; visibleText only ever lengthens a string
     by replacing an invisible character, so each piece is made visible
     on its own after slicing the raw one. */
  const raw = src.text || '';
  pre.appendChild(document.createTextNode(lead + visibleText(raw.slice(0, m.start))));
  pre.appendChild(el('mark', 'triage-match', visibleText(raw.slice(m.start, m.end))));
  pre.appendChild(document.createTextNode(visibleText(raw.slice(m.end)) + tail));
  return pre;
}

function triageActions(p) {
  const actions = el('div', 'triage-actions');
  const mk = (text, cls, fn, title) => {
    const b = el('button', 'btn small' + (cls ? ' ' + cls : ''), text);
    b.type = 'button';
    if (title) b.title = title;
    b.addEventListener('click', (e) => { e.stopPropagation(); fn(p); });
    return b;
  };
  if ((p.kind === 'NODE' || p.kind === 'EDGE') && p.classification) {
    const pick = el('select', 'select small triage-accept-at');
    opts(pick, triageAcceptLevels(p).map((t) => [t, 'at ' + t]),
      (state.triageAcceptAt || {})[p.id] || p.classification);
    pick.setAttribute('aria-label', 'Classification to accept at');
    pick.title = 'The label the new element is written at. It starts at the '
      + "capture's own, never below the case, and cannot go lower.";
    pick.addEventListener('click', (e) => e.stopPropagation());
    pick.addEventListener('change', () => {
      state.triageAcceptAt = state.triageAcceptAt || {};
      state.triageAcceptAt[p.id] = pick.value;
    });
    actions.appendChild(pick);
  }
  /* The Undo is offered only to a role that can retire what the accept wrote, so the tooltip
     promises it only then: a REVIEWER holds proposal.review but none of the delete or retract
     verbs. */
  const accept = mk('Accept', 'primary', acceptProposal,
    'Writes at once: the element is created inferred and graded low, '
    + 'attributed to you with an AUTOMATED_INFERENCE assertion recording that '
    + 'a machine suggested it. ' + (triageCanUndo(p)
      ? 'An Undo appears above the queue.'
      : 'Your role here cannot retire it afterwards, so no Undo follows.'));
  /* A claim the server refuses to attach is not offered (c1). */
  if (p.accept_blocked) {
    accept.disabled = true;
    accept.title = visibleText(p.accept_blocked);
  }
  actions.appendChild(accept);
  actions.appendChild(mk('Reject', 'danger', rejectProposal,
    'Dispose of it. A reason is required, because parser drift is found by '
    + 'reading rejections.'));
  actions.appendChild(mk('Defer', '', deferProposal,
    'Park it as unresolved rather than forcing a decision now.'));
  return actions;
}

/** Carry out a disposition and say what happened.
 *
 *  Every outcome is stated on the line above the queue, and an accept's line carries an
 *  Undo, so an accept fired by a stray key is never silent. */
async function disposition(p, path, body, verb) {
  try {
    const out = await api(cpath('/proposals/' + p.id + '/' + path), {
      method: 'POST', json: body,
    });
    await loadTriage();
    refreshWaiting();
    showTriageOutcome(p, path, out || {});
    if (path === 'accept') {
      // The graph just gained an element, so anything derived from it is
      // stale: the sociogram, the metrics and any computed analysis.
      invalidateAnalytics();
      await reloadAll();
    }
  } catch (err) {
    /* Not every 409 here is a race with another reviewer: a case closed in another tab answers
       with the read-only gate's 409, which must not read as "Already dispositioned". */
    if (err instanceof ApiError && err.status === 409
        && err.title !== CASE_READ_ONLY_TITLE) {
      banner('Not ' + verb, err.detail || '', 'warn');
      await loadTriage();
    } else { fail(err); }
  }
}

/** The line above the queue after a disposition. */
function showTriageOutcome(p, path, out) {
  const line = $('triage-last');
  clear(line);
  const what = triageTitle(p);
  if (path === 'accept') {
    const level = triageChosenLevel(p) || p.classification;
    const written = (p.kind === 'NODE' || p.kind === 'EDGE') && level
      ? ', written at TLP:' + level : '';
    line.appendChild(document.createTextNode(
      'Accepted: ' + what + written + '. '));
    /* The accepted selector is already held by another entity this reader can see: a lead,
       said where the accept is. */
    if (out.selector_owner_id) {
      const attrs = (p.payload && p.payload.attrs) || {};
      line.appendChild(document.createTextNode(selectorLeadWords(
        attrs.selector_type || 'selector', labelOf(out.selector_owner_id)) + ' '));
    }
    /* Only for a role that can retire it: a REVIEWER's Undo would be refused by the delete it
       calls, so they are told who can take it back instead. */
    if (!triageCanUndo(p)) {
      line.appendChild(document.createTextNode(
        'Your role on this case cannot retire it, so there is no Undo. The '
        + 'Lead investigator, or anyone here who can '
        + TRIAGE_UNDO_WORDS[p.kind] + ', can take it back.'));
      show(line, true);
      return;
    }
    /* `case-write`: the Undo retires or retracts content, which a case closed since the
       accept refuses. */
    const undo = el('button', 'btn ghost small case-write', 'Undo');
    undo.type = 'button';
    undo.title = 'Retire what this accept wrote. The proposal stays in the '
      + 'Accepted queue, and the retirement is recorded with it.';
    undo.addEventListener('click', () => undoAccept(p, out, undo));
    line.appendChild(undo);
  } else {
    line.appendChild(document.createTextNode(
      (path === 'reject' ? 'Rejected: ' : 'Deferred: ') + what + '.'));
  }
  show(line, true);
}

/** The permission an accept's Undo calls on, by what the accept wrote:
 *  the node or tie is retired, an ATTRIBUTE's claim is retracted. */
const TRIAGE_UNDO_PERMISSION = {
  NODE: 'graph.node.delete', EDGE: 'graph.edge.delete',
  ATTRIBUTE: 'assertion.retract',
};

const TRIAGE_UNDO_WORDS = {
  NODE: 'retire entities', EDGE: 'retire relationships',
  ATTRIBUTE: 'retract claims',
};

/** Whether the caller's role here can undo accepting `p`. Unknown counts as yes, as caseCan
 *  says: the server decides either way. */
function triageCanUndo(p) {
  const need = TRIAGE_UNDO_PERMISSION[p && p.kind];
  return !need || caseCan(state.caseRec, need);
}

/** The label the analyst chose on the card, or null for the default. */
function triageChosenLevel(p) {
  return ((state.triageAcceptAt || {})[p.id]) || null;
}

/** Take back an accept: retire the node or tie it created, or retract the
 *  claim it attached. The proposal itself stays ACCEPTED, because it was;
 *  the retirement is the record that it was then undone. */
async function undoAccept(p, out, btn) {
  const reason = 'Accepted in error from the triage queue (proposal '
    + p.id + ') and undone at once by the reviewer.';
  let path = null, req = null;
  if (out.applied_edge_id && p.kind === 'EDGE') {
    path = '/graph/edges/' + out.applied_edge_id;
    req = { method: 'DELETE', json: { reason: reason } };
  } else if (p.kind === 'ATTRIBUTE' && out.applied_assertion_id) {
    path = '/assertions/' + out.applied_assertion_id + '/retract';
    req = { method: 'POST', json: { reason: reason } };
  } else if (out.applied_node_id && p.kind === 'NODE') {
    path = '/graph/nodes/' + out.applied_node_id;
    req = { method: 'DELETE', json: { reason: reason } };
  }
  const line = $('triage-last');
  if (!path) {
    setMsg(line, 'Nothing to undo: the accept did not report what it wrote.');
    return;
  }
  btn.disabled = true;
  const token = caseToken();
  try {
    await api(cpath(path), req);
    if (caseChanged(token)) return;
    setMsg(line, 'Undone: ' + triageTitle(p) + ' was retired. The proposal '
      + 'stays in the Accepted queue, with the retirement on record.');
    invalidateAnalytics();
    await reloadAll();
  } catch (err) {
    if (caseChanged(token)) return;
    btn.disabled = false;
    if (err instanceof ApiError) inlineProblem(line, err);
    else fail(err);
  }
}

/* The three verdicts check the case first. Their buttons are off on a read-only case
   (applyCaseReadOnly), but the a, r and d keys reach them without a button, and a reject or
   defer would ask for a reason the server then refuses to record. */
function acceptProposal(p) {
  if (caseReadOnly()) return;
  /* The server refuses this claim onto its entity, and the A key reaches here without the
     disabled button. */
  if (p.accept_blocked) {
    banner('Not accepted', visibleText(p.accept_blocked), 'warn');
    return;
  }
  return disposition(p, 'accept',
    { note: null, classification: triageChosenLevel(p) }, 'accepted');
}

/* Each prompt names what it will act on, so a card swapped under the cursor by a live reload
   is not rejected or deferred with a note meant for another. */
function rejectProposal(p) {
  if (caseReadOnly()) return;
  const note = window.prompt(
    'Reject ' + triageNamed(p) + '?\n\nWhy is this being rejected? '
    + 'Rejections are how parser drift gets found, so the reason matters.');
  if (note === null) return;
  if (!note.trim()) {
    banner('A rejection needs a reason', 'Say what was wrong with it.', 'warn');
    return;
  }
  return disposition(p, 'reject', { note: note.trim() }, 'rejected');
}

function deferProposal(p) {
  if (caseReadOnly()) return;
  const note = window.prompt('Defer ' + triageNamed(p)
    + '?\n\nWhat is unresolved about it?');
  if (note === null) return;
  if (!note.trim()) {
    banner('A deferral needs a note', 'Say what would settle it.', 'warn');
    return;
  }
  return disposition(p, 'defer', { note: note.trim() }, 'deferred');
}

/** Whether a keystroke landed where the queue's keys may act on it: the
 *  page itself, the Triage pane, or a card. Never a button, a link or
 *  any other pane's control: a key meant for a focused button must not write the graph. */
function triageKeyTarget(t) {
  if (!t || t === document.body || t === document.documentElement) return true;
  /* The list itself, which holds the focus between cards. */
  if (t.id === 'pane-triage' || t.id === 'triage-list') return true;
  return !!(t.classList && t.classList.contains('triage-card'));
}

/** docs/09: "triage is a pleasant hour rather than a grim one". */
/** Whether the single-letter triage keys are on. Per viewer, in this
 *  browser: a convenience, so storage that is blocked or empty means on. */
const TRIAGE_KEYS_PREF = 'noctornal.triageLetters';

/** The setting as this page last set it, for a browser that will not
 *  store it. Null until the checkbox is used. */
let triageLettersChosen = null;

function triageLettersOn() {
  if (triageLettersChosen !== null) return triageLettersChosen;
  try { return localStorage.getItem(TRIAGE_KEYS_PREF) !== 'off'; }
  catch (_e) { return true; }
}

function setTriageLetters(on) {
  triageLettersChosen = !!on;
  show($('triage-keys'), triageLettersChosen);
  try { localStorage.setItem(TRIAGE_KEYS_PREF, on ? 'on' : 'off'); }
  catch (_e) { /* storage blocked: the setting lasts as long as the page */ }
}

/** The ? sheet's switch for the letters, showing the stored setting. */
export function wireTriageLetters() {
  const box = $('keys-triage-letters');
  if (!box) return;
  box.checked = triageLettersOn();
  show($('triage-keys'), box.checked);
  box.addEventListener('change', () => setTriageLetters(box.checked));
}

/** True while any dialog is open over the page. Its keys are its own. */
function anyDialogOpen() {
  return !!document.querySelector('.palette-scrim:not([hidden])');
}

/** The triage letter keys (docs/09).
 *
 *  A stray A, or a speech command that sounds like one, would put a machine proposal into the
 *  evidential graph in the analyst's name (WCAG 2.1.4). So the letters act only while the
 *  focus is inside the triage list, never while a dialog is open, A asks before it writes,
 *  and the ? sheet can turn them off. */
export function onTriageKey(e) {
  if (state.tab !== 'triage') return;
  /* Only inside the list, never under a dialog, and not at all once the keyboard sheet has
     turned the letters off. */
  const list = $('triage-list');
  const target = e.target;
  if (!list || !target || !list.contains(target)) return;
  if (anyDialogOpen() || !triageLettersOn()) return;
  /* A chord is the browser's or the operating system's, never a verdict: Ctrl+A, Ctrl+R and
     Ctrl+D select, reload and bookmark. */
  if (e.ctrlKey || e.metaKey || e.altKey) return;
  // Never steal a key from a field, a button or another pane's control.
  if (!triageKeyTarget(target)) return;
  const rows = state.triage || [];
  if (!rows.length) return;
  /* The keys act on the card the analyst picked, found by its id, never on whatever a live
     reload moved into its place; with no id yet, the highlighted position. A picked card that
     has gone, or a position past the end of the list, is acted on by nobody. */
  const at = state.triageId == null ? state.triageIndex
    : rows.findIndex((p) => p.id === state.triageId);
  const picked = at >= 0 && at < rows.length ? rows[at] : null;
  const from = picked ? at : Math.min(state.triageIndex || 0, rows.length - 1);
  const key = e.key.toLowerCase();
  if (key === 'j' || e.key === 'ArrowDown') {
    state.triageIndex = Math.min(rows.length - 1, from + 1);
  } else if (key === 'k' || e.key === 'ArrowUp') {
    state.triageIndex = Math.max(0, from - 1);
  } else if (key === 'a') {
    /* The button is one deliberate click; a key can be a stray one. R and
       D already ask (for a reason); A asks too, naming what it accepts. */
    e.preventDefault();
    if (!picked) return;
    if (picked.accept_blocked) { acceptProposal(picked); return; }
    if (window.confirm(triageAcceptQuestion(picked))) acceptProposal(picked);
    return;
  } else if (key === 'r') {
    e.preventDefault();
    if (picked) rejectProposal(picked);
    return;
  } else if (key === 'd') {
    e.preventDefault();
    if (picked) deferProposal(picked);
    return;
  } else { return; }
  state.triageId = rows[state.triageIndex].id;
  e.preventDefault();
  renderTriage();
  /* The re-render removes the card whose button had the focus; the focus stays in the list
     rather than falling to the page, where the keys do not act. */
  if (!list.contains(document.activeElement)) list.focus();
  const card = $('triage-list').children[state.triageIndex];
  if (card) {
    card.focus({ preventScroll: true });
    card.scrollIntoView({ block: 'nearest' });
  }
}

/** What the A key asks before it accepts: exactly what it will write, so the confirm can
 *  catch a card swapped under the cursor. */
function triageAcceptQuestion(p) {
  return 'Accept ' + triageNamed(p) + ' into the graph?\n\nIt is recorded '
    + 'as accepted by you, with an assertion saying a machine suggested it.';
}

/** One suggestion, named as a verdict's dialog must name it: the card's
 *  title, the value an ATTRIBUTE would attach, its kind and its TLP. */
function triageNamed(p) {
  const value = p.kind === 'ATTRIBUTE' ? triageClaimValue(p) : '';
  return '"' + triageTitle(p) + '"'
    + (value ? ' with the value ' + visibleText(value) : '')
    + ' (' + (p.kind || 'suggestion')
    + (p.classification ? ', TLP:' + p.classification : '') + ')';
}

/** The capture form, fitted to the open case.
 *
 *  The Classification select starts at the case's own level and offers nothing below it (the
 *  server raises anything lower whatever is sent). A case walled off for victim data takes no
 *  capture, and the form says so: `refused` is the server's sentence from the queue read
 *  (`capture_refused`), '' when the case takes a capture, and left out to fit the select alone.
 *  `rec` null is no case: every level, at AMBER. `labels` is the queue read's `capture_labels`;
 *  when it names compartments, a plain note says who can list the text (the class is toggled,
 *  never a style). */
function syncCaptureForm(rec, refused, labels) {
  const sel = $('cap-class');
  const cls = rec && TLP.includes(rec.classification) ? rec.classification : null;
  const fit = rec ? String(rec.id) + ':' + cls : '';
  const levels = cls ? TLP.slice(TLP.indexOf(cls)) : TLP.slice();
  /* A choice made on this case survives a live reload; another case, or
     this one raised, starts again at its own level. */
  const kept = sel.dataset.fit === fit ? sel.value : null;
  sel.dataset.fit = fit;
  opts(sel, levels.map((t) => [t, t]),
    levels.includes(kept) ? kept : (cls || 'AMBER'));
  if (refused === undefined || refused === null) return;
  const note = $('cap-scope');
  const keys = labels && Array.isArray(labels.compartments)
    ? labels.compartments : [];
  note.classList.toggle('warn', !!refused);
  if (refused) {
    setMsg(note, visibleText(refused));
  } else if (keys.length) {
    setMsg(note, 'Text captured here is stored in '
      + compartmentWords(keys) + ', and only people read into '
      + agree(keys.length, 'it', 'them')
      + ' can list or search it in the collection.');
  } else {
    setMsg(note, '');
  }
  /* Only a button this turned off is turned back on here, or every one on
     a switch: a live reload mid-capture must not free the button the
     capture is holding. */
  const btn = $('cap-run');
  if (refused) {
    btn.disabled = true;
    btn.dataset.scoped = '1';
  } else if (!rec || btn.dataset.scoped) {
    btn.disabled = false;
    delete btn.dataset.scoped;
  }
}

/** What the capture reply says about labels. The server raises a capture to its case, and a
 *  re-paste's proposals to the earlier capture's label, but a re-paste leaves the shared
 *  document where it was: it is one copy of the text, which other cases read at that label.
 *  So "Stored at" is said only when the document and the proposals agree. A label above the
 *  analyst's clearance comes back null and is not named. The document's compartments, the
 *  case's, are named after its label. */
function captureLabelWords(out) {
  const cls = out.classification;
  const doc = out.document_classification;
  const keys = out.document_compartments || [];
  const where = keys.length ? ' in ' + compartmentWords(keys) : '';
  if (!cls) {
    return out.deduplicated
      ? 'It was captured before at a label above your clearance, so what it '
        + 'raised here is not shown to you. '
      : '';
  }
  if (doc && doc !== cls) {
    return 'An earlier capture stored this text at TLP:' + doc + where
      + ', and it stays at that label. Its proposals here carry TLP:'
      + cls + '. ';
  }
  return 'Stored at TLP:' + cls + where + '. ';
}

export async function runCapture() {
  const btn = $('cap-run');
  const errBox = $('cap-error'), okBox = $('cap-result');
  setMsg(errBox, ''); setMsg(okBox, '');
  const text = $('cap-text').value;
  if (!text.trim()) { setMsg(errBox, 'Paste something first.'); return; }
  /* The server refuses a capture into a compartmented case (c15), and
     said so with the queue. */
  if (state.captureRefused) {
    setMsg(errBox, visibleText(state.captureRefused));
    return;
  }
  /* The reply belongs to the case that was open at the press: answered after a switch, it is
     said in a banner that names that case, and this case's cleared pane and fields are left
     alone. */
  const token = caseToken();
  const code = caseCodeNow();
  btn.disabled = true;
  try {
    const out = await api(cpath('/proposals/capture'), {
      method: 'POST',
      json: {
        text: text,
        title: $('cap-title').value.trim() || null,
        external_url: $('cap-url').value.trim() || null,
        classification: $('cap-class').value,
      },
    });
    if (caseChanged(token)) {
      banner('Captured into ' + code,
        countOf(out.proposals_created || 0, 'proposal', 'proposals')
        + ' raised there. You had '
        + 'moved to another case before the reply arrived, so it is not '
        + 'shown here.', 'warn');
      return;
    }
    const found = Object.entries(out.by_type || {})
      .map(([k, v]) => v + ' ' + k).join(', ');
    setMsg(okBox,
      (out.deduplicated ? 'Already captured; ' : '') +
      countOf(out.selectors_found, 'selector', 'selectors') + ' found' +
      (found ? ' (' + found + ')' : '') + '. ' +
      countOf(out.proposals_created, 'proposal', 'proposals') + ' raised' +
      (out.already_known ? ', ' + out.already_known + ' already known' : '') +
      '. ' + captureLabelWords(out) + out.note);
    $('cap-text').value = '';
    await loadTriage();
  } catch (err) {
    if (caseChanged(token)) {
      banner('Capturing into ' + code + ' failed', failureReason(err));
      return;
    }
    inlineProblem(errBox, err);
  } finally {
    /* The switch reset re-enabled it for the next case. */
    if (!caseChanged(token)) btn.disabled = false;
  }
}

/** Registers what this module hooks into the case switch, once every module is loaded. */
export function registerTriage() {
  /* A new case's queue is not the old case's queue: the list, the counts
     and the badge go on the switch, before the new read lands. */
  onCaseSwitch(() => {
    state.triage = [];
    state.triageCounts = {};
    state.triageIndex = 0;
    state.triageId = null;
    state.triageFailed = false;
    state.triageAcceptAt = {};
    state.triageSources = {};
    state.nodeProposed = new Map();
    clear($('triage-list'));
    setMsg($('triage-counts'), '');
    show($('triage-empty'), false);
    clearLoadFailure('triage-empty');
    show($('triage-badge'), false);
    /* The last disposition's line and its Undo belong to the case it was
       made in; an Undo pressed after a switch would retire an element by an
       id that means nothing here. */
    clear($('triage-last'));
    show($('triage-last'), false);
    /* The capture box too: text pasted on one case and captured after a switch would be stored
       in the other, raising proposals and notifying its owner, none of which can be undone. The
       comms reset clears a pasted block for the same reason. */
    $('cap-text').value = '';
    $('cap-title').value = '';
    $('cap-url').value = '';
    /* The classification select gets every level again, at AMBER, and the button is free, until
       the next case's record arrives and loadTriage fits the form to it: the old case's floor and
       compartments are not this one's. */
    state.captureRefused = null;
    state.captureLabels = null;
    syncCaptureForm(null, '');
    setMsg($('cap-result'), '');
    setMsg($('cap-error'), '');
  });
}
