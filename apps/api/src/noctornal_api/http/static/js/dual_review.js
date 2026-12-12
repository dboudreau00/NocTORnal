/* Review of dual control and collection authorities waiting for a second person. */

import {
  $, ApiError, clear, countOf, el, fmtTime, setMsg, show, tlpChip, visibleText,
} from './core.js';
import { api } from './api.js';
import { banner, listPending, listRefused, refusalText, showLoadFailure } from './failures.js';
import { fact, renderList } from './shared.js';
import { rowForm } from './ingest.js';
import { authorityChip, personaLabel } from './sources.js';
import { authorityTargetText } from './authorities.js';
import { withStepUp } from './keys.js';
import { DUAL, loadDualControl, submitDualPair } from './dual.js';

/** The change a notification's Open was for, marked once the list drew.
 *  Consumed once, like `focusApprovalTarget`. */
export function focusDualTarget() {
  const id = DUAL.target;
  if (!id) return;
  DUAL.target = null;
  const card = $('dual-change-' + id);
  if (!card) {
    banner('That change is not waiting any more',
      'It may have been decided, applied, withdrawn or expired since the '
      + 'notification. The history below lists what was applied.', 'warn');
    return;
  }
  card.classList.add('is-highlighted');
  card.scrollIntoView({ block: 'center' });
  card.focus({ preventScroll: true });
}

/* The officer's view. A Security officer who administers
   nothing reads the Oversight view, which has no Administration pane, so
   #dual-body is moved into a section of its own there, after break-glass,
   the preserved samples and the collection authorities. */
let dualReview = null;

let dualHome = null;

/** Called by `showAdmin`: mounts the section for an account that may
 *  countersign and administers nothing, and hides it (with the body back
 *  home) for any other, so a later sign-in on the same page never inherits
 *  the last officer's list. */
export function showDualReview(canSee) {
  const body = $('dual-body');
  if (!dualHome) dualHome = { parent: body.parentNode, next: body.nextSibling };
  if (!dualReview) {
    dualReview = el('section', 'pane dual-review');
    dualReview.id = 'dual-review';
    dualReview.setAttribute('aria-label', 'Two-person changes');
    dualReview.hidden = true;
    dualReview.appendChild(el('h2', 'h-sm', 'Two-person changes'));
  }
  /* Appended last on every visit, not once: `showAdmin` re-appends the
     break-glass queue each time, so a section placed once would drift
     above it on the second visit and break the Oversight order. */
  $('view-admin').appendChild(dualReview);
  show(dualReview, canSee);
  if (canSee) {
    if (body.parentNode !== dualReview) dualReview.appendChild(body);
    loadDualControl();
  } else {
    returnDualBody();
  }
}

/** #dual-body back into the Administration subpane it belongs to. */
export function returnDualBody() {
  const body = $('dual-body');
  if (dualHome && body.parentNode !== dualHome.parent) {
    dualHome.parent.insertBefore(body, dualHome.next);
  }
}

export function initDualControl() {
  $('dual-signin').addEventListener('click', loadDualControl);
  $('dual-pair-form').addEventListener('submit', submitDualPair);
}

/* --- the collection authorities waiting for a second person -------------
 *
 * A collection manager records a written authority and the sources under it; a security
 * officer confirms it, and each source, as the second person, and nothing is read from a
 * source before that (docs/00 decision 69). The officer's section is built here and mounted
 * on the deployment view only, as the preserved samples are, so it never lands in a case
 * pane. The listing needs a fresh second factor, so the sign-in is asked for before the
 * read, as it is before every confirm.
 */
let authorityReview = null;

let authorityReviewGen = 0;

/** Called by `showAdmin`: mounts the section for an account that confirms
 *  authorities, and hides it for any other, so a later sign-in on the same
 *  page never inherits the last officer's list. Appended on every visit,
 *  as the two-person section is, so it stays after the break-glass queue
 *  and the preserved samples. */
export function showAuthorityReview(canSee) {
  if (!authorityReview) authorityReview = buildAuthorityReview();
  $('view-admin').appendChild(authorityReview);
  show(authorityReview, canSee);
  if (canSee) {
    loadAuthorityReview();
  } else {
    authorityReviewGen += 1;
    clear($('cauth-pending'));
    clear($('cauth-live'));
    $('cauth-counts').textContent = '';
  }
}

function buildAuthorityReview() {
  const box = el('section', 'pane authority-review');
  box.id = 'cauth-review';
  box.setAttribute('aria-label', 'Collection authorities');
  box.hidden = true;
  box.appendChild(el('h2', 'h-sm', 'Collection authorities'));
  box.appendChild(el('p', 'help',
    'A collection manager recorded each of these from a written authority '
    + 'that exists outside this system. Confirm one only when you have seen '
    + 'that document and the sources listed match it. Nothing is read from '
    + 'these sources until you confirm, and you can refuse or revoke one at '
    + 'any time.'));
  const head = el('div', 'pane-head');
  const refresh = el('button', 'btn', 'Refresh');
  refresh.type = 'button';
  refresh.id = 'cauth-refresh';
  refresh.addEventListener('click', () => loadAuthorityReview());
  head.appendChild(refresh);
  const counts = el('span', 'muted small');
  counts.id = 'cauth-counts';
  head.appendChild(counts);
  box.appendChild(head);
  const withheld = el('p', 'help', 'Some authorities are above your clearance.');
  withheld.id = 'cauth-withheld';
  withheld.hidden = true;
  box.appendChild(withheld);
  /* Each id written out, so the id check can see it is made here. */
  box.appendChild(el('h3', 'h-xs', 'Waiting for a second person'));
  const pending = el('div', 'rows');
  pending.id = 'cauth-pending';
  box.appendChild(pending);
  const pendingEmpty = el('p', 'empty', 'Nothing waits for a second person.');
  pendingEmpty.id = 'cauth-pending-empty';
  pendingEmpty.hidden = true;
  box.appendChild(pendingEmpty);
  box.appendChild(el('h3', 'h-xs', 'In force'));
  const live = el('div', 'rows');
  live.id = 'cauth-live';
  box.appendChild(live);
  const liveEmpty = el('p', 'empty', 'No collection authority is in force.');
  liveEmpty.id = 'cauth-live-empty';
  liveEmpty.hidden = true;
  box.appendChild(liveEmpty);
  return box;
}

async function loadAuthorityReview() {
  const gen = ++authorityReviewGen;
  listPending('cauth-pending', 'cauth-pending-empty');
  listPending('cauth-live', 'cauth-live-empty');
  let body;
  try {
    body = await withStepUp('The collection authorities need a recent sign-in.',
      () => api('/collection/authorities/review'));
  } catch (err) {
    if (gen !== authorityReviewGen) return;
    renderList('cauth-pending', 'cauth-pending-empty', [], authorityReviewRow);
    renderList('cauth-live', 'cauth-live-empty', [], authorityReviewRow);
    $('cauth-counts').textContent = '';
    if (err instanceof ApiError && err.status === 403) {
      listRefused('cauth-pending-empty', refusalText(err,
        'Confirming a collection authority needs collection.authority.confirm.'));
      return;
    }
    showLoadFailure('cauth-pending-empty', 'The collection authorities', err,
      loadAuthorityReview);
    return;
  }
  if (gen !== authorityReviewGen) return;
  if (!body) {
    renderList('cauth-pending', 'cauth-pending-empty', [], authorityReviewRow);
    renderList('cauth-live', 'cauth-live-empty', [], authorityReviewRow);
    listRefused('cauth-pending-empty', 'Sign in again to read the collection '
      + 'authorities, then press Refresh.');
    return;
  }
  const pending = body.pending || [];
  const live = body.live || [];
  renderList('cauth-pending', 'cauth-pending-empty', pending,
    (a) => authorityReviewRow(a, true));
  renderList('cauth-live', 'cauth-live-empty', live,
    (a) => authorityReviewRow(a, false));
  $('cauth-counts').textContent = countOf(pending.length, 'authority waits',
    'authorities wait') + ' for a second person';
  show($('cauth-withheld'), Boolean(body.withheld));
}

/** One authority for the officer: what it is, what it covers, the sources
 *  waiting (ticked to confirm) and those in force, and the verbs. On the
 *  pending list the verbs are Confirm and Refuse; on the in-force list,
 *  Revoke. */
function authorityReviewRow(a, pendingList) {
  const card = el('div', 'card row-card');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', visibleText(a.authority_ref)));
  head.appendChild(tlpChip(a.classification));
  head.appendChild(authorityChip(a));
  card.appendChild(head);
  card.appendChild(el('p', 'muted small', visibleText(a.scope_words || a.scope)));
  const facts = el('div', 'facts');
  facts.appendChild(fact('reference', visibleText(a.authority_ref)));
  facts.appendChild(fact('issued by', visibleText(a.issued_by)));
  facts.appendChild(fact('jurisdiction', visibleText(a.jurisdiction)));
  facts.appendChild(fact('legal basis', visibleText(a.legal_basis)));
  if (a.member_authority_ref) {
    facts.appendChild(fact('member access reference',
      visibleText(a.member_authority_ref)));
  }
  facts.appendChild(fact('classification', a.classification));
  facts.appendChild(fact('valid from', fmtTime(a.valid_from)));
  facts.appendChild(fact('valid until', fmtTime(a.valid_until)));
  facts.appendChild(fact('persona', a.persona ? personaLabel(a.persona) : 'No persona'));
  facts.appendChild(fact('recorded by', visibleText(a.recorded_by_name)));
  card.appendChild(facts);
  card.appendChild(el('p', 'why', 'Covers: ' + visibleText(a.target_description)));
  if (a.persona_acts) card.appendChild(el('p', 'help', visibleText(a.persona_acts)));
  const targets = a.targets || [];
  const waiting = targets.filter((t) => t.state === 'PENDING');
  const confirmed = targets.filter((t) => t.state === 'LIVE');
  const ticks = [];
  if (pendingList && waiting.length) {
    card.appendChild(el('p', 'label', 'Sources waiting for you'));
    const box = el('div', 'check-list');
    for (const t of waiting) {
      const label = el('label', 'field inline check');
      const tick = el('input');
      tick.type = 'checkbox';
      tick.value = t.id;
      ticks.push(tick);
      label.appendChild(tick);
      label.appendChild(el('span', null, authorityTargetText(t)));
      box.appendChild(label);
    }
    card.appendChild(box);
  }
  if (confirmed.length) {
    const lines = el('div', 'facts');
    for (const t of confirmed) {
      lines.appendChild(fact('confirmed source', authorityTargetText(t)));
    }
    card.appendChild(lines);
  }
  if (a.has_hidden_targets) {
    card.appendChild(el('p', 'help', 'Some sources under this authority are '
      + 'above your clearance, and you cannot confirm them.'));
  }
  const msg = el('p', 'form-error');
  msg.setAttribute('role', 'alert');
  msg.hidden = true;
  const actions = el('div', 'row-actions');
  if (pendingList) {
    const noteField = el('label', 'field grow');
    noteField.appendChild(el('span', 'label', 'What you checked'));
    const note = el('input');
    note.type = 'text';
    note.maxLength = 1000;
    note.autocomplete = 'off';
    noteField.appendChild(note);
    const confirmBtn = el('button', 'btn small primary', 'Confirm');
    confirmBtn.type = 'button';
    const ready = () => {
      const ticked = ticks.some((t) => t.checked);
      confirmBtn.disabled = note.value.trim().length < 5
        || !(a.confirmed_at === null || a.confirmed_at === undefined || ticked);
    };
    note.addEventListener('input', ready);
    for (const t of ticks) t.addEventListener('change', ready);
    ready();
    confirmBtn.addEventListener('click', async () => {
      confirmBtn.disabled = true;
      setMsg(msg, '');
      try {
        const out = await withStepUp('Confirming an authority needs a recent '
          + 'sign-in.', () => api('/collection/authorities/' + a.id + '/confirm',
          { method: 'POST', json: { note: note.value.trim(),
            target_ids: ticks.filter((t) => t.checked).map((t) => t.value) } }));
        if (out) loadAuthorityReview();
      } catch (err) {
        setMsg(msg, err instanceof ApiError ? (err.detail || err.title) : String(err));
      } finally {
        ready();
      }
    });
    actions.appendChild(noteField);
    actions.appendChild(confirmBtn);
  }
  const stop = el('button', 'btn small danger', pendingList ? 'Refuse' : 'Revoke');
  stop.type = 'button';
  stop.addEventListener('click', () => rowForm(card, {
    kind: 'stop', submit: pendingList ? 'Refuse' : 'Revoke',
    help: 'Nothing is read under a refused or revoked authority, and it cannot '
      + 'be undone.',
    fields: [{ label: 'Why', grow: true }],
    check: ([why]) => (why.trim().length < 5
      ? 'Say why, in at least 5 characters.' : null),
    submitFn: async ([why]) => {
      const out = await withStepUp('Stopping an authority needs a recent '
        + 'sign-in.', () => api('/collection/authorities/' + a.id + '/refuse',
        { method: 'POST', json: { reason: why.trim() } }));
      if (!out) throw Object.assign(new Error('cancelled'), { handled: true });
      loadAuthorityReview();
    },
  }));
  actions.appendChild(stop);
  card.appendChild(actions);
  card.appendChild(msg);
  return card;
}
