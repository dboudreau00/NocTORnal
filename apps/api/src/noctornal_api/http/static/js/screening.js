/* Screening review. */

import { $, ApiError, clear, countOf, el, fmtBytes, fmtTime, opts, setMsg, show } from './core.js';
import { api } from './api.js';
import { reduceMotion } from './sociogram.js';
import { fact } from './shared.js';
import { humanBytes, personFact, smpPolicy } from './samples.js';
import { smpRefusal } from './sample_send.js';

/* ── prohibited-content screening, the Security Officer's review ─────────
 *
 * Every held and incoming sample is compared by exact
 * md5, sha1 and sha256 with the hash lists an officer imported under a
 * recorded authority. A match leaves the Lab for everyone and for good,
 * its bytes are preserved under a legal hold, and the officer is alerted.
 * This section is the officer's record of it: the authorities, the lists,
 * and every match. The match list is label-free by design, so
 * each row carries only a hash prefix, the time, the list names and what
 * happened; the full record opens only within the officer's own ceiling,
 * and it never shows a filename, a source note or anything of the case.
 * Mounted by `showAdmin` after the other Oversight sections.
 */
let screeningReview = null;

let screeningReviewGen = 0;

let screeningManage = false;

const SCREENING_DISPOSITION = {
  PRESERVE: 'to be preserved',
  NOT_STORED: 'not stored',
  STORE_FAILED: 'could not be stored',
  ALREADY_PRESERVED: 'already preserved',
  NO_BYTES: 'bytes already destroyed',
  ALREADY_ISOLATED: 'already isolated',
};

const SCREENING_NOW = {
  preserved: ['preserved', 'chip ok'],
  awaiting_preservation: ['bytes waiting to move', 'chip warn'],
  not_stored: ['nothing held', 'chip'],
  bytes_not_found: ['bytes not found, needs a review', 'chip bad'],
  // Only a review recorded after the absence ends the question, and the chip says so rather
  // than asking again.
  bytes_not_found_reviewed: ['bytes not found, reviewed', 'chip warn'],
};

const SCREENING_ALERT = {
  SENT: 'alert sent',
  COALESCED: 'alert already open',
  NONE_REACHED: 'nobody could be alerted',
  FAILED: 'alert failed',
};

const SCREENING_TRIGGER = {
  SUBMISSION: 'at submission',
  LIST_IMPORT: 'when a list was imported',
  RESCAN: 'in a screening pass',
};

const SCREENING_REVIEW_WORDS = {
  ACKNOWLEDGED: 'Acknowledged',
  REFERRED: 'Referred (give the reference)',
  FALSE_POSITIVE_SUSPECTED: 'A false match is suspected',
  DISPOSED_OUTSIDE: 'Disposed of outside the product on counsel\'s instruction',
  NOTE: 'Note',
};

const SCREENING_CATEGORY = {
  KNOWN_CSAM: 'Known child sexual abuse material',
  TERRORIST_CONTENT: 'Terrorist content',
  OTHER_PROHIBITED: 'Other prohibited material',
};

/** Called by `showAdmin`. Mounted for an account that may review, hidden
 *  for one that may not, so a later sign-in on the same page never
 *  inherits the last officer's record. */
export function showScreeningReview(canSee) {
  if (!screeningReview) screeningReview = buildScreeningReview();
  const view = $('view-admin');
  if (screeningReview.parentNode !== view) view.appendChild(screeningReview);
  show(screeningReview, canSee);
  if (canSee) {
    loadScreeningReview();
  } else {
    screeningReviewGen += 1;
    clear($('scr-matches'));
    clear($('scr-lists'));
    $('scr-status').textContent = '';
  }
}

function buildScreeningReview() {
  const box = el('section', 'pane screening-review');
  box.id = 'screening-review';
  box.setAttribute('aria-label', 'Prohibited-content screening');
  box.hidden = true;
  box.appendChild(el('h2', 'h-sm', 'Prohibited-content screening'));
  box.appendChild(el('p', 'help',
    'Screening compares exact hashes against the lists this deployment '
    + 'imported. No match does not mean the material is lawful to hold. A '
    + 'matched sample disappears from the Lab for everyone, its bytes are '
    + 'kept under a legal hold, and it is never downloaded, retrieved or '
    + 'sent anywhere from here. You see which lists matched and what '
    + 'happened, never the file\'s name or the case\'s content.'));
  const head = el('div', 'pane-head');
  const refresh = el('button', 'btn', 'Refresh');
  refresh.type = 'button';
  refresh.id = 'scr-refresh';
  refresh.addEventListener('click', () => loadScreeningReview());
  head.appendChild(refresh);
  const unreviewed = el('label', 'field inline check');
  const only = el('input');
  only.type = 'checkbox';
  only.id = 'scr-unreviewed';
  only.addEventListener('change', () => loadScreeningReview());
  unreviewed.appendChild(only);
  unreviewed.appendChild(el('span', 'label', 'Only matches with no review'));
  head.appendChild(unreviewed);
  box.appendChild(head);
  const status = el('p', 'muted small');
  status.id = 'scr-status';
  box.appendChild(status);
  box.appendChild(el('h3', 'h-xs', 'Matches'));
  const matches = el('div', 'rows');
  matches.id = 'scr-matches';
  box.appendChild(matches);
  const empty = el('p', 'empty', 'No sample has matched.');
  empty.id = 'scr-empty';
  empty.hidden = true;
  box.appendChild(empty);
  const record = el('div', 'stack');
  record.id = 'scr-record';
  record.hidden = true;
  box.appendChild(record);
  const manage = el('div', 'stack');
  manage.id = 'scr-manage';
  manage.hidden = true;
  manage.appendChild(el('h3', 'h-xs', 'Hash lists'));
  const lists = el('div', 'rows');
  lists.id = 'scr-lists';
  manage.appendChild(lists);
  manage.appendChild(screeningImportForm());
  const pass = el('button', 'btn', 'Start a screening pass');
  pass.type = 'button';
  pass.id = 'scr-pass';
  const passMsg = el('p', 'msg');
  passMsg.hidden = true;
  pass.addEventListener('click', async () => {
    pass.disabled = true;
    try {
      const out = await api('/samples/screening/rescan', { method: 'POST' });
      setMsg(passMsg, out.skipped ? 'Another screening pass is running.'
        : 'Screened ' + countOf(out.screened || 0, 'sample', 'samples') + '; '
          + countOf(out.matched || 0, 'match', 'matches') + ' found. The worker '
          + 'moves matched bytes and finishes anything left.');
      passMsg.className = 'msg ok';
      await loadScreeningReview();
    } catch (err) {
      setMsg(passMsg, smpRefusal(err, 'Starting a pass needs '
        + 'sample.screening.manage and a fresh second factor.'));
      passMsg.className = 'msg bad';
    } finally {
      pass.disabled = false;
    }
  });
  manage.appendChild(pass);
  manage.appendChild(passMsg);
  box.appendChild(manage);
  return box;
}

async function loadScreeningReview() {
  const gen = ++screeningReviewGen;
  const matches = $('scr-matches');
  const empty = $('scr-empty');
  const only = $('scr-unreviewed').checked;
  let body;
  try {
    body = await api('/samples/screening' + (only ? '?unreviewed=true' : ''));
  } catch (err) {
    if (gen !== screeningReviewGen) return;
    clear(matches);
    $('scr-status').textContent = '';
    empty.textContent = err instanceof ApiError
      ? smpRefusal(err, 'The screening record needs sample.screening.review '
        + 'and a fresh second factor.')
      : 'The screening record could not be read. It is not known to be empty.';
    show(empty, true);
    return;
  }
  if (gen !== screeningReviewGen) return;
  screeningManage = !!body.you_may_manage;
  const c = body.counts || {};
  const active = (body.lists || []).filter((l) => !l.retired_at).length;
  $('scr-status').textContent = [
    body.authority.declared ? 'Authority: ' + body.authority.reference
      : 'No hash-set authority is recorded, so no list can be imported',
    countOf(active, 'active list', 'active lists'),
    'last pass ' + fmtTime(body.last_pass_at),
    countOf(c.matches || 0, 'match', 'matches') + ', '
      + countOf(c.unreviewed || 0, 'without a review', 'without a review'),
    countOf(c.pending_preservation || 0, 'awaiting preservation',
      'awaiting preservation'),
    countOf(c.behind || 0, 'sample behind the newest list',
      'samples behind the newest list'),
  ].join(' · ');
  clear(matches);
  for (const m of body.matches || []) matches.appendChild(screeningMatchRow(m));
  empty.textContent = only ? 'Every match has a review.' : 'No sample has matched.';
  show(empty, !(body.matches || []).length);
  show($('scr-manage'), screeningManage);
  const lists = $('scr-lists');
  clear(lists);
  if (screeningManage) {
    if (!(body.lists || []).length) {
      lists.appendChild(el('p', 'muted', 'No list has been imported.'));
    }
    for (const l of body.lists || []) lists.appendChild(screeningListRow(l));
    const cap = $('scr-cap');
    if (cap) {
      cap.textContent = 'Up to ' + fmtBytes(body.list_cap_bytes)
        + ' here; a larger list goes through scripts/sample_screen.py import '
        + 'on the server.';
    }
  }
}

function screeningMatchRow(m) {
  const card = el('div', 'card row-card');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', 'Sample ' + m.sha256_prefix + '…'));
  head.appendChild(el('span', 'chip bad', 'match'));
  const now = SCREENING_NOW[m.disposition_now] || [m.disposition_now, 'chip'];
  head.appendChild(el('span', now[1], now[0]));
  if (!m.review_count) head.appendChild(el('span', 'chip warn', 'no review'));
  card.appendChild(head);
  const facts = el('div', 'facts');
  facts.appendChild(fact('matched', fmtTime(m.screened_at) + ', '
    + (SCREENING_TRIGGER[m.trigger] || m.trigger)));
  facts.appendChild(fact('lists', (m.matched_list_names || []).join(', ')));
  facts.appendChild(fact('by', (m.matched_algorithms || []).join(', ')));
  facts.appendChild(fact('bytes then',
    SCREENING_DISPOSITION[m.disposition] || m.disposition));
  facts.appendChild(fact('alert', (SCREENING_ALERT[m.alert_outcome]
    || m.alert_outcome) + ', ' + countOf(m.officers_notified || 0,
    'person told', 'people told')));
  facts.appendChild(fact('reviews', m.review_count
    ? countOf(m.review_count, 'review', 'reviews') + ', last: '
      + (SCREENING_REVIEW_WORDS[m.last_review_action] || m.last_review_action)
    : 'none'));
  card.appendChild(facts);
  const msg = el('p', 'msg');
  msg.hidden = true;
  const actions = el('div', 'row-actions');
  if (m.you_may_open) {
    const open = el('button', 'btn small', 'Open record');
    open.type = 'button';
    open.addEventListener('click', () => openScreeningResult(m.result_id));
    actions.appendChild(open);
  } else {
    actions.appendChild(el('span', 'muted small', 'Above your clearance or '
      + 'compartments: the record does not open for you.'));
  }
  card.appendChild(actions);
  card.appendChild(screeningReviewForm(m, msg));
  card.appendChild(msg);
  return card;
}

/** The record of one match, drawn with exactly the fields the detail
 *  route returns: identity, labels, case code, submitter and time, lists,
 *  what happened, and the reviews. Opening it is audited. */
async function openScreeningResult(id) {
  const box = $('scr-record');
  clear(box);
  show(box, true);
  box.appendChild(el('p', 'muted', 'Loading…'));
  let r;
  try {
    r = await api('/samples/screening/results/' + encodeURIComponent(id));
  } catch (err) {
    clear(box);
    box.appendChild(el('p', 'msg bad', smpRefusal(err, 'Opening a record needs '
      + 'sample.screening.review and a fresh second factor.')));
    return;
  }
  clear(box);
  const card = el('div', 'card sub');
  card.appendChild(el('h3', 'h-xs', 'Match record'));
  const s = r.sample || {};
  for (const [k, v] of [['SHA-256', s.sha256], ['SHA-1', s.sha1], ['MD5', s.md5]]) {
    if (!v) continue;
    const line = el('div', 'hash-line');
    line.appendChild(el('span', 'fact-k', k));
    line.appendChild(el('code', 'mono selectable', v));
    card.appendChild(line);
  }
  const facts = el('div', 'facts');
  facts.appendChild(fact('matched', fmtTime(r.screened_at) + ', '
    + (SCREENING_TRIGGER[r.trigger] || r.trigger)));
  facts.appendChild(fact('case', s.case_code || 'not attached to a case'));
  facts.appendChild(fact('label', s.classification + ((s.compartments || []).length
    ? ' · ' + s.compartments.join(', ') : '')));
  facts.appendChild(fact('size', humanBytes(s.byte_size)));
  facts.appendChild(fact('type', s.file_type || 'unrecognised'));
  facts.appendChild(fact('submitted', (s.submitted_by_name || 'somebody') + ', '
    + fmtTime(s.submitted_at)));
  facts.appendChild(fact('bytes now',
    (SCREENING_NOW[r.disposition_now] || [r.disposition_now])[0]));
  if (s.preserved_at) facts.appendChild(fact('preserved', fmtTime(s.preserved_at)));
  facts.appendChild(fact('lists consulted', r.lists_consulted));
  card.appendChild(facts);
  for (const l of r.matched_lists || []) {
    card.appendChild(el('p', 'why', l.name + ' from ' + l.provider + ': '
      + (SCREENING_CATEGORY[l.category] || l.category_words)));
  }
  for (const d of r.detonations_sent || []) {
    card.appendChild(el('p', 'help warn', 'Already sent to the sandbox '
      + d.target + (d.external_ref ? ' as task ' + d.external_ref : '')
      + ' on ' + fmtTime(d.submitted_at) + '. Nothing here can recall it.'));
  }
  if ((r.authorisations_voided || []).length) {
    card.appendChild(el('p', 'help', countOf(r.authorisations_voided.length,
      'retrieval authorisation became void', 'retrieval authorisations became void')
      + ' with the match.'));
  }
  if (r.bytes_not_found_at) {
    card.appendChild(el('p', 'help warn', 'Its bytes were found in neither store '
      + 'on two looks (' + fmtTime(r.bytes_not_found_at) + '). The data key is '
      + 'kept. ' + (r.disposition_now === 'bytes_not_found_reviewed'
        ? 'A review was recorded after that.'
        : 'Record a review once the storage administrator has checked.')));
  }
  const list = el('div', 'rows');
  for (const v of r.reviews || []) {
    const row = el('div', 'card row-card compact');
    row.appendChild(el('span', 'row-title',
      SCREENING_REVIEW_WORDS[v.action] || v.action));
    const vf = el('div', 'facts');
    vf.appendChild(personFact('by', v.reviewed_by_name, v.reviewed_by_email));
    vf.appendChild(fact('when', fmtTime(v.reviewed_at)));
    if (v.reference) vf.appendChild(fact('reference', v.reference));
    row.appendChild(vf);
    if (v.note) row.appendChild(el('p', 'why', v.note));
    list.appendChild(row);
  }
  card.appendChild(list);
  const close = el('button', 'btn small', 'Close the record');
  close.type = 'button';
  close.addEventListener('click', () => { clear(box); show(box, false); });
  card.appendChild(close);
  box.appendChild(card);
  box.scrollIntoView({ block: 'nearest', behavior: reduceMotion ? 'auto' : 'smooth' });
}

function screeningReviewForm(m, msg) {
  const box = el('details', 'authorise-form');
  box.appendChild(el('summary', null, 'Record a review'));
  const form = el('div', 'stack');
  const action = el('select', 'select');
  opts(action, Object.entries(SCREENING_REVIEW_WORDS), 'ACKNOWLEDGED');
  const actionField = el('label', 'field');
  actionField.appendChild(el('span', 'label', 'Review'));
  actionField.appendChild(action);
  form.appendChild(actionField);
  const reference = el('input', 'input');
  reference.type = 'text';
  reference.placeholder = 'the report, the instruction or the ticket';
  const refField = el('label', 'field');
  refField.appendChild(el('span', 'label', 'Reference'));
  refField.appendChild(reference);
  form.appendChild(refField);
  const note = el('textarea', 'input');
  note.rows = 2;
  const noteField = el('label', 'field');
  noteField.appendChild(el('span', 'label', 'Note'));
  noteField.appendChild(note);
  form.appendChild(noteField);
  form.appendChild(el('p', 'help', 'A referral and a disposal outside the '
    + 'product each name their reference. Disposal outside the product '
    + 'records counsel\'s instruction; the storage administrator lifts the '
    + 'hold, and nothing here deletes anything.'));
  const btn = el('button', 'btn', 'Record the review');
  btn.type = 'button';
  btn.addEventListener('click', async () => {
    btn.disabled = true;
    try {
      await api('/samples/screening/results/' + encodeURIComponent(m.result_id)
        + '/reviews', { method: 'POST', json: {
        action: action.value,
        reference: reference.value.trim() || null,
        note: note.value.trim() || null,
      } });
      await loadScreeningReview();
    } catch (err) {
      setMsg(msg, smpRefusal(err, 'Recording a review needs '
        + 'sample.screening.review and a fresh second factor.'));
      msg.className = 'msg bad';
      btn.disabled = false;
    }
  });
  form.appendChild(btn);
  box.appendChild(form);
  return box;
}

function screeningListRow(l) {
  const card = el('div', 'card row-card compact');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', l.name));
  head.appendChild(el('span', l.retired_at ? 'chip' : 'chip ok',
    l.retired_at ? 'retired' : 'active'));
  if (l.entries_purged_at) head.appendChild(el('span', 'chip', 'entries deleted'));
  else if (l.purge_requested) head.appendChild(el('span', 'chip warn',
    'entries being deleted'));
  card.appendChild(head);
  const facts = el('div', 'facts');
  facts.appendChild(fact('provider', l.provider));
  facts.appendChild(fact('category', SCREENING_CATEGORY[l.category] || l.category));
  facts.appendChild(fact('entries', countOf(l.entry_count, 'entry', 'entries')
    + ' (' + (l.algorithms || []).join(', ') + ')'));
  facts.appendChild(fact('licence', l.authority_reference));
  facts.appendChild(fact('authority', l.deployment_authority));
  facts.appendChild(fact('imported', (l.imported_by_name || 'somebody') + ', '
    + fmtTime(l.imported_at) + (l.imported_via === 'cli' ? ', on the server' : '')));
  if (l.retired_at) {
    facts.appendChild(fact('retired', fmtTime(l.retired_at)));
  }
  card.appendChild(facts);
  if (l.retire_reason) card.appendChild(el('p', 'why', l.retire_reason));
  const msg = el('p', 'msg');
  msg.hidden = true;
  if (!l.retired_at) {
    const retire = el('details', 'authorise-form');
    retire.appendChild(el('summary', null, 'Retire this list'));
    const form = el('div', 'stack');
    const reason = el('input', 'input');
    reason.type = 'text';
    reason.placeholder = 'why, in a sentence';
    const rf = el('label', 'field');
    rf.appendChild(el('span', 'label', 'Reason'));
    rf.appendChild(reason);
    form.appendChild(rf);
    const purge = el('label', 'field inline check');
    const box = el('input');
    box.type = 'checkbox';
    purge.appendChild(box);
    purge.appendChild(el('span', 'label', 'Also delete its entries'));
    form.appendChild(purge);
    form.appendChild(el('p', 'help', 'A sample that matched stays matched. '
      + 'Deleting the entries removes them here; copies in old backups are '
      + 'not touched.'));
    const btn = el('button', 'btn danger', 'Retire');
    btn.type = 'button';
    btn.addEventListener('click', async () => {
      if (reason.value.trim().length < 10) {
        setMsg(msg, 'Say why the list is retired, in a sentence.');
        msg.className = 'msg bad';
        return;
      }
      if (!window.confirm('Retire the list "' + l.name + '"'
          + (box.checked ? ' and delete its entries' : '') + '?')) return;
      btn.disabled = true;
      try {
        await api('/samples/screening/lists/' + encodeURIComponent(l.id)
          + '/retire', { method: 'POST', json: {
          reason: reason.value.trim(), purge_entries: box.checked } });
        await loadScreeningReview();
      } catch (err) {
        setMsg(msg, smpRefusal(err, 'Retiring needs sample.screening.manage.'));
        msg.className = 'msg bad';
        btn.disabled = false;
      }
    });
    form.appendChild(btn);
    retire.appendChild(form);
    card.appendChild(retire);
  } else if (!l.purge_requested) {
    const purge = el('button', 'btn small danger', 'Delete its entries');
    purge.type = 'button';
    purge.addEventListener('click', async () => {
      if (!window.confirm('Delete the entries of the retired list "' + l.name
          + '"? The worker deletes them in batches.')) return;
      purge.disabled = true;
      try {
        await api('/samples/screening/lists/' + encodeURIComponent(l.id)
          + '/purge', { method: 'POST' });
        await loadScreeningReview();
      } catch (err) {
        setMsg(msg, smpRefusal(err, 'Deleting entries needs '
          + 'sample.screening.manage.'));
        msg.className = 'msg bad';
        purge.disabled = false;
      }
    });
    const actions = el('div', 'row-actions');
    actions.appendChild(purge);
    card.appendChild(actions);
  }
  card.appendChild(msg);
  return card;
}

function screeningImportForm() {
  const box = el('details', 'authorise-form');
  box.appendChild(el('summary', null, 'Import a hash list'));
  const form = el('div', 'stack');
  form.appendChild(el('p', 'help warn', 'Import a list only if counsel has '
    + 'confirmed this deployment may hold it. The import is '
    + 'refused until the hash-set authority is recorded. One md5, sha1 or '
    + 'sha256 in hex per line; lines starting with # are ignored; one bad '
    + 'line refuses the whole list.'));
  const labelled = (label, input) => {
    const f = el('label', 'field');
    f.appendChild(el('span', 'label', label));
    f.appendChild(input);
    form.appendChild(f);
    return input;
  };
  const file = el('input', 'input');
  file.type = 'file';
  labelled('List file', file);
  const name = el('input', 'input');
  name.type = 'text';
  labelled('Name', name);
  const provider = el('input', 'input');
  provider.type = 'text';
  labelled('Provider', provider);
  const reference = el('input', 'input');
  reference.type = 'text';
  reference.placeholder = 'the licence or the provider agreement';
  labelled('Authority reference', reference);
  const category = el('select', 'select');
  opts(category, Object.entries(SCREENING_CATEGORY), 'OTHER_PROHIBITED');
  labelled('Category', category);
  const cap = el('p', 'help');
  cap.id = 'scr-cap';
  form.appendChild(cap);
  const msg = el('p', 'msg');
  msg.hidden = true;
  const btn = el('button', 'btn', 'Import');
  btn.type = 'button';
  btn.addEventListener('click', async () => {
    if (!file.files[0] || !name.value.trim() || !provider.value.trim()
        || reference.value.trim().length < 6) {
      setMsg(msg, 'Choose the file and give its name, its provider and its '
        + 'authority reference.');
      msg.className = 'msg bad';
      return;
    }
    const body = new FormData();
    body.append('file', file.files[0]);
    body.append('name', name.value.trim());
    body.append('provider', provider.value.trim());
    body.append('authority_reference', reference.value.trim());
    body.append('category', category.value);
    btn.disabled = true;
    setMsg(msg, 'Importing and screening…');
    msg.className = 'msg';
    try {
      const out = await api('/samples/screening/lists', { method: 'POST', form: body });
      const r = out.rescan || {};
      setMsg(msg, 'Imported ' + countOf(out.entry_count, 'entry', 'entries')
        + '. ' + (r.skipped ? 'Another pass was running; the worker screens '
          + 'against it next.' : countOf(r.matched || 0, 'sample matched',
          'samples matched') + '.'));
      msg.className = 'msg ok';
      file.value = '';
      await loadScreeningReview();
    } catch (err) {
      setMsg(msg, smpRefusal(err, 'Importing needs sample.screening.manage and '
        + 'a fresh second factor.'));
      msg.className = 'msg bad';
    } finally {
      btn.disabled = false;
    }
  });
  form.appendChild(btn);
  form.appendChild(msg);
  box.appendChild(form);
  return box;
}

/* What a rejection will do on THIS deployment, from the policy endpoint,
   so the warning and the confirmation state it before it happens rather
   than the analyst learning it from the result. */
export function rejectOutcome(keep) {
  if (keep) {
    return ['record',
      'The rejection and your reason will be recorded. The bytes stay where '
      + 'they are and nothing is preserved or destroyed.'];
  }
  const disposition = smpPolicy && smpPolicy.rejected_sample_disposition;
  if (disposition === 'preserve') {
    return ['preserve',
      'Its encrypted bytes will be MOVED into the preservation store under a '
      + 'legal hold, with the data key kept. Getting them back needs a '
      + 'Security Officer\'s authorisation naming the person.'];
  }
  if (disposition === 'destroy') {
    return ['destroy',
      'Its bytes and data key will be DESTROYED, permanently. This cannot be '
      + 'undone.'];
  }
  return [null, (smpPolicy && smpPolicy.rejected_sample_disposition_problem)
    || 'This deployment\'s rejected-sample disposition could not be read, so '
      + 'a rejection that disposes of the bytes will be refused.'];
}
