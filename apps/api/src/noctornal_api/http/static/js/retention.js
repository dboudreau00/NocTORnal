/* Retention, purge and tombstones. */

import {
  $, ApiError, agree, caseChanged, caseToken, clear, copyable, countOf, dayCount, el, fmtDate,
  fmtTime, fmtWhen, infoTip, onCaseSwitch, plainName, setMsg, shortId, show, state, visibleText,
} from './core.js';
import { api, fail, inlineProblem } from './api.js';
import {
  clearLoadFailure, listPending, listRefused, refusalText, showEmptyState, showLoadFailure,
} from './failures.js';
import { focusEvidence } from './evidence.js';
import { daysFromNow, fact, renderList } from './shared.js';
import { fillRetentionCategories } from './custody.js';
import { fmtClock } from './glass.js';

/* --- retention --------------------------------------------------------- */

/** How far ahead the due list looks, in days: 0 is "past its deadline now". */
function retWindowDays() {
  const v = parseInt($('ret-window').value, 10);
  return Number.isFinite(v) && v > 0 ? v : 0;
}

/** "in 85 days", "today", "passed 3 days ago": a deadline as words. */
function untilWords(iso) {
  const d = daysFromNow(iso);
  if (d === null) return 'not set';
  if (d === 0) return 'today';
  return d > 0 ? 'in ' + dayCount(d) : 'passed ' + dayCount(-d) + ' ago';
}

/** The case's own two clocks, first in the section: `retention_until` is the date on which
 *  every exhibit in the case falls due.
 *
 *  The ingest sentence says what the code does, not what
 *  `RetentionService.effective_deadline` intends: `ingest._retain_until` stamps ingest time
 *  plus the category's days and never reads the case's `retention_until`, so a record can
 *  fall due after the case does. test_ui_failure_states.py fails if ingest starts reading the
 *  case clock, so the two change together. */
function renderCaseClocks() {
  const box = $('ret-case-clocks');
  const rec = state.caseRec;
  if (!rec || !rec.retention_until) { show(box, false); return; }
  box.textContent = rec.code + ' is kept until ' + fmtDate(rec.retention_until)
    + ' (' + untilWords(rec.retention_until) + '), when its exhibits fall due. '
    + 'Its review is due on ' + fmtDate(rec.review_due) + ' ('
    + untilWords(rec.review_due) + '). Ingest records follow the clock of '
    + 'their own category.';
  show(box, true);
}

export async function loadRetention() {
  try {
    const rules = await api('/retention/rules');
    /* The categories in live use, ruled or not: a category with no rule runs on a fallback
       nobody chose, and must be on screen. */
    const inUse = new Map((rules.in_use || []).map((c) => [c.category, c]));
    const unruled = (rules.in_use || []).filter((c) => !c.has_rule);
    renderList('ret-rules', 'ret-rules-notice', rules.rules,
      (r) => ruleRow(r, inUse.get(r.category)));
    for (const c of unruled) $('ret-rules').appendChild(unruledRow(c));
    fillRetentionCategories(rules.rules, unruled);
    const notice = $('ret-rules-notice');
    /* `.length`, not the array: `unconfirmed` is a list, and `[] ? a : b` takes `a`, which
       would keep the warning lit for good. */
    const pending = (rules.unconfirmed || []).length;
    const said = [pending ? (rules.notice || '') : '', rules.unruled_notice || '']
      .filter(Boolean);
    /* The server names categories by their codes; here they read as the rows do. */
    notice.textContent = said.join(' ').replace(/\b[A-Z]+(?:_[A-Z]+)+\b/g, plainName);
    show(notice, said.length > 0);
  } catch (err) {
    clear($('ret-rules'));
    /* A blank pane would assert "there are no retention rules" when the truth is "you may not
       see them", with the purge control directly beneath: a hidden deadline is discovered by
       missing it (migration 0039). A failure that is not a refusal is not "needs
       retention.read". */
    if (err instanceof ApiError && err.status === 403) {
      listRefused('ret-rules-notice',
        refusalText(err, 'Retention rules need retention.read.'));
    } else {
      showLoadFailure('ret-rules-notice', 'The retention rules', err, loadRetention);
      fail(err);
    }
  }
  if (!state.caseId) return;
  renderCaseClocks();
  /* Dropped when the case changed while it was in flight: case A's
     deadlines under case B's header is the failure the case-switch
     registry exists to end. */
  const token = caseToken();
  const days = retWindowDays();
  const q = new URLSearchParams({ case_id: state.caseId });
  if (days) q.set('as_of', new Date(Date.now() + days * 86400000).toISOString());
  listPending('ret-due', 'ret-due-empty');
  try {
    const due = await api('/retention/due?' + q.toString());
    if (caseChanged(token)) return;
    const rows = due.due || [];
    renderList('ret-due', 'ret-due-empty', rows, dueExhibitRow);
    if (!rows.length) {
      $('ret-due-empty').textContent = days
        ? 'Nothing on this case falls due within ' + dayCount(days) + '.'
        : 'Nothing on this case is past its deadline.';
    }
    const now = rows.filter((r) => r.past_deadline).length;
    const later = rows.length - now;
    $('ret-counts').textContent = (now
      ? countOf(now, 'item', 'items') + ' past ' + agree(now, 'its', 'their')
        + ' deadline'
      : 'nothing past its deadline')
      + (days ? ', ' + (later ? later + ' more' : 'none') + ' due within '
        + dayCount(days) : '');
  } catch (err) {
    if (caseChanged(token)) return;
    renderList('ret-due', 'ret-due-empty', [], dueExhibitRow);
    $('ret-counts').textContent = '';
    if (err instanceof ApiError && err.status === 403) {
      listRefused('ret-due-empty', refusalText(
        err, 'Deadlines for this case need retention.read.'));
      return;
    }
    showLoadFailure('ret-due-empty', "This case's deadlines", err, loadRetention);
    fail(err);
  }
}

/** One row of the rules table. The category is a button that puts it in the form beside the table;
 *  its code, which is what the ingest API is sent, is in the hover text. */
function ruleCells(category, days, tip, status, live, due) {
  const row = el('tr');
  const name = el('td');
  const pick = el('button', 'link-btn', plainName(category));
  pick.type = 'button';
  pick.title = category;
  pick.addEventListener('click', () => {
    $('ret-cat').value = category;
    $('ret-cat').dispatchEvent(new Event('change'));
    $('ret-days').focus();
  });
  name.appendChild(pick);
  if (tip) name.appendChild(tip);
  row.appendChild(name);
  row.appendChild(el('td', 'num', dayCount(days)));
  const state_ = el('td');
  state_.appendChild(status);
  row.appendChild(state_);
  row.appendChild(el('td', live ? 'num' : 'num absent', live || 'none'));
  row.appendChild(el('td', due ? 'num' : 'num absent', due || 'none'));
  return row;
}

/** A rule, and how much live material on your cases runs on it. */
function ruleRow(r, use) {
  /* Why the category carries the period it does: read once, so behind an "i" on the row. */
  const tip = r.rationale ? infoTip(r.rationale, 'Why this category carries this period') : null;
  const status = r.is_placeholder ? el('span', 'chip warn', 'unconfirmed')
    : el('span', 'muted', 'confirmed by ' + (r.confirmed_by_name || 'an account no longer listed')
      + (r.confirmed_at ? ', ' + fmtTime(r.confirmed_at) : ''));
  return ruleCells(r.category, r.retain_days, tip, status,
    use ? countOf(use.live_records, 'record', 'records') : '',
    use && use.soonest_deadline ? fmtDate(use.soonest_deadline)
      + ' (' + untilWords(use.soonest_deadline) + ')' : '');
}

/** A category with live records and no rule: the fallback it runs on, said
 *  as what it is. */
function unruledRow(c) {
  return ruleCells(c.category, c.retain_days,
    infoTip('No rule has been set for this category. Its records carry the fallback '
      + 'period. Confirm a rule in the form.', 'About the fallback period'),
    el('span', 'chip warn', 'no rule: ' + c.retain_days + '-day fallback'),
    countOf(c.live_records, 'record', 'records'),
    c.soonest_deadline ? fmtDate(c.soonest_deadline)
      + ' (' + untilWords(c.soonest_deadline) + ')' : '');
}

/** What a due item is, in words a person recognises: an exhibit by its
 *  title, a record by its category. */
function dueItemName(d) {
  if (d.object_type === 'evidence') {
    if (d.title) return 'Exhibit "' + visibleText(d.title) + '"';
    return d.title_withheld
      ? 'Exhibit ' + shortId(d.object_id) + ' (title withheld: you may not open it)'
      : 'Exhibit ' + shortId(d.object_id);
  }
  const noun = TOMB_NOUN[d.object_type] || d.object_type || 'item';
  return (d.category ? plainName(d.category) + ' ' : '') + noun + ' ' + shortId(d.object_id);
}

/** One item due for destruction, now or within the window.
 *
 *  The server's field names are `object_type`, `object_id` and `deadline`, not `category`,
 *  `id` and `retain_until`: with the wrong names `daysFromNow(undefined)` is null, `null < 0`
 *  is false, and the overdue styling this list exists for never fires.
 */
function dueExhibitRow(d) {
  const card = el('div', 'card row-card');
  const head = el('div', 'row-head');
  const days = daysFromNow(d.deadline);
  const past = d.past_deadline === true || (days !== null && days < 0);
  const score = el('span', 'score' + (past ? ' hot' : ''),
    days === null ? 'not set' : (past ? Math.abs(days) + 'd' : days + 'd'));
  score.title = past ? 'Past its deadline by this many days.'
    : 'Days until it falls due.';
  head.appendChild(score);
  head.appendChild(el('span', 'row-title', dueItemName(d)));
  head.appendChild(el('span', past ? 'chip bad' : 'chip',
    past ? 'due now' : 'not yet due'));
  if (d.legal_hold) head.appendChild(el('span', 'chip warn', 'legal hold'));
  card.appendChild(head);
  const facts = el('div', 'facts');
  facts.appendChild(fact('due', fmtWhen(d.deadline) + ' (' + untilWords(d.deadline)
    + ')', past ? 'bad' : ''));
  if (d.rule) facts.appendChild(fact('rule', d.rule));
  card.appendChild(facts);
  /* The exhibit itself, one click away, so whoever reads this can check
     what an accepted assertion rests on before it goes. */
  if (d.object_type === 'evidence' && d.title && d.case_id === state.caseId) {
    const open = el('button', 'btn ghost small', 'Open exhibit');
    open.type = 'button';
    open.addEventListener('click', () => focusEvidence(d.object_id));
    const actions = el('div', 'row-actions');
    actions.appendChild(open);
    card.appendChild(actions);
  }
  if (d.legal_hold) {
    card.appendChild(el('p', 'why',
      'Held' + (d.hold_reason ? ': ' + d.hold_reason : '')
      + '. A hold outranks the retention clock, and lifting one is its own '
      + 'audited act.'));
  }
  return card;
}

/* --- purge: a preview, then a confirmation -----------------------------
 *
 *   - the button says what it will do, and is --danger when it destroys;
 *   - a real run needs a dry run of THIS case under THIS authority first,
 *     and its confirmation repeats that dry run's counts and asks for the
 *     case code to be typed;
 *   - the dry run is re-ticked whenever the pane opens; the authority, the
 *     preview and the result are cleared on every case switch, and the
 *     authority after every real run;
 *   - the dry run's `preview` digest rides on the real run, and the server refuses (409)
 *     unless what is due is still exactly what was counted, so a hold lifted in between
 *     cannot turn "Destroy 3 exhibits" into 14; a preview lapses after
 *     PURGE_PREVIEW_TTL_MS, so the time the confirmation quotes is never hours old.
 *
 * The server's `dry_run` still defaults to true; none of this replaces it.
 */
export let purgePreview = null;

const PURGE_PREVIEW_TTL_MS = 10 * 60 * 1000;

function purgeCounts(body) {
  return [
    [body.evidence_purged || 0, 'exhibit'],
    [body.documents_purged || 0, 'document'],
    [body.records_purged || 0, 'ingest record'],
    [body.dead_letters_purged || 0, 'dead letter'],
    /* Lab samples of the expired case: disposed of as a rejection is, which the server's
       warnings say in full. */
    [body.samples_purged || 0, 'sample'],
  ].filter(([n]) => n > 0)
    .map(([n, noun]) => n + ' ' + noun + (n === 1 ? '' : 's'));
}

export function syncPurgeButton() {
  const dry = $('ret-dry').checked;
  const b = $('ret-purge');
  b.textContent = dry ? 'Preview (dry run)' : 'Destroy…';
  b.className = dry ? 'btn' : 'btn danger';
  if (dry) show($('ret-destroy-box'), false);
}

/** Every time the pane opens: the dry run is the default again. */
export function purgeDefaults() {
  $('ret-dry').checked = true;
  syncPurgeButton();
}

/** After a real run, and on every case switch. */
function resetPurgeInputs() {
  purgePreview = null;
  $('ret-authority').value = '';
  $('ret-destroy-code').value = '';
  purgeDefaults();
}

export async function runPurge() {
  const msg = $('ret-purge-msg');
  setMsg(msg, '');
  if (!state.caseId) { setMsg(msg, 'Open a case first.'); return; }
  const authority = $('ret-authority').value.trim();
  if (authority.length < 10) {
    setMsg(msg, 'A purge has to say under what authority it runs, in at '
      + 'least 10 characters: the tombstone keeps this text after the '
      + 'material is gone.');
    return;
  }
  if ($('ret-dry').checked) { await doPurge(authority, true); return; }
  openPurgeConfirm(authority);
}

function openPurgeConfirm(authority) {
  const msg = $('ret-purge-msg');
  const p = purgePreview;
  if (!p || p.caseId !== state.caseId || p.authority !== authority) {
    show($('ret-destroy-box'), false);
    setMsg(msg, 'Run a dry run of this case under this authority first. The '
      + 'confirmation repeats what the dry run counted, and without one '
      + 'there is nothing to confirm.');
    return;
  }
  if (Date.now() - p.at.getTime() > PURGE_PREVIEW_TTL_MS) {
    purgePreview = null;
    show($('ret-destroy-box'), false);
    setMsg(msg, 'That dry run is more than '
      + Math.round(PURGE_PREVIEW_TTL_MS / 60000) + ' minutes old. Run it '
      + 'again: the confirmation repeats what a dry run counted, and an old '
      + 'count is not one to destroy on.');
    return;
  }
  if (!p.counted.length) {
    setMsg(msg, 'The dry run found nothing due on this case, so there is '
      + 'nothing to destroy.');
    return;
  }
  if (!p.preview) {
    setMsg(msg, 'That dry run gave nothing to confirm: what was due changed '
      + 'while it was counting. Run it again.');
    return;
  }
  const code = state.caseRec ? state.caseRec.code : '';
  $('ret-destroy-what').textContent = 'Destroy ' + p.counted.join(', ')
    + ' in ' + code + ', under the authority "' + authority + '". The dry '
    + 'run counted these at ' + fmtClock(p.at) + ', and exactly these go. '
    + 'If anything has changed since (something newly due, a legal hold '
    + 'placed or lifted), the server refuses and nothing is destroyed. '
    + 'This cannot be undone.';
  $('ret-destroy-label').textContent = 'Type ' + code + ' to confirm';
  $('ret-destroy-code').value = '';
  $('ret-destroy-go').disabled = true;
  show($('ret-destroy-box'), true);
  $('ret-destroy-code').focus();
}

export function syncDestroyGo() {
  const code = state.caseRec ? state.caseRec.code : '';
  $('ret-destroy-go').disabled = !code
    || $('ret-destroy-code').value.trim().toUpperCase() !== code.toUpperCase();
}

/** The "Destroy now" press. Re-checks the preview it is confirming, since
 *  the authority box stays editable while the confirmation is open. */
export function confirmPurge() {
  const authority = $('ret-authority').value.trim();
  const p = purgePreview;
  /* Its age too: a confirmation left open is as stale as a preview. */
  if (!p || p.caseId !== state.caseId || p.authority !== authority
      || Date.now() - p.at.getTime() > PURGE_PREVIEW_TTL_MS) {
    openPurgeConfirm(authority);
    return;
  }
  syncDestroyGo();
  if ($('ret-destroy-go').disabled) return;
  doPurge(authority, false);
}

async function doPurge(authority, dry) {
  const msg = $('ret-purge-msg');
  const out = $('ret-purge-out');
  const caseId = state.caseId;
  const token = caseToken();
  clear(out);
  /* Disabled in flight: a second press of a destroying button is a second
     destruction request. */
  $('ret-purge').disabled = true;
  $('ret-destroy-go').disabled = true;
  const json = { case_id: caseId, authority, dry_run: dry };
  /* A real run names the dry run it confirms, and the server destroys only
     if what is due still matches it. */
  if (!dry) json.preview = purgePreview ? purgePreview.preview : null;
  let body;
  try {
    body = await api('/retention/purge', { method: 'POST', json });
  } catch (err) {
    $('ret-purge').disabled = false;
    if (caseChanged(token)) return;
    if (!dry && err instanceof ApiError
        && (err.status === 409 || err.status === 428)) {
      /* The count the confirmation quoted is no longer true, so it is
         dropped: the next step is a fresh dry run, never a retry. */
      purgePreview = null;
      show($('ret-destroy-box'), false);
      purgeDefaults();
    }
    inlineProblem(msg, err);
    syncDestroyGo();
    return;
  }
  $('ret-purge').disabled = false;
  /* A result for a case that is no longer open is not drawn under the new
     one. A real run's record is its tombstone, listed on its own case. */
  if (caseChanged(token)) return;
  /* The field names are the server's: `evidence_purged`, `documents_purged`, `held_back`,
     `storage_locked`. docs/00 decision 50 requires `storage_locked` to be reported: object
     lock can refuse a delete even to satisfy a deletion order, and a tombstone recording a
     purge that did not happen is a false record. */
  out.appendChild(el('p', body.dry_run ? 'form-ok' : 'form-error',
    body.notice || ''));
  const verb = body.dry_run ? 'would be destroyed' : 'destroyed';
  const counted = purgeCounts(body);
  out.appendChild(el('p', null, counted.length
    ? counted.join(', ') + ' ' + verb
    : 'Nothing ' + verb + '.'));
  if (body.held_back) {
    out.appendChild(el('p', null,
      body.held_back + ' skipped under a legal hold. A hold outranks the '
      + 'retention clock.'));
  }
  /* What, not only how many: a count of "3 exhibits" cannot tell anyone whether the one their
     accepted assertion rests on is among them. */
  if (body.dry_run && (body.items || []).length) {
    const list = el('ul', 'purge-items');
    for (const item of body.items) {
      list.appendChild(el('li', null, dueItemName(item) + ', due '
        + fmtWhen(item.deadline)
        + (item.legal_hold ? ': held back'
          + (item.hold_reason ? ' (' + item.hold_reason + ')' : '') : '')));
    }
    out.appendChild(list);
  }
  if (body.storage_locked) {
    out.appendChild(el('p', 'form-error',
      'Storage REFUSED to delete '
      + countOf(body.storage_locked, 'object', 'objects') + '. '
      + 'COMPLIANCE-mode object lock can refuse even to satisfy a deletion '
      + 'order (decision 50): the bytes are still there, and a tombstone '
      + 'recording a purge that did not happen is a false record.'));
  }
  for (const w of body.warnings || []) {
    out.appendChild(el('p', 'help warn', w));
  }
  const written = (body.tombstones || []).length;
  if (written) {
    out.appendChild(el('p', 'help',
      countOf(written, 'tombstone', 'tombstones') + ' written. '
      + agree(written, 'It is append-only and outlives what it records.',
        'They are append-only and outlive what they record.')));
  }
  if (dry) {
    purgePreview = { caseId, authority, counted, at: new Date(),
                     preview: body.preview || null };
    if (counted.length) {
      out.appendChild(el('p', 'help',
        'To destroy this for real, untick Dry run and press Destroy within '
        + Math.round(PURGE_PREVIEW_TTL_MS / 60000) + ' minutes. You will be '
        + 'asked to confirm these counts and type the case code.'));
    }
  } else {
    show($('ret-destroy-box'), false);
    resetPurgeInputs();
    out.appendChild(el('p', 'help',
      'The authority has been cleared and Dry run ticked again: the next '
      + 'run starts from a preview.'));
  }
  loadRetention();
}

export async function loadTombstones() {
  if (!state.caseId) return;
  const token = caseToken();
  listPending('tomb-list', 'tomb-empty');
  try {
    const body = await api('/retention/tombstones?case_id=' + state.caseId);
    if (caseChanged(token)) return;
    renderList('tomb-list', 'tomb-empty', body.tombstones || [], tombRow);
    $('tomb-counts').textContent = countOf((body.tombstones || []).length,
      'record', 'records');
  } catch (err) {
    if (caseChanged(token)) return;
    /* Cleared, then explained, so no earlier rows stand under the refusal. */
    renderList('tomb-list', 'tomb-empty', [], tombRow);
    $('tomb-counts').textContent = '';
    if (err instanceof ApiError && err.status === 403) {
      listRefused('tomb-empty', refusalText(
        err, 'The destruction record needs retention.read.'));
      return;
    }
    showLoadFailure('tomb-empty', 'The destruction register', err,
      loadTombstones);
    fail(err);
  }
}

const TOMB_NOUN = { evidence: 'exhibit', document: 'document',
                    ingest_record: 'ingest record', dead_letter: 'dead letter',
                    sample: 'sample' };

/* The rule keys retention.py writes, in words. An unknown key is shown as
   written rather than guessed at. */
const TOMB_RULE = {
  'case.retention_until': "the case's retention date",
  retention_rule: 'the category retention rule',
  'out-of-schedule': 'out of schedule, under a four-eyes approval',
  'dead_letter[90d default]': 'dead letters, 90-day default',
};

/** What the object store did with the bytes, as a chip and, when it did
 *  not delete them, the sentence that stops the row being read as a
 *  completed destruction (decision 50). */
function tombStorage(t) {
  const evidence = t.object_type === 'evidence';
  /* An out-of-schedule purge (four-eyes, before retention expires) has no next sweep: `due()`
     returns only exhibits whose retention has expired, so a refused exhibit never comes back
     due (retention.py purge_out_of_schedule), and its row must not read as self-healing. */
  const early = t.rule === 'out-of-schedule';
  const noRetry = (lock) => ' Nothing will retry them: this was an '
    + 'out-of-schedule purge and those exhibits are not due'
    + (lock ? ', nor will they become due when the lock lifts' : '')
    + '. Destroying them now needs a new four-eyes approval.';
  switch (t.storage_outcome) {
    case 'DELETED':
      return { chip: 'bytes deleted', cls: 'ok', done: true, why: null };
    case 'LOCKED_UNTIL_RETENTION':
      return { chip: 'bytes NOT all deleted: object lock', cls: 'warn',
               done: false,
               why: 'The object store refused some of these deletes under a '
                 + 'retention lock. Those exhibits keep their bytes and were '
                 + 'not marked purged.'
                 + (early ? noRetry(true) : ' They stay due, so the first sweep '
                   + 'after the lock expires finishes the job.') };
    case 'FAILED':
      return { chip: 'bytes NOT all deleted: store failed', cls: 'bad',
               done: false,
               why: 'The object store did not confirm some of these deletes, '
                 + 'for a reason other than a lock. Those exhibits were not '
                 + 'marked purged, and somebody has to look'
                 + (early ? '.' + noRetry(false) : ' before the next sweep retries.') };
    case 'NOT_APPLICABLE':
      return evidence
        ? { chip: 'bytes never touched', cls: 'bad', done: false,
            why: 'No object store was contacted for this run: the rows were '
              + 'marked purged and the exhibit bytes were not deleted. Do '
              + 'not report this as a destruction.' }
        : { chip: 'database only', cls: '', done: true, why: null };
    default:
      return { chip: t.storage_outcome || 'storage outcome unknown',
               cls: 'warn', done: false, why: null };
  }
}

/** One destruction, as the record a disclosure request reads.
 *
 *  One tombstone row is one batch, with no `object_id` or `sha256`: the row shows the count,
 *  the actor, the rule and the storage outcome, so a batch whose bytes the object lock
 *  refused is never listed as destroyed. */
function tombRow(t) {
  const card = el('div', 'card row-card');
  const head = el('div', 'row-head');
  const n = t.object_count || 0;
  const noun = TOMB_NOUN[t.object_type] || (t.object_type || 'object');
  const st = tombStorage(t);
  head.appendChild(el('span', 'row-title', n + ' ' + noun + (n === 1 ? '' : 's')
    + (st.done ? ' destroyed' : ' in this purge')));
  head.appendChild(el('span', 'chip' + (st.cls ? ' ' + st.cls : ''), st.chip));
  card.appendChild(head);
  const facts = el('div', 'facts');
  facts.appendChild(fact('when', fmtTime(t.purged_at)));
  facts.appendChild(fact('by', t.purged_by_name
    || ('account ' + shortId(t.purged_by))));
  if (t.rule) facts.appendChild(fact('rule', TOMB_RULE[t.rule] || t.rule));
  card.appendChild(facts);
  if (t.authority) card.appendChild(el('p', 'why', 'Authority: ' + t.authority));
  if (st.why) card.appendChild(el('p', 'help warn', st.why));
  const ref = el('p', 'help tomb-ref');
  ref.appendChild(el('span', 'fact-k', 'record'));
  ref.appendChild(copyable(el('code', 'mono', t.id), t.id, 'tombstone id'));
  card.appendChild(ref);
  return card;
}

/** Registers what this module hooks into the case switch, once every module is loaded. */
export function registerRetention() {
  onCaseSwitch(() => {
    resetPurgeInputs();
    setMsg($('ret-purge-msg'), '');
    clear($('ret-purge-out'));
    $('ret-purge-box').open = false;
    clear($('ret-due'));
    $('ret-counts').textContent = '';
    /* The previous case's clocks and its answer are not this case's. */
    show($('ret-case-clocks'), false);
    showEmptyState('ret-due-empty', false);
    clearLoadFailure('ret-due-empty');
    clear($('tomb-list'));
    $('tomb-counts').textContent = '';
    showEmptyState('tomb-empty', false);
  });

  /* The tombstone register is the legal record of what was destroyed, and it is read for one
   * case, so a case switch clears it: the previous case's destructions never stand under the
   * new header. */
  onCaseSwitch(() => {
    clear($('tomb-list'));
    $('tomb-counts').textContent = '';
    showEmptyState('tomb-empty', false);
    clearLoadFailure('tomb-empty');
  });
}
