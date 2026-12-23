/* Page title and location, dialog keys, the case record, status and legal hold dialogs, and case-level actions. */

import {
  $, ApiError, NO_VALUE, TLP, agree, caseChanged, caseToken, clear, copyText, countOf, el,
  fmtDate, fmtTime, onCaseSwitch, opts, setMsg, shortId, show, state, tlpChip, visibleText,
} from './core.js';
import { api, cpath, fail, signedIn } from './api.js';
import { banner, refusalText } from './failures.js';
import {
  CASE_STATES_SHUT, CASE_STATUS_RANK, caseStatusChip, openCase, renderCaseState, renderCases,
  reviewOverdue, selectTab, showCaseList,
} from './cases.js';
import { loadCaseGraph, refreshSociogram } from './projection.js';
import { saveLayoutBeforeShut } from './sociogram_input.js';
import { liftApprover, reloadRegisterIfShown } from './evidence.js';
import { edgeById, labelOf, renderInspector, wireRelationshipKeys } from './inspector.js';
import { openCorrection, wireCorrection, wireTieClaim, wireTieReview } from './claims.js';
import { openLinkFormFrom } from './create.js';
import { LIFT_TAKES, approvalRaisedText } from './merge.js';
import { withStepUp } from './keys.js';
import { renderCaseRouting } from './lookups.js';
import { closeShare, openShare, submitShare } from './share.js';
import { confirmIdentity, stepUpStale, topSessionSheet } from './session.js';

/* ── correcting and retiring the selected element ──────────────────────
 *
 * `attrs` is never sent: the endpoint treats it as a whole-object replacement
 * (`COALESCE(%s::jsonb, attrs)`), so a partial object silently deletes every attribute not in
 * it. Editing attributes needs a form that starts from the current object.
 *
 * The DELETEs require a JSON body `{reason}` (a bodyless DELETE gets 422): retiring a hub
 * dissolves every tie it carries, and the reason is what lets someone later reconstruct why.
 */
/* Case lifecycle: the record, who is on the case, and its status. Two dialogs: the record, with
 * the corrections the server allows and its rules said beside them (`openCaseRecord`), and the
 * moves the transition table allows from here and no others (`openStatus`).
 *
 * Classification may only be raised from the record; the endpoint refuses to lower it. Raising
 * is safe (every element is read at the stricter of its own label and the case's); lowering
 * declassifies at once everything protected only by the case label, is not undone by raising
 * it back, and needs its own verb with step-up, so it is absent rather than half-offered.
 */

/** The page title before any case, put back on the case list. */
const BASE_TITLE = document.title;

/** Set while a Back or Forward is being followed, so the navigation it
 *  causes replaces the history entry instead of adding one. */
let _followingHistory = false;

/** The case and pane an address names, read from its fragment. */
function readLocation() {
  const hash = location.hash || '';
  const c = /(?:^|[#&])case=([0-9a-fA-F-]{36})/.exec(hash);
  const t = /(?:^|[#&])tab=([a-z-]+)/.exec(hash);
  return { caseId: c ? c[1] : null, tab: t ? t[1] : null };
}

/** Write the open case and pane into the address, so a reload and Back keep the case.
 *
 *  The fragment carries no credential (a `#token=` is erased on arrival and never written back)
 *  and never reaches the server, so the case id stays out of every access log; the deep-link
 *  reader at boot already knows its shape. `push` adds a history entry: opening a case from the
 *  list, or leaving it for the list, does; a pane change or a reopen of the same case does not. */
export function writeLocation(caseId, tab, push) {
  const url = location.pathname
    + (caseId ? '#case=' + caseId + (tab ? '&tab=' + tab : '') : '');
  if (!caseId) document.title = BASE_TITLE;
  if (url === location.pathname + location.hash) return;
  try {
    history[push && !_followingHistory ? 'pushState' : 'replaceState'](
      null, '', url);
  } catch (_e) { /* a sandboxed frame: the console works without it */ }
}

/** The tab title for an open case: neither its code nor its marking, because the browser files
 *  every title into its history beside the `#case=` address, where Log out (`discardPage`)
 *  cannot reach it. The header names the case, and the address still brings Back and reload to
 *  the right one; the case id in it names nothing. Two tabs on two cases share a title, which
 *  is the price. */
export function caseTitle() {
  return 'Case · NocTORnal';
}

/** Back and Forward, between the case list and the cases opened from it,
 *  and the pane each was left on. */
function onHistoryMove() {
  if (!signedIn() || $('view-app').hidden) return;
  const want = readLocation();
  _followingHistory = true;
  try {
    if (!want.caseId) {
      if (state.caseId) showCaseList();
    } else if (want.caseId !== state.caseId) {
      state.deepLinkTab = want.tab;
      openCase(want.caseId);
    } else if (want.tab && want.tab !== state.tab
               && document.querySelector('.rail-btn[data-tab="' + want.tab + '"]')) {
      selectTab(want.tab);
    }
  } finally {
    _followingHistory = false;
  }
}

/** Whether the caller's role on the open case carries `permission`, from
 *  the record's `my_permissions`. Not known (an older server, or no role
 *  in the answer) counts as yes: the server decides either way, and
 *  hiding a control on a guess is the worse mistake. */
export function caseCan(rec, permission) {
  if (!rec || !rec.my_role || !Array.isArray(rec.my_permissions)) return true;
  return rec.my_permissions.indexOf(permission) >= 0;
}

/** The caller's role on the case, as a person reads it. */
function caseRoleWords(rec) {
  return rec && (rec.my_role_name || rec.my_role)
    ? visibleText(rec.my_role_name || rec.my_role) : 'your role';
}

/** The app bar's case controls and the live dot, all about the open case, hidden together, so
 *  on the case list and after a sign-out nothing offers to act on a case that is not open. */
export function hideCaseChrome() {
  for (const id of ['btn-case-edit', 'btn-case-share', 'btn-case-status',
                    'btn-case-hold', 'hdr-hold', 'live-dot']) {
    show($(id), false);
  }
  closeCaseRecord();
  closeStatus();
  closeCaseHold();
}

/** And shown for an open case, each saying what the caller's role there lets them do with it.
 *  Share and Case open for every reader, because the roster and the record are theirs to read;
 *  the dialogs then offer only what the role carries and say who can do the rest. */
export function showCaseChrome(rec) {
  const edit = $('btn-case-edit');
  const status = $('btn-case-status');
  show(edit, true);
  show($('btn-case-share'), true);
  show(status, true);
  show($('live-dot'), true);
  edit.title = caseCan(rec, 'case.update')
    ? 'The case record: lawful basis, authority, retention, review, and '
      + 'corrections to them'
    : 'The case record: lawful basis, authority, retention and review. '
      + 'Correcting it needs case.update, which ' + caseRoleWords(rec)
      + ' on this case does not include.';
  status.title = caseCan(rec, 'case.close')
    ? 'Move this case through its lifecycle'
    : 'Where this case can go next. Changing its status needs case.close, '
      + 'which ' + caseRoleWords(rec) + ' on this case does not include.';
  /* The LEGAL HOLD chip and the Hold button, here with the rest of the case chrome because
     opening a case draws it through this function and not through `applyCaseRecord`. */
  renderCaseHold(rec);
}

/** The open case in the app bar: its code over its title, both whole in the hover text. */
export function paintHeaderCase(rec) {
  const node = $('hdr-case');
  clear(node);
  node.appendChild(el('span', 'hdr-code', rec.code));
  node.appendChild(el('span', 'hdr-title', visibleText(rec.title)));
  node.title = rec.code + ' · ' + visibleText(rec.title);
}

/** Who the signed-in person is here: their role on the open case, and their clearance. */
export function renderHeaderRole() {
  const node = $('hdr-role');
  if (!node) return;
  const parts = [];
  const rec = state.caseId ? state.caseRec : null;
  if (rec && (rec.my_role_name || rec.my_role)) parts.push(caseRoleWords(rec));
  if (state.clearance) parts.push('cleared ' + state.clearance);
  node.textContent = parts.join(' · ');
  show(node, parts.length > 0);
}

/** The header, the chrome and the list entry after the record changed. */
function applyCaseRecord(rec) {
  state.caseRec = rec;
  const at = (state.cases || []).findIndex((c) => c.id === rec.id);
  if (at >= 0) state.cases[at] = Object.assign({}, state.cases[at], rec);
  paintHeaderCase(rec);
  const tlp = $('hdr-tlp');
  tlp.className = 'chip tlp-' + rec.classification;
  tlp.textContent = 'TLP:' + rec.classification;
  renderCaseState(rec);
  showCaseChrome(rec);
  renderHeaderRole();
  document.title = caseTitle();
}

/* --- the dialogs hold the keyboard -------------------------------------
 * Escape closes, a click on the backdrop closes, and Tab cycles inside: modal in fact, not only
 * in `aria-modal`. No other key leaves them, as with the session sheets (`onSheetKey`): a key
 * pressed inside goes to its field or button and stops at the dialog's edge, and a key pressed
 * with the focus outside (on <body>, after a button disabled in flight) is the dialog's, never
 * the page's, so no page shortcut runs under an open dialog. */

/** Each page dialog's scrim id, and how it closes (`holdDialogKeys`). */
const PAGE_DIALOGS = new Map();

/** The page dialog that is open, as [scrim, close], or null. They never
 *  stack: none of them opens another. */
function openPageDialog() {
  for (const [id, close] of PAGE_DIALOGS) {
    const scrim = $(id);
    if (scrim && !scrim.hidden) return [scrim, close];
  }
  return null;
}

function dialogFocusables(scrim) {
  return Array.from(scrim.querySelectorAll(
    'button, input, select, textarea, a[href]')).filter((n) =>
    !n.disabled && !n.closest('[hidden]') && n.getClientRects().length);
}

function cycleDialogFocus(e, scrim) {
  const list = dialogFocusables(scrim);
  if (!list.length) return;
  const first = list[0], last = list[list.length - 1];
  /* From the heading the dialog opens on, or from anywhere else that is
     not one of its controls: into the dialog, never out of it. */
  if (list.indexOf(document.activeElement) < 0) {
    e.preventDefault(); (e.shiftKey ? last : first).focus();
  } else if (e.shiftKey && document.activeElement === first) {
    e.preventDefault(); last.focus();
  } else if (!e.shiftKey && document.activeElement === last) {
    e.preventDefault(); first.focus();
  }
}

/** The page's palette key. Taken, not passed to the browser, as the page
 *  takes it everywhere else: under a dialog it does nothing at all. */
function isPaletteKey(e) {
  return (e.ctrlKey || e.metaKey) && (e.key === 'k' || e.key === 'K');
}

/** The dialog's own answer to a key: Tab cycles, Escape closes. */
function dialogKey(e, scrim, close) {
  if (e.key === 'Tab') cycleDialogFocus(e, scrim);
  else if (e.key === 'Escape' && !e.defaultPrevented) {
    e.preventDefault();
    close();
  } else if (isPaletteKey(e)) e.preventDefault();
}

/** Window, capture phase: a key whose target is outside the open page
 *  dialog. A session sheet on top has the keyboard (`onSheetKey`). */
function onPageDialogKey(e) {
  if (topSessionSheet()) return;
  const open = openPageDialog();
  if (!open || open[0].contains(e.target)) return;
  e.stopPropagation();
  dialogKey(e, open[0], open[1]);
}

export function holdDialogKeys(scrimId, close) {
  const scrim = $(scrimId);
  if (!PAGE_DIALOGS.size) window.addEventListener('keydown', onPageDialogKey, true);
  PAGE_DIALOGS.set(scrimId, close);
  scrim.addEventListener('click', (e) => {
    if (e.target === e.currentTarget) close();
  });
  /* Bubble phase: the field or button the key was pressed on has had it,
     and the page's handlers on the document never do. */
  scrim.addEventListener('keydown', (e) => {
    e.stopPropagation();
    dialogKey(e, scrim, close);
  });
}

/* --- the case record ---------------------------------------------------- */

let caseRecordReturn = null;

function openCaseRecord() {
  const rec = state.caseRec;
  if (!rec || !state.caseId) return;
  caseRecordReturn = document.activeElement;
  renderCaseRecord(rec);
  setMsg($('case-edit-msg'), '');
  show($('case-scrim'), true);
  /* The heading, not Close: focusing the last button scrolled the sheet
     to its foot, past the record it opened to show. */
  $('case-sheet').scrollTop = 0;
  $('case-sheet-title').focus();
}

function closeCaseRecord() {
  const scrim = $('case-scrim');
  if (!scrim || scrim.hidden) return;
  show(scrim, false);
  const back = caseRecordReturn;
  caseRecordReturn = null;
  if (back && typeof back.focus === 'function' && document.contains(back)
      && !back.closest('[hidden]')) {
    back.focus();
  }
}

/** The case record's `minimisation_gap` in words (decision 231): some of the case's conversations
 *  are above everyone assigned to it. The server sends it only to a holder of case.grant, who can
 *  add a cleared colleague, and only as the case's withheld-disclosure setting allows: whether
 *  under PRESENCE, how many under COUNT, never which. Empty when there is nothing to say. */
function minimisationGapWords(gap) {
  if (!gap || !gap.incomplete) return '';
  const n = Number(gap.conversations);
  const counted = gap.mode === 'COUNT' && n > 0;
  const them = counted ? agree(n, 'it', 'them') : 'them';
  return (counted ? countOf(n, 'conversation here is', 'conversations here are')
    : 'Some conversations here are')
    + ' above everyone assigned to this case, so nobody on the team can minimise '
    + them + '. Ask a Lead investigator cleared for ' + them
    + ' to be assigned to this case: Share adds a colleague.';
}

function renderCaseRecord(rec) {
  $('case-sheet-title').textContent = 'Case record: ' + rec.code;
  const dl = $('case-facts');
  clear(dl);
  const add = (label, value, cls) => {
    dl.appendChild(el('dt', null, label));
    const dd = el('dd', cls || null);
    if (value instanceof Node) dd.appendChild(value);
    else dd.textContent = value;
    dl.appendChild(dd);
  };
  const late = reviewOverdue(rec);
  add('Code', rec.code, 'mono');
  add('Title', visibleText(rec.title));
  add('Status', caseStatusChip(rec.status));
  if (rec.closed_at && CASE_STATES_SHUT.has(rec.status)) {
    add('Closed', fmtTime(rec.closed_at));
  }
  const gap = minimisationGapWords(rec.minimisation_gap);
  if (gap) add('Minimisation', gap, 'overdue');
  add('Classification', tlpChip(rec.classification));
  add('Owner', rec.owner_name ? visibleText(rec.owner_name)
    : 'account ' + shortId(rec.owner_user_id));
  add('Your role', rec.my_role ? caseRoleWords(rec) : NO_VALUE,
    rec.my_role ? null : 'absent');
  add('Created', fmtTime(rec.created_at));
  add('Lawful basis', visibleText(rec.legal_basis));
  add('Authority reference', rec.authority_ref ? visibleText(rec.authority_ref)
    : NO_VALUE, rec.authority_ref ? 'mono' : 'absent');
  add('Review due', fmtDate(rec.review_due) + (late ? ', overdue' : ''),
    late ? 'overdue' : null);
  add('Retention until', fmtDate(rec.retention_until));
  add('Summary', rec.summary ? visibleText(rec.summary) : NO_VALUE,
    rec.summary ? null : 'absent');

  const purged = rec.status === 'PURGED';
  const can = caseCan(rec, 'case.update') && !purged;
  show($('case-edit-form'), can);
  setMsg($('case-edit-readonly'), can ? ''
    : purged ? 'A PURGED case is a closed record, and its record cannot be '
      + 'corrected.'
    : 'Correcting this record needs case.update, which ' + caseRoleWords(rec)
      + ' on this case does not include. The case owner can.');
  renderCaseRouting(rec);   // keep a case out of Jira
  if (!can) return;
  $('case-edit-title').value = rec.title || '';
  $('case-edit-summary').value = rec.summary || '';
  $('case-edit-authority').value = rec.authority_ref || '';
  $('case-edit-review').value = String(rec.review_due || '').slice(0, 10);
  const retention = $('case-edit-retention');
  retention.value = String(rec.retention_until || '').slice(0, 10);
  retention.min = retention.value;       // extend only, as the server holds
  /* Raise only, and no higher than the caller's own clearance: the server
     refuses both, so neither is offered. */
  const from = TLP.indexOf(rec.classification);
  const ceiling = state.clearance ? TLP.indexOf(state.clearance) : TLP.length - 1;
  const levels = TLP.filter((t, i) => i >= from && (i <= ceiling || i === from));
  opts($('case-edit-class'), levels.map((t) => [t, t === rec.classification
    ? t + ' (as now)' : t]), rec.classification);
}

/** The fields that differ from the record, as the PATCH body; or a
 *  sentence saying why nothing can be sent. */
function caseRecordChanges(rec) {
  const title = $('case-edit-title').value.trim();
  if (!title) return { refusal: 'A case title cannot be blank.' };
  const body = {};
  if (title !== rec.title) body.title = title;
  const summary = $('case-edit-summary').value.trim();
  if (summary !== (rec.summary || '')) body.summary = summary;
  const authority = $('case-edit-authority').value.trim();
  if (authority !== (rec.authority_ref || '')) body.authority_ref = authority;
  const oldReview = String(rec.review_due || '').slice(0, 10);
  const oldRetention = String(rec.retention_until || '').slice(0, 10);
  const review = $('case-edit-review').value || oldReview;
  const retention = $('case-edit-retention').value || oldRetention;
  if (retention < oldRetention) {
    return { refusal: 'Retention can only be extended here, so it cannot '
      + 'move earlier than ' + fmtDate(oldRetention) + '.' };
  }
  if (review > retention) {
    return { refusal: 'Review due must fall on or before the retention date.' };
  }
  if (review !== oldReview) body.review_due = review;
  if (retention !== oldRetention) body.retention_until = retention;
  const cls = $('case-edit-class').value;
  if (cls && cls !== rec.classification) body.classification = cls;
  if (!Object.keys(body).length) return { refusal: 'Nothing has changed.' };
  return { body };
}

const CASE_FIELD_WORDS = {
  title: 'title', summary: 'summary', authority_ref: 'authority reference',
  review_due: 'review date', retention_until: 'retention date',
  classification: 'classification',
};

/** What lengthening did to the exhibits' storage locks, from the PATCH answer's
 *  `lock_extension` or the Evidence pane's `POST .../locks`: [sentence, failed?], or null when
 *  there is nothing to say. Counts only, and only of exhibits this caller may see (the server
 *  counts no others): which exhibits failed is in the audit log. */
export function lockExtensionWords(x) {
  if (!x || !x.exhibits || x.date_passed) return null;
  const parts = [];
  if (x.extended) {
    parts.push('The storage lock on ' + countOf(x.extended, 'exhibit', 'exhibits')
      + ' now holds until ' + fmtTime(x.lock_ends_at, true) + '.');
  }
  /* The horizon: a lock is set no further ahead than the deployment says,
     whatever date was typed, and is offered for lengthening again. */
  if (x.capped && (x.extended || x.already_held)) {
    parts.push('That is as far ahead as this deployment sets a lock in one '
      + 'step, short of the retention date; the Evidence pane offers to '
      + 'lengthen it again as it falls behind.');
  }
  if (x.failed) {
    parts.push('The storage lock on ' + countOf(x.failed, 'exhibit', 'exhibits')
      + ' could not be lengthened, and the audit log names each. The '
      + 'retention date is saved all the same, and the Evidence pane offers '
      + 'to lengthen those locks again.');
  }
  return parts.length ? [parts.join(' '), Boolean(x.failed)] : null;
}

/** The question a retention extension asks before it is saved. Extending the date lengthens a
 *  lock nobody can shorten, a commitment one person makes by typing a year, so it is confirmed
 *  with the date spelled out, as raising the classification is. */
function retentionLockQuestion(code, day) {
  return 'Extend the retention of ' + code + ' to ' + fmtDate(day) + '?\n\n'
    + 'The storage lock on every exhibit in the case, and on every one lodged '
    + 'later, is lengthened toward 00:00 UTC on that day. Nobody can shorten '
    + 'a storage lock once it is set: not an administrator, and not the '
    + 'dual-control purge. Check the year before you go on.';
}

async function saveCaseRecord(e) {
  e.preventDefault();
  const rec = state.caseRec;
  const msg = $('case-edit-msg');
  msg.className = 'msg';
  setMsg(msg, '');
  if (!rec || !state.caseId) return;
  const change = caseRecordChanges(rec);
  if (change.refusal) {
    msg.className = 'msg warn';
    setMsg(msg, change.refusal);
    return;
  }
  const body = change.body;
  if (body.classification && !window.confirm('Raise ' + rec.code + ' from '
      + rec.classification + ' to ' + body.classification + '?\n\n'
      + 'It cannot be lowered again from the console. Anyone on the case '
      + 'cleared below ' + body.classification + ' loses access at once, '
      + 'and is named when this is saved.')) {
    return;
  }
  if (body.retention_until
      && !window.confirm(retentionLockQuestion(rec.code, body.retention_until))) {
    return;
  }
  const btn = $('case-edit-save');
  btn.disabled = true;
  const token = caseToken();
  try {
    const out = await api('/cases/' + state.caseId,
                          { method: 'PATCH', json: body });
    if (caseChanged(token)) return;
    const lost = out.access_lost || [];
    let said = 'Saved: ' + Object.keys(body).map((k) => CASE_FIELD_WORDS[k] || k)
      .join(', ') + '.' + (lost.length
      ? ' No longer able to open the case: '
        + lost.map((u) => visibleText(u.display_name || shortId(u.user_id)))
          .join(', ') + '.'
      : '');
    delete out.access_lost;
    /* A longer retention date lengthens the exhibits' storage locks, and a lock that could not be
       lengthened is said here rather than found later. */
    const locks = lockExtensionWords(out.lock_extension);
    delete out.lock_extension;
    if (locks) said += ' ' + locks[0];
    if (body.classification) {
      /* Every element is read at the stricter of its own label and the
         case's, so a raise changes what the panes show: the case is
         opened again, and the dialog goes with it. */
      banner('Case record corrected', said, 'warn');
      closeCaseRecord();
      await openCase(state.caseId);
      return;
    }
    applyCaseRecord(out);
    renderCaseRecord(out);
    if (locks && locks[1]) msg.className = 'msg warn';
    setMsg(msg, said);
  } catch (err) {
    if (caseChanged(token)) return;
    if (err && err.handled) return;
    msg.className = 'msg bad';
    setMsg(msg, 'Not saved: ' + (err instanceof ApiError && err.status === 403
      ? refusalText(err, 'Correcting the record needs case.update on it.')
      : err instanceof ApiError ? (err.detail || err.title) : String(err)));
  } finally {
    btn.disabled = false;
  }
}

/** A link to the case and pane on screen, for a colleague who can open
 *  the case: "look at the dead-letter queue on NIGHTJAR" as one paste. */
function copyCaseLink(btn) {
  if (!state.caseId) return;
  copyText(location.origin + location.pathname + '#case=' + state.caseId
    + (state.tab ? '&tab=' + state.tab : ''), btn);
}

/* --- Status…: the legal moves only ------------------------------------- */

/** What each move does, said where it is chosen. ACTIVE reads by where it
 *  comes from, because opening, reactivating and reopening are three
 *  different acts on the record. */
const STATUS_MOVES = {
  ACTIVE: {
    DRAFT: 'Open it for work.',
    DORMANT: 'Make it active again. The record shows when work resumed.',
    CLOSED: 'Reopen it. It can be closed again later.',
  },
  DORMANT: 'Put it to sleep. It can be made active again at any time.',
  CLOSED: 'Close it. The closing time is recorded, it stops taking new '
    + 'material, and it can be reopened.',
  ARCHIVED: 'Archive it. An archived case can never be reopened, only '
    + 'purged.',
  PURGED: 'Mark it for destruction. This is final, and it needs a sign-in '
    + 'from the last 15 minutes.',
};

/** Moves with no way back: the case code is typed to confirm them. */
const STATUS_ONE_WAY = new Set(['ARCHIVED', 'PURGED']);

function statusConsequence(from, to) {
  const said = STATUS_MOVES[to];
  if (said && typeof said === 'object') return said[from] || 'Make it active.';
  return said || '';
}

let statusReturn = null;

function openStatus() {
  const rec = state.caseRec;
  if (!rec || !state.caseId) return;
  statusReturn = document.activeElement;
  const moves = Array.isArray(rec.allowed_transitions)
    ? rec.allowed_transitions
    : Object.keys(CASE_STATUS_RANK).filter((s) => s !== rec.status);
  const can = caseCan(rec, 'case.close');
  $('status-title').textContent = 'Change the status of ' + rec.code;
  $('status-now').textContent = rec.code + ' is ' + rec.status + ' now.';
  const box = $('status-options');
  for (const n of Array.from(box.querySelectorAll('.stance-option'))) n.remove();
  const list = can ? moves : [];
  setMsg($('status-none'), !can
    ? 'Changing its status needs case.close, which ' + caseRoleWords(rec)
      + ' on this case does not include. The case owner can.'
      + (moves.length ? ' From here it could move to '
        + moves.join(' or ') + '.' : '')
    : !moves.length ? rec.status + ' is final: there is no status this case '
      + 'can move to.' : '');
  for (const to of list) {
    const option = el('label', 'stance-option status-option');
    const radio = el('input');
    radio.type = 'radio';
    radio.name = 'status-to';
    radio.value = to;
    radio.addEventListener('change', onStatusPicked);
    const words = el('span', 'status-words');
    words.appendChild(el('strong', null, to));
    words.appendChild(el('span', 'help', statusConsequence(rec.status, to)));
    option.append(radio, words);
    box.appendChild(option);
  }
  show(box, list.length > 0);
  $('status-code').value = '';
  show($('status-confirm'), false);
  setMsg($('status-msg'), '');
  const save = $('status-save');
  save.disabled = true;               // nothing is chosen for the analyst
  show(save, list.length > 0);
  $('status-cancel').textContent = list.length ? 'Cancel' : 'Close';
  show($('status-scrim'), true);
  (box.querySelector('input') || $('status-cancel')).focus();
}

function closeStatus() {
  const scrim = $('status-scrim');
  if (!scrim || scrim.hidden) return;
  show(scrim, false);
  const back = statusReturn;
  statusReturn = null;
  if (back && typeof back.focus === 'function' && document.contains(back)
      && !back.closest('[hidden]')) {
    back.focus();
  }
}

function statusPicked() {
  const on = $('status-options').querySelector('input:checked');
  return on ? on.value : null;
}

function onStatusPicked() {
  const to = statusPicked();
  const oneWay = STATUS_ONE_WAY.has(to);
  show($('status-confirm'), oneWay);
  if (oneWay && state.caseRec) {
    $('status-confirm-help').textContent = 'There is no way back from '
      + to + '. Type ' + state.caseRec.code + ' to confirm.';
  }
  syncStatusSave();
}

function syncStatusSave() {
  const to = statusPicked();
  const code = state.caseRec ? state.caseRec.code : null;
  $('status-save').disabled = !to || (STATUS_ONE_WAY.has(to)
    && $('status-code').value.trim() !== code);
}

async function submitStatus(e, confirmed) {
  if (e) e.preventDefault();
  const rec = state.caseRec;
  const to = confirmed || statusPicked();
  if (!rec || !to || (!confirmed && $('status-save').disabled)) return;
  const msg = $('status-msg');
  setMsg(msg, '');
  /* PURGED re-enters the gate under case.delete, which asks for a sign-in
     from the last 15 minutes. Asked for first, as Account does, rather
     than sent to be refused. */
  if (to === 'PURGED' && !confirmed && stepUpStale()) {
    await statusAfterSignIn(rec, to);
    return;
  }
  const btn = $('status-save');
  btn.disabled = true;
  const token = caseToken();
  try {
    /* Unsaved hand placements, stored while the case still takes them (saveLayoutBeforeShut). */
    await saveLayoutBeforeShut(to);
    if (caseChanged(token)) return;
    const moved = await api('/cases/' + state.caseId + '/status',
                            { method: 'POST', json: { status: to } });
    if (caseChanged(token)) return;
    closeStatus();
    await openCase(state.caseId);
    banner('Status changed', rec.code + ' is now ' + to + '.', 'warn', 8000);
    /* The reply carries the record's minimisation gap (decision 231), so whoever closes the case
       is told at once, and until they dismiss it, because it names a step still to take. */
    const gap = CASE_STATES_SHUT.has(to)
      ? minimisationGapWords(moved && moved.minimisation_gap) : '';
    if (gap) {
      banner(rec.code + ': conversations nobody on the team can minimise', gap,
        'warn', { sticky: true });
    }
  } catch (err) {
    if (caseChanged(token) || (err && err.handled)) return;
    if (!confirmed && err instanceof ApiError && err.status === 403
        && /re-authenticat/i.test(err.detail || '')) {
      await statusAfterSignIn(rec, to);
      return;
    }
    /* PURGED is gated on case.delete, not case.close, so its refusal names that verb. The
       server's own detail still comes first. */
    const why = to === 'PURGED'
      ? 'Marking a case PURGED needs case.delete on it and a sign-in from '
        + 'the last 15 minutes.'
      : 'Changing a case\'s status needs case.close on it.';
    const said = 'Not changed: ' + (err instanceof ApiError && err.status === 403
      ? refusalText(err, why)
      : err instanceof ApiError ? (err.detail || err.title) : String(err));
    if ($('status-scrim').hidden) banner('Status not changed', said, 'warn');
    else setMsg(msg, said);
  } finally {
    btn.disabled = false;
    if (!$('status-scrim').hidden) syncStatusSave();
  }
}

async function statusAfterSignIn(rec, to) {
  closeStatus();
  const ok = await confirmIdentity('Marking a case for destruction needs a '
    + 'sign-in from the last 15 minutes.');
  if (!signedIn() || state.caseRec !== rec) return;
  if (!ok) {
    banner('Status not changed', rec.code + ' is still ' + rec.status + '.',
      'warn', 8000);
    return;
  }
  await submitStatus(null, to);
}

/* --- Hold: a legal hold on the whole case -------------------------------
 *
 * A case-level hold freezes everything the case governs against every deletion path: its
 * exhibits, those lodged later too, its ingest records, lookups and samples, and the collected
 * documents it cites. Placing one is open to whoever holds retention.manage on the case. Lifting
 * one takes two people cleared for everything the case holds (decision 229): the dialog asks for
 * the second signature, says who it waits for, sends a colleague to Triage, Dual control, to sign
 * one, and lifts with an approved one. Each step takes a written reason and a sign-in from the
 * last 15 minutes. The routes decide all of it; the case record's `may_hold` and `lift_request`
 * only say which step to offer. It is governance, so it works on a CLOSED case too.
 */

/** The header's LEGAL HOLD chip, for every reader of a held case, and the
 *  Hold… button, for one who may place and lift it. */
function renderCaseHold(rec) {
  const chip = $('hdr-hold');
  const btn = $('btn-case-hold');
  const held = !!(rec && rec.legal_hold);
  show(chip, held);
  if (held) {
    chip.title = 'This case is under a legal hold. Nothing it governs may be '
      + 'destroyed while the hold stands, whatever its retention date says.';
  }
  show(btn, !!(rec && rec.may_hold));
  if (rec && rec.may_hold) {
    btn.title = held ? 'Lift the legal hold on this case'
      : 'Place a legal hold on this whole case';
  }
}

let holdReturn = null;

/** Which step of a case's hold the dialog offers: place it; ask for a lift's second signature;
 *  wait for one asked (`waiting`); review a colleague's (`review`); lift with an approved one of
 *  the reader's own (`lift`); or watch one approved for the colleague who asked (`approved`). */
function caseHoldStep(rec) {
  if (!rec.legal_hold) return 'place';
  const lr = rec.lift_request;
  if (!lr) return 'ask';
  if (lr.state === 'APPROVED') return lr.mine ? 'lift' : 'approved';
  return lr.mine ? 'waiting' : 'review';
}

/** The words on the dialog's submit button, by step; the steps without one take none. */
const HOLD_SAVE = {
  place: 'Place the hold', ask: 'Ask for a second signature',
  lift: 'Lift the hold', review: 'Review the request',
};

function openCaseHold() {
  const rec = state.caseRec;
  if (!rec || !state.caseId || !rec.may_hold) return;
  holdReturn = document.activeElement;
  const step = caseHoldStep(rec);
  const lr = rec.lift_request;
  $('hold-title').textContent = (step === 'place' ? 'Place a legal hold on '
    : 'Lift the legal hold on ') + rec.code;
  let now = step === 'place' ? rec.code + ' is not under a legal hold.'
    : rec.code + ' is under a legal hold'
      + (rec.legal_hold_reason
        ? ', placed for: ' + visibleText(rec.legal_hold_reason) : '') + '.';
  if (step === 'waiting') {
    now += ' You asked for a second signature to lift it, which waits until '
      + fmtTime(lr.expires_at) + '.';
  } else if (step === 'review') {
    now += ' ' + visibleText(lr.requested_by_name || 'A colleague')
      + ' asks for your second signature to lift it, until ' + fmtTime(lr.expires_at)
      + ': ' + visibleText(lr.justification);
  } else if (step === 'lift') {
    now += ' Your request to lift it was approved by ' + liftApprover(lr)
      + ' and can be spent until ' + fmtTime(lr.expires_at) + '.';
  } else if (step === 'approved') {
    now += ' A request to lift it from '
      + visibleText(lr.requested_by_name || 'a colleague') + ' was approved by '
      + liftApprover(lr) + '; the one who asked lifts it.';
  }
  $('hold-now').textContent = now;
  $('hold-help').textContent = step === 'place'
    ? 'A hold stops every deletion of what the case governs: its exhibits, '
      + 'including any lodged later, its ingest records, lookups and samples, '
      + 'and the collected documents it cites. A purge already running '
      + 'finishes the exhibit it is destroying and keeps everything after '
      + 'it. A written reason and a sign-in from the last 15 minutes are '
      + 'needed.'
    : 'Lifting the hold lets the case\'s retention dates and rules govern '
      + 'again, so a purge can destroy what is past its date. ' + LIFT_TAKES
      + (step === 'ask' ? ' Say why: it is what your colleague decides on.' : '');
  const needsWhy = step === 'place' || step === 'ask' || step === 'lift';
  show($('hold-why-field'), needsWhy);
  $('hold-why').value = '';
  setMsg($('hold-msg'), '');
  const save = HOLD_SAVE[step];
  show($('hold-save'), !!save);
  if (save) $('hold-save').textContent = save;
  show($('hold-withdraw'), step === 'waiting');
  show($('hold-scrim'), true);
  (needsWhy ? $('hold-why') : save ? $('hold-save') : $('hold-cancel')).focus();
}

function closeCaseHold() {
  const scrim = $('hold-scrim');
  if (!scrim || scrim.hidden) return;
  show(scrim, false);
  const back = holdReturn;
  holdReturn = null;
  if (back && typeof back.focus === 'function' && document.contains(back)
      && !back.closest('[hidden]')) {
    back.focus();
  }
}

async function submitCaseHold(e) {
  e.preventDefault();
  const rec = state.caseRec;
  const msg = $('hold-msg');
  setMsg(msg, '');
  if (!rec || !state.caseId || !rec.may_hold) return;
  const step = caseHoldStep(rec);
  const lr = rec.lift_request;
  if (step === 'review') {
    /* A colleague's request is decided where every request is, with its parameters. */
    closeCaseHold();
    state.approvalTarget = lr.id;
    selectTab('triage');
    return;
  }
  if (step !== 'place' && step !== 'ask' && step !== 'lift') return;
  const why = $('hold-why').value.trim();
  if (why.length < 5) {
    setMsg(msg, 'Say why, in at least 5 characters.');
    return;
  }
  const btn = $('hold-save');
  btn.disabled = true;
  const token = caseToken();
  const place = step === 'place';
  let changed = false;
  try {
    const out = await withStepUp('A legal hold needs a recent sign-in.',
      () => (step === 'ask'
        ? api('/retention/cases/' + rec.id + '/legal-hold/lift-requests',
          { method: 'POST', json: { justification: why } })
        : api('/retention/cases/' + rec.id + '/legal-hold',
          { method: 'POST', json: place ? { on: true, reason: why }
            : { on: false, reason: why, approval_request_id: lr.id } })));
    if (caseChanged(token)) return;
    if (!out) {
      setMsg(msg, 'Not changed: the sign-in was cancelled.');
      return;
    }
    changed = true;
    closeCaseHold();
    /* Said first, with what a purge that was destroying material when the
       hold arrived had destroyed (the hold response reports it): the hold
       stands whatever the re-read below does. */
    if (step === 'ask') {
      banner('Second signature asked for', approvalRaisedText(out),
        (out.warnings || []).length ? 'warn' : 'info', 8000);
    } else {
      banner(place ? 'Legal hold placed' : 'Legal hold lifted',
        place ? rec.code + ' is now under a legal hold.'
          + (out.notice ? ' ' + out.notice : '')
          : 'The legal hold on ' + rec.code + ' is lifted.',
        out.notice ? 'warn' : 'info',
        out.notice ? { sticky: true } : 8000);
    }
    /* The record again, so the chip and the control follow what the server
       now holds; the register and the Records pane read the case's hold on
       their next load. */
    const fresh = await api('/cases/' + rec.id);
    if (caseChanged(token)) return;
    applyCaseRecord(fresh);
    reloadRegisterIfShown();
  } catch (err) {
    if (caseChanged(token) || (err && err.handled)) return;
    /* Only the re-read failed: the hold is in force, and the dialog's "Not
       changed" would say the opposite. */
    if (changed) { fail(err, 'The case record'); return; }
    setMsg(msg, 'Not changed: ' + (err instanceof ApiError && err.status === 403
      ? refusalText(err, 'Placing or lifting a hold needs retention.manage on '
        + 'this case.')
      : err instanceof ApiError ? (err.detail || err.title) : String(err)));
  } finally {
    btn.disabled = false;
  }
}

/** The reader's own waiting request to lift the case's hold, taken back. The hold stays. */
async function withdrawCaseLift() {
  const rec = state.caseRec;
  const lr = rec && rec.lift_request;
  if (!rec || !state.caseId || !lr || !lr.mine) return;
  const btn = $('hold-withdraw');
  btn.disabled = true;
  const token = caseToken();
  try {
    await api(cpath('/approvals/' + lr.id + '/withdraw'), { method: 'POST' });
    if (caseChanged(token)) return;
    closeCaseHold();
    banner('Request withdrawn', 'The legal hold on ' + rec.code + ' stays. Lifting it '
      + 'would need a new request.', 'info', 8000);
    const fresh = await api('/cases/' + rec.id);
    if (caseChanged(token)) return;
    applyCaseRecord(fresh);
  } catch (err) {
    if (caseChanged(token) || (err && err.handled)) return;
    setMsg($('hold-msg'), 'Not withdrawn: ' + (err instanceof ApiError
      ? (err.detail || err.title) : String(err)));
  } finally {
    btn.disabled = false;
  }
}

export function wireCaseHold() {
  const btn = $('btn-case-hold');
  if (!btn) return;
  btn.addEventListener('click', openCaseHold);
  $('hold-form').addEventListener('submit', submitCaseHold);
  $('hold-cancel').addEventListener('click', closeCaseHold);
  $('hold-withdraw').addEventListener('click', withdrawCaseLift);
  holdDialogKeys('hold-scrim', closeCaseHold);
}

export function wireCaseActions() {
  const edit = $('btn-case-edit');
  const share = $('btn-case-share');
  const status = $('btn-case-status');
  if (!edit || !share || !status) return;
  /* The non-ACTIVE strip's own way to the lifecycle control, so "reopen it first" is one click
     from where it is said. */
  $('case-state-change').addEventListener('click', () => status.click());

  edit.addEventListener('click', openCaseRecord);
  $('case-close').addEventListener('click', closeCaseRecord);
  $('case-edit-form').addEventListener('submit', saveCaseRecord);
  $('case-copy-link').addEventListener('click',
    (e) => copyCaseLink(e.currentTarget));
  holdDialogKeys('case-scrim', closeCaseRecord);

  /* A panel, not two prompts: see `openShare`. */
  share.addEventListener('click', openShare);
  $('share-form').addEventListener('submit', submitShare);
  $('share-close').addEventListener('click', closeShare);
  /* Held like the other two: `onPageDialogKey` also hears an Escape pressed while a button
     disabled in flight has dropped the focus to <body>. */
  holdDialogKeys('share-scrim', closeShare);

  status.addEventListener('click', openStatus);
  $('status-form').addEventListener('submit', (e) => submitStatus(e));
  $('status-cancel').addEventListener('click', closeStatus);
  $('status-code').addEventListener('input', syncStatusSave);
  holdDialogKeys('status-scrim', closeStatus);

  $('cases-filter').addEventListener('change', renderCases);
  window.addEventListener('popstate', onHistoryMove);
}

/* The audit chain, verified on demand: a button, not a load-on-open, because it recomputes a
 * SHA-256 over every audit row, and doing so on every visit would be a self-inflicted denial of
 * service on the surface an officer reaches for during an incident. `checked` is reported beside
 * the verdict because `intact` is true for an empty window too, and "0 events, intact" is not a
 * pass.
 */
export function wireAuditVerify() {
  const btn = $('btn-audit-verify');
  if (!btn) return;
  btn.addEventListener('click', async () => {
    const box = $('audit-verdict');
    box.textContent = '';
    btn.disabled = true;
    box.appendChild(el('p', 'help', 'recomputing…'));
    let r;
    try {
      r = await api('/audit/verify');
    } catch (err) {
      box.textContent = '';
      /* A 403 here is the expected answer for most accounts, so it is explained rather than
         raised as a banner, through `refusalText`, which puts the server's detail first: the
         refusal may be a stale step-up or an inactive account, not a missing permission. The
         written context follows, because why the verb is scarce is worth saying. */
      if (err instanceof ApiError && err.status === 403) {
        /* The context says what needs the code, not who it is granted to: with role names in
           place of codes, a "granted to" sentence would name the role twice. */
        box.appendChild(el('p', 'help warn', refusalText(err,
          'Verifying the audit chain needs audit.read: the ' +
          'administrator configures, the officer audits, and neither ' +
          'reads case content by default.')));
      } else { fail(err); }
      btn.disabled = false;
      return;
    }
    btn.disabled = false;
    box.textContent = '';

    const ok = r.intact && r.checked > 0;
    const head = el('div', 'card');
    head.appendChild(el('span', 'chip ' + (ok ? 'good' : 'bad'),
      r.checked === 0 ? 'NOTHING TO CHECK' : (r.intact ? 'INTACT' : 'BROKEN')));
    /* Counts agree with their nouns. The noun is chosen from the number, not from the grouped
       text, which a locale can print as "1.000". */
    head.appendChild(el('p', 'help',
      r.checked.toLocaleString() + ' ' + agree(r.checked, 'event', 'events')
      + ' checked' +
      (r.first_seq ? ' · seq ' + r.first_seq + ' to ' + r.last_seq : '')));
    /* The caveat on every run, not only a windowed one: the checks are relative, so rows removed
       from the end, or edited and re-chained, leave the green tick lit. The newest row is shown
       so an operator can record it where this system cannot write and hand it back as an anchor
       on a later run. */
    if (r.caveat) head.appendChild(el('p', 'help warn', r.caveat));
    if (r.tail_row_hash) {
      head.appendChild(el('p', 'help',
        'Newest row to record: seq ' + r.tail_seq + ', hash ' + r.tail_row_hash));
    }
    /* A fork from before migration 0149 is a separate, quieter line, not a break: concurrent
       writers made them under the old sequence order, and an append-only table cannot be cleaned
       of them. One written since is a break, and arrives in `breaks` with its kind. */
    if (r.forks) {
      head.appendChild(el('p', 'help',
        countOf(r.forks, 'row shares', 'rows share') + ' a predecessor. '
        + (r.fork_note || '')));
    }
    box.appendChild(head);

    if (!r.breaks.length) return;
    /* Each break names WHICH failure it is, because they point in opposite
       directions: LINK means a row was removed, FORK means one was
       inserted or two writers raced, CONTENT means one was edited. */
    const list = el('div', 'insp-list');
    for (const b of r.breaks.slice(0, 200)) {
      const item = el('div', 'sel-item');
      item.appendChild(el('span', 'chip bad', b.kind));
      item.appendChild(el('span', 'sel-val',
        'seq ' + b.seq + ' · ' + b.action + ' · ' + fmtTime(b.occurred_at)));
      list.appendChild(item);
    }
    box.appendChild(list);
    if (r.breaks.length > 200) {
      box.appendChild(el('p', 'help', 'showing the first 200 of ' +
                                      r.breaks.length + '.'));
    }
  });
}

export function wireElementActions() {
  /* Here rather than in `wire()`: it belongs to the inspector, and this is its own wiring. */
  wireRelationshipKeys();
  /* The two ends of the Link form, from the entity in hand (openLinkFormFrom). */
  for (const [id, which] of [['btn-link-from', 'src'], ['btn-link-to', 'dst']]) {
    const btn = $(id);
    if (!btn) continue;
    btn.addEventListener('click', () => {
      const sel = state.selection;
      if (sel && sel.kind === 'node') openLinkFormFrom(which, sel.id);
    });
  }
  wireTieClaim();
  wireCorrection();
  wireTieReview();
  const edit = $('btn-edit-element');
  const retire = $('btn-retire-element');
  if (!edit || !retire) return;

  /* A form: a correction is a claim, and the analyst grades it. See "inspector: correct the
     selected element". */
  edit.addEventListener('click', openCorrection);

  retire.addEventListener('click', async () => {
    const sel = state.selection;
    if (!sel) return;
    /* Name the element, count what goes with it, and promise no undo: no route, service method
       or control clears `deleted_at`, so for an analyst a retirement is final. */
    let what;
    if (sel.kind === 'node') {
      const ties = state.nodeTies.get(sel.id) || 0;
      what = 'Retire "' + labelOf(sel.id) + '" and every tie it carries ('
        + ties + ' in the current view)?\n\n';
    } else {
      const e = edgeById(sel.id);
      what = e ? 'Retire the tie between "' + e.src_label + '" and "'
        + e.dst_label + '"?\n\n' : 'Retire this tie?\n\n';
    }
    const reason = window.prompt(
      /* Say what it actually does: `projections.py` filters `deleted_at IS NULL` with no as_of
         interaction, so a retirement leaves every view, historical ones included. That is the
         difference from `valid_to`: the record survives in the table, not in any view. */
      what + 'Why is this being retired? (required)\n\n' +
      'Nothing is destroyed: the row, its assertions and its evidence ' +
      'links stay in the database, and the act is recorded against your ' +
      'name. But it cannot be undone from the console, and it leaves every ' +
      'view, including as-of queries into the past. To say instead "this ' +
      'stopped being true in March", cancel and use Correct... with a date ' +
      'in Stopped being true on.');
    if (reason === null) return;
    if (!reason.trim()) {
      banner('Not retired', 'A reason is required, exactly as it is for a ' +
                            'retraction.');
      return;
    }
    try {
      const out = await api(
        cpath('/graph/' + (sel.kind === 'node' ? 'nodes/' : 'edges/') + sel.id),
        { method: 'DELETE', json: { reason: reason.trim() } });
      /* Report the collateral. Retiring one actor can take six ties with
         it, and the analyst who clicked once should not have to count the
         difference on the canvas to find that out (invariant 12). */
      if (out && out.edges_retired) {
        banner('Retired', 'That entity carried '
               + countOf(out.edges_retired, 'tie', 'ties') + ', which '
               + agree(out.edges_retired, 'was', 'were')
               + ' retired with it. Nothing was destroyed.');
      }
      state.selection = null;
      await loadCaseGraph();
      refreshSociogram();
      /* A retired entity or tie rests on no exhibit, so the register's "Backs" line changes with
         it. */
      reloadRegisterIfShown();
      renderInspector();
    } catch (err) { fail(err); }
  });
}

/** Registers what this module hooks into the case switch, once every module is loaded. */
export function registerCaseview() {
  onCaseSwitch(() => {
    closeCaseRecord();
    closeStatus();
    closeCaseHold();
  });
}
