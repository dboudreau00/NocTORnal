/* Two-person controls. */

import {
  $, ApiError, clear, countOf, el, fmtTime, setMsg, shortId, show, state, visibleText,
} from './core.js';
import { api, fail } from './api.js';
import { closeClause, listPending, refusalText, showLoadFailure } from './failures.js';
import { asSentence } from './comms.js';
import { fact, renderList, sectionNav } from './shared.js';
import { selectOption } from './ingest.js';
import { withStepUp } from './keys.js';
import { ADM, admStepUpRefused, loadAdminAccess } from './admin.js';
import { focusDualTarget } from './dual_review.js';

/* --- Admin: two-person controls ------------------------------------------
 *
 * Which acts take two different people, from `approvals.OPERATIONS` in code and
 * `iam.separated_duty` in the database, with the changes waiting and the history. Changing
 * any of it takes two people as well: an administrator proposes, a Security officer who is
 * not an administrator countersigns (GET /approvals, POST /approvals/{id}/decide), and the
 * administrator applies it.
 *
 * Nobody sees a button the server would refuse them: the proposer's Apply appears once the
 * change is countersigned, unspent and still applies to the policy as it stands; a
 * countersigner the seven-day rule blocks sees why, and Refuse, never Countersign: the
 * person best placed to say no must be able to.
 *
 * The body is one piece of markup (#dual-body), moved into the Oversight
 * view for an officer who administers nothing (`showDualReview`) and back
 * into its subpane after (`leaveAdmin`).
 */
const DUAL_POLICY_OPERATION = 'dual_control.policy';

const DUAL_MODE_WORDS = { PER_CASE: 'Where the case asks for it', ALWAYS: 'Every time' };

const DUAL_STEP_UP_WHY = 'Two-person controls need a sign-in from the last 15 minutes.';

/** What a change's state means to someone reading the card. */
const DUAL_STATE_WORDS = {
  PENDING: 'Waiting for a countersignature', APPROVED: 'Countersigned',
  REJECTED: 'Refused', WITHDRAWN: 'Withdrawn', CONSUMED: 'Applied',
};

export const DUAL = {
  gen: 0,            // the read on screen, so a slower earlier one is dropped
  you: null,         // what the caller may do, from GET /admin/dual-control
  notes: new Map(),  // change id -> { text, kind }: what the last action said
  target: null,      // a change a notification's Open asked for
};

/** Said to a screen reader, and on the visible status line. */
function dualSay(text, kind) {
  $('dual-say').textContent = text;
  const msg = $('dual-msg');
  msg.className = 'msg' + (kind ? ' ' + kind : '');
  setMsg(msg, text);
}

export async function loadDualControl() {
  const gen = ++DUAL.gen;
  show($('dual-refused'), false);
  show($('dual-signin'), false);
  listPending('dual-changes', 'dual-changes-empty');
  listPending('dual-history', 'dual-history-empty');
  let got = null;
  let failure = null;
  try {
    got = await withStepUp(DUAL_STEP_UP_WHY, () => Promise.all([
      api('/admin/dual-control'),
      api('/approvals?operation=' + encodeURIComponent(DUAL_POLICY_OPERATION)
        + '&state=OPEN'),
      api('/admin/dual-control/history'),
    ]));
  } catch (err) {
    failure = err;
  }
  if (gen !== DUAL.gen) return;
  if (!got) {
    paintDualRefused(failure);
    return;
  }
  const [overview, waiting, history] = got;
  paintDualControl(overview, waiting.approvals || [], history.changes || []);
  sectionNav($('dual-nav'), [...$('dual-body').querySelectorAll('h2')]);
  focusDualTarget();
}

/** A sign-in cancelled or lapsed says so, with the way back; a missing
 *  role is said as the roles that hold it; anything else is a failure to
 *  read, with a Retry, never an empty list. */
function paintDualRefused(err) {
  sectionNav($('dual-nav'), []);
  for (const id of ['dual-ops', 'dual-pairs', 'dual-other']) clear($(id));
  renderList('dual-changes', 'dual-changes-empty', [], (r) => r);
  renderList('dual-history', 'dual-history-empty', [], (r) => r);
  show($('dual-changes-empty'), false);
  show($('dual-history-empty'), false);
  show($('dual-pair-add'), false);
  const refused = $('dual-refused');
  if (!err || admStepUpRefused(err)) {
    refused.textContent = 'Two-person controls are shown only after a sign-in '
      + 'from the last 15 minutes. Press Sign in again and confirm it is you; '
      + 'nothing else on screen changes.';
    show(refused, true);
    show($('dual-signin'), true);
    return;
  }
  if (err instanceof ApiError && err.status === 403) {
    refused.textContent = refusalText(err, 'The two-person policy is read by '
      + 'an administrator or a Security officer.');
    show(refused, true);
    return;
  }
  showLoadFailure('dual-changes-empty', 'The two-person controls', err,
                  loadDualControl);
}

function paintDualControl(overview, waiting, history) {
  const you = Object.assign({ user_id: state.userId }, overview.you || {});
  DUAL.you = you;
  renderList('dual-changes', 'dual-changes-empty', waiting,
             (r) => dualChangeCard(r, you));
  const ops = $('dual-ops');
  clear(ops);
  for (const op of overview.operations || []) ops.appendChild(dualOperationCard(op, you));
  const pairs = $('dual-pairs');
  clear(pairs);
  for (const p of overview.separated_duties || []) pairs.appendChild(dualPairRow(p, you));
  /* A role that holds both halves of a pair is a control that is not there;
     expected never to happen, and said loudly if it does. */
  const broken = overview.violations || [];
  const violations = $('dual-violations');
  violations.textContent = broken.length
    ? broken.map((v) => 'Role ' + v.role + ' holds both ' + v.permission_a
      + ' and ' + v.permission_b + '.').join(' ') + ' Revoke one half.'
    : '';
  show(violations, broken.length > 0);
  paintDualPairForm(overview.permissions || [], you);
  const others = overview.other_controls || [];
  const other = $('dual-other');
  clear(other);
  for (const c of others) other.appendChild(dualOtherRow(c));
  show($('dual-other-box'), others.length > 0);
  renderList('dual-history', 'dual-history-empty', history, dualHistoryRow);
}

/** The roles that hold one side of an operation, by name. */
function dualRoleNames(side) {
  const roles = (side && side.roles) || [];
  return roles.length ? roles.map((r) => visibleText(r.display_name || r.key)).join(', ')
    : 'no role holds ' + visibleText((side && side.permission) || 'it');
}

/** How long a signature lasts, in words. */
function dualDuration(seconds) {
  const s = Number(seconds) || 0;
  if (s % 3600 === 0) return countOf(s / 3600, 'hour', 'hours');
  return countOf(Math.round(s / 60), 'minute', 'minutes');
}

function dualOperationCard(op, you) {
  const card = el('div', 'card row-card');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', visibleText(op.description)));
  /* The mode only where something enforces it: "Every time" beside "Not
     enforced yet" would be two chips contradicting each other. */
  if (op.enforced) {
    head.appendChild(el('span', 'chip', DUAL_MODE_WORDS[op.mode] || op.mode));
  }
  head.appendChild(el('span', 'chip',
    op.scope === 'global' ? 'Deployment-wide' : 'Per case'));
  if (!op.enforced) {
    const warn = el('span', 'chip warn', 'Not enforced yet');
    warn.title = op.not_enforced_because || '';
    head.appendChild(warn);
  }
  card.appendChild(head);
  if (!op.enforced && op.not_enforced_because) {
    card.appendChild(el('p', 'help', op.not_enforced_because));
  }
  const facts = el('div', 'facts');
  facts.appendChild(fact('asks', dualRoleNames(op.asks)));
  facts.appendChild(fact('signs second', dualRoleNames(op.signs)));
  facts.appendChild(fact('a signature lasts', dualDuration(op.ttl_seconds)));
  /* The second person on a case's merge switch must have held the permission on the case for
     a window the deployment sets. */
  if (op.signer_seasoning) {
    const s = op.signer_seasoning;
    facts.appendChild(fact('second person must have held '
      + visibleText(s.permission) + ' on the case for',
      s.days ? countOf(s.days, 'day', 'days') : 'no minimum (the rule is off)'));
  }
  card.appendChild(facts);
  if (op.signer_seasoning && op.signer_seasoning.problem) {
    card.appendChild(el('p', 'help', visibleText(op.signer_seasoning.problem)));
  }
  if (!op.configurable) return card;
  /* Over the viewer's own cases only, and not said at all to someone who holds none. */
  if (typeof op.cases_requiring === 'number') {
    card.appendChild(el('p', 'help', countOf(op.cases_requiring,
      'of the cases you are assigned to asks', 'of the cases you are assigned '
      + 'to ask') + ' for it today.'));
  }
  if (!you.may_propose) return card;
  const form = el('div', 'row-form');
  const modeField = el('label', 'field');
  const mode = el('select', 'select');
  for (const m of op.modes || []) {
    const o = el('option', null, DUAL_MODE_WORDS[m] || m);
    o.value = m;
    if (m === op.mode) o.selected = true;
    mode.appendChild(o);
  }
  modeField.append(el('span', 'label', 'Needs a second signature'), mode);
  const justField = el('label', 'field grow');
  const just = el('input');
  just.type = 'text';
  just.autocomplete = 'off';
  justField.append(el('span', 'label', 'Justification for the countersigner'), just);
  const go = el('button', 'btn small', 'Propose change');
  go.type = 'button';
  const msg = el('p', 'msg');
  msg.hidden = true;
  msg.setAttribute('role', 'status');
  go.addEventListener('click', () => {
    if (mode.value === op.mode) {
      msg.className = 'msg bad';
      setMsg(msg, 'Choose the other setting first: this is the one in force.');
      return;
    }
    proposeDualChange({ change: 'OPERATION_MODE', operation: op.key,
                        to: mode.value }, just.value, msg, go);
  });
  form.append(modeField, justField, go);
  card.append(form, msg);
  return card;
}

function dualPairRow(pair, you) {
  const card = el('div', 'card row-card');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', visibleText(pair.permission_a)
    + ' and ' + visibleText(pair.permission_b) + ' are never held by one role'));
  if (pair.origin === 'policy') {
    head.appendChild(el('span', 'chip', 'Added ' + fmtTime(pair.added_at)));
  } else {
    const fixed = el('span', 'chip', 'Fixed');
    fixed.title = 'Installed with the software or by the database owner, so '
      + 'this screen cannot remove it';
    head.appendChild(fixed);
  }
  card.appendChild(head);
  if (pair.why) card.title = visibleText(pair.why);
  const facts = el('div', 'facts');
  facts.appendChild(fact(pair.permission_a, dualRoleNames(
    { roles: pair.a_roles, permission: pair.permission_a })));
  facts.appendChild(fact(pair.permission_b, dualRoleNames(
    { roles: pair.b_roles, permission: pair.permission_b })));
  if (pair.origin === 'policy') {
    facts.appendChild(fact('proposed by', visibleText(pair.proposer_name)));
    facts.appendChild(fact('countersigned by', visibleText(pair.countersigner_name)));
  }
  card.appendChild(facts);
  if (pair.origin !== 'policy' || !you.may_propose) return card;
  const det = el('details', 'adm-assign');
  det.appendChild(el('summary', null, 'Propose removal'));
  const form = el('div', 'row-form');
  const justField = el('label', 'field grow');
  const just = el('input');
  just.type = 'text';
  just.autocomplete = 'off';
  justField.append(el('span', 'label', 'Justification for the countersigner'), just);
  const go = el('button', 'btn small', 'Propose removal');
  go.type = 'button';
  const msg = el('p', 'msg');
  msg.hidden = true;
  msg.setAttribute('role', 'status');
  go.addEventListener('click', () => proposeDualChange(
    { change: 'SEPARATED_DUTY_REMOVE', permission_a: pair.permission_a,
      permission_b: pair.permission_b }, just.value, msg, go));
  form.append(justField, go);
  det.append(form, msg);
  card.appendChild(det);
  return card;
}

/** The add-a-pair form: offered to a proposer only, filled from the
 *  permissions the deployment has. */
function paintDualPairForm(permissions, you) {
  const box = $('dual-pair-add');
  show(box, !!you.may_propose);
  if (!you.may_propose) return;
  for (const id of ['dual-pair-a', 'dual-pair-b']) {
    const sel = $(id);
    const keep = sel.value;
    clear(sel);
    sel.appendChild(selectOption('', 'Choose a permission'));
    for (const p of permissions) sel.appendChild(selectOption(p.key, p.key));
    sel.value = permissions.some((p) => p.key === keep) ? keep : '';
  }
}

export function submitDualPair(e) {
  e.preventDefault();
  const msg = $('dual-pair-msg');
  const a = $('dual-pair-a').value;
  const b = $('dual-pair-b').value;
  const why = $('dual-pair-why').value.trim();
  msg.className = 'msg bad';
  if (!a || !b || a === b) {
    setMsg(msg, 'Choose two different permissions.');
    return;
  }
  if (why.length < 10) {
    setMsg(msg, 'Say why no role may hold both, in at least 10 characters: '
      + 'it is shown beside the pair.');
    return;
  }
  proposeDualChange({ change: 'SEPARATED_DUTY_ADD', permission_a: a,
                      permission_b: b, why: why },
                    $('dual-pair-just').value, msg, $('dual-pair-btn'));
}

/** One waiting change. Its title is what it would do; its buttons are the
 *  ones this viewer may press, and no others. */
function dualChangeCard(req, you) {
  const card = el('div', 'card row-card');
  card.id = 'dual-change-' + req.id;
  card.tabIndex = -1;
  const preview = req.preview || {};
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title',
    visibleText(preview.effect || req.operation_description || req.operation)));
  const dead = req.state === 'PENDING' && req.is_expired;
  head.appendChild(el('span', 'chip ' + (
    req.state === 'APPROVED' ? 'ok'
      : (req.state === 'REJECTED' || req.state === 'WITHDRAWN') ? 'bad'
        : dead ? 'warn' : ''),
  dead ? 'Expired' : (DUAL_STATE_WORDS[req.state] || req.state)));
  if (req.stale) {
    const chip = el('span', 'chip warn', 'No longer applicable');
    chip.title = 'The policy changed after this was proposed, so it can no '
      + 'longer be applied. Propose it again if it is still wanted.';
    head.appendChild(chip);
  }
  card.appendChild(head);
  if (preview.refusal) card.appendChild(el('p', 'help', preview.refusal));
  card.appendChild(el('p', null, visibleText(req.justification)));

  const mine = req.requested_by === you.user_id;
  const facts = el('div', 'facts');
  facts.appendChild(fact('requested by', mine ? 'you'
    : visibleText(req.requested_by_name || 'account ' + shortId(req.requested_by))));
  facts.appendChild(fact('requested', fmtTime(req.requested_at)));
  facts.appendChild(fact('expires', fmtTime(req.expires_at)));
  if (req.decided_at) {
    facts.appendChild(fact('decided by', visibleText(
      req.decided_by_name || 'account ' + shortId(req.decided_by))));
    facts.appendChild(fact('decided', fmtTime(req.decided_at)));
  }
  card.appendChild(facts);
  if (req.provenance && req.provenance.sentence) {
    card.appendChild(el('p', 'help', asSentence(req.provenance.sentence)));
  }
  if (req.decision_note) {
    card.appendChild(el('p', 'help', 'Note: ' + visibleText(req.decision_note)));
  }
  const note = DUAL.notes.get(req.id);
  const msg = el('p', note ? 'msg ' + note.kind : 'msg', note ? note.text : '');
  msg.hidden = !note;
  msg.setAttribute('role', 'status');
  const actions = el('div', 'row-actions');
  const cs = req.countersign;
  if (req.state === 'PENDING' && !dead) {
    if (cs) {
      if (!cs.allowed && cs.reason) card.appendChild(el('p', 'help', cs.reason));
      const noteField = el('label', 'field grow');
      const noteIn = el('input');
      noteIn.type = 'text';
      noteIn.autocomplete = 'off';
      noteField.append(el('span', 'label', 'Note with your decision'), noteIn);
      actions.appendChild(noteField);
      if (cs.allowed) {
        const yes = el('button', 'btn small', 'Countersign');
        yes.type = 'button';
        yes.addEventListener('click', () => decideDualChange(
          req, true, noteIn.value, msg, yes));
        actions.appendChild(yes);
      }
      if (cs.may_refuse !== false) {
        const no = el('button', 'btn ghost small', 'Refuse');
        no.type = 'button';
        no.addEventListener('click', () => decideDualChange(
          req, false, noteIn.value, msg, no));
        actions.appendChild(no);
      }
    } else if (mine) {
      const w = el('button', 'btn ghost small', 'Withdraw');
      w.type = 'button';
      w.addEventListener('click', () => withdrawDualChange(req, msg, w));
      actions.appendChild(w);
    } else {
      actions.appendChild(el('span', 'muted small', 'Waiting for a Security officer'));
    }
  } else if (req.state === 'APPROVED' && !req.consumed_at && mine) {
    if (req.stale) {
      actions.appendChild(el('span', 'muted small', 'The policy changed after '
        + 'this was countersigned, so it cannot be applied. Propose it again.'));
    } else if (!req.is_expired && you.may_propose) {
      const go = el('button', 'btn small', 'Apply');
      go.type = 'button';
      go.addEventListener('click', () => applyDualChange(req, msg, go));
      actions.appendChild(go);
    }
  } else if (req.state === 'APPROVED' && !req.consumed_at) {
    actions.appendChild(el('span', 'muted small',
      'Countersigned: its proposer applies it.'));
  }
  card.append(actions, msg);
  return card;
}

function dualHistoryRow(row) {
  const card = el('div', 'card row-card');
  card.appendChild(el('p', null, 'On ' + fmtTime(row.applied_at) + ', '
    + visibleText(row.proposer_name) + ' proposed and '
    + visibleText(row.countersigner_name) + ' countersigned: '
    + visibleText(row.effect) + '.'));
  if (row.why) card.appendChild(el('p', 'help', visibleText(row.why)));
  return card;
}

function dualOtherRow(c) {
  const card = el('div', 'card row-card');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', visibleText(c.act)));
  card.appendChild(head);
  const facts = el('div', 'facts');
  facts.appendChild(fact('first', visibleText(c.first)));
  facts.appendChild(fact('second', visibleText(c.second)));
  card.appendChild(facts);
  return card;
}

/** A refusal on the card it is about, as the server said it. */
function dualRefusal(msg, err) {
  msg.className = 'msg bad';
  if (admStepUpRefused(err) || !err) {
    setMsg(msg, 'Not done: it needs a sign-in from the last 15 minutes. Press '
      + 'the button again and confirm it is you.');
  } else if (err instanceof ApiError) {
    setMsg(msg, closeClause(err.detail || err.title));
  } else {
    fail(err);
  }
}

async function proposeDualChange(change, justification, msg, btn) {
  const why = String(justification || '').trim();
  if (!why) {
    msg.className = 'msg bad';
    setMsg(msg, 'Say why, for the Security officer who countersigns: it is '
      + 'the only thing they have to work from. Keep case details out of it.');
    return;
  }
  btn.disabled = true;
  try {
    const out = await withStepUp(DUAL_STEP_UP_WHY, () => api(
      '/admin/dual-control/changes',
      { method: 'POST', json: Object.assign({}, change, { justification: why }) }));
    if (!out) {
      dualRefusal(msg, null);
      return;
    }
    const warned = out.warnings || [];
    const text = warned.length
      ? 'Proposed, with a warning. ' + warned.map(asSentence).join(' ')
      : 'Proposed. ' + countOf(Number(out.approvers_notified) || 0,
        'Security officer was', 'Security officers were')
        + ' asked to countersign it. Nothing changes until it is '
        + 'countersigned and you apply it.';
    DUAL.notes.set(out.id, { text: text, kind: warned.length ? 'warn' : 'ok' });
    dualSay(text, warned.length ? 'warn' : 'ok');
    if (btn === $('dual-pair-btn')) {
      $('dual-pair-form').reset();
      setMsg(msg, '');
    }
    await loadDualControl();
  } catch (err) {
    dualRefusal(msg, err);
  } finally {
    btn.disabled = false;
  }
}

async function decideDualChange(req, approve, noteText, msg, btn) {
  btn.disabled = true;
  try {
    const out = await withStepUp(DUAL_STEP_UP_WHY, () => api(
      '/approvals/' + encodeURIComponent(req.id) + '/decide',
      { method: 'POST', json: { approve: approve,
                                note: String(noteText || '').trim() || null } }));
    if (!out) {
      dualRefusal(msg, null);
      return;
    }
    const warned = out.warnings || [];
    const text = (approve
      ? 'Countersigned. Its proposer can now apply it.'
      : 'Refused. It cannot be decided again.')
      + (warned.length ? ' ' + warned.map(asSentence).join(' ') : '');
    DUAL.notes.set(req.id, { text: text, kind: warned.length ? 'warn' : 'ok' });
    dualSay(text, warned.length ? 'warn' : 'ok');
    await loadDualControl();
    await loadAdminAccess();
    paintDualBadge();
  } catch (err) {
    dualRefusal(msg, err);
  } finally {
    btn.disabled = false;
  }
}

async function applyDualChange(req, msg, btn) {
  const effect = (req.preview && req.preview.effect) || 'this change';
  if (!window.confirm('Apply this change?\n\n' + effect + '\n\nIt takes effect '
      + 'at once for the whole deployment, and the countersignature is spent.')) {
    return;
  }
  btn.disabled = true;
  try {
    const out = await withStepUp(DUAL_STEP_UP_WHY, () => api(
      '/admin/dual-control/changes/' + encodeURIComponent(req.id) + '/apply',
      { method: 'POST' }));
    if (!out) {
      dualRefusal(msg, null);
      return;
    }
    dualSay('Applied: ' + visibleText(out.effect) + '.', 'ok');
    await loadDualControl();
  } catch (err) {
    dualRefusal(msg, err);
  } finally {
    btn.disabled = false;
  }
}

async function withdrawDualChange(req, msg, btn) {
  if (!window.confirm('Withdraw this change?\n\n'
      + ((req.preview && req.preview.effect) || '') + '\n\nA withdrawn change '
      + 'stays in the record and cannot be reinstated.')) return;
  btn.disabled = true;
  try {
    const out = await withStepUp(DUAL_STEP_UP_WHY, () => api(
      '/approvals/' + encodeURIComponent(req.id) + '/withdraw',
      { method: 'POST' }));
    if (!out) {
      dualRefusal(msg, null);
      return;
    }
    dualSay('Withdrawn.', 'ok');
    await loadDualControl();
  } catch (err) {
    dualRefusal(msg, err);
  } finally {
    btn.disabled = false;
  }
}

/** The subtab's count of changes waiting for this account's
 *  countersignature, from GET /admin/access. */
export function paintDualBadge() {
  const badge = $('adm-dual-badge');
  const n = ADM.dualAwaiting || 0;
  badge.textContent = n ? String(n) : '';
  badge.title = n ? countOf(n, 'change waits', 'changes wait')
    + ' for your countersignature' : '';
  show(badge, n > 0);
}
