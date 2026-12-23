/* Dual control approvals and reversing a merge. */

import {
  $, ApiError, caseChanged, caseToken, countOf, el, fmtTime, shortId, state, typeName,
  visibleText,
} from './core.js';
import { api, cpath, fail, inlineProblem } from './api.js';
import { banner, listPending, listRefused, refusalText, showLoadFailure } from './failures.js';
import { invalidateAnalytics, reloadAll } from './projection.js';
import { refreshWaiting } from './inbox.js';
import { asSentence } from './comms.js';
import {
  LIFT_CASE_OPERATION, LIFT_EXHIBIT_OPERATION, MERGE_OPERATION, RELAX_OPERATION,
  applyRelaxApproval, loadCasePolicy,
} from './merge.js';
import { fact, renderList } from './shared.js';

/* --- Dual control ------------------------------------------------------
 *
 * Requests are listed with their payload rather than a summary: an approval authorises one
 * execution of exact parameters, so an approver who cannot see them is signing a description.
 */
export async function loadApprovals() {
  if (!state.caseId) return;
  loadCasePolicy();   // the switch above the list
  const wanted = $('apr-state').value;
  const token = caseToken();
  listPending('apr-list', 'apr-empty');
  try {
    const q = new URLSearchParams({ limit: '100' });
    if (wanted) q.set('state', wanted);
    const body = await api(cpath('/approvals') + '?' + q.toString());
    if (caseChanged(token)) return;
    const rows = body.approvals || [];
    renderList('apr-list', 'apr-empty', rows, approvalRow);
    $('apr-counts').textContent = rows.length
      ? countOf(rows.length, 'request', 'requests') : '';
    if (!rows.length) {
      $('apr-empty').textContent = wanted
        ? 'No ' + wanted.toLowerCase() + ' requests in this case.'
        : 'No approval requests in this case.';
    }
    focusApprovalTarget();
  } catch (err) {
    if (caseChanged(token)) return;
    renderList('apr-list', 'apr-empty', [], approvalRow);
    $('apr-counts').textContent = '';
    if (err instanceof ApiError && (err.status === 403 || err.status === 404)) {
      listRefused('apr-empty', refusalText(
        err, 'Approvals need case.read on this case.'));
      return;
    }
    /* Beside the line, not in it: written in, it would outlive the failure. */
    showLoadFailure('apr-empty', 'The approval requests', err, loadApprovals);
  }
}

/** The request a notification's Open was for, brought into view and marked once the list has
 *  drawn. Consumed once: a later reload does not jump again. */
function focusApprovalTarget() {
  const id = state.approvalTarget;
  if (!id) return;
  state.approvalTarget = null;
  const card = $('apr-' + id);
  if (!card) {
    banner('That request is not in this list',
      'It may have been decided, withdrawn or expired since the '
      + 'notification. Set Show to All to find it.', 'warn');
    return;
  }
  card.classList.add('is-highlighted');
  card.scrollIntoView({ block: 'center' });
  card.focus({ preventScroll: true });
}

/** An entity a merge names: label and type from the server, or a plain
 *  statement that this approver cannot see it. */
function approvalEntity(subject, id) {
  if (subject && subject.label) {
    return '"' + visibleText(subject.label) + '" (' + typeName(subject.node_type) + ')';
  }
  return 'entity ' + shortId(id) + ', which you cannot see';
}

/** What a request asks for, in words, with the entities named (the server resolves those this
 *  approver may see) and the direction written out, so dual control is never a blind click. The
 *  exact parameters are printed beneath: an approval authorises one execution of those. */
function approvalTitle(a) {
  const p = a.payload || {};
  if (a.operation === MERGE_OPERATION && p.source_node_id && p.target_node_id) {
    const s = a.subjects || {};
    return 'Merge ' + approvalEntity(s.source, p.source_node_id) + ' INTO '
      + approvalEntity(s.target, p.target_node_id);
  }
  // The case's own switch, in the words the policy block uses.
  if (a.operation === RELAX_OPERATION) {
    return 'Stop requiring a second signature on merges in this case';
  }
  // A hold's lift names what it releases: the exhibit by its title, which the server sends to a
  // reader cleared for it, the only one shown the request.
  if (a.operation === LIFT_EXHIBIT_OPERATION) {
    const exhibit = (a.subjects || {}).exhibit;
    return 'Lift the legal hold on exhibit ' + (exhibit && exhibit.title
      ? '"' + visibleText(exhibit.title) + '"' : shortId(p.evidence_id));
  }
  if (a.operation === LIFT_CASE_OPERATION) return 'Lift the legal hold on this case';
  return visibleText(a.operation_description || a.operation);
}

/** The consequence: for a merge, which entity leaves the live graph; for a hold's lift, what a
 *  purge may then do. */
function approvalConsequence(a) {
  const p = a.payload || {};
  if (a.operation === LIFT_EXHIBIT_OPERATION || a.operation === LIFT_CASE_OPERATION) {
    return 'Once lifted, what it governs follows the case\'s retention date again and a purge '
      + 'may destroy what is past it.';
  }
  if (a.operation !== MERGE_OPERATION || !p.source_node_id) return '';
  const s = (a.subjects || {}).source;
  const who = s && s.label ? '"' + visibleText(s.label) + '"'
    : 'The first entity';
  return who + ' leaves the live graph and its ties move to the surviving entity.';
}

function approvalRow(a) {
  const card = el('div', 'card row-card');
  card.id = 'apr-' + a.id;
  card.tabIndex = -1;
  const head = el('div', 'row-head');
  const title = approvalTitle(a);
  head.appendChild(el('span', 'row-title', title));
  /* `is_expired` is derived, never stored (migration 0028 has no EXPIRED state and no sweeper).
     A PENDING request past its expiry cannot be acted on, so it is not shown as pending. */
  const dead = a.state === 'PENDING' && a.is_expired;
  head.appendChild(el('span', 'chip ' + (
    a.state === 'APPROVED' ? 'ok'
      : (a.state === 'REJECTED' || a.state === 'WITHDRAWN') ? 'bad'
        : dead ? 'warn' : ''), dead ? 'EXPIRED' : a.state));
  if (a.consumed_at) {
    const chip = el('span', 'chip small', 'spent');
    chip.title = 'Already used. An approval authorises ONE execution of '
               + 'the parameters it was raised over.';
    head.appendChild(chip);
  }
  /* A pending request nobody was told about says so, or the requester waits on a signature
     from someone who does not exist or never heard. */
  if (a.state === 'PENDING' && !dead && a.approvers_notified === 0) {
    const chip = el('span', 'chip warn', 'no approver notified');
    chip.title = 'Nobody else on this case both holds the permission this '
      + 'operation needs and is cleared to read the request, so nobody was '
      + 'told. Assign one, or ask a colleague directly.';
    head.appendChild(chip);
  }
  card.appendChild(head);

  const consequence = approvalConsequence(a);
  if (consequence) card.appendChild(el('p', 'help', consequence));
  card.appendChild(el('p', null, visibleText(a.justification)));

  const mine = a.requested_by === state.userId;
  const facts = el('div', 'facts');
  const asker = mine ? 'you'
    : (a.requested_by_name ? visibleText(a.requested_by_name)
      : 'account ' + shortId(a.requested_by));
  facts.appendChild(fact('requested by', asker));
  facts.appendChild(fact('requested', fmtTime(a.requested_at)));
  facts.appendChild(fact('expires', fmtTime(a.expires_at)));
  if (a.decided_at) {
    facts.appendChild(fact('decided by',
      a.decided_by_name ? visibleText(a.decided_by_name)
        : 'account ' + shortId(a.decided_by)));
    facts.appendChild(fact('decided', fmtTime(a.decided_at)));
  }
  card.appendChild(facts);

  /* The exact parameters, not a summary of them, on a line of their own
     under the operation's key. */
  card.appendChild(el('p', 'help', 'Exact parameters of ' + a.operation + ':'));
  const payload = el('p', 'mono small');
  payload.textContent = Object.entries(a.payload || {})
    .map(([k, v]) => k + '=' + visibleText(String(v))).join('  ');
  card.appendChild(payload);
  if (a.decision_note) {
    card.appendChild(el('p', 'help', 'Note: ' + visibleText(a.decision_note)));
  }

  if (a.state === 'PENDING' && !dead) {
    /* A colleague who has not yet held case.update on the case for the window is told the
       rule and the date before they press Approve; Reject stays available, as everywhere. */
    if (a.signer_block && !mine) {
      card.appendChild(el('p', 'help', visibleText(a.signer_block.reason)));
    }
    card.appendChild(approvalActions(a, title, asker, mine));
  }

  /* An APPROVED, unspent merge approval is executable from here -- which
     is the whole point of the surface. Without it the analyst holds a
     signature and still has no way to spend it. Only the requester may
     spend it (approvals.py: consuming is the requester's job). */
  if (a.state === 'APPROVED' && !a.consumed_at && !a.is_expired
      && a.operation === MERGE_OPERATION && mine) {
    const run = el('button', 'btn small case-write', 'Execute merge');
    run.type = 'button';
    run.addEventListener('click', async () => {
      run.disabled = true;
      try {
        await api(cpath('/merges'), {
          method: 'POST', json: { approval_request_id: a.id },
        });
        invalidateAnalytics();
        await reloadAll();
        loadApprovals();
        banner('Merged under dual control',
               'The approval is now spent and cannot be reused.', 'info');
      } catch (err) {
        run.disabled = false;
        if (err instanceof ApiError) inlineProblem($('apr-counts'), err);
        else fail(err);
      }
    });
    card.appendChild(run);
  }
  /* An approved lift is spent from the hold itself, with the written reason the lift asks for:
     the exhibit's card or the case header's Hold button. */
  if (a.state === 'APPROVED' && !a.consumed_at && !a.is_expired && mine
      && (a.operation === LIFT_EXHIBIT_OPERATION || a.operation === LIFT_CASE_OPERATION)) {
    card.appendChild(el('p', 'help', a.operation === LIFT_EXHIBIT_OPERATION
      ? 'Approved. Lift the hold from the exhibit\'s card under Evidence, with a written '
        + 'reason; the approval is spent once.'
      : 'Approved. Lift the hold with the Hold button in the case header, with a written '
        + 'reason; the approval is spent once.'));
  }
  /* An approved relax is spent from its own row by the one who asked, like Execute merge. It
     is governance, so it carries no `case-write` and works on a closed case. */
  if (a.state === 'APPROVED' && !a.consumed_at && !a.is_expired
      && a.operation === RELAX_OPERATION && mine) {
    const off = el('button', 'btn small', 'Stop requiring it now');
    off.type = 'button';
    off.addEventListener('click', () => applyRelaxApproval(a, off));
    card.appendChild(off);
  }
  return card;
}

/** Approve and Reject for everyone but the requester; Withdraw for the
 *  requester alone, behind a confirmation.
 *
 *  This mirrors the server, which allows Withdraw only for `requested_by` and never lets a
 *  requester approve their own request. Withdraw cannot be undone. */
function approvalActions(a, title, asker, mine) {
  const actions = el('div', 'row-actions');
  /* A merge's decision is a content write the read-only gate refuses on
     a closed case, so it is marked `case-write` for applyCaseReadOnly;
     a case.delete decision and Withdraw are governance and stay live. */
  const write = a.operation === MERGE_OPERATION ? ' case-write' : '';
  if (!mine) {
    for (const [label, approve] of [['Approve', true], ['Reject', false]]) {
      const b = el('button', 'btn small' + (approve ? '' : ' danger-text') + write, label);
      b.type = 'button';
      if (approve && a.signer_block) {
        b.disabled = true;
        b.title = visibleText(a.signer_block.reason);
      }
      b.addEventListener('click', async () => {
        const note = window.prompt(
          label + ' this request?\n\n' + title + '\nRequested by ' + asker
          + '\n\n' + a.justification
          + '\n\nA note is recorded with the decision.');
        if (note === null) return;
        b.disabled = true;
        try {
          const out = await api(cpath('/approvals/' + a.id + '/decide'), {
            method: 'POST', json: { approve: approve, note: note || null },
          });
          loadApprovals();
          refreshWaiting();
          /* The decision's reach, which this discarded as well: "the
             requester was not notified" is theirs to act on. */
          const warned = (out && out.warnings) || [];
          if (warned.length) {
            banner((approve ? 'Approved' : 'Rejected') + ', with a warning',
              warned.map(asSentence).join(' '), 'warn');
          }
        } catch (err) {
          b.disabled = false;
          /* The self-approval refusal arrives here, and it is a RULE
             rather than a fault -- so it is stated, not bannered as an
             error the analyst did something wrong to cause. */
          if (err instanceof ApiError) inlineProblem($('apr-counts'), err);
          else fail(err);
        }
      });
      actions.appendChild(b);
    }
  } else {
    actions.appendChild(el('span', 'muted small',
      'Your request: somebody else on the case must decide it.'));
    const w = el('button', 'btn ghost small', 'Withdraw');
    w.type = 'button';
    w.title = 'Take back this request. It cannot be reinstated; a new '
      + 'request would be needed.';
    w.addEventListener('click', async () => {
      if (!window.confirm('Withdraw this request?\n\n' + title
          + '\n\nA withdrawn request cannot be reinstated. It stays listed '
          + 'as withdrawn, and a merge would need a new request.')) return;
      w.disabled = true;
      try {
        await api(cpath('/approvals/' + a.id + '/withdraw'), { method: 'POST' });
        loadApprovals();
        refreshWaiting();
      } catch (err) {
        w.disabled = false;
        if (err instanceof ApiError) inlineProblem($('apr-counts'), err);
        else fail(err);
      }
    });
    actions.appendChild(w);
  }
  return actions;
}

export async function reverseMerge(m) {
  const reason = window.prompt('Why is this merge being reversed?');
  if (reason === null) return;
  if (!reason.trim()) {
    banner('A reversal needs a reason', 'It is recorded permanently.', 'warn');
    return;
  }
  try {
    await api(cpath('/merges/' + m.id + '/reverse'), {
      method: 'POST', json: { reason: reason.trim() },
    });
    invalidateAnalytics();
    await reloadAll();
    banner('Merge reversed',
           'Every tie is back at its original endpoints and the entity has ' +
           'returned to the graph.', 'info');
  } catch (err) { fail(err); }
}
