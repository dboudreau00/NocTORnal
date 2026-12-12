/* Merge candidates, the merge panel and the case's merge policy. */

import {
  $, ApiError, caseChanged, caseToken, clear, countOf, el, fmtTime, onCaseSwitch, opts, setMsg,
  show, state, typeName,
} from './core.js';
import { api, cpath, fail, inlineProblem } from './api.js';
import { banner, closeClause, refusalText } from './failures.js';
import { selectTab } from './cases.js';
import { invalidateAnalytics, reloadAll } from './projection.js';
import { labelOf, selectNode } from './inspector.js';
import { caseCan } from './caseview.js';
import { asSentence } from './comms.js';
import { loadApprovals, reverseMerge } from './approvals.js';
import { withStepUp } from './keys.js';

/* =====================================================================
 * ENTITY RESOLUTION
 *
 * Merging is the operation most likely to quietly corrupt a case (docs/01), so the control says
 * what it will do before it does it, names which record loses, and every merge stays listed with
 * a one-click reversal beside it. Only same-type entities are offered: merging a persona into a
 * person is an attribution carrying a confidence (invariant 2), which the server refuses.
 * `labelOf` is the inspector's: keep it one declaration.
 * ===================================================================== */

/** A label reduced to its letters and digits, lower case: "Harrow_Skua2",
 *  "harrow skua 2" and "HARROW-SKUA2" agree. Looser than the create
 *  check's fold on purpose: this orders a list the analyst is already
 *  choosing from, and a false lead costs one glance. Pure. */
function mergeKey(label) {
  return String(label || '').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, '');
}

/** Same-type candidates, likely matches first. Pure, for test_inspector_entry_ui.py. */
function mergeCandidates(node, nodes) {
  const key = mergeKey(node.label);
  const all = nodes.filter((n) => n.id !== node.id && n.node_type === node.node_type)
    .sort((a, b) => a.label.localeCompare(b.label, undefined,
      { numeric: true, sensitivity: 'base' }));
  const likely = key ? all.filter((n) => mergeKey(n.label) === key) : [];
  return { likely: likely, rest: all.filter((n) => !likely.includes(n)) };
}

export function renderMergePanel(node) {
  const select = $('merge-target');
  const { likely, rest } = mergeCandidates(node, state.nodes);
  const count = likely.length + rest.length;
  const head = count
    ? 'Choose the surviving entity'
    : 'No other ' + typeName(node.node_type) + ' in this case';
  opts(select, [['', head]], '');
  for (const [label, group] of [['Likely the same (the label matches)', likely],
    ['Every other ' + typeName(node.node_type), rest]]) {
    if (!group.length) continue;
    const og = el('optgroup');
    og.label = label;
    for (const n of group) {
      const o = el('option', null, n.label);
      o.value = n.id;
      og.appendChild(o);
    }
    select.appendChild(og);
  }
  const candidates = likely.concat(rest);
  select.disabled = candidates.length === 0;
  $('merge-run').disabled = candidates.length === 0;
  setMsg($('merge-error'), '');
  loadMergeHistory(node.id);
}

async function loadMergeHistory(nodeId) {
  const box = $('merge-history');
  clear(box);
  try {
    const data = await api(cpath('/merges'));
    const mine = (data.merges || []).filter(
      (m) => m.source_node_id === nodeId || m.target_node_id === nodeId);
    if (!mine.length) return;
    box.appendChild(el('h4', 'h-sm', 'Merge history'));
    for (const m of mine) {
      const item = el('div', 'sel-item');
      const isSource = m.source_node_id === nodeId;
      const other = isSource ? m.target_node_id : m.source_node_id;
      const top = el('div');
      top.appendChild(el('span', 'chip' + (m.is_live ? '' : ' stale'),
                         m.is_live ? 'LIVE' : 'REVERSED'));
      top.appendChild(document.createTextNode(
        (isSource ? ' merged INTO ' : ' absorbed ') + labelOf(other)));
      item.appendChild(top);
      item.appendChild(el('div', 'muted small',
        m.reason + ' \u00b7 ' + countOf(m.edges_repointed, 'tie', 'ties')
        + ' moved \u00b7 ' +
        fmtTime(m.merged_at)));
      if (m.reversal_reason) {
        item.appendChild(el('div', 'muted small',
                            'reversed: ' + m.reversal_reason));
      }
      if (m.is_live) {
        const undo = el('button', 'btn small', 'Reverse');
        undo.type = 'button';
        undo.title = 'Restore every tie to its original endpoints and bring ' +
                     'the losing entity back into the graph.';
        undo.addEventListener('click', () => reverseMerge(m));
        item.appendChild(undo);
      }
      box.appendChild(item);
    }
  } catch (err) {
    if (!(err instanceof ApiError && err.status === 403)) fail(err);
  }
}

export async function runMerge() {
  const sel = state.selection;
  if (!sel || sel.kind !== 'node') return;
  const targetId = $('merge-target').value;
  if (!targetId) {
    setMsg($('merge-error'), 'Choose the surviving entity.');
    return;
  }
  const losing = labelOf(sel.id), surviving = labelOf(targetId);
  /* Naming BOTH records and the direction, because the commonest merge
     mistake is doing it backwards and noticing weeks later. */
  const reason = window.prompt(
    'Merge "' + losing + '" INTO "' + surviving + '".\n\n' +
    '"' + losing + '" leaves the live graph and its ties move to "' +
    surviving + '". This is reversible, and the reason is recorded ' +
    'permanently.\n\nWhy are these the same entity?');
  if (reason === null) return;
  if (!reason.trim()) {
    setMsg($('merge-error'), 'A merge must say why: it is the operation ' +
           'most likely to quietly corrupt a case.');
    return;
  }
  try {
    await api(cpath('/merges'), {
      method: 'POST',
      json: { source_node_id: sel.id, target_node_id: targetId,
              reason: reason.trim() },
    });
    invalidateAnalytics();
    await reloadAll();
    selectNode(targetId);
    banner('Merged', '"' + losing + '" now redirects to "' + surviving +
           '". Reverse it from the entity resolution panel if this was wrong.',
           'info');
  } catch (err) {
    /* Dual control is a refusal with a next step, not a fault: the router answers 409 when the
       case has the switch on and no approval was supplied. Offer to raise a request carrying the
       same reason just typed: the approver signs the reason, and a merge recorded with another
       reason would make the audit log say something nobody agreed to. */
    if (err instanceof ApiError && err.status === 409
        && /approval/i.test(err.detail || err.title || '')) {
      /* The server's own sentence first: it says whether the case or the whole deployment asks
         for the signature. */
      const ask = window.confirm(
        closeClause(err.detail || 'This case requires a second signature '
          + 'on merges') + '\n\n' +
        'Raise an approval request for merging "' + losing + '" into "' +
        surviving + '"?\n\nIt will carry the reason you just gave. Somebody '
        + 'other than you must approve it, and it can then be executed once '
        + 'from Triage → Dual control.');
      if (!ask) return;
      try {
        const raised = await api(cpath('/approvals'), {
          method: 'POST',
          json: {
            /* The server's catalogue key, NOT a display name. `approvals.py`
               keys OPERATIONS by 'node.merge'; sending 'MERGE' 400s with
               "unknown operation". */
            operation: MERGE_OPERATION,
            payload: { source_node_id: sel.id, target_node_id: targetId,
                       reason: reason.trim(), basis_selector_id: null },
            justification: reason.trim(),
          },
        });
        selectTab('triage');
        loadApprovals();
        banner(approvalRaisedTitle(raised), approvalRaisedText(raised),
               (raised && (raised.warnings || []).length) ? 'warn' : 'info');
      } catch (raiseErr) {
        if (raiseErr instanceof ApiError) {
          inlineProblem($('merge-error'), raiseErr);
        } else { fail(raiseErr); }
      }
      return;
    }
    if (err instanceof ApiError) inlineProblem($('merge-error'), err);
    else fail(err);
  }
}

/** The banner after raising a request, with the server's reach in it: the reply's `warnings`
 *  say when no approver was notified because nobody else on the case holds the permission and
 *  the clearance, or the merge would wait on a signature from nobody. */
function approvalRaisedTitle(raised) {
  const warned = (raised && raised.warnings) || [];
  return warned.length ? 'Approval requested, but nobody was told'
    : 'Approval requested';
}

export function approvalRaisedText(raised) {
  const warned = (raised && raised.warnings) || [];
  if (warned.length) {
    return warned.map(asSentence).join(' ') + ' The request is listed under '
      + 'Triage, Dual control, marked "no approver notified".';
  }
  const n = raised && typeof raised.approvers_notified === 'number'
    ? raised.approvers_notified : null;
  return 'Nobody has approved it yet. '
    + (n ? countOf(n, 'approver was', 'approvers were') + ' notified. ' : '')
    + 'It is listed under Triage, Dual control, and you cannot decide your '
    + 'own request.';
}

/** The server's catalogue key for a merge approval: a contract with `approvals.py`, not a label,
 *  named once because raising a request and offering Execute merge must both use it.
 *  `test_ui_invariants.py` asserts it against `approvals.py`.
 */
export const MERGE_OPERATION = 'node.merge';

/* --- The case's merge switch -----------------------------------------------
 *
 * `PUT /cases/{id}/policy` turns a case's second signature on merges on and off, drawn here above
 * the approvals it produces. Turning it on is one signature. Turning it off takes a second Lead
 * investigator on the case: this raises a `case.policy.relax` request for the switch as it
 * stands (its epoch), the other lead decides it below, and the one who asked applies it from its
 * row. Under a deployment that requires a second signature on every merge (Administration,
 * Two-person controls), a case cannot turn it off at all. Governance, so it stays live on a
 * closed case.
 */
export const RELAX_OPERATION = 'case.policy.relax';

/** The catalogue's keys for a hold's lift (decision 229), a contract with `approvals.py` named once
 *  for the approvals pane and the hold controls; `test_hold_controls_ui.py` holds them to it. */
export const LIFT_EXHIBIT_OPERATION = 'legal_hold.lift_exhibit';

export const LIFT_CASE_OPERATION = 'legal_hold.lift_case';

export const LIFT_DOCUMENT_OPERATION = 'legal_hold.lift_document';

/** What a lift takes, said wherever one is offered. One line, as the console's tests read it. */
export const LIFT_TAKES = 'Lifting needs a written reason, a sign-in from the last 15 minutes and a second person cleared for the same material.';

/** The last policy read, for the relax request's epoch. */
let casePolicy = null;

export async function loadCasePolicy() {
  if (!state.caseId) return;
  const token = caseToken();
  try {
    const p = await api(cpath('/policy'));
    if (caseChanged(token)) return;
    casePolicy = p;
    paintCasePolicy(p);
  } catch (err) {
    if (caseChanged(token)) return;
    casePolicy = null;
    $('apr-policy-text').textContent = refusalText(err,
      'The merge policy of this case could not be read.');
    show($('apr-policy-btn'), false);
    show($('apr-policy-relax'), false);
  }
}

/** The sentence and the one button, by what is in force and who is asking. */
function paintCasePolicy(p) {
  const text = $('apr-policy-text');
  const btn = $('apr-policy-btn');
  show($('apr-policy-relax'), false);
  if (p.dual_control_merge_mode === 'ALWAYS') {
    text.textContent = 'Every merge on this deployment needs a second '
      + 'signature. Administration sets this, and a case cannot turn it off.';
    show(btn, false);
    return;
  }
  const may = caseCan(state.caseRec, 'case.update');
  if (p.dual_control_merge) {
    let said = 'Merges in this case need a second signature.';
    if (may && !p.relax_signers) {
      /* Somebody else holds the permission but has not held it for the window yet, so say when,
         not "name a deputy". */
      if (p.relax_next_eligible) {
        said += ' Nobody else on this case can approve turning that off yet: '
          + 'the second person must have held case.update on the case for '
          + countOf(p.relax_seasoning_days, 'day', 'days') + ', and the first '
          + 'colleague who does is eligible from '
          + fmtTime(p.relax_next_eligible) + '.';
      } else {
        said += ' Nobody else on this case can approve turning that off: '
          + 'name a deputy first.';
      }
    }
    text.textContent = said;
    btn.textContent = 'Stop requiring it';
    btn.dataset.action = 'relax';
    show(btn, may && p.relax_signers > 0);
    return;
  }
  text.textContent = 'Merges in this case take one signature.';
  btn.textContent = 'Require a second signature';
  btn.dataset.action = 'require';
  show(btn, may);
}

function casePolicyMsg(text, kind) {
  const msg = $('apr-policy-msg');
  msg.className = 'msg' + (kind ? ' ' + kind : '');
  setMsg(msg, text);
}

/** On is one signature, behind the step-up the route asks for. */
async function setCaseMergePolicy() {
  const btn = $('apr-policy-btn');
  btn.disabled = true;
  try {
    const out = await withStepUp('Changing the merge policy needs a sign-in '
      + 'from the last 15 minutes.', () => api(cpath('/policy'), {
      method: 'PUT', json: { dual_control_merge: true } }));
    if (!out) {
      casePolicyMsg('Not changed: it needs a sign-in from the last 15 '
        + 'minutes.', 'warn');
      return;
    }
    casePolicy = out;
    paintCasePolicy(out);
    casePolicyMsg('Merges in this case now need a second signature.', 'ok');
  } catch (err) {
    casePolicyMsg(refusalText(err, 'Changing the merge policy needs the '
      + 'case.update permission on this case.'), 'bad');
  } finally {
    btn.disabled = false;
  }
}

/** Off takes a second Lead investigator: ask for one, bound to the switch
 *  as it stands. */
async function raiseRelaxRequest() {
  const why = $('apr-policy-just').value.trim();
  if (!why) {
    casePolicyMsg('Say why merges here no longer need two people: it is what '
      + 'the other Lead investigator decides on.', 'bad');
    return;
  }
  if (!casePolicy) return;
  const btn = $('apr-policy-send');
  btn.disabled = true;
  try {
    const raised = await api(cpath('/approvals'), {
      method: 'POST',
      json: {
        operation: RELAX_OPERATION,
        payload: { setting: 'dual_control_merge', from: true, to: false,
                   epoch: casePolicy.dual_control_merge_epoch },
        justification: why,
      },
    });
    $('apr-policy-just').value = '';
    show($('apr-policy-relax'), false);
    casePolicyMsg(approvalRaisedText(raised),
      (raised && (raised.warnings || []).length) ? 'warn' : 'ok');
    loadApprovals();
  } catch (err) {
    casePolicyMsg(refusalText(err, 'Asking to turn it off needs the '
      + 'case.update permission on this case.'), 'bad');
  } finally {
    btn.disabled = false;
  }
}

/** The approved request spent on the switch it was raised for. Only the
 *  one who asked may, once (approvals.py: consuming is the requester's). */
export async function applyRelaxApproval(a, btn) {
  btn.disabled = true;
  try {
    const out = await withStepUp('Changing the merge policy needs a sign-in '
      + 'from the last 15 minutes.', () => api(cpath('/policy'), {
      method: 'PUT', json: { dual_control_merge: false,
                             approval_request_id: a.id } }));
    if (!out) {
      btn.disabled = false;
      return;
    }
    casePolicy = out;
    paintCasePolicy(out);
    loadApprovals();
    banner('Merges take one signature again',
      'The approval is now spent and cannot be reused.', 'info');
  } catch (err) {
    btn.disabled = false;
    if (err instanceof ApiError) inlineProblem($('apr-counts'), err);
    else fail(err);
  }
}

export function initCasePolicy() {
  $('apr-policy-btn').addEventListener('click', () => {
    if ($('apr-policy-btn').dataset.action === 'require') {
      setCaseMergePolicy();
      return;
    }
    show($('apr-policy-relax'), true);
    $('apr-policy-just').focus();
  });
  $('apr-policy-send').addEventListener('click', raiseRelaxRequest);
}

/** Registers what this module hooks into the case switch, once every module is loaded. */
export function registerMerge() {
  onCaseSwitch(() => {
    casePolicy = null;
    $('apr-policy-text').textContent = '';
    show($('apr-policy-btn'), false);
    show($('apr-policy-relax'), false);
    setMsg($('apr-policy-msg'), '');
  });
}
