/* A case's lookups and its routing. */

import {
  $, ApiError, agree, caseChanged, caseToken, clear, countOf, el, fmtTime, opts, setMsg, show,
  state, visibleText,
} from './core.js';
import { api, cpath } from './api.js';
import { listPending, listRefused, refusalText } from './failures.js';
import { caseCan } from './caseview.js';
import { prefField } from './inbox.js';
import { renderList } from './shared.js';
import { withStepUp } from './keys.js';
import { PRV_EXPOSURE_CHIP } from './providers.js';
import { selectAdminSub, showAdmin } from './admin.js';

/* --- a case's lookups -------------------------------------------------------
 *
 * Vendor text is attacker-influenced (a Shodan banner is whatever a scanned
 * server said): every answer renders through el() and visibleText, and
 * nothing is innerHTML.
 */
const LOOKUP = { providers: null, caseId: null };

export async function loadLookupProviders() {
  if (!state.caseId) return;
  LOOKUP.caseId = state.caseId;
  try {
    const got = await api(cpath('/lookups/providers'));
    if (LOOKUP.caseId === state.caseId) LOOKUP.providers = got.providers || [];
  } catch (_err) {
    LOOKUP.providers = [];
  }
}

function lookupProvidersFor(selectorType) {
  return (LOOKUP.providers || []).filter((p) => p.can_request
    && p.operations.some((op) => op.selector_types.includes(selectorType)));
}

/** "Look up" beside a selector, when a provider offers its type. */
export function lookupButton(item, s) {
  if (!s.id || !lookupProvidersFor(s.selector_type).length) return;
  const b = el('button', 'btn ghost small case-write', 'Look up');
  b.type = 'button';
  b.addEventListener('click', () => {
    const open = item.querySelector('.lookup-panel');
    if (open) { open.remove(); return; }
    item.appendChild(lookupPanel(s));
  });
  item.appendChild(b);
}

function lookupAvailabilityWords(a) {
  if (a.state === 'LIMITED') return 'Limited: queued sends start at ' + fmtTime(a.until);
  if (a.state === 'COOLING_DOWN') return 'Cooling down until ' + fmtTime(a.until);
  if (a.state === 'LOCKED') return 'Locked by the provider: an administrator must '
    + 'replace its key';
  return 'Available now';
}

function lookupPanel(s) {
  const panel = el('div', 'card lookup-panel');
  const providers = lookupProvidersFor(s.selector_type);
  const msg = el('p', 'msg');
  msg.setAttribute('role', 'status');
  msg.hidden = true;
  const answer = el('div', 'lookup-answer');
  let chosen = providers[0];
  const extra = el('div', 'stack');
  const send = el('button', 'btn small case-write', '');
  send.type = 'button';
  const queue = el('input');
  queue.type = 'checkbox';
  const authoriser = el('select', 'select');
  const note = el('input');
  note.type = 'text';
  note.maxLength = 2000;
  const paint = async () => {
    clear(extra);
    const op = chosen.operations.find((o) => o.selector_types.includes(s.selector_type));
    extra.appendChild(el('p', 'help', chosen.consequence));
    extra.appendChild(el('p', 'muted small', lookupAvailabilityWords(chosen.availability)
      + '. Ceiling TLP:' + chosen.classification_ceiling + '.'));
    if (chosen.signoff_required) {
      extra.appendChild(prefField('Who signs it off', authoriser));
      extra.appendChild(prefField('Why it should go', note));
      const who = await api(cpath('/lookups/authorisers'));
      opts(authoriser, (who.authorisers || []).map((a) => [a.id, a.name]));
      extra.appendChild(el('p', 'help', 'Nothing is sent until they sign this off in '
        + 'the product. The request lapses after 24 hours if they do not.'));
      send.textContent = 'Ask for a sign-off';
    } else {
      extra.appendChild(prefField('If the provider is at its limit, queue it', queue,
        'control'));
      send.textContent = 'Look up on ' + chosen.display_name;
    }
    send.dataset.operation = op ? op.key : '';
  };
  const picker = el('div', 'stack');
  providers.forEach((p, i) => {
    const r = el('input');
    r.type = 'radio';
    r.name = 'lookup-provider-' + s.id;
    r.checked = i === 0;
    r.addEventListener('change', () => { chosen = p; paint(); });
    const lab = el('label', 'field inline');
    lab.appendChild(r);
    lab.appendChild(el('span', 'label', p.display_name));
    lab.appendChild(el('span', 'chip ' + PRV_EXPOSURE_CHIP[p.exposure_level],
      p.exposure_level));
    picker.appendChild(lab);
  });
  send.addEventListener('click', async () => {
    send.disabled = true;
    setMsg(msg, '');
    try {
      const got = await api(cpath('/lookups'), { method: 'POST', json: {
        provider_id: chosen.id, operation: send.dataset.operation,
        subject: { kind: 'SELECTOR', selector_id: s.id },
        confirm_exposure: chosen.exposure_level,
        authorised_by: chosen.signoff_required ? authoriser.value || null : null,
        authorisation_note: chosen.signoff_required ? note.value.trim() : null,
        queue_if_limited: !chosen.signoff_required && queue.checked } });
      renderLookupAnswer(answer, got);
    } catch (err) {
      msg.className = 'msg bad';
      setMsg(msg, refusalText(err, 'Nothing was sent.'));
    } finally {
      send.disabled = false;
    }
  });
  panel.appendChild(picker);
  panel.appendChild(extra);
  panel.appendChild(send);
  panel.appendChild(msg);
  panel.appendChild(answer);
  if (chosen) paint();
  return panel;
}

const LOOKUP_WITHHELD = 'The answer is labelled above your clearance and is not shown.';

/** The answer, or why there is none, in words. */
function renderLookupAnswer(box, got) {
  clear(box);
  if (got.notice) { box.appendChild(el('p', 'help', got.notice)); return; }
  if (got.not_before) {
    box.appendChild(el('p', 'help', 'Queued: sends after ' + fmtTime(got.not_before)));
    return;
  }
  const r = got.result;
  if (r && r.withheld) {
    box.appendChild(el('p', 'help warn', LOOKUP_WITHHELD));
    return;
  }
  if (!r) {
    box.appendChild(el('p', 'why', got.detail || (got.lookup && got.lookup.error_detail)
      || 'The provider did not answer.'));
    return;
  }
  renderLookupResult(box, r);
}

/** One stored answer (GET .../lookups/results/{id}): its outcome and
 *  summary through el() and visibleText only (a vendor's text is whatever
 *  a scanned server said), what it raised in Triage, and File as exhibit
 *  for a caller who may upload. */
function renderLookupResult(box, r) {
  clear(box);
  if (r.purged) {
    box.appendChild(el('p', 'help', 'Retention emptied this answer on the case\'s '
      + 'schedule. The record that it was asked and answered stays.'));
    return;
  }
  const words = { FOUND: 'Found', NOT_FOUND: 'Not found', UNREADABLE: 'Could not be read' };
  box.appendChild(el('p', 'row-title', (words[r.outcome] || 'Answered') + ', fetched '
    + fmtTime(r.fetched_at) + ' from ' + visibleText(r.provider || 'the provider')));
  for (const [k, v] of Object.entries(r.summary || {})) {
    if (v === null || v === undefined) continue;
    box.appendChild(el('div', 'mono small', k + ': ' + visibleText(
      typeof v === 'string' ? v : JSON.stringify(v))));
  }
  const raised = r.proposals_raised || 0;
  box.appendChild(el('p', 'help', countOf(raised, 'proposal', 'proposals')
    + ' raised in Triage.'));
  if (r.findings_total > r.findings_proposed) {
    const more = r.findings_total - r.findings_proposed;
    box.appendChild(el('p', 'muted small', countOf(more, 'more finding was',
      'more findings were') + ' not proposed.'));
  }
  if (r.filed_evidence_id) {
    box.appendChild(el('p', 'muted small', 'Filed as an exhibit.'));
    return;
  }
  if (!caseCan(state.caseRec, 'evidence.upload')) return;
  const file = el('button', 'btn ghost small case-write', 'File as exhibit');
  file.type = 'button';
  file.title = 'Keep the answer as it came back, as an exhibit of this case. An '
    + 'exhibit is locked for the retention period.';
  const msg = el('p', 'msg');
  msg.setAttribute('role', 'status');
  msg.hidden = true;
  file.addEventListener('click', async () => {
    file.disabled = true;
    try {
      await api(cpath('/lookups/results/' + r.id + '/file'), { method: 'POST' });
      msg.className = 'msg ok';
      setMsg(msg, 'Filed as an exhibit of this case.');
      file.remove();
    } catch (err) {
      msg.className = 'msg bad';
      setMsg(msg, refusalText(err, 'Nothing was filed.'));
      file.disabled = false;
    }
  });
  box.appendChild(file);
  box.appendChild(msg);
}

/** "Show answer" beside a lookup or a proposal raised from one: reads the
 *  stored answer when pressed, never before (a reader who never asks to
 *  see it leaves no read of it). */
export function lookupAnswerToggle(resultId) {
  const wrap = el('div', 'lookup-toggle');
  const btn = el('button', 'btn ghost small', 'Show answer');
  btn.type = 'button';
  const view = el('div', 'lookup-answer');
  view.hidden = true;
  btn.addEventListener('click', async (e) => {
    e.stopPropagation();
    if (!view.hidden) {
      show(view, false);
      btn.textContent = 'Show answer';
      return;
    }
    btn.disabled = true;
    const token = caseToken();
    try {
      const r = await api(cpath('/lookups/results/' + resultId));
      if (caseChanged(token)) return;
      renderLookupResult(view, r);
    } catch (err) {
      clear(view);
      view.appendChild(el('p', 'why', err instanceof ApiError && err.status === 404
        ? 'The answer is not shown to you: its labels are above what you may read.'
        : refusalText(err, 'The answer could not be read.')));
    } finally {
      btn.disabled = false;
    }
    show(view, true);
    btn.textContent = 'Hide answer';
  });
  wrap.appendChild(btn);
  wrap.appendChild(view);
  return wrap;
}

export async function loadCaseLookups() {
  const token = caseToken();
  listPending('lk-list', 'lk-empty');
  try {
    const [mine, all, batches] = await Promise.all([
      api(cpath('/lookups/awaiting-signoff')), api(cpath('/lookups')),
      api(cpath('/lookups/batches'))]);
    if (caseChanged(token)) return;
    renderList('lk-signoff', 'lk-signoff-empty', mine.lookups, lookupSignoffRow);
    renderList('lk-list', 'lk-empty', all.lookups, lookupRow);
    const box = $('lk-batches');
    clear(box);
    for (const b of batches.batches) box.appendChild(batchRow(b));
    await loadLookupProviders();
    opts($('lk-plan-provider'), (LOOKUP.providers || [])
      .filter((p) => p.exposure_level === 'NONE').map((p) => [p.id, p.display_name]));
  } catch (err) {
    listRefused('lk-empty', refusalText(err, 'The lookups could not be read.'));
  }
}

function lookupRow(l) {
  const row = el('div', 'card row-card compact');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', l.provider));
  head.appendChild(el('span', 'chip ' + PRV_EXPOSURE_CHIP[l.exposure_level],
    l.exposure_level));
  head.appendChild(el('span', 'chip subtle', l.state));
  row.appendChild(head);
  const f = el('div', 'facts');
  f.appendChild(el('span', 'mono small', l.selector_type + ' ' + visibleText(l.value)));
  f.appendChild(el('span', 'muted small', 'asked by ' + l.requested_by_name + ' '
    + fmtTime(l.requested_at)));
  if (l.withheld) f.appendChild(el('span', 'muted small', 'answer withheld: above your '
    + 'clearance'));
  else if (l.outcome) f.appendChild(el('span', 'muted small', l.outcome));
  if (l.proposals_raised) {
    f.appendChild(el('span', 'muted small', countOf(l.proposals_raised, 'proposal',
      'proposals') + ' raised'));
  }
  row.appendChild(f);
  if (l.refusal) row.appendChild(el('p', 'why', l.refusal));
  if (l.error_detail) row.appendChild(el('p', 'why', l.error_detail));
  if (l.state === 'QUEUED' && l.not_before) {
    row.appendChild(el('p', 'muted small', 'Queued: sends after ' + fmtTime(l.not_before)));
  }
  // The answer, for whoever may read it.
  if (l.result_id && !l.withheld) row.appendChild(lookupAnswerToggle(l.result_id));
  if (l.yours && (l.state === 'AWAITING_SIGNOFF' || l.state === 'QUEUED')) {
    const b = el('button', 'btn ghost small', 'Cancel');
    b.type = 'button';
    b.addEventListener('click', async () => {
      const reason = window.prompt('Why cancel it?');
      if (!reason) return;
      try {
        await api(cpath('/lookups/' + l.id + '/cancel'), { method: 'POST',
          json: { reason: reason } });
        loadCaseLookups();
      } catch (err) {
        setMsg($('lk-msg'), refusalText(err, 'Nothing was cancelled.'));
      }
    });
    row.appendChild(b);
  }
  return row;
}

function lookupSignoffRow(l) {
  const row = lookupRow(l);
  row.appendChild(el('p', 'help', l.consequence || ''));
  if (l.authorisation_note) row.appendChild(el('p', 'why', l.authorisation_note));
  row.appendChild(el('p', 'muted small', 'Lapses ' + fmtTime(l.signoff_expires_at)));
  const answer = el('div', 'lookup-answer');
  const act = (label, approve) => {
    const b = el('button', 'btn small case-write', label);
    b.type = 'button';
    b.addEventListener('click', async () => {
      b.disabled = true;
      try {
        const got = await withStepUp('A sign-off sends case material out, so it '
          + 'needs a sign-in from the last 15 minutes.',
        () => api(cpath('/lookups/' + l.id + '/sign-off'), { method: 'POST',
          json: { approve: approve } }));
        if (got) renderLookupAnswer(answer, got);
        loadCaseLookups();
      } catch (err) {
        setMsg($('lk-msg'), refusalText(err, 'Nothing was sent.'));
      } finally {
        b.disabled = false;
      }
    });
    row.appendChild(b);
  };
  act('Sign off', true);
  act('Decline', false);
  row.appendChild(answer);
  return row;
}

function batchRow(b) {
  const row = el('div', 'card row-card compact');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', b.provider + ', ' + b.operation));
  if (b.cancelled_at) head.appendChild(el('span', 'chip subtle', 'cancelled'));
  row.appendChild(head);
  const states = Object.entries(b.states || {}).map(([k, v]) => v + ' ' + k.toLowerCase());
  row.appendChild(el('p', 'muted small', 'asked by ' + b.requested_by + ' '
    + fmtTime(b.requested_at) + ': ' + states.join(', ')));
  if (b.note) row.appendChild(el('p', 'why', b.note));
  /* Cancel stops the sends still queued; what was sent stays sent. Offered where the server
     takes it: the requester or a lead investigator. */
  if (b.can_cancel) {
    const cancel = el('button', 'btn ghost small', 'Cancel the queued sends');
    cancel.type = 'button';
    cancel.addEventListener('click', async () => {
      const reason = window.prompt('Why cancel what is still queued?');
      if (!reason) return;
      cancel.disabled = true;
      try {
        const got = await api(cpath('/lookups/batches/' + b.id + '/cancel'),
          { method: 'POST', json: { reason: reason } });
        setMsg($('lk-msg'), countOf(got.cancelled, 'queued lookup was',
          'queued lookups were') + ' cancelled. Nothing already sent is recalled.');
        loadCaseLookups();
      } catch (err) {
        setMsg($('lk-msg'), refusalText(err, 'Nothing was cancelled.'));
        cancel.disabled = false;
      }
    });
    row.appendChild(cancel);
  }
  return row;
}

/** The plan, in words and numbers, before anything is queued: what would
 *  go, what is already answered, what is refused and why, when the sends
 *  start and end, and what the provider's exposure means.
 *  Queue posts the digest this card rendered, so a plan that changed since
 *  is refused rather than sent. `ask` is {provider_id, operation,
 *  selection}. Shared by Records, Lookups and the inspector's Look up all. */
async function renderLookupPlan(card, ask) {
  clear(card);
  try {
    const plan = await api(cpath('/lookups/plan'), { method: 'POST', json: ask });
    const head = el('div', 'row-head');
    head.appendChild(el('span', 'row-title', plan.summary));
    head.appendChild(el('span', 'chip ' + PRV_EXPOSURE_CHIP[plan.exposure_level],
      plan.exposure_level));
    card.appendChild(head);
    card.appendChild(el('p', 'help', plan.consequence));
    const a = plan.availability || {};
    if (a.last_send_estimate && plan.to_send) {
      card.appendChild(el('p', 'help', 'Sends start at ' + fmtTime(a.first_send_at)
        + '; at the provider\'s limits the last is expected by '
        + fmtTime(a.last_send_estimate) + '.'));
    }
    for (const r of plan.refused.slice(0, 20)) {
      card.appendChild(el('p', 'muted small', r.detail));
    }
    if (plan.refused.length > 20) {
      card.appendChild(el('p', 'muted small', countOf(plan.refused.length - 20,
        'more refusal is', 'more refusals are') + ' not listed.'));
    }
    if (!plan.to_send && !plan.cached) return;
    const note = el('input');
    note.type = 'text';
    note.maxLength = 2000;
    card.appendChild(prefField('Why these should go', note));
    const go = el('button', 'btn small case-write', 'Queue them');
    go.type = 'button';
    go.addEventListener('click', async () => {
      go.disabled = true;
      try {
        const got = await api(cpath('/lookups/batches'), { method: 'POST', json: {
          provider_id: ask.provider_id, operation: ask.operation,
          selection: ask.selection, confirm_exposure: plan.exposure_level,
          note: note.value.trim(), plan_digest: plan.plan_digest } });
        card.appendChild(el('p', 'help', countOf(got.queued, 'lookup is', 'lookups are')
          + ' queued.'));
        go.remove();
        if (state.tab === 'governance') loadCaseLookups();
      } catch (err) {
        card.appendChild(el('p', 'why', refusalText(err, 'Nothing was queued.')));
        go.disabled = false;
      }
    });
    card.appendChild(go);
  } catch (err) {
    card.appendChild(el('p', 'why', refusalText(err, 'The plan could not be made.')));
  }
}

async function planLookups(e) {
  e.preventDefault();
  const card = $('lk-plan-card');
  clear(card);
  const provider = $('lk-plan-provider').value;
  const type = $('lk-plan-type').value.trim();
  const p = (LOOKUP.providers || []).find((x) => x.id === provider);
  const op = p && p.operations.find((o) => o.selector_types.includes(type));
  if (!p || !op) {
    card.appendChild(el('p', 'why', 'Choose a provider that looks up that type.'));
    show(card, true);
    return;
  }
  show(card, true);
  await renderLookupPlan(card, { provider_id: provider, operation: op.key,
                                 selection: { selector_type: type } });
}

/** "Look up all" beside an entity's selectors: every
 *  selector of that entity, planned against one of your own instances
 *  (NONE), since a batch never goes to a vendor or the public. Offered
 *  only when such a provider looks up one of its types. */
export function lookupAllButton(box, list) {
  const nodeId = list.length && list[0].node_id;
  if (!nodeId) return;
  const types = new Set(list.map((s) => s.selector_type));
  const choices = [];
  for (const p of (LOOKUP.providers || [])) {
    if (!p.can_request || p.exposure_level !== 'NONE') continue;
    for (const op of p.operations) {
      if (op.selector_types.some((t) => types.has(t))) {
        choices.push([p.id + '|' + op.key, p.display_name + ': ' + op.description]);
      }
    }
  }
  if (!choices.length) return;
  const b = el('button', 'btn ghost small case-write', 'Look up all');
  b.type = 'button';
  b.title = 'Plan a lookup of every selector of this entity on your own instance. '
    + 'Nothing is sent until you queue the plan.';
  b.addEventListener('click', () => {
    const open = box.querySelector('.lookup-all');
    if (open) { open.remove(); return; }
    const panel = el('div', 'card lookup-panel lookup-all');
    const pick = el('select', 'select');
    opts(pick, choices);
    panel.appendChild(prefField('Provider and lookup', pick));
    const card = el('div', 'lookup-answer');
    const preview = el('button', 'btn small', 'Preview');
    preview.type = 'button';
    preview.addEventListener('click', () => {
      const [providerId, operation] = pick.value.split('|');
      renderLookupPlan(card, { provider_id: providerId, operation: operation,
                               selection: { node_id: nodeId } });
    });
    panel.appendChild(preview);
    panel.appendChild(card);
    box.appendChild(panel);
  });
  box.appendChild(b);
}

/* --- the case record: keep this case out of Jira ---------------------------- */

export async function renderCaseRouting(rec) {
  const box = $('case-routing');
  if (!box) return;
  const owner = !!rec && caseCan(rec, 'case.update');
  show(box, owner);
  if (!owner) return;
  setMsg($('case-routing-msg'), '');
  try {
    const got = await api(cpath('/notify-routing'));
    const j = got.jira;
    $('case-routing-jira').checked = j.blocked;
    $('case-routing-reason').value = j.reason || '';
    $('case-routing-status').textContent = (j.destination
      ? 'Jira on ' + j.destination.host + ', project ' + j.destination.project_key
        + ', is ' + j.destination.state.toLowerCase() + '.'
      : 'Jira is not set up on this deployment.')
      + (j.issues ? ' ' + countOf(j.issues, 'Jira issue has', 'Jira issues have')
        + ' already been raised about this case; keeping it out now does not '
        + 'remove ' + agree(j.issues, 'it', 'them') + '.' : '');
  } catch (_err) {
    show(box, false);
  }
}

async function saveCaseRouting() {
  const msg = $('case-routing-msg');
  try {
    const got = await api(cpath('/notify-routing'), { method: 'PUT', json: {
      jira_blocked: $('case-routing-jira').checked,
      reason: $('case-routing-reason').value.trim() || null } });
    msg.className = 'msg ok';
    setMsg(msg, got.jira.blocked ? 'Kept out of Jira.' : 'Jira may receive work '
      + 'items about this case.');
  } catch (err) {
    msg.className = 'msg bad';
    setMsg(msg, refusalText(err, 'Nothing was saved.'));
  }
}

export function initCaseRouting() {
  if ($('case-routing-save')) $('case-routing-save').addEventListener('click', saveCaseRouting);
  if ($('lk-plan')) $('lk-plan').addEventListener('submit', planLookups);
  if ($('lk-refresh')) $('lk-refresh').addEventListener('click', loadCaseLookups);
  if ($('inbox-ledger-go')) {
    $('inbox-ledger-go').addEventListener('click', () => {
      showAdmin().then(() => { if (selectAdminSub) selectAdminSub('integrations'); });
    });
  }
}
