/* Oversight: minimisation gaps. */

import { $, ApiError, clear, countOf, el, fmtTime, show, tlpChip, visibleText } from './core.js';
import { api } from './api.js';
import { refusalText } from './failures.js';
import { caseStatusChip } from './cases.js';
import { fact } from './shared.js';

/* --- Oversight: minimisation gaps (decision 231) ------------------------
 *
 * The cases whose conversations nobody assigned can minimise, for a holder of
 * comms.minimise.oversee, the Security officer, who holds no case content. A row is the case's
 * code, its status, the highest TLP the conversations need and counts: never a conversation, a
 * platform, a compartment or a name. The case's Lead investigator assigns a cleared colleague, so
 * nothing here acts. Mounted by `showAdmin` after the other Oversight sections.
 */
let minimisationGaps = null;

let minimisationGapsGen = 0;

/** Called by `showAdmin`. Appended on every visit, as the two-person changes are, so it stays
 *  last; hidden and emptied for an account that may not see it, so a later sign-in on the same
 *  page never inherits the last officer's list. */
export function showMinimisationGaps(canSee) {
  if (!minimisationGaps) minimisationGaps = buildMinimisationGaps();
  $('view-admin').appendChild(minimisationGaps);
  show(minimisationGaps, canSee);
  if (canSee) {
    loadMinimisationGaps();
  } else {
    minimisationGapsGen += 1;
    clear($('mgap-list'));
    $('mgap-counts').textContent = '';
  }
}

function buildMinimisationGaps() {
  const box = el('section', 'pane mgap-review');
  box.id = 'mgap-review';
  box.setAttribute('aria-label', 'Minimisation gaps');
  box.hidden = true;
  box.appendChild(el('h2', 'h-sm', 'Minimisation gaps'));
  const head = el('div', 'pane-head');
  const refresh = el('button', 'btn', 'Refresh');
  refresh.type = 'button';
  refresh.id = 'mgap-refresh';
  refresh.addEventListener('click', () => loadMinimisationGaps());
  head.appendChild(refresh);
  const counts = el('span', 'muted small');
  counts.id = 'mgap-counts';
  head.appendChild(counts);
  box.appendChild(head);
  const list = el('div', 'rows');
  list.id = 'mgap-list';
  box.appendChild(list);
  const empty = el('p', 'empty', MGAP_NONE);
  empty.id = 'mgap-empty';
  empty.hidden = true;
  box.appendChild(empty);
  return box;
}

const MGAP_NONE = 'No case has a conversation that nobody assigned can minimise.';

async function loadMinimisationGaps() {
  const gen = ++minimisationGapsGen;
  const list = $('mgap-list');
  const empty = $('mgap-empty');
  let body;
  try {
    body = await api('/admin/minimisation-gaps');
  } catch (err) {
    if (gen !== minimisationGapsGen) return;
    clear(list);
    $('mgap-counts').textContent = '';
    empty.textContent = err instanceof ApiError
      ? refusalText(err, 'The list needs comms.minimise.oversee.')
      : 'The minimisation gaps could not be read. The list is not known to be empty.';
    show(empty, true);
    return;
  }
  if (gen !== minimisationGapsGen) return;
  clear(list);
  const cases = body.cases || [];
  for (const c of cases) list.appendChild(minimisationGapRow(c));
  const total = Number(body.count) || cases.length;
  $('mgap-counts').textContent = countOf(total, 'case', 'cases')
    + (body.truncated ? ', the first ' + cases.length + ' shown' : '');
  empty.textContent = MGAP_NONE;
  show(empty, !cases.length);
}

function minimisationGapRow(c) {
  const card = el('div', 'card row-card');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title mono', visibleText(c.case_code)));
  head.appendChild(caseStatusChip(c.status));
  head.appendChild(tlpChip(c.highest_tlp));
  card.appendChild(head);
  const facts = el('div', 'facts');
  facts.appendChild(fact('conversations', c.conversations));
  if (c.closed_at) {
    facts.appendChild(fact('closed', fmtTime(c.closed_at)));
    facts.appendChild(fact('days since closed', c.days_since_closed));
  }
  facts.appendChild(fact('Lead investigators assigned', c.leads_assigned));
  facts.appendChild(fact('cleared Lead investigators elsewhere',
    c.eligible_elsewhere));
  card.appendChild(facts);
  return card;
}
