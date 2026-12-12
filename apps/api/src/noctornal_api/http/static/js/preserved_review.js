/* Preserved sample review. */

import { $, ApiError, clear, el, fmtTime, show } from './core.js';
import { api } from './api.js';
import { fact } from './shared.js';
import { humanBytes } from './samples.js';
import { authorisationRow, authoriseForm, smpRefusal } from './sample_send.js';

/* ── the Security Officer's preserved samples ──────────────────────────
 *
 * SECURITY_OFFICER holds no sample.read, because Security Officers read no case content, and
 * is assigned to no case, so the officer's list lives on the deployment view `showAdmin`
 * opens from the case list, beside the break-glass review queue, and reads
 * GET /samples/preserved under the officer's own verb. It shows what an authorisation is
 * about (which sample, where it is held, which case code, who has been authorised) and
 * nothing of the sample's content.
 */
let preservedReview = null;

let preservedReviewGen = 0;

/** Called by `showAdmin`. Mounts the list on the deployment view for an
 *  account that may review, and hides it for one that may not, so a later
 *  sign-in on the same page never inherits the last officer's list. */
export function showPreservedReview(canSee) {
  if (!preservedReview) preservedReview = buildPreservedReview();
  const view = $('view-admin');
  if (preservedReview.parentNode !== view) view.appendChild(preservedReview);
  show(preservedReview, canSee);
  if (canSee) {
    loadPreservedReview();
  } else {
    preservedReviewGen += 1;
    clear($('pres-list'));
    $('pres-counts').textContent = '';
  }
}

function buildPreservedReview() {
  /* `pane` for the layout the deployment view already gives the accounts
     pane (`.admin-view > .pane`), so this list needs no stylesheet rule of
     its own. */
  const box = el('section', 'pane preserved-review');
  box.id = 'preserved-review';
  box.setAttribute('aria-label', 'Preserved samples');
  box.hidden = true;
  box.appendChild(el('h2', 'h-sm', 'Preserved samples'));
  box.appendChild(el('p', 'help',
    'Rejected samples held in the preservation store under a legal hold. '
    + 'A lead investigator who needs one back asks you; you authorise that '
    + 'one person for that one sample, in writing, for at most 30 days, and '
    + 'they retrieve it themselves as an encrypted archive. You see which '
    + 'sample and where it is held, never its contents or the case file.'));
  const head = el('div', 'pane-head');
  const refresh = el('button', 'btn', 'Refresh');
  refresh.type = 'button';
  refresh.id = 'pres-refresh';
  refresh.addEventListener('click', () => loadPreservedReview());
  head.appendChild(refresh);
  const counts = el('span', 'muted small');
  counts.id = 'pres-counts';
  head.appendChild(counts);
  box.appendChild(head);
  const list = el('div', 'rows');
  list.id = 'pres-list';
  box.appendChild(list);
  const empty = el('p', 'empty', 'Nothing is preserved.');
  empty.id = 'pres-empty';
  empty.hidden = true;
  box.appendChild(empty);
  return box;
}

async function loadPreservedReview() {
  const gen = ++preservedReviewGen;
  const list = $('pres-list');
  const empty = $('pres-empty');
  let body;
  try {
    body = await api('/samples/preserved');
  } catch (err) {
    if (gen !== preservedReviewGen) return;
    clear(list);
    $('pres-counts').textContent = '';
    empty.textContent = err instanceof ApiError
      ? smpRefusal(err, 'The list needs sample.preserved.authorise and a '
        + 'fresh second factor.')
      : 'The preserved samples could not be read. The list is not known '
        + 'to be empty.';
    show(empty, true);
    return;
  }
  if (gen !== preservedReviewGen) return;
  const rows = body.samples || [];
  clear(list);
  for (const s of rows) list.appendChild(preservedReviewRow(s));
  $('pres-counts').textContent = rows.length + ' preserved';
  empty.textContent = 'Nothing is preserved.';
  show(empty, !rows.length);
}

function preservedReviewRow(s) {
  const card = el('div', 'card row-card');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title',
    'Sample ' + s.sha256.slice(0, 16) + '…'));
  const auths = s.authorisations || [];
  const live = auths.filter((a) => a.live).length;
  head.appendChild(el('span', 'chip' + (live ? ' ok' : ''),
    live ? live + ' live' : 'none live'));
  if (s.legal_hold) head.appendChild(el('span', 'chip flag', 'legal hold'));
  card.appendChild(head);

  const facts = el('div', 'facts');
  facts.appendChild(fact('case', s.case_code || 'not attached to a case'));
  facts.appendChild(fact('preserved', fmtTime(s.preserved_at)));
  facts.appendChild(fact('size', humanBytes(s.byte_size)));
  facts.appendChild(fact('label', s.classification));
  card.appendChild(facts);
  for (const [k, v] of [['SHA-256', s.sha256], ['object', s.preserved_key]]) {
    const line = el('div', 'hash-line');
    line.appendChild(el('span', 'fact-k', k));
    line.appendChild(el('code', 'mono selectable', v));
    card.appendChild(line);
  }

  const msg = el('p', 'msg');
  msg.hidden = true;
  const reload = () => loadPreservedReview();
  /* A sample that matched prohibited-content screening is released only outside the product,
     on counsel's instruction: its authorisations are void and nothing here authorises or
     revokes. */
  if (s.screening_match) {
    card.appendChild(el('p', 'help warn', 'Void: matched prohibited-content '
      + 'screening. Released only outside this product, on counsel\'s '
      + 'instruction.'));
    for (const a of auths) card.appendChild(authorisationRow(s, a, msg, null));
    card.appendChild(msg);
    return card;
  }
  if (!auths.length) {
    card.appendChild(el('p', 'muted small', 'Nobody has been authorised to '
      + 'retrieve this sample.'));
  } else {
    const list = el('div', 'rows');
    for (const a of auths) list.appendChild(authorisationRow(s, a, msg, reload));
    card.appendChild(list);
  }
  card.appendChild(authoriseForm(s, msg, reload));
  card.appendChild(msg);
  return card;
}
