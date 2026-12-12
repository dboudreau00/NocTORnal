/* YARA review. */

import { $, ApiError, clear, countOf, el, fmtTime, setMsg, show, visibleText } from './core.js';
import { api } from './api.js';
import { refusalText } from './failures.js';
import { fact } from './shared.js';
import { withStepUp } from './keys.js';
import { personFact } from './samples.js';
import { BUILD_WORDS } from './rules.js';

/* ── Oversight: YARA rule sets to activate ──────────────────────────────
 *
 * The Security Officer activates a version somebody else sponsored, and
 * writes down the licence clearance when the source asks for review. The
 * list is built by the Lab code and mounted by `showAdmin` beside the
 * preserved samples, as that list is; it shows which set and version, its
 * labels, sponsor, licence and build, and never a rule.
 */
let yaraReview = null;

let yaraReviewGen = 0;

export function showYaraReview(canSee) {
  if (!yaraReview) yaraReview = buildYaraReview();
  const view = $('view-admin');
  if (yaraReview.parentNode !== view) view.appendChild(yaraReview);
  show(yaraReview, canSee);
  if (canSee) {
    loadYaraReview();
  } else {
    yaraReviewGen += 1;
    clear($('yara-list'));
    $('yara-counts').textContent = '';
  }
}

function buildYaraReview() {
  const box = el('section', 'pane yara-review');
  box.id = 'yara-review';
  box.setAttribute('aria-label', 'YARA rule sets to activate');
  box.hidden = true;
  box.appendChild(el('h2', 'h-sm', 'YARA rule sets to activate'));
  box.appendChild(el('p', 'help',
    'A lab member uploads or adopts a version; you activate it, and nobody '
    + 'may activate a version they sponsored. When the source asks for its '
    + 'licence to be reviewed, write down the clearance you are relying on: '
    + 'it is kept with the activation and in the audit trail. Activating '
    + 'does not rescan samples already held.'));
  const head = el('div', 'pane-head');
  const refresh = el('button', 'btn', 'Refresh');
  refresh.type = 'button';
  refresh.addEventListener('click', () => loadYaraReview());
  head.appendChild(refresh);
  const counts = el('span', 'muted small');
  counts.id = 'yara-counts';
  head.appendChild(counts);
  box.appendChild(head);
  const list = el('div', 'rows');
  list.id = 'yara-list';
  box.appendChild(list);
  const empty = el('p', 'empty', 'Nothing awaits activation.');
  empty.id = 'yara-empty';
  empty.hidden = true;
  box.appendChild(empty);
  return box;
}

async function loadYaraReview() {
  const gen = ++yaraReviewGen;
  const list = $('yara-list');
  const empty = $('yara-empty');
  let body;
  try {
    body = await api('/samples/yara/pending');
  } catch (err) {
    if (gen !== yaraReviewGen) return;
    clear(list);
    $('yara-counts').textContent = '';
    empty.textContent = err instanceof ApiError
      ? refusalText(err, 'The list needs sample.yara.activate and a fresh '
        + 'second factor.')
      : 'The rule sets could not be read. The list is not known to be empty.';
    show(empty, true);
    return;
  }
  if (gen !== yaraReviewGen) return;
  clear(list);
  const waiting = body.waiting || [];
  const active = body.active || [];
  const openBySet = new Set(active.map((a) => a.ruleset_id));
  for (const v of waiting) {
    list.appendChild(yaraPendingRow(v, body.you, openBySet.has(v.ruleset_id)));
  }
  for (const a of active) list.appendChild(yaraActiveRow(a));
  $('yara-counts').textContent = countOf(waiting.length, 'version awaits',
    'versions await') + ' activation; ' + countOf(active.length,
    'rule set is', 'rule sets are') + ' active';
  empty.textContent = 'Nothing awaits activation and nothing is active.';
  show(empty, !waiting.length && !active.length);
}

function yaraPendingRow(v, you, hasOpen) {
  const card = el('div', 'card row-card');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', v.display_name + ' v' + v.version));
  head.appendChild(el('span', 'chip tlp-' + v.classification, v.classification));
  for (const c of v.compartments || []) head.appendChild(el('span', 'chip compartment', c));
  head.appendChild(el('span', 'chip' + (v.licence_review_required ? ' warn' : ''),
    visibleText(v.licence) + (v.licence_review_required ? ' (review)' : '')));
  const build = v.build || {};
  const words = BUILD_WORDS[build.status] || [String(build.status || ''), 'chip'];
  head.appendChild(el('span', words[1], words[0]));
  card.appendChild(head);
  const facts = el('div', 'facts');
  if (v.needs_adoption) {
    facts.appendChild(fact('sponsor', 'imported, not yet adopted by a lab member',
      'warn'));
  } else {
    facts.appendChild(personFact('sponsor', v.sponsor_name, v.sponsor_email));
  }
  facts.appendChild(fact('uploaded', fmtTime(v.uploaded_at)));
  facts.appendChild(fact('files', countOf(v.file_count, 'rule file', 'rule files')));
  card.appendChild(facts);
  const msg = el('p', 'msg');
  msg.hidden = true;
  if (v.sponsor_id && v.sponsor_id === you) {
    card.appendChild(el('p', 'help', 'You uploaded or adopted this version; '
      + 'somebody else has to activate it.'));
    return card;
  }
  if (v.needs_adoption) {
    card.appendChild(el('p', 'help', 'A lab member must adopt it in the '
      + 'Lab\'s Rules tab before it can be activated.'));
    return card;
  }
  let ack = null;
  if (v.licence_review_required) {
    ack = el('textarea', 'input');
    ack.rows = 3;
    ack.placeholder = 'the clearance you are relying on, and who gave it';
    const f = el('label', 'field');
    f.appendChild(el('span', 'label', 'Licence clearance'));
    f.appendChild(ack);
    card.appendChild(f);
  }
  let replace = null;
  if (hasOpen) {
    replace = el('input');
    replace.type = 'checkbox';
    const rl = el('label', 'field inline check');
    rl.appendChild(replace);
    rl.appendChild(el('span', 'label', 'Replace the version active now'));
    card.appendChild(rl);
  }
  const go = el('button', 'btn primary', 'Activate');
  go.type = 'button';
  go.addEventListener('click', async () => {
    if (ack && ack.value.trim().length <= 20) {
      setMsg(msg, 'Write down the clearance, in more than 20 characters.');
      msg.className = 'msg bad';
      ack.focus();
      return;
    }
    go.disabled = true;
    let out;
    try {
      out = await withStepUp('Activating a rule set needs a sign-in from the '
        + 'last 15 minutes.', () => api('/samples/yara/versions/'
        + encodeURIComponent(v.version_id) + '/activate', { method: 'POST',
        json: { licence_acknowledgement: ack ? ack.value.trim() : null,
          replace_open: !!(replace && replace.checked) } }));
    } catch (err) {
      setMsg(msg, refusalText(err, ''));
      msg.className = 'msg bad';
      go.disabled = false;
      return;
    }
    go.disabled = false;
    if (out !== null) loadYaraReview();
  });
  card.appendChild(go);
  card.appendChild(msg);
  return card;
}

function yaraActiveRow(a) {
  const card = el('div', 'card row-card');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', a.display_name + ' v' + a.version));
  head.appendChild(el('span', 'chip ok', 'active since ' + fmtTime(a.activated_at)));
  head.appendChild(el('span', 'chip tlp-' + a.classification, a.classification));
  card.appendChild(head);
  const facts = el('div', 'facts');
  facts.appendChild(personFact('activated by', a.activated_by_name,
    a.activated_by_email));
  card.appendChild(facts);
  const reason = el('input', 'input');
  reason.type = 'text';
  reason.placeholder = 'why it is being switched off';
  reason.setAttribute('aria-label', 'Why it is being switched off');
  const msg = el('p', 'msg');
  msg.hidden = true;
  const off = el('button', 'btn danger', 'Deactivate');
  off.type = 'button';
  off.addEventListener('click', async () => {
    if (reason.value.trim().length < 10) {
      setMsg(msg, 'Say why, in at least 10 characters.');
      msg.className = 'msg bad';
      reason.focus();
      return;
    }
    off.disabled = true;
    let out;
    try {
      out = await withStepUp('Deactivating a rule set needs a sign-in from the '
        + 'last 15 minutes.', () => api('/samples/yara/versions/'
        + encodeURIComponent(a.version_id) + '/deactivate', { method: 'POST',
        json: { reason: reason.value.trim() } }));
    } catch (err) {
      setMsg(msg, refusalText(err, ''));
      msg.className = 'msg bad';
      off.disabled = false;
      return;
    }
    off.disabled = false;
    if (out !== null) loadYaraReview();
  });
  const row = el('div', 'row audit-actions');
  row.appendChild(reason);
  row.appendChild(off);
  card.appendChild(row);
  card.appendChild(msg);
  return card;
}
