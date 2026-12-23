/* The custody chain check and retention rule confirmation. */

import {
  $, ApiError, agree, clear, countOf, dayCount, el, fmtTime, opts, plainName, setMsg,
} from './core.js';
import { api, fail } from './api.js';
import { refusalText } from './failures.js';
import { loadRetention } from './retention.js';

/* --- the custody chain -------------------------------------------------
 *
 * `core.evidence_custody` is the second tamper-evident ledger, hash-chained by migration 0024
 * (FRE 902(13)-(14)), and it is the record produced to a court. It is one chain across every
 * exhibit, so `evidence_id` narrows what is reported, not what is checked. The server says so
 * in `caveat` and this renders it verbatim: a scoped pass must not read like a completeness
 * pass.
 */
export function wireCustodyVerify() {
  const btn = $('btn-custody-verify');
  if (!btn) return;
  btn.addEventListener('click', async () => {
    const box = $('custody-verdict');
    const scope = $('custody-evidence-id').value.trim();
    clear(box);
    btn.disabled = true;
    box.appendChild(el('p', 'help', 'recomputing…'));
    let r;
    try {
      r = await api('/audit/custody/verify'
        + (scope ? '?evidence_id=' + encodeURIComponent(scope) : ''));
    } catch (err) {
      clear(box);
      /* Same treatment as the audit verdict: a 403 is the expected answer
         for most accounts, and `refusalText` puts the SERVER's reason first
         so an inactive account is not told it lacks a permission it holds. */
      if (err instanceof ApiError && err.status === 403) {
        box.appendChild(el('p', 'help warn', refusalText(err,
          'Verifying custody needs audit.read: the '
          + 'administrator configures, the officer audits.')));
      } else if (err instanceof ApiError && err.status === 422) {
        box.appendChild(el('p', 'help warn', refusalText(err,
          'That is not a valid exhibit id.')));
      } else { fail(err); }
      btn.disabled = false;
      return;
    }
    btn.disabled = false;
    clear(box);
    box.appendChild(custodyVerdict(r));
  });
}

/** Render one custody report.
 *
 *  `intact && checked > 0`, exactly as the audit verdict computes it: an exhibit with no
 *  custody rows answers "intact, 0 checked", which is an absence of history, not a clean one.
 *  Forks and the genesis count stay out of the verdict chip, as the server keeps them: a fork
 *  means the chain cannot be linearised, a second genesis row means the trigger was bypassed.
 */
function custodyVerdict(r) {
  const ok = r.intact && r.checked > 0;
  const card = el('div', 'card');
  card.appendChild(el('span', 'chip ' + (ok ? 'good' : 'bad'),
    r.checked === 0 ? 'NOTHING TO CHECK' : (r.intact ? 'INTACT' : 'BROKEN')));
  const span = (r.first_id === null || r.first_id === undefined)
    ? '' : ' · id ' + r.first_id + ' to ' + r.last_id;
  card.appendChild(el('p', 'help',
    r.checked.toLocaleString() + ' custody '
    + agree(r.checked, 'row', 'rows') + ' checked' + span
    + (r.scoped ? ' · scoped to one exhibit' : ' · whole ledger')));
  if (r.caveat) card.appendChild(el('p', 'help warn', r.caveat));
  /* The newest row of the whole ledger, to record out of band and hand back as an anchor. */
  if (r.tail_row_hash) {
    card.appendChild(el('p', 'help',
      'Newest row to record: id ' + r.tail_id + ', hash ' + r.tail_row_hash));
  }
  if (r.forks) {
    card.appendChild(el('p', 'help warn',
      countOf(r.forks, 'fork', 'forks') + '. ' + (r.fork_note || '')));
  }
  card.appendChild(el('p', 'help', 'Genesis rows: ' + r.genesis_count
    + (r.genesis_count === 1 ? ' (the chain is anchored).' : '')));
  if (r.genesis_note) card.appendChild(el('p', 'help warn', r.genesis_note));
  return card;
}

/* --- confirming a retention rule ---------------------------------------
 *
 * The point of a confirmation is that somebody's id is attached to the period: an unconfirmed
 * rule is a period the build chose, and it becomes policy by default if nobody ever looks.
 */
export function wireRetentionConfirm() {
  const form = $('ret-confirm');
  if (!form) return;
  $('ret-cat').addEventListener('change', () => syncRuleForm(true));
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const msg = $('ret-confirm-msg');
    const cat = $('ret-cat').value;
    const days = parseInt($('ret-days').value, 10);
    const why = $('ret-rationale').value.trim();
    /* Checked here as well as at the server, because the server's 422 is
       about a request body the analyst never sees -- it names a field, not
       the box they typed in. */
    if (!cat) { setMsg(msg, 'Pick a category.'); return; }
    if (!(days > 0)) {
      setMsg(msg, 'A retention period has to be at least one day.'); return;
    }
    if (why.length < 10) {
      setMsg(msg, 'The rationale has to answer "why this period" to '
        + 'somebody who was not in the room: at least 10 characters.');
      return;
    }
    /* Replacing a colleague's confirmed decision is its own step, and the confirm says whose
       it is. */
    const current = retRules.get(cat);
    if (current && !current.is_placeholder && !window.confirm(
        'Replace the confirmed period for ' + cat + '?\n\n'
        + (current.confirmed_by_name || 'A colleague') + ' confirmed '
        + dayCount(current.retain_days)
        + (current.confirmed_at ? ' on ' + fmtTime(current.confirmed_at) : '')
        + '. Your ' + dayCount(days) + ' replaces that decision, with your '
        + 'name on it, for every case in the deployment. Records already on '
        + 'file keep the deadline they were stamped with.')) {
      return;
    }
    const btn = $('ret-confirm-btn');
    btn.disabled = true;
    setMsg(msg, 'saving…');
    let body;
    try {
      body = await api('/retention/rules/' + encodeURIComponent(cat),
        { method: 'POST', json: { retain_days: days, rationale: why } });
    } catch (err) {
      btn.disabled = false;
      setMsg(msg, refusalText(err,
        'Confirming a rule needs retention.manage and a step-up session.'));
      return;
    }
    btn.disabled = false;
    /* The server's sentence, because it knows how many records the new period does not reach:
       a record already ingested keeps the deadline it was stamped with at arrival. */
    setMsg(msg, 'Confirmed against your name. ' + (body.notice || ''));
    $('ret-rationale').value = '';
    await loadRetention();
  });
}

/** Rules by category, as last loaded: the form reads the current period
 *  and whose confirmation it would replace from here. */
let retRules = new Map();

/** Categories in live use with no rule, as last loaded. */
let retUnruled = new Map();

/** Fill the category picker from the rules actually loaded.
 *
 *  The categories come from `core.retention_rule`, not a fixed list, so the picker never
 *  sends a confirmation the server has nothing to attach to. Unconfirmed ones are marked,
 *  because they are the ones that need the attention.
 */
export function fillRetentionCategories(rules, unruled) {
  const sel = $('ret-cat');
  if (!sel) return;
  const keep = sel.value;
  retRules = new Map(rules.map((r) => [r.category, r]));
  /* And every category in live use with no rule, so the form can confirm or shorten it too;
     the server's upsert accepts them. */
  retUnruled = new Map((unruled || []).map((c) => [c.category, c]));
  opts(sel, rules.map((r) => [r.category,
    plainName(r.category) + (r.is_placeholder ? ' (unconfirmed)' : ' (confirmed)')])
    .concat((unruled || []).map((c) => [c.category,
      plainName(c.category) + ' (no rule: ' + c.retain_days + '-day fallback)'])), keep);
  syncRuleForm(false);
}

/** Prefill the period in force and say whose decision the form replaces.
 *
 *  `force` on a category change; on a reload only an empty box is filled, so a number being
 *  typed is not overwritten. */
function syncRuleForm(force) {
  const cat = $('ret-cat').value;
  const said = plainName(cat);
  const r = retRules.get(cat);
  const note = $('ret-cat-state');
  const bare = retUnruled.get(cat);
  if (!r && bare) {
    if (force || !$('ret-days').value) $('ret-days').value = String(bare.retain_days);
    note.textContent = said + ' has no rule. Its '
      + countOf(bare.live_records, 'record', 'records') + ' on your cases '
      + agree(bare.live_records, 'runs', 'run') + ' on the '
      + dayCount(bare.retain_days) + ' fallback, a period nobody chose. '
      + 'Confirming sets its first rule.';
    return;
  }
  if (!r) { note.textContent = ''; return; }
  if (force || !$('ret-days').value) $('ret-days').value = String(r.retain_days);
  note.textContent = r.is_placeholder
    ? said + ' runs on ' + dayCount(r.retain_days) + ', a placeholder shipped '
      + 'with the build that nobody has confirmed.'
    : said + ' was confirmed at ' + dayCount(r.retain_days) + ' by '
      + (r.confirmed_by_name || 'an account no longer listed')
      + (r.confirmed_at ? ' on ' + fmtTime(r.confirmed_at) : '')
      + '. Confirming again replaces their decision.';
}
