/* Sign-offs, sending a sample, preservation and authorisation. */

import { $, ApiError, clear, countOf, el, fmtTime, setMsg, show, state } from './core.js';
import { api, signedIn } from './api.js';
import { refusalText } from './failures.js';
import { fact } from './shared.js';
import { humanBytes, personFact, smpPerson, smpPolicy } from './samples.js';
import { detonationActions, routeWords } from './detonation.js';
import { downloadSample } from './sample_actions.js';
import { SESSION, confirmIdentity, stepUpStale } from './session.js';

/* The requests waiting for this viewer's sign-off, at the top of the Lab
   (section#smp-signoff), loaded with the policy banner on every visit. */
let signoffGen = 0;

export async function loadSignoffs() {
  const gen = ++signoffGen;
  const box = $('smp-signoff');
  if (!box) return;
  let body;
  try {
    body = await api('/samples/detonations/awaiting-signoff');
  } catch (_err) {
    if (gen === signoffGen) show(box, false);
    return;
  }
  if (gen !== signoffGen) return;
  const rows = body.detonations || [];
  const list = $('smp-signoff-list');
  clear(list);
  for (const d of rows) list.appendChild(signoffRow(d));
  $('smp-signoff-count').textContent = countOf(rows.length, 'request waits',
    'requests wait') + ' for your sign-off.';
  show(box, rows.length > 0);
}

function signoffRow(d) {
  const card = el('div', 'card row-card');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', 'Sample ' + d.sha256.slice(0, 16) + '…'));
  head.appendChild(el('span', 'chip exposure-' + d.exposure_level,
    d.exposure_level.toLowerCase()));
  head.appendChild(el('span', d.route_class === 'LIVE' ? 'chip warn' : 'chip',
    routeWords(d.network_route, d.route_class)));
  card.appendChild(head);
  const facts = el('div', 'facts');
  facts.appendChild(fact('case', d.case_code || 'not attached to a case'));
  facts.appendChild(fact('to', d.target));
  if (d.machine) facts.appendChild(fact('machine', d.machine + ', '
    + String(d.machine_class || '').toLowerCase()));
  facts.appendChild(fact('size', humanBytes(d.byte_size)));
  facts.appendChild(fact('type', d.file_type || 'unrecognised'));
  facts.appendChild(personFact('asked by', d.requested_by_name, d.requested_by_email));
  facts.appendChild(fact('asked', fmtTime(d.requested_at)));
  facts.appendChild(fact('lapses', fmtTime(d.expires_at)));
  card.appendChild(facts);
  if (d.note) card.appendChild(el('p', 'why', d.note));
  card.appendChild(el('p', 'help warn', d.consequence));
  card.appendChild(detonationActions(Object.assign({}, d, {
    mode: 'SUBMIT', status: 'AWAITING_SIGNOFF', authorised_by_id: state.userId,
  }), loadSignoffs));
  return card;
}

/* ── preserved samples: two people to get one back out ─────────────────
 *
 * A rejected sample is preserved under a legal hold rather than destroyed, and retrieving it
 * needs a Security Officer's written, time-boxed authorisation naming the person who
 * retrieves it. That person cannot be the Security Officer, and the table refuses it as well
 * as the server. The retrieval is the same encrypted archive a download produces, fetched
 * from the sample origin on a one-shot ticket; nothing here can lift the hold.
 */
/** The server's sentence, with the role hint only when the refusal WAS
 *  about a role. `refusalText` appends its context to every refusal, so a
 *  rejection refused for a missing object also said "Rejecting needs
 *  sample.analyse", which sends an analyst to the wrong fix. */
export function smpRefusal(err, roleHint) {
  const forbidden = err instanceof ApiError && err.status === 403;
  return refusalText(err, forbidden ? roleHint : '')
    || (err instanceof ApiError ? err.title : String(err))
    || 'The request was refused.';
}

/** A sample's case by its code, from the case list this viewer was given,
 *  or null (no case, or a case they cannot open). */
export function sampleCaseCode(caseId) {
  const c = caseId ? (state.cases || []).find((x) => x.id === caseId) : null;
  return c ? c.code : null;
}

/** What the card says in place of the work a sample's read-only case
 *  refuses: assign, record an analysis, propose, request a detonation and
 *  reject. Read from the row's own `case_read_only`,
 *  never the open case's state: the Lab lists samples from every case, so
 *  a closed case's sample can sit under an open case and the other way
 *  round. The state is not named, because the reader may not be able to
 *  open the case. */
export function smpCaseShut() {
  return el('p', 'help', 'The sample\'s case is read-only (closed, archived '
    + 'or purged), so nothing more is recorded against the sample. Only a '
    + 'closed case can be reopened, by its lead investigator.');
}

/* ── step-up in the Lab ──────────────────────────────────────────────────
 *
 * Rejecting, downloading, retrieving and requesting a detonation are all gated on a sign-in
 * from the last 15 minutes. The Lab asks for the sign-in over the pane first when this tab
 * knows the gate is shut, and once more if the server says so sooner, the way Account and
 * the report pane do, so the card and its confirmation are never lost to a sign-out. */
function smpNeedsSignIn(err) {
  return err instanceof ApiError && err.status === 403
    && /re-authenticat/i.test(err.detail || '');
}

/** Send a step-up gated request. Resolves to its answer, or to null when
 *  the analyst cancelled the sign-in or `stale()` says the card was
 *  overtaken meanwhile; throws any other refusal for the caller to say. */
export async function smpSend(send, what, stale) {
  const ask = async () => {
    const ok = await confirmIdentity(what + ' needs a sign-in from the last '
      + '15 minutes. The sample card stays as it is.');
    return ok && signedIn() && !stale();
  };
  if (stepUpStale() && !(await ask())) return null;
  try {
    return await send();
  } catch (err) {
    if (stale() || !smpNeedsSignIn(err)) throw err;
    /* The gate shut sooner than this tab knew: ask, and try once more. */
    SESSION.stepUpUntil = 0;
    if (!(await ask())) return null;
    return await send();
  }
}

export function preservationPanel(s, p) {
  const box = el('div', 'card sub preserved-panel');
  box.appendChild(el('h3', 'h-xs', 'Preserved'));
  box.appendChild(el('p', 'help',
    'Rejected and moved into the preservation store, still encrypted, under '
    + 'a legal hold. Its data key was kept, so it can be read again when '
    + 'somebody is authorised to. Nothing in this console can lift the hold '
    + 'or delete it.'));
  const facts = el('div', 'facts');
  facts.appendChild(fact('store', s.preserved_bucket || 'unknown'));
  facts.appendChild(fact('preserved', fmtTime(s.preserved_at)));
  box.appendChild(facts);
  if (s.preserved_key) {
    const line = el('div', 'hash-line');
    line.appendChild(el('span', 'fact-k', 'object'));
    line.appendChild(el('code', 'mono selectable', s.preserved_key));
    box.appendChild(line);
  }
  /* Where the officer does it, said here because this card is the only place the lead
     investigator meets the control; the officer cannot open this card. */
  box.appendChild(el('p', 'help warn',
    'Retrieval needs a Security Officer\'s authorisation naming you. The '
    + 'officer grants it under Preserved samples, in Oversight beside the break-glass '
    + 'review queue they open from their case list, not from inside a case: '
    + 'give them this sample\'s SHA-256 and what you need it for. It is '
    + 'written down, lasts at most 30 days, and nobody can grant it to '
    + 'themselves: two people, every time.'));

  const msg = el('p', 'msg');
  msg.hidden = true;

  /* --- who is authorised, and until when */
  const auths = p.authorisations || [];
  if (!auths.length) {
    box.appendChild(el('p', 'muted small', 'Nobody has been authorised to '
      + 'retrieve this sample.'));
  } else {
    const list = el('div', 'rows');
    for (const a of auths) list.appendChild(authorisationRow(s, a, msg));
    box.appendChild(list);
  }

  /* --- retrieve. The server decides; this only says in advance whether
     it will, so the button is not a way to find out. */
  const mine = !!p.you_hold_a_live_authorisation;
  const origin = (smpPolicy && smpPolicy.sample_origin) || null;
  const get = el('button', 'btn danger',
    'Retrieve the encrypted archive');
  get.type = 'button';
  get.disabled = !mine || !origin;
  get.title = !mine
    ? 'You hold no live authorisation for this sample. Ask a Security '
      + 'Officer to authorise you by name, under Preserved samples beside '
      + 'their break-glass review queue.'
    : (!origin ? ((smpPolicy && smpPolicy.sample_origin_problem)
      || 'No separate sample origin is configured, so retrieval is refused.')
      : 'Fetched from the separate sample origin on a one-shot ticket. '
        + 'Needs a fresh second factor.');
  get.addEventListener('click', () => downloadSample(s, msg,
    '/preserved/retrieval-ticket'));
  const row = el('div', 'row-actions');
  row.appendChild(get);
  box.appendChild(row);

  box.appendChild(msg);
  return box;
}

/** One authorisation, as a record. `after` (the officer's list only) is
 *  what to reload once it is revoked; without it there is no Revoke,
 *  because nobody who can open the Lab card holds the verb that revokes. */
export function authorisationRow(s, a, msg, after) {
  const card = el('div', 'card row-card compact');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', 'For '));
  head.lastChild.appendChild(smpPerson(a.granted_to_name, a.granted_to_email));
  // An authorisation on a matched sample is void, not expired.
  const status = a.live ? ['live', 'chip ok']
    : (a.void_reason ? ['void', 'chip bad']
      : (a.revoked_at ? ['revoked', 'chip bad'] : ['expired', 'chip']));
  head.appendChild(el('span', status[1], status[0]));
  card.appendChild(head);
  const facts = el('div', 'facts');
  facts.appendChild(personFact('authorised by', a.granted_by_name,
    a.granted_by_email));
  facts.appendChild(fact('granted', fmtTime(a.created_at)));
  facts.appendChild(fact(a.revoked_at ? 'revoked' : 'until',
    fmtTime(a.revoked_at || a.expires_at)));
  facts.appendChild(fact('retrievals', a.retrieval_count));
  card.appendChild(facts);
  card.appendChild(el('p', 'why', 'Scope: ' + a.scope_note));
  card.appendChild(el('p', 'why', 'Legal basis: ' + a.legal_basis));
  if (a.live && after) {
    const revoke = el('button', 'btn small danger', 'Revoke');
    revoke.type = 'button';
    revoke.setAttribute('aria-label', 'Revoke the authorisation for '
      + (a.granted_to_name || a.granted_to_email || 'this person'));
    revoke.addEventListener('click', async () => {
      revoke.disabled = true;
      try {
        await api('/samples/' + encodeURIComponent(s.id)
          + '/preserved/authorisations/' + encodeURIComponent(a.id)
          + '/revoke', { method: 'POST' });
        await after();
      } catch (err) {
        setMsg(msg, smpRefusal(err, 'Revoking needs '
          + 'sample.preserved.authorise, which the Security Officer role '
          + 'holds.'));
        msg.className = 'msg bad';
        revoke.disabled = false;
      }
    });
    const actions = el('div', 'row-actions');
    actions.appendChild(revoke);
    card.appendChild(actions);
  }
  return card;
}

/** The Security Officer's half, drawn on the officer's own list (`preservedReviewRow`),
 *  since the Lab card needs sample.read, which the officer does not hold. The server still
 *  refuses anybody without `sample.preserved.authorise`. `after` reloads the list. */
export function authoriseForm(s, msg, after) {
  const box = el('details', 'authorise-form');
  box.appendChild(el('summary', null, 'Authorise a retrieval (Security Officer)'));
  const form = el('div', 'stack');

  const labelled = (label, input) => {
    const f = el('label', 'field');
    f.appendChild(el('span', 'label', label));
    f.appendChild(input);
    form.appendChild(f);
    return input;
  };
  const who = el('input', 'input');
  who.type = 'text';
  who.spellcheck = false;
  who.autocomplete = 'off';
  who.placeholder = 'their email address';
  labelled('Person to authorise', who);
  const scope = el('textarea', 'input');
  scope.rows = 2;
  scope.placeholder = 'what they may retrieve and why, in words a later '
    + 'reviewer can hold them to';
  labelled('Scope', scope);
  const basis = el('input', 'input');
  basis.type = 'text';
  basis.placeholder = 'the order, warrant or policy this rests on';
  labelled('Legal basis', basis);
  const days = el('select', 'select');
  for (const d of [1, 2, 7, 14, 30]) {
    const o = el('option', null, d + (d === 1 ? ' day' : ' days'));
    o.value = String(d);
    if (d === 7) o.selected = true;
    days.appendChild(o);
  }
  labelled('For', days);
  form.appendChild(el('p', 'help',
    'The person must be a lead investigator, the role that carries '
    + 'sample.preserved.retrieve. You cannot authorise yourself.'));

  const btn = el('button', 'btn', 'Authorise');
  btn.type = 'button';
  btn.addEventListener('click', async () => {
    if (!who.value.trim() || scope.value.trim().length <= 20
        || !basis.value.trim()) {
      setMsg(msg, 'Name the person, write a scope of more than twenty '
        + 'characters, and give the legal basis.');
      msg.className = 'msg bad';
      return;
    }
    btn.disabled = true;
    try {
      await api('/samples/' + encodeURIComponent(s.id)
        + '/preserved/authorisations', {
        method: 'POST',
        json: {
          granted_to: who.value.trim(),
          scope_note: scope.value.trim(),
          legal_basis: basis.value.trim(),
          duration_days: Number(days.value),
        },
      });
      await after();
    } catch (err) {
      setMsg(msg, smpRefusal(err, 'Authorising a retrieval needs '
        + 'sample.preserved.authorise, which the Security Officer role '
        + 'holds, and a fresh second factor.'));
      msg.className = 'msg bad';
      btn.disabled = false;
    }
  });
  form.appendChild(btn);
  box.appendChild(form);
  return box;
}
