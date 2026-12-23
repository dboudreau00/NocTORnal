/* The delivery ledger. */

import { $, ApiError, clear, countOf, el, fmtTime, plainName, setMsg, show } from './core.js';
import { api } from './api.js';
import { listRefused, refusalText, showLoadFailure } from './failures.js';
import { renderList } from './shared.js';
import { withStepUp } from './keys.js';

/* --- the delivery ledger ------------------------------------------------
 *
 * `notify.delivery` records every refusal with a reason and every destination: the table
 * that answers "did the summary leave the building, and where did it go". It lives in
 * Administration, Integrations, with the channel, outcome and time filters, "Show older" and
 * Retry on a failed or backing-off row. Every row says why in the server's own sentence
 * (`cause_text`), so no cause wording is kept here.
 */
const DLV = { next: null };

export function wireDeliveries() {
  const btn = $('dlv-reload');
  if (!btn) return;
  btn.addEventListener('click', () => loadDeliveries());
  for (const id of ['dlv-refused', 'dlv-channel', 'dlv-outcome', 'dlv-since']) {
    $(id).addEventListener('change', () => loadDeliveries());
  }
  $('dlv-more').addEventListener('click', () => loadDeliveries(true));
}

/** The query the filters say. "All outbound" is the default and leaves the
 *  in-app rows out: those are the notification rows themselves. */
function deliveryQuery(more) {
  const q = new URLSearchParams({ limit: '100' });
  const kind = $('dlv-kind').value.trim();
  if (kind) q.set('kind', kind);
  const channel = $('dlv-channel').value;
  if (channel) q.set('channel', channel);
  else q.set('outbound', 'true');
  const outcome = $('dlv-outcome').value;
  if (outcome) q.set('outcome', outcome);
  const since = $('dlv-since').value;
  if (since) q.set('since', since + 'T00:00:00Z');
  if ($('dlv-refused').checked) q.set('refused_only', 'true');
  if (more && DLV.next) q.set('before', DLV.next);
  return q;
}

export async function loadDeliveries(more) {
  try {
    const body = await api('/notifications/deliveries?' + deliveryQuery(more).toString());
    if (more) {
      for (const d of body.deliveries) $('dlv-list').appendChild(deliveryRow(d));
    } else {
      renderList('dlv-list', 'dlv-empty', body.deliveries, deliveryRow);
      if (!body.deliveries.length) {
        $('dlv-empty').textContent = $('dlv-refused').checked
          ? 'Nothing was refused, failed, revoked or withdrawn.'
          : 'Nothing has been sent yet.';
      }
    }
    DLV.next = body.next || null;
    show($('dlv-more'), !!DLV.next);
  } catch (err) {
    clear($('dlv-list'));
    show($('dlv-more'), false);
    /* The empty line carries the refusal, rather than a banner: "no deliveries" and "you may
       not read the ledger" are different facts. Only a refusal, though: a 503 is not "needs
       integration.manage". */
    if (err instanceof ApiError && err.status === 403) {
      listRefused('dlv-empty', refusalText(err,
        'The delivery ledger needs integration.manage.'));
    } else {
      showLoadFailure('dlv-empty', 'The delivery ledger', err, () => loadDeliveries());
    }
  }
}

/** One delivery attempt.
 *
 *  SUPPRESSED is deliberately not styled as a failure: a channel the
 *  recipient turned off is their own choice. Why a row is in its state is
 *  the server's sentence (`cause_text`), rendered as sent.
 *
 *  The address is the server's stored form: an email address, a Jira
 *  browse URL, or a webhook endpoint with its path withheld behind a
 *  fingerprint (migration 0096), because incoming-webhook paths carry the
 *  hook's secret.
 */
function deliveryRow(d) {
  const LEFT = { SUMMARY: 'Summary left', SUBJECT: 'Subject line left',
                 STUB: 'Stub left', NOTHING: 'Nothing left' };
  const card = el('div', 'card row-card compact');
  const head = el('div', 'row-head');
  const title = el('span', 'row-title', plainName(d.kind));
  title.title = d.kind;
  head.appendChild(title);
  const bad = d.outcome === 'REFUSED' || d.outcome === 'FAILED';
  head.appendChild(el('span', 'chip ' + (bad ? 'bad'
    : (d.outcome === 'SENT' ? 'ok' : 'subtle')), d.outcome));
  head.appendChild(el('span', 'chip subtle', d.channel));
  if (d.left) head.appendChild(el('span', 'chip ' + (d.left === 'NOTHING' ? 'subtle' : 'warn'),
    LEFT[d.left] || d.left));
  card.appendChild(head);
  const facts = el('div', 'facts');
  if (d.recipient) {
    facts.appendChild(el('span', d.recipient_active === false ? 'muted small absent'
      : 'muted small', d.recipient));
  }
  if (d.jira_issue && d.address) {
    /* Named and copyable, never a link: the console points nowhere but its
       own origin, and a Jira issue is opened from Jira. */
    facts.appendChild(el('span', 'mono small', d.jira_issue + ' ' + d.address));
  } else if (d.address) {
    facts.appendChild(el('span', 'mono small', d.address));
  }
  if (d.attempts) {
    facts.appendChild(el('span', 'muted small',
      countOf(d.attempts, 'attempt', 'attempts')));
  }
  /* Through fmtTime like the console's other times, so it says UTC. */
  const when = d.attempted_at || d.raised_at;
  if (when) facts.appendChild(el('span', 'muted small', fmtTime(when)));
  if (d.next_attempt_at && d.attempts) {
    facts.appendChild(el('span', 'muted small', 'next attempt '
      + fmtTime(d.next_attempt_at)));
  }
  card.appendChild(facts);
  if (d.cause_text) card.appendChild(el('p', 'why', d.cause_text));
  if (d.reason && d.reason !== d.cause_text && d.outcome !== 'REFUSED') {
    card.appendChild(el('p', 'muted small', d.reason));
  }
  if (d.outcome === 'FAILED' || (d.outcome === 'PENDING' && d.attempts > 0)) {
    const retry = el('button', 'btn ghost small', 'Retry now');
    retry.type = 'button';
    retry.addEventListener('click', () => requeueDelivery(d, retry, card));
    card.appendChild(retry);
  }
  return card;
}

async function requeueDelivery(d, btn, card) {
  btn.disabled = true;
  const note = el('p', 'msg', '');
  note.setAttribute('role', 'status');
  try {
    const got = await withStepUp('Retrying a delivery sends real mail or a real '
      + 'Jira issue, so it needs a sign-in from the last 15 minutes.',
    () => api('/notifications/deliveries/' + d.id + '/requeue', { method: 'POST' }));
    if (!got) { btn.disabled = false; return; }
    card.replaceWith(deliveryRow(got));
  } catch (err) {
    btn.disabled = false;
    note.className = 'msg bad';
    setMsg(note, refusalText(err, 'Nothing was requeued.'));
    card.appendChild(note);
  }
}
