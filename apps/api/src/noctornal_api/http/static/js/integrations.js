/* Administration, Integrations and Jira. */

import { $, clear, copyable, countOf, el, fmtTime, setMsg, show } from './core.js';
import { api } from './api.js';
import { listRefused, refusalText } from './failures.js';
import { renderList, sectionNav } from './shared.js';
import { withStepUp } from './keys.js';
import { loadDeliveries } from './deliveries.js';

/* --- Administration, Integrations --------------------------------------
 *
 * One administrator surface that answers "what tried to leave, where did
 * it go, why did it not, and is anything draining". Every write goes
 * through withStepUp; nothing here renders a password, a webhook secret or
 * the Jira credential, which the server never sends.
 */
const INT = { view: null, jira: null, linksNext: null };

const CHANNEL_WORDS = { SMTP: 'Email', WEBHOOK: 'Webhook', JIRA: 'Jira' };

export function initIntegrations() {
  if (!$('int-drain')) return;
  $('int-drain').addEventListener('click', drainNow);
  $('int-retry-btn').addEventListener('click', retryFailed);
  $('jira-form').addEventListener('submit', saveJira);
  $('jira-test').addEventListener('click', testJira);
  $('jira-activate').addEventListener('click', activateJira);
  $('jira-pause').addEventListener('click', pauseJira);
  $('jira-retire').addEventListener('click', retireJira);
  $('jira-cred-form').addEventListener('submit', saveJiraCredential);
  $('jira-links-load').addEventListener('click', () => loadJiraLinks(false));
  $('jira-links-more').addEventListener('click', () => loadJiraLinks(true));
  $('jira-auth-kind').addEventListener('change', jiraAuthUserShown);
}

export async function loadIntegrations() {
  setMsg($('int-msg'), '');
  try {
    const [view, summary] = await withStepUp('Administration, Integrations '
      + 'needs a sign-in from the last 15 minutes.',
    () => Promise.all([api('/integrations'),
                       api('/notifications/deliveries/summary?hours=24')])) || [];
    if (!view) return;
    INT.view = view;
    renderChannels(view, summary);
    renderOutbox(summary);
    renderJira(view.jira);
    sectionNav($('int-nav'), [...$('adm-integrations').querySelectorAll('h2')]);
    loadDeliveries();
  } catch (err) {
    $('int-msg').className = 'msg bad';
    setMsg($('int-msg'), refusalText(err, 'The integrations could not be read.'));
  }
}

/** One card per channel: available, how it leaves, and the last day. */
function renderChannels(view, summary) {
  const box = $('int-channels');
  clear(box);
  const facts = {
    SMTP: view.smtp.host ? [view.smtp.host + ':' + view.smtp.port, view.smtp.tls,
      view.smtp.auth ? 'signs in' : 'no sign-in', 'from ' + view.smtp.from]
      : ['SMTP_HOST is not set'],
    WEBHOOK: view.webhook.configured ? [view.webhook.endpoint,
      view.webhook.signed ? 'signed' + (view.webhook.signature
        ? ' (' + view.webhook.signature + ')' : '') : 'not signed']
      : ['no webhook is configured'],
    JIRA: view.jira && view.jira.destination
      ? [view.jira.destination.host, 'project ' + view.jira.destination.project_key]
      : ['no Jira destination'],
  };
  for (const name of ['SMTP', 'WEBHOOK', 'JIRA']) {
    const ch = (summary.channels || {})[name] || {};
    const card = el('section', 'card int-channel');
    const head = el('div', 'row-head');
    head.appendChild(el('span', 'row-title', CHANNEL_WORDS[name]));
    head.appendChild(el('span', 'chip ' + (ch.available ? 'ok' : 'bad'),
      ch.available ? 'available' : 'held'));
    card.appendChild(head);
    const f = el('div', 'facts');
    for (const line of facts[name]) f.appendChild(el('span', 'muted small', line));
    card.appendChild(f);
    card.appendChild(el('p', 'help', channelRouteWords(ch)));
    const states = ch.states || {};
    const counted = Object.keys(states).sort().map((s) => countOf(states[s],
      s.toLowerCase(), s.toLowerCase()));
    card.appendChild(el('p', 'muted small', 'Last 24 hours: '
      + (counted.length ? counted.join(', ') : 'nothing') + '.'));
    if (ch.last_sent_at) {
      card.appendChild(el('p', 'muted small', 'Last sent ' + fmtTime(ch.last_sent_at)));
    }
    if (ch.last_failure) {
      card.appendChild(el('p', 'why', 'Last failure '
        + (ch.last_failure.at ? fmtTime(ch.last_failure.at) : '') + ': '
        + (ch.last_failure.detail || 'no detail')));
    }
    box.appendChild(card);
  }
}

function channelRouteWords(ch) {
  const r = ch.route || {};
  if (!ch.available) return 'Held: ' + (ch.why || r.why || 'not available');
  return r.proxied ? 'Through egress route ' + r.name + ', proxied.'
    : 'Through egress route ' + r.name + ', direct: development, the network '
      + 'boundary is not in force.';
}

function renderOutbox(summary) {
  const o = summary.outbox || {};
  const box = $('int-outbox-facts');
  clear(box);
  box.appendChild(el('span', 'muted small', countOf(o.due_now || 0, 'delivery',
    'deliveries') + ' due now'));
  if (o.oldest_due_at) {
    box.appendChild(el('span', 'muted small', 'oldest due ' + fmtTime(o.oldest_due_at)));
  }
  box.appendChild(el('span', 'muted small', (o.deferred_future || 0)
    + ' deferred to later'));
  for (const [name, n] of Object.entries(o.held || {})) {
    box.appendChild(el('span', 'chip warn', CHANNEL_WORDS[name] + ' held: ' + n));
  }
}

/** The drain's counters in words, every one of them (DrainOut). */
function drainText(c) {
  return 'Sent ' + c.sent + ', refused ' + c.refused + ' ('
    + countOf(c.redacted, 'stub', 'stubs') + ' went out), failed ' + c.failed
    + ', held ' + c.held + ', deferred ' + c.deferred + ', withdrawn '
    + c.withdrawn + ', revoked ' + c.revoked + ', reviews due ' + c.reviews_due
    + ', escalated ' + c.escalated + '.';
}

async function drainNow() {
  const btn = $('int-drain');
  btn.disabled = true;
  const msg = $('int-drain-msg');
  try {
    const got = await withStepUp('Draining sends real mail and real Jira issues, '
      + 'so it needs a sign-in from the last 15 minutes.',
    () => api('/notifications/dispatch', { method: 'POST' }));
    if (!got) return;
    msg.className = 'msg ok';
    setMsg(msg, drainText(got));
    loadIntegrations();
  } catch (err) {
    msg.className = 'msg bad';
    setMsg(msg, refusalText(err, 'The drain did not run.'));
  } finally {
    btn.disabled = false;
  }
}

async function retryFailed() {
  const since = $('int-retry-since').value;
  const msg = $('int-retry-msg');
  if (!since) {
    msg.className = 'msg bad';
    setMsg(msg, 'Choose the date to retry from.');
    return;
  }
  const btn = $('int-retry-btn');
  btn.disabled = true;
  try {
    const got = await withStepUp('A retry sends real mail or real Jira issues, so '
      + 'it needs a sign-in from the last 15 minutes.',
    () => api('/notifications/deliveries/requeue', { method: 'POST',
      json: { channel: $('int-retry-channel').value, since: since + 'T00:00:00Z' } }));
    if (!got) return;
    msg.className = 'msg ok';
    setMsg(msg, countOf(got.requeued, 'delivery is', 'deliveries are')
      + ' back in the outbox.');
    loadDeliveries();
  } catch (err) {
    msg.className = 'msg bad';
    setMsg(msg, refusalText(err, 'Nothing was retried.'));
  } finally {
    btn.disabled = false;
  }
}

/* --- Jira ------------------------------------------------------------------ */

function jiraAuthUserShown() {
  const pat = $('jira-auth-kind').value === 'DC_PAT';
  show($('jira-auth-user').closest('.field'), !pat);
}

function renderJira(j) {
  INT.jira = j;
  const d = j ? j.destination : null;
  const head = $('jira-head');
  clear(head);
  const facts = $('jira-facts');
  clear(facts);
  if (d) {
    head.appendChild(el('span', 'chip ' + (d.state === 'ACTIVE' ? 'ok'
      : (d.state === 'PAUSED' ? 'warn' : 'subtle')), d.state));
    head.appendChild(el('span', 'chip ' + (d.health === 'OK' ? 'ok'
      : (d.health === 'UNTESTED' ? 'subtle' : 'bad')), d.health));
    for (const line of [d.host + ':' + d.port, 'project ' + d.project_key,
      d.flavour + (d.server_version ? ' ' + d.server_version : ''),
      'ceiling ' + d.effective_ceiling, d.exposure_words,
      d.tested_at ? 'tested ' + fmtTime(d.tested_at) : 'never tested',
      countOf(d.held, 'delivery', 'deliveries') + ' waiting',
      countOf(d.overdue, 'overdue', 'overdue')]) {
      facts.appendChild(el('span', 'muted small', line));
    }
    if (d.health_detail) facts.appendChild(el('span', 'why', d.health_detail));
  } else {
    head.appendChild(el('span', 'chip subtle', 'not configured'));
  }
  $('jira-route').textContent = j && j.route_words ? j.route_words
    : 'Jira leaves only by the egress route jira, which an administrator creates '
      + 'in Administration, Egress.';
  $('jira-optins').textContent = j ? countOf(j.opted_in, 'person receives',
    'people receive') + ' Jira work items; ' + countOf(j.cases_blocked, 'case is',
    'cases are') + ' kept out.' : '';
  const caveat = d && d.edit_caveat;
  $('jira-caveat').textContent = caveat || '';
  show($('jira-caveat'), !!caveat);
  $('jira-label').value = d ? d.label : '';
  $('jira-base-url').value = d ? d.base_url : '';
  $('jira-flavour').value = d ? d.flavour : 'AUTO';
  $('jira-auth-kind').value = d ? d.auth_kind : 'CLOUD_API_TOKEN';
  $('jira-auth-user').value = d && d.auth_user ? d.auth_user : '';
  $('jira-project').value = d ? d.project_key : '';
  $('jira-issue-type').value = d ? d.issue_type : 'Task';
  $('jira-ceiling').value = d ? d.ceiling : 'GREEN';
  $('jira-exposure').value = d ? d.field_exposure : 'SUBJECT';
  jiraAuthUserShown();
  const kinds = $('jira-kinds');
  for (const n of Array.from(kinds.querySelectorAll('label'))) n.remove();
  const chosen = new Set(d ? d.kinds : ['APPROVAL_REQUESTED', 'APPROVAL_DECIDED',
    'PROPOSAL_QUEUED', 'CASE_REVIEW_DUE']);
  for (const [key, words] of Object.entries((j && j.routable_kinds) || {})) {
    const box = el('input');
    box.type = 'checkbox';
    box.value = key;
    box.checked = chosen.has(key);
    const lab = el('label', 'field inline');
    lab.appendChild(box);
    lab.appendChild(el('span', 'label', words));
    kinds.appendChild(lab);
  }
  show($('jira-new-cred'), !d);
  show($('jira-cred-form'), !!d);
  $('jira-credential').value = '';
  $('jira-credential-new').value = '';
  $('jira-test').disabled = !d;
  $('jira-activate').disabled = !d || !(d.state === 'DRAFT' || d.state === 'PAUSED');
  $('jira-pause').disabled = !d || !(d.state === 'ACTIVE' || d.state === 'PAUSED');
  $('jira-pause').textContent = d && d.state === 'PAUSED' ? 'Resume' : 'Pause';
  $('jira-retire').disabled = !d;
}

function jiraFormValues() {
  return {
    label: $('jira-label').value.trim(),
    base_url: $('jira-base-url').value.trim(),
    flavour: $('jira-flavour').value,
    auth_kind: $('jira-auth-kind').value,
    auth_user: $('jira-auth-kind').value === 'DC_PAT' ? null
      : $('jira-auth-user').value.trim(),
    project_key: $('jira-project').value.trim(),
    issue_type: $('jira-issue-type').value.trim() || 'Task',
    ceiling: $('jira-ceiling').value,
    field_exposure: $('jira-exposure').value,
    kinds: Array.from($('jira-kinds').querySelectorAll('input:checked'))
      .map((b) => b.value),
  };
}

/** The confirmation activation and any widening ask for, in words. */
function jiraConfirmText(v, host, flavour) {
  const words = { STUB: 'only that work is waiting, with no case code',
                  SUBJECT: 'the case code, what happened, the priority and the '
                    + 'TLP marking',
                  SUMMARY: 'the case code, what happened, the priority, the TLP '
                    + 'marking and the one-line summary' };
  let text = 'Jira on ' + host + ', project ' + v.project_key + ', will receive '
    + words[v.field_exposure] + ', for material marked TLP:' + v.ceiling
    + ' or below, about ' + countOf(v.kinds.length, 'kind', 'kinds')
    + ' of notification.';
  if (flavour === 'CLOUD') {
    text += ' Jira Cloud is hosted by Atlassian: what this sends leaves your '
      + 'infrastructure.';
  }
  return text + '\n\nConfirm?';
}

async function jiraAct(call, done) {
  const msg = $('jira-msg');
  try {
    const got = await withStepUp('Jira configuration needs a sign-in from the '
      + 'last 15 minutes.', call);
    if (!got) return null;
    msg.className = 'msg ok';
    setMsg(msg, done(got));
    loadIntegrations();
    return got;
  } catch (err) {
    msg.className = 'msg bad';
    setMsg(msg, refusalText(err, 'Nothing was changed.'));
    return null;
  } finally {
    $('jira-credential').value = '';
    $('jira-credential-new').value = '';
  }
}

async function saveJira(e) {
  e.preventDefault();
  const v = jiraFormValues();
  const d = INT.jira && INT.jira.destination;
  if (!d) {
    v.credential = $('jira-credential-new').value;
    await jiraAct(() => api('/integrations/jira', { method: 'POST', json: v }),
      () => 'Drafted. Test it, then activate it.');
    return;
  }
  const wider = ['CLEAR', 'GREEN', 'AMBER'].indexOf(v.ceiling)
      > ['CLEAR', 'GREEN', 'AMBER'].indexOf(d.ceiling)
    || ['STUB', 'SUBJECT', 'SUMMARY'].indexOf(v.field_exposure)
      > ['STUB', 'SUBJECT', 'SUMMARY'].indexOf(d.field_exposure)
    || v.kinds.some((k) => !d.kinds.includes(k));
  if (wider && (d.state === 'ACTIVE' || d.state === 'PAUSED')) {
    if (!window.confirm(jiraConfirmText(v, d.host, d.flavour))) return;
    v.confirm = { ceiling: v.ceiling, field_exposure: v.field_exposure, kinds: v.kinds };
  }
  await jiraAct(() => api('/integrations/jira', { method: 'PATCH', json: v }),
    () => 'Saved.');
}

async function testJira() {
  const steps = $('jira-test-steps');
  const got = await jiraAct(() => api('/integrations/jira/test', { method: 'POST' }),
    (r) => r.ok ? 'Test passed.' : 'Test failed: see the steps.');
  clear(steps);
  if (!got) { show(steps, false); return; }
  for (const s of got.steps) {
    const li = el('li', s.ok ? 'ok' : 'bad');
    li.appendChild(el('span', 'chip ' + (s.ok ? 'ok' : 'bad'), s.step));
    li.appendChild(document.createTextNode(' ' + s.evidence));
    steps.appendChild(li);
  }
  show(steps, true);
}

async function activateJira() {
  const d = INT.jira && INT.jira.destination;
  if (!d) return;
  const v = { ceiling: d.ceiling, field_exposure: d.field_exposure, kinds: d.kinds,
              project_key: d.project_key };
  if (!window.confirm(jiraConfirmText(v, d.host, d.flavour))) return;
  await jiraAct(() => api('/integrations/jira/activate', { method: 'POST',
    json: { ceiling: d.ceiling, field_exposure: d.field_exposure, kinds: d.kinds } }),
  () => 'Active: routed notifications now reach Jira.');
}

async function pauseJira() {
  const d = INT.jira && INT.jira.destination;
  if (!d) return;
  const resume = d.state === 'PAUSED';
  await jiraAct(() => api('/integrations/jira/' + (resume ? 'resume' : 'pause'),
    { method: 'POST' }), () => resume ? 'Resumed.'
    : 'Paused: Jira deliveries wait, and nothing is dropped.');
}

async function retireJira() {
  const d = INT.jira && INT.jira.destination;
  if (!d || !window.confirm('Retire the Jira destination on ' + d.host + '? Its '
    + 'credential is destroyed, its issues are closed here (not in Jira), and '
    + 'queued deliveries are withdrawn. A new destination starts as a draft.')) return;
  await jiraAct(() => api('/integrations/jira/retire', { method: 'POST' }),
    (r) => 'Retired. ' + countOf(r.links_closed, 'issue link was', 'issue links were')
      + ' closed here.');
}

async function saveJiraCredential(e) {
  e.preventDefault();
  const value = $('jira-credential').value;
  if (!value) return;
  await jiraAct(() => api('/integrations/jira/credential', { method: 'PUT',
    json: { credential: value } }), () => 'Replaced and sealed. Run Test.');
}

async function loadJiraLinks(more) {
  const q = new URLSearchParams({ limit: '50' });
  const caseId = $('jira-links-case').value.trim();
  if (caseId) q.set('case_id', caseId);
  if (more && INT.linksNext) q.set('before', INT.linksNext);
  try {
    const got = await withStepUp('The Jira issue list needs a sign-in from the '
      + 'last 15 minutes.', () => api('/integrations/jira/links?' + q.toString()));
    if (!got) return;
    if (more) for (const l of got.links) $('jira-links-list').appendChild(jiraLinkRow(l));
    else renderList('jira-links-list', 'jira-links-empty', got.links, jiraLinkRow);
    INT.linksNext = got.next || null;
    show($('jira-links-more'), !!INT.linksNext);
  } catch (err) {
    listRefused('jira-links-empty', refusalText(err, 'The issue list could not be read.'));
  }
}

function jiraLinkRow(l) {
  const row = el('div', 'card row-card compact');
  const head = el('div', 'row-head');
  if (l.issue_key && l.browse_url) {
    head.appendChild(copyable(el('span', 'mono', l.issue_key), l.browse_url,
      'Jira link'));
  } else {
    head.appendChild(el('span', 'mono', l.ref_label || 'not created'));
  }
  head.appendChild(el('span', 'chip subtle', l.state));
  head.appendChild(el('span', 'chip subtle', l.exposure));
  row.appendChild(head);
  const f = el('div', 'facts');
  f.appendChild(el('span', 'muted small', 'raised ' + fmtTime(l.created_at)));
  f.appendChild(el('span', 'muted small', countOf(l.events, 'event', 'events')
    + ' posted'));
  if (l.closed_reason) f.appendChild(el('span', 'muted small', l.closed_reason));
  row.appendChild(f);
  return row;
}
