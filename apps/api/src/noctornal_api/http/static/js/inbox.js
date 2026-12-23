/* The inbox: notifications, routing, preferences and the waiting counts. */

import {
  $, ApiError, agree, caseChanged, caseToken, clear, countOf, el, fmtTime, moreDetails,
  onCaseSwitch, opts, setMsg, shortId, show, state, visibleText,
} from './core.js';
import { api, cpath, fail, signedIn } from './api.js';
import {
  banner, clearLoadFailure, failureReason, refusalText, showEmptyState, showLoadFailure,
} from './failures.js';
import { openCase, selectTab } from './cases.js';
import { selectNode } from './inspector.js';
import { LIFT_DOCUMENT_OPERATION } from './merge.js';
import { renderTriageBadge } from './triage.js';
import { withStepUp } from './keys.js';
import { loadCollectedDocuments } from './collected.js';
import { adminView, canAdmin, leaveAdmin, selectAdminSub, showAdmin } from './admin.js';
import { DUAL } from './dual.js';
import { selectFeedsSub, selectGovSub } from './ops.js';

/* ── notifications ────────────────────────────────────────────────────
 *
 * The badge is the only thing that tells an analyst a second signature is waiting, so it is
 * polled with the case, like the triage badge, rather than refreshed only when the tab is open:
 * an approval nobody is told about is one nobody gives.
 *
 * The body of a notification renders here and only here (docs/07): email carries a summary and
 * a link, never the content, and nothing above TLP:AMBER leaves the platform. The server
 * enforces that (the email renderer cannot reach the body, see transports.py); this panel shows
 * the detail because its reader has passed the access gate.
 */

/* Not reset on a case switch, deliberately: notifications are the
 * analyst's own, across every case they hold, so nothing here belongs to
 * the case being left. What DID need fixing is below. */
export async function loadInbox() {
  /* "Needs action", not "Unread only": an urgent alarm merely glanced at is read but still
     unacknowledged, and still escalates in an hour. */
  const needs = $('inbox-needs-action').checked;
  try {
    const data = await api('/notifications?limit=100'
      + (needs ? '&needs_action=true' : ''));
    state.inbox = data.notifications || [];
    state.inboxUnread = data.unread || 0;
    state.inboxUrgent = data.urgent_unacknowledged || 0;
    state.inboxFailed = false;
    clearLoadFailure('inbox-empty');
  } catch (err) {
    /* A failed read must not render "Nothing waiting.", a claim that no second signature is
       wanted when the inbox cannot tell. */
    state.inbox = [];
    state.inboxFailed = true;
    renderInbox();
    showLoadFailure('inbox-empty', 'Your notifications', err, loadInbox);
    if (!(err instanceof ApiError && err.status === 403)) fail(err);
    return;
  }
  renderInbox();
}

/** Polled with the case, and on the case list. Cheap: two indexed COUNTs,
 *  then the per-case work summary the case list and the Triage badge read. */
export async function refreshInboxBadge() {
  try {
    const data = await api('/notifications/unread-count');
    state.inboxUnread = data.unread || 0;
    state.inboxUrgent = data.urgent_unacknowledged || 0;
  } catch (_e) {
    /* A badge that cannot be counted is not worth an error banner. */
    return;
  }
  renderInboxBadge();
  refreshWaiting();
}

/** What the inbox badges say, from the two counts. An unacknowledged urgent item keeps the badge
 *  up, marked urgent, whatever has been read, since reading does not stop its escalation. */
function inboxBadgeState(unread, urgent) {
  const u = unread || 0, p1 = urgent || 0;
  const n = u || p1;
  const bits = [countOf(u, 'unread notification', 'unread notifications')];
  if (p1) {
    bits.push(countOf(p1, 'urgent notification', 'urgent notifications')
      + ' not acknowledged, which ' + agree(p1, 'escalates', 'escalate')
      + ' to someone else unless acknowledged');
  }
  return {
    show: n > 0,
    text: n > 99 ? '99+' : String(n),
    urgent: p1 > 0,
    title: bits.join('; '),
  };
}

function renderInboxBadge() {
  const s = inboxBadgeState(state.inboxUnread, state.inboxUrgent);
  for (const id of ['inbox-badge', 'hdr-inbox-badge']) {
    const badge = $(id);
    badge.textContent = s.text;
    badge.title = s.title;
    badge.classList.toggle('urgent', s.urgent);
    show(badge, s.show);
  }
  $('btn-inbox').setAttribute('aria-label', 'Inbox: ' + s.title);
}

const PRIORITY_LABEL = { 1: 'urgent', 2: 'normal', 3: 'low' };

/** Where a notification's Open goes, by what it is about, or null. Each route names the case it
 *  opens when that is not the one on screen. */
function notificationRoute(n) {
  const t = n.object_type;
  /* A collected document's hold lift has no case either, and is signed on the document's card
     (decision 229): its subject names the operation, in the server's own template. */
  if (t === 'approval_request' && !n.case_id
      && String(n.subject || '').endsWith(': ' + LIFT_DOCUMENT_OPERATION)) {
    return { label: 'Open Collected', documentLift: n.object_id };
  }
  /* A deployment-wide request has no case, and is read under Administration or Oversight,
     Two-person controls. */
  if (t === 'approval_request' && !n.case_id) {
    return { label: 'Open the change', oversight: true, dual: n.object_id };
  }
  if (t === 'approval_request' && n.case_id) {
    return { label: 'Open the request', tab: 'triage', approval: n.object_id };
  }
  if ((t === 'triage' || n.kind === 'PROPOSAL_QUEUED') && n.case_id) {
    return { label: 'Open Triage', tab: 'triage' };
  }
  if (t === 'evidence' && n.case_id) {
    return { label: 'Open the exhibit', tab: 'evidence', evidence: n.object_id };
  }
  if (t === 'node_merge' && n.case_id) {
    return { label: 'Open the merge', tab: 'graph', merge: n.object_id };
  }
  if (t === 'case_review' && n.case_id) {
    /* The rail tab's own caption, so the button and the pane it opens say the same word. */
    return { label: 'Open Records', tab: 'governance', sub: 'retention' };
  }
  if (t === 'break_glass') {
    return n.case_id
      ? { label: 'Open Break-glass', tab: 'governance', sub: 'glass' }
      : { label: 'Open Oversight', oversight: true };
  }
  /* The Security officer's minimisation notice names no case; Oversight, Minimisation gaps does. */
  if (n.kind === 'COMMS_MINIMISATION_GAP' && !n.case_id) {
    return { label: 'Open Oversight', oversight: true, section: 'mgap-review' };
  }
  if (n.case_id) return { label: 'Open the case', tab: 'graph' };
  return null;
}

/** The button's words: the route's, plus the case when it is another. */
function notificationRouteLabel(n, route, openCaseId) {
  if (n.case_id && n.case_id !== openCaseId) {
    return route.label + ' in ' + visibleText(n.case_code || 'its case');
  }
  return route.label;
}

async function openNotificationTarget(n) {
  const route = notificationRoute(n);
  if (!route) return;
  if (route.documentLift) {
    await openDocumentLift(route.documentLift);
    return;
  }
  if (route.oversight) {
    /* The officer's case-less alerts are read in the case-less Inbox, which showAdmin knows
       nothing of, so the Inbox is left once Oversight is up, not before, and the screen is never
       empty while its access is read. */
    if (route.dual) DUAL.target = route.dual;
    await showAdmin();
    if (adminView) leaveInbox();
    /* An administrator reads the change under its subtab, whether
       the pane came up as the case-less view or as the Admin tab of an
       open case; an officer's Oversight section loaded it already. */
    if (route.dual && canAdmin && selectAdminSub) {
      selectAdminSub('dual');
    }
    /* A section Oversight mounts below the others, brought into view when it is shown. */
    const section = route.section ? $(route.section) : null;
    if (section && !section.hidden) section.scrollIntoView({ block: 'start' });
    return;
  }
  if (n.case_id && n.case_id !== state.caseId) {
    await openCase(n.case_id);
    /* A failed open, or a newer switch, leaves some other case on screen:
       nothing below may act on it. */
    if (state.caseId !== n.case_id || !state.caseRec) return;
  }
  if (route.approval) state.approvalTarget = route.approval;
  selectTab(route.tab);
  if (route.sub && route.tab === 'governance' && selectGovSub) selectGovSub(route.sub);
  if (route.evidence) focusExhibit(route.evidence);
  if (route.merge) await focusMerge(route.merge);
}

/** The card of the collected document a lift request names, brought into view under Feeds,
 *  Collected. Which document is read from the deployment-wide list, which shows the request only to
 *  a reader cleared for every version of it; a document past the first page loaded is said, not
 *  hunted for. */
async function openDocumentLift(requestId) {
  let documentId = null;
  try {
    /* The deployment-wide list asks a holder of retention.manage alone for a recent sign-in. */
    const body = await withStepUp('Opening the request needs a recent sign-in.',
      () => api('/approvals?state=OPEN&operation='
        + encodeURIComponent(LIFT_DOCUMENT_OPERATION)));
    if (!body) return;
    const a = (body.approvals || []).find((x) => x.id === requestId);
    documentId = a && a.payload ? a.payload.document_id : null;
  } catch (err) {
    if (!(err instanceof ApiError)) throw err;
  }
  if (!documentId) {
    banner('That request is not open', 'It may have been decided, withdrawn or expired '
      + 'since the notification.', 'warn');
    return;
  }
  if (!state.caseId) {
    banner('Open a case to review it', 'The request is about collected document '
      + shortId(documentId) + '. Open a case you work on, then Feeds, Collected, and load '
      + 'the documents: its card shows the request.', 'info', { sticky: true });
    return;
  }
  selectTab('feeds');
  if (selectFeedsSub) selectFeedsSub('collected');
  await loadCollectedDocuments();
  const card = $('cdoc-' + documentId);
  if (!card) {
    banner('That document is not in the list', 'Collected document ' + shortId(documentId)
      + ' is not among the documents loaded. Narrow the list to find it: its card shows '
      + 'the request.', 'warn');
    return;
  }
  card.classList.add('is-highlighted');
  card.scrollIntoView({ block: 'center' });
  card.focus({ preventScroll: true });
}

/** Bring an exhibit into view, mark it, and open its custody log. */
function focusExhibit(id) {
  const item = $('ev-' + id);
  if (!item) {
    banner('That exhibit is not listed',
      'It may be above your clearance, or no longer held on this case.',
      'warn');
    return;
  }
  item.classList.add('is-highlighted');
  item.scrollIntoView({ block: 'center' });
  const custody = item.querySelector('.ev-actions button:nth-of-type(2)');
  if (custody) custody.click();
}

/** Select the entity a merge kept, so its resolution panel is open. */
async function focusMerge(mergeId) {
  const token = caseToken();
  try {
    const data = await api(cpath('/merges'));
    if (caseChanged(token)) return;
    const m = (data.merges || []).find((x) => x.id === mergeId);
    if (!m) {
      banner('That merge is not listed', 'It may involve an entity above '
        + 'your clearance.', 'warn');
      return;
    }
    selectNode(m.target_node_id);
  } catch (err) {
    if (!caseChanged(token)) fail(err);
  }
}

/** One inbox action, with its outcome said: a failed Acknowledge on an urgent alarm must not
 *  leave the analyst believing they stopped the escalation. */
async function inboxAction(btn, path, done, where) {
  /* A failure goes on the card that was pressed (`where`) or on the inbox's own line; a success
     on the inbox's line, because the list is read again and the card is redrawn. */
  btn.disabled = true;
  const top = $('inbox-msg');
  const msg = where || top;
  setMsg(msg, '');
  try {
    const out = await api(path, { method: 'POST' });
    setMsg(top, typeof done === 'function' ? done(out) : done);
    top.className = 'msg ok';
    await loadInbox();
  } catch (err) {
    btn.disabled = false;
    if (err && err.handled) return;      // the session handling said it
    msg.className = 'msg bad';
    setMsg(msg, refusalText(err, 'Nothing was changed.'));
  }
}

/** The line under an unacknowledged urgent card: when it leaves this
 *  inbox for somebody else's. */
function escalationLine(n, now) {
  if (!n.escalates_at) return '';
  const at = new Date(n.escalates_at).getTime();
  const when = fmtTime(n.escalates_at);
  return at > (now || Date.now())
    ? 'Escalates at ' + when + ' unless acknowledged.'
    : 'Past its escalation time (' + when + '): passed on, or about to be. Acknowledge it.';
}

function renderInbox() {
  const box = $('inbox-list');
  clear(box);
  const rows = state.inbox || [];
  show($('inbox-empty'), rows.length === 0 && !state.inboxFailed);
  renderInboxBadge();

  rows.forEach((n) => {
    const escalating = !!n.escalates_at;
    const card = el('article', 'card notification'
      + (n.read_at ? '' : ' unread') + (escalating ? ' escalating' : ''));

    /* When and how it stands, what it says, and what can be done with it: three columns, so a
       list of notices is read down one edge. */
    const when = el('div', 'notification-when');
    const text = el('div', 'notification-text');
    const verbs = el('div', 'notification-verbs');
    card.appendChild(when);
    card.appendChild(text);
    card.appendChild(verbs);
    when.appendChild(el('span', null, fmtTime(n.created_at)));
    when.appendChild(el('span', 'muted', n.read_at ? 'Read' : 'Unread'));

    const head = el('div', 'notification-head');
    /* The server's subject opens with the case code; here it has a line of its own. */
    const lead = n.case_code ? n.case_code + ': ' : '';
    const subject = lead && String(n.subject).startsWith(lead)
      ? String(n.subject).slice(lead.length) : String(n.subject);
    head.appendChild(el('h2', 'h-sm', visibleText(subject.charAt(0).toUpperCase() + subject.slice(1))));
    const tags = el('span', 'tags');
    /* The TLP marking travels with the text, always (docs/07). An analyst
       reading a notification has to know what they are allowed to do with
       what it says. */
    tags.appendChild(el('span', 'chip tlp-' + n.classification, 'TLP:' + n.classification));
    if (n.priority === 1) tags.appendChild(el('span', 'chip bad', 'urgent'));
    else tags.appendChild(el('span', 'chip stale', PRIORITY_LABEL[n.priority]));
    head.appendChild(tags);
    text.appendChild(head);
    if (n.case_code) text.appendChild(el('p', 'muted small mono', visibleText(n.case_code)));

    if (escalating) text.appendChild(el('p', 'note-warn escalation-line', escalationLine(n)));

    const body = el('p', 'notification-body');
    /* textContent, never innerHTML: a notification body carries a case
       label, and a case label is analyst-supplied text. */
    body.textContent = n.body;
    text.appendChild(body);

    const actions = verbs;
    const msg = el('p', 'msg');
    msg.hidden = true;
    /* Going there first and on its own: opening a request is not acknowledging it. */
    const route = notificationRoute(n);
    if (route) {
      const go = el('button', 'btn small',
        notificationRouteLabel(n, route, state.caseId));
      go.type = 'button';
      go.addEventListener('click', () => {
        openNotificationTarget(n).catch(fail);
      });
      actions.appendChild(go);
    }
    const acks = el('div', 'notification-acks');
    if (!n.read_at) {
      const read = el('button', 'btn ghost small', 'Mark read');
      read.type = 'button';
      if (escalating) {
        read.title = 'Reading does not stop the escalation. Acknowledge does.';
      }
      read.addEventListener('click', () => inboxAction(read,
        '/notifications/' + n.id + '/read', 'Marked read.', msg));
      acks.appendChild(read);
    }
    if (!n.acknowledged_at) {
      const ack = el('button', 'btn small' + (escalating ? ' primary' : ' ghost'),
        'Acknowledge');
      ack.type = 'button';
      /* Acknowledgement is distinct from reading (docs/07): it is the
         signal that stops a thing nagging, and glancing at a list is not
         that. */
      ack.title = 'Stops this nagging, and stops it escalating. Distinct '
        + 'from reading it.';
      ack.addEventListener('click', () => inboxAction(ack,
        '/notifications/' + n.id + '/acknowledge',
        'Acknowledged: ' + visibleText(n.subject) + '.'
        + (escalating ? ' It will not escalate.' : ''), msg));
      acks.insertBefore(ack, acks.firstChild);
    }
    actions.appendChild(acks);
    text.appendChild(msg);
    box.appendChild(card);
  });
}

/** The channel as a person names it; the key stays beside it. */
const CHANNEL_NAME = { SMTP: 'Email', WEBHOOK: 'Webhook', JIRA: 'Jira' };

/** What a minimum priority delivers and leaves out, from the server's own kind table
 *  (`GET /notifications/preferences`): "urgent only" on email stops approval-request mail
 *  (priority 2), and a second signature could go unasked. */
function prefKindsText(kinds, min) {
  const rows = Object.entries(kinds || {}).map(([key, k]) => ({ key, ...k }))
    .sort((a, b) => a.priority - b.priority
      || a.description.localeCompare(b.description));
  const inc = rows.filter((k) => k.priority <= min).map((k) => k.description);
  const exc = rows.filter((k) => k.priority > min).map((k) => k.description);
  let text = 'Delivers: ' + (inc.length ? inc.join('; ') : 'nothing') + '.';
  text += exc.length ? ' Leaves out: ' + exc.join('; ') + '.'
    : ' Leaves out nothing.';
  return text;
}

/** The one consequence of a minimum priority worth reading before the list is opened: a second-signature request
 *  that will not arrive on the channel. */
function prefAsksText(kinds, min) {
  const asks = (kinds || {}).APPROVAL_REQUESTED;
  return asks && asks.priority > min
    ? 'Requests for your second signature will not arrive on this channel, only in this inbox.' : '';
}

/** The zone quiet hours are read in, said next to the times, chosen and saved. Every other time
 *  in this console is UTC and says so; this is the one setting where a person's own night is the
 *  point. */
function prefZoneOptions(stored, browserZone) {
  const zones = [];
  for (const z of [stored || 'UTC', 'UTC', browserZone]) {
    if (z && !zones.includes(z)) zones.push(z);
  }
  return zones.map((z) => [z, z === browserZone && z !== 'UTC'
    ? z + ' (this browser)' : z]);
}

function prefZoneNote(chosen, browserZone) {
  let text = 'Quiet hours are read in ' + chosen + '.';
  if (browserZone && browserZone !== chosen) {
    text += ' This browser is on ' + browserZone
      + ': choose it if these are your own local hours.';
  }
  return text;
}

function browserZone() {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || null;
  } catch (_e) {
    return null;
  }
}

/** One labelled control: the label is the element a screen reader names
 *  it by, and the one a sighted analyst reads. */
export function prefField(text, control, first) {
  const lab = el('label', 'field inline');
  const cap = el('span', 'label', text);
  if (first === 'control') { lab.appendChild(control); lab.appendChild(cap); }
  else { lab.appendChild(cap); lab.appendChild(control); }
  return lab;
}

/** What "Mark all read" would change, in words, for its confirmation. */
function inboxReadAllText() {
  const unread = (state.inbox || []).filter((n) => !n.read_at);
  const total = Math.max(state.inboxUnread || 0, unread.length);
  const urgent = unread.filter((n) => n.priority === 1).length;
  const approvals = unread.filter((n) => n.object_type === 'approval_request').length;
  let text = 'Mark ' + (total === 1 ? 'the 1 unread notification'
    : 'all ' + total + ' unread notifications') + ' as read?';
  const notes = [];
  if (total === 1) {
    if (urgent) notes.push('it is urgent');
    if (approvals) {
      notes.push('it is an approval request waiting for a second signature');
    }
  } else {
    if (urgent) notes.push(countOf(urgent, 'is urgent', 'are urgent'));
    if (approvals) {
      notes.push(countOf(approvals, 'is an approval request',
        'are approval requests') + ' waiting for a second signature');
    }
  }
  if (notes.length) {
    const said = (total === 1 ? '' : 'Of these, ') + notes.join(', and ') + '.';
    text += '\n\n' + said.charAt(0).toUpperCase() + said.slice(1);
  }
  return text + '\n\nThe unread count is the signal that work is waiting, and '
    + 'there is no way to mark a notification unread again. Reading does not '
    + 'acknowledge: anything unacknowledged keeps nagging.';
}

export async function loadInboxPreferences() {
  const box = $('inbox-prefs');
  clear(box);
  let data;
  try {
    data = await api('/notifications/preferences');
  } catch (err) {
    /* A failed read says so, rather than an empty box that reads as "no channels to set". */
    if (err && err.handled) return;
    showLoadFailure('inbox-prefs-empty', 'Your delivery preferences', err,
      loadInboxPreferences);
    return;
  }
  clearLoadFailure('inbox-prefs-empty');
  const zoneHere = browserZone();

  (data.preferences || []).forEach((p) => {
    if (p.channel === 'IN_APP') return;    // always on; there is nothing to set
    const group = el('div', 'pref-channel');
    const nice = CHANNEL_NAME[p.channel] || p.channel;
    group.appendChild(el('h4', 'h-xs', nice.toUpperCase() === p.channel
      ? nice : nice + ' (' + p.channel + ')'));
    const row = el('div', 'row pref-row');

    const enabled = el('input');
    enabled.type = 'checkbox';
    enabled.checked = p.enabled;
    row.appendChild(prefField('Deliver on this channel', enabled, 'control'));
    /* A channel that cannot deliver says why, and is not switched on into a hold; switching it
       off stays possible. Jira takes no digest, no quiet window and no threshold: the
       destination's routed kinds are the filter. */
    const avail = (data.channels || {})[p.channel];
    const jira = p.channel === 'JIRA';
    if (avail && !avail.available && !p.enabled) enabled.disabled = true;

    const priority = el('select', 'select');
    opts(priority, [['1', 'urgent only'], ['2', 'normal and up'],
                    ['3', 'everything']], String(p.min_priority));
    row.appendChild(prefField('Minimum priority', priority));

    const digest = el('input');
    digest.type = 'checkbox';
    digest.checked = p.digest;
    digest.title = 'Roll up to the next hour instead of sending immediately';
    row.appendChild(prefField('Hourly digest', digest, 'control'));

    const from = el('input');
    from.type = 'time';
    from.value = p.quiet_from || '';
    row.appendChild(prefField('Quiet from', from));
    const to = el('input');
    to.type = 'time';
    to.value = p.quiet_to || '';
    row.appendChild(prefField('to', to));

    const zone = el('select', 'select');
    opts(zone, prefZoneOptions(p.timezone, zoneHere), p.timezone || 'UTC');
    row.appendChild(prefField('Zone', zone));

    if (jira) {
      for (const n of Array.from(row.children).slice(1)) n.hidden = true;
    }
    const save = el('button', 'btn ghost small', 'Save');
    save.type = 'button';
    row.appendChild(save);
    group.appendChild(row);
    if (avail && !avail.available) group.appendChild(el('p', 'help warn', avail.why));

    const kinds = el('p', 'help pref-kinds', jira && avail && avail.available
      ? 'Issues go to project ' + avail.project_key + ' on ' + avail.host
        + '. It takes: ' + (avail.kinds.length ? avail.kinds.join('; ') : 'nothing')
        + '. A case owner can keep a case out.'
      : prefKindsText(data.kinds, p.min_priority));
    /* What a minimum priority delivers is a list of every kind there is, so it is read on request. */
    group.appendChild(moreDetails('What this delivers', kinds));
    const asksNote = el('p', 'help warn', prefAsksText(data.kinds, p.min_priority));
    asksNote.hidden = !asksNote.textContent;
    group.appendChild(asksNote);
    priority.addEventListener('change', () => {
      kinds.textContent = prefKindsText(data.kinds, Number(priority.value));
      asksNote.textContent = prefAsksText(data.kinds, Number(priority.value));
      asksNote.hidden = !asksNote.textContent;
    });
    const zoneNote = el('p', 'help', prefZoneNote(zone.value, zoneHere));
    group.appendChild(zoneNote);
    zone.addEventListener('change', () => {
      zoneNote.textContent = prefZoneNote(zone.value, zoneHere);
    });

    save.addEventListener('click', async () => {
      const msg = $('inbox-prefs-msg');
      save.disabled = true;
      try {
        await api('/notifications/preferences/' + p.channel, {
          method: 'PUT',
          json: jira ? { enabled: enabled.checked } : {
            enabled: enabled.checked,
            min_priority: Number(priority.value),
            digest: digest.checked,
            /* Both halves or neither: half a quiet window is a bug that
               reads as a working one, and the server refuses it. */
            quiet_from: (from.value && to.value) ? from.value : null,
            quiet_to: (from.value && to.value) ? to.value : null,
            timezone: zone.value,
          },
        });
        msg.className = 'msg ok';
        setMsg(msg, (CHANNEL_NAME[p.channel] || p.channel) + ' saved.');
      } catch (err) {
        msg.className = 'msg bad';
        setMsg(msg, refusalText(err, 'Nothing was saved.'));
      } finally {
        save.disabled = false;
      }
    });
    box.appendChild(group);
  });
  showEmptyState('inbox-prefs-empty', !box.childElementCount);
  const msg = el('p', 'msg');
  msg.id = 'inbox-prefs-msg';
  msg.setAttribute('role', 'status');
  msg.hidden = true;
  box.appendChild(msg);
}

/* ── the inbox without a case ─────────────────────────────────────────
 *
 * "What needs me now" must not need a case open, and a security officer's alerts belong to no
 * case. The header's Inbox button works everywhere: inside a case it is the rail tab; on the
 * case list it moves #pane-inbox into #view-inbox, as `showAdmin` moves the accounts pane, and
 * the case-switch reset puts it back. One pane, one set of ids and loaders. */
let inboxView = false;

let inboxHome = null;

function openInbox() {
  if (state.caseId) { selectTab('inbox'); return; }
  leaveAdmin();
  const pane = $('pane-inbox');
  if (!inboxHome) inboxHome = { parent: pane.parentNode, next: pane.nextSibling };
  inboxView = true;
  $('view-inbox').appendChild(pane);
  show(pane, true);
  show($('view-cases'), false);
  show($('view-admin'), false);
  show($('view-inbox'), true);
  show($('btn-admin'), false);
  show($('btn-cases-direct'), true);
  $('hdr-case').textContent = 'Inbox';
  loadInbox();
  loadInboxPreferences();
  pane.focus();
}

function leaveInbox() {
  if (!inboxView) return;
  inboxView = false;
  const pane = $('pane-inbox');
  if (inboxHome && pane.parentNode !== inboxHome.parent) {
    inboxHome.parent.insertBefore(pane, inboxHome.next);
  }
  show(pane, false);
  show($('view-inbox'), false);
}

/** Whether the notification list is on screen, in a case or without one. */
export function inboxOnScreen() {
  return inboxView || (!!state.caseId && state.tab === 'inbox');
}

/* ── what is waiting, per case ────────────────────────────────────────
 *
 * Proposals waiting in each case's triage queue, and approval requests this person could sign.
 * The case list shows them in its own column, and the Triage badge adds the signatures to its
 * count, so a request whose notification has been read is still visible somewhere. */
export async function refreshWaiting() {
  if (!signedIn()) return;
  try {
    const data = await api('/notifications/waiting');
    state.waiting = data.cases || {};
  } catch (_e) {
    /* A convenience count: each queue still says what it holds. */
    return;
  }
  paintCaseWaiting();
  if (state.caseId) renderTriageBadge();
}

function caseWaitingText(w) {
  const parts = [];
  if (w && w.triage) parts.push(countOf(w.triage, 'proposal', 'proposals') + ' to triage');
  if (w && w.signatures) {
    parts.push(countOf(w.signatures, 'request', 'requests') + ' to sign');
  }
  return parts.length ? parts.join(', ') : 'nothing';
}

export function paintCaseWaiting() {
  /* Until the counts arrive (or if they cannot be read) the cells say
     "not counted", never "nothing": nothing is a finding. */
  if (!state.waiting) return;
  for (const td of document.querySelectorAll('td.case-waiting')) {
    const w = (state.waiting || {})[td.dataset.caseId];
    td.textContent = caseWaitingText(w);
    td.classList.toggle('absent', !w || (!w.triage && !w.signatures));
  }
}

export function initInbox() {
  $('inbox-needs-action').addEventListener('change', loadInbox);
  $('btn-inbox').addEventListener('click', openInbox);
  /* Mark all read clears the unread signal on every notification in every case, with no undo, so
     it first says what it would change and what it does not: reading is not acknowledging, so
     an unacknowledged item keeps nagging. */
  const all = $('inbox-read-all');
  all.addEventListener('click', async () => {
    const msg = $('inbox-read-all-msg');
    setMsg(msg, '');
    const unread = Math.max(state.inboxUnread || 0,
      (state.inbox || []).filter((n) => !n.read_at).length);
    if (!unread) {
      setMsg(msg, 'Nothing is unread.');
      return;
    }
    if (!window.confirm(inboxReadAllText())) return;
    all.disabled = true;
    let out;
    try {
      out = await api('/notifications/read-all', { method: 'POST' });
    } catch (err) {
      all.disabled = false;
      if (err && err.handled) return;
      setMsg(msg, 'Nothing was marked read: ' + failureReason(err) + '.');
      return;
    }
    all.disabled = false;
    const p1 = state.inboxUrgent || 0;
    const done = $('inbox-msg');
    setMsg(done, 'Marked ' + countOf((out && out.marked) || 0, 'notification',
      'notifications') + ' read.' + (p1 ? ' Urgent items still need '
      + 'acknowledging.' : ''));
    done.className = 'msg ok';
    await loadInbox();
  });
}

/** Registers what this module hooks into the case switch, once every module is loaded. */
export function registerInbox() {
  onCaseSwitch(() => {
    leaveInbox();
    /* On the case list the counts are read for it; inside a case the case
       open reads them with the rail badges. */
    setTimeout(() => {
      if (!state.caseId && signedIn()) refreshInboxBadge();
    }, 0);
  });
}
