/* Detonation. */

import { caseChanged, caseToken, el, fmtTime, opts, setMsg, show, state } from './core.js';
import { api } from './api.js';
import { banner } from './failures.js';
import { fact } from './shared.js';
import { openSample, smpPolicy } from './samples.js';
import { personOption } from './sample_detail.js';
import { sampleCaseCode, smpCaseShut, smpRefusal, smpSend } from './sample_send.js';

/* ── detonation: the VM / sandbox surface ─────────────────────────────
 *
 * docs/11: integrate with a sandbox rather than build one. A record-only request submits
 * nothing, and says so on every row, so a reader scanning a column of "AUTHORISED" need not
 * remember that none of them went anywhere.
 *
 * The exposure level is the decision the panel exists to slow down. Submitting a sample to a
 * public sandbox exposes the sample and your interest in it: operators watch public
 * sandboxes for their own malware, and a hit can end an operation that took months to
 * build. So anything other than a private instance needs a named authoriser and a written
 * reason; a database CHECK enforces it, and this form asks for it rather than letting the
 * server refuse after the fact.
 */

const EXPOSURE = [
  // A sandbox you run is still outside NocTORnal's labels, holds and retention, so the
  // sentence does not say that nothing leaves.
  ['NONE', 'Private instance: a sandbox you run',
    'A sandbox you run: the sample goes only to it, outside NocTORnal\'s '
    + 'labels, holds and retention. No authoriser required unless its network '
    + 'route is live.'],
  ['VENDOR', 'Vendor sandbox: the vendor sees the sample',
    'The sample and its hash reach a commercial vendor. Several "private" '
    + 'tiers still share hashes with partners; confirm what yours does '
    + 'before relying on this being quiet.'],
  ['PUBLIC', 'Public sandbox: anyone watching sees it',
    'The sample, its hash and the fact somebody submitted it become '
    + 'public. Operators monitor public sandboxes for their own samples. '
    + 'Assume the subject learns you have it, the same day.'],
];

export function detonationPanel(s, rows, you, people, sandboxState) {
  you = you || {};
  const box = el('details', 'card sub');
  const summary = el('summary', null,
    'Detonation / VM' + (rows.length ? ` (${rows.length})` : ''));
  box.appendChild(summary);

  /* With a sandbox configured, requests to it are sent by the worker after any sign-off; a
     record-only request never is. Without one, nothing here sends anything. */
  const sb = (smpPolicy && smpPolicy.sandbox) || {};
  box.appendChild(el('p', 'help warn', sb.configured
    ? 'Requests to ' + sb.name + ' are sent by the sandbox worker, after '
      + 'sign-off where one is needed. A record-only request is never sent.'
    : 'Nothing here submits anything anywhere: no sandbox is configured on '
      + 'this deployment. What this records is the AUTHORISATION, captured '
      + 'before anything could be sent.'));

  if (rows.length) {
    const list = el('div', 'rows');
    const again = () => openSample(s.id);   // after a cancel or sign-off
    for (const d of rows) list.appendChild(detonationRow(d, again));
    box.appendChild(list);
  } else {
    box.appendChild(el('p', 'muted', 'No detonation requested.'));
  }

  /* The form only for somebody who may use it: requesting needs
     sample.detonate, which no role holds unless a deployment grants it. */
  if (!you.detonate) {
    box.appendChild(el('p', 'help', 'Requesting a detonation needs the '
      + 'detonation permission, which no role carries unless this '
      + 'deployment grants it.'));
    return box;
  }
  if (s.case_read_only) {
    box.appendChild(smpCaseShut());
    return box;
  }

  /* The send first; recording one done elsewhere under its own fold. */
  let recordHolder = box;
  if (sb.configured) {
    box.appendChild(sandboxSendForm(s, people, sandboxState));
    recordHolder = el('details', 'authorise-form');
    recordHolder.appendChild(el('summary', null, 'Record one done elsewhere'));
    box.appendChild(recordHolder);
  }

  /* --- the request form */
  const form = el('div', 'stack');
  form.appendChild(el('hr', 'rule'));
  form.appendChild(el('h3', 'h-xs', 'Request a detonation'));

  const target = el('input', 'input');
  target.type = 'text';
  target.spellcheck = false;
  target.placeholder = 'which VM or sandbox, for example "lab-win10-isolated"';
  const targetField = el('label', 'field');
  targetField.appendChild(el('span', 'label', 'Target'));
  targetField.appendChild(target);
  form.appendChild(targetField);

  const exposure = el('select', 'select');
  for (const [value, label] of EXPOSURE) {
    const o = el('option', null, label);
    o.value = value;
    exposure.appendChild(o);
  }
  const exposureField = el('label', 'field');
  exposureField.appendChild(el('span', 'label', 'Exposure'));
  exposureField.appendChild(exposure);
  form.appendChild(exposureField);

  /* The consequence of the selected level, in place, updating as it
     changes. A dropdown whose options differ by one word and by an
     operation is a dropdown somebody gets wrong once. */
  const consequence = el('p', 'help');
  const paint = () => {
    const entry = EXPOSURE.find((e) => e[0] === exposure.value);
    consequence.textContent = entry ? entry[2] : '';
    consequence.className = 'help' + (exposure.value === 'NONE' ? '' : ' warn');
    show(authWrap, exposure.value !== 'NONE');
  };

  /* A picker of the people who can sign it off: a lead investigator on the sample's case who
     can see it, never the requester, so the record names the human who agreed, never a
     mistyped one. */
  const authWrap = el('div', 'stack');
  const auth = el('select', 'select');
  const signers = (people && people.detonation_authorisers) || [];
  if (!people) {
    opts(auth, [['', 'The list of people who can sign off could not be read']], '');
  } else if (!signers.length) {
    opts(auth, [['', 'Nobody else can sign this off']], '');
  } else {
    opts(auth, [['', 'Choose who signs it off…']].concat(signers.map(personOption)), '');
  }
  auth.disabled = !signers.length;
  const authField = el('label', 'field');
  authField.appendChild(el('span', 'label', 'Authorised by'));
  authField.appendChild(auth);
  authWrap.appendChild(authField);
  authWrap.appendChild(el('p', 'help', signers.length
    ? 'A lead investigator on ' + (sampleCaseCode(s.case_id) || 'the sample\'s case')
      + ', other than you. Ask them first: the record says they agreed.'
    : 'A vendor or public detonation needs the sign-off of a lead investigator '
      + 'on ' + (sampleCaseCode(s.case_id) || 'the sample\'s case')
      + ' other than you, cleared for this sample, and there is none.'));
  const note = el('textarea', 'input');
  note.rows = 2;
  note.placeholder = 'why the exposure is acceptable: this is what a later '
    + 'review reads';
  const noteField = el('label', 'field');
  noteField.appendChild(el('span', 'label', 'Authorisation note'));
  noteField.appendChild(note);
  authWrap.appendChild(noteField);
  authWrap.appendChild(el('p', 'help warn',
    'A named human and a written reason are required by a database '
    + 'constraint, not just by this form. Submitting to a vendor or public '
    + 'sandbox exposes the sample AND your interest in it, so it cannot be '
    + 'a side effect of clicking Analyse.'));

  form.appendChild(consequence);
  form.appendChild(authWrap);

  const msg = el('p', 'msg');
  msg.hidden = true;
  const btn = el('button', 'btn', 'Record the request');
  btn.type = 'button';
  btn.addEventListener('click', async () => {
    if (!target.value.trim()) {
      setMsg(msg, 'Name the VM or sandbox.');
      msg.className = 'msg bad';
      return;
    }
    if (exposure.value !== 'NONE' && (!auth.value || !note.value.trim())) {
      setMsg(msg, 'Choose who signs it off and say why the exposure is '
        + 'acceptable.');
      msg.className = 'msg bad';
      (auth.value ? note : auth).focus();
      return;
    }
    btn.disabled = true;
    const payload = {
      target: target.value.trim(),
      exposure_level: exposure.value,
    };
    if (exposure.value !== 'NONE') {
      payload.authorised_by = auth.value || null;
      payload.note = note.value.trim() || null;
    }
    const token = caseToken();
    let out;
    try {
      out = await smpSend(() => api('/samples/' + encodeURIComponent(s.id)
        + '/detonation', { method: 'POST', json: payload }),
      'Requesting a detonation', () => caseChanged(token));
    } catch (err) {
      setMsg(msg, smpRefusal(err,
        'Requesting a detonation needs the detonation permission.'));
      msg.className = 'msg bad';
      btn.disabled = false;
      return;
    }
    if (!out) {
      setMsg(msg, 'Nothing was recorded. Requesting a detonation needs a '
        + 'sign-in from the last 15 minutes; press the button again to be '
        + 'asked for one.');
      msg.className = 'msg warn';
      btn.disabled = false;
      return;
    }
    /* The confirmation names the person, from the server's answer, as named by the requester
       and not as a sign-off, because the named person never acted in the product; they are
       told. */
    const signer = out.authorised_by_name || out.authorised_by_email;
    await openSample(s.id);
    banner('Detonation recorded', 'Recorded'
      + (signer ? ', naming ' + signer + ' as the person who agreed. They have '
        + 'not confirmed it in the product and have been told' : '')
      + '. Nothing has been sent anywhere.', 'warn');
  });
  form.appendChild(msg);
  form.appendChild(btn);
  recordHolder.appendChild(form);

  exposure.addEventListener('change', paint);
  paint();
  return box;
}

function detonationRow(d, after) {
  const card = el('div', 'card row-card compact');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', d.target));
  head.appendChild(el('span', 'chip exposure-' + d.exposure_level,
    d.exposure_level.toLowerCase()));
  /* The status in words; "sent" names CAPE's task. */
  const status = DETONATION_STATUS[d.status] || [d.status.toLowerCase(), 'chip'];
  head.appendChild(el('span', status[1], status[0]
    + (d.status === 'SUBMITTED' && d.external_ref ? ', task ' + d.external_ref : '')));
  /* "not submitted" on a record-only row alone: a SUBMIT row says what
     happened to it instead. */
  if (d.mode !== 'SUBMIT') {
    const never = el('span', 'chip ok', 'not submitted');
    never.title = 'A record-only request. This row is an authorisation '
      + 'record, and it is never sent.';
    head.appendChild(never);
  } else if (d.network_route) {
    head.appendChild(el('span', d.route_class === 'LIVE' ? 'chip warn' : 'chip',
      d.network_route));
  }
  card.appendChild(head);

  const facts = el('div', 'facts');
  facts.appendChild(fact('requested by', d.requested_by_name || d.requested_by));
  facts.appendChild(fact('when',
    fmtTime(d.requested_at)));
  if (d.authorised_by) {
    facts.appendChild(fact(d.mode === 'SUBMIT' ? 'signs off' : 'named as authoriser',
      d.authorised_by_name || d.authorised_by));
  }
  if (d.signed_off_at) {
    facts.appendChild(fact(d.signoff_decision === 'DECLINED' ? 'declined'
      : 'signed off', fmtTime(d.signed_off_at)));
  }
  if (d.status === 'AWAITING_SIGNOFF' && d.signoff_expires_at) {
    facts.appendChild(fact('lapses', fmtTime(d.signoff_expires_at)));
  }
  if (d.submitted_at) facts.appendChild(fact('sent', fmtTime(d.submitted_at)));
  if (d.completed_at) facts.appendChild(fact('ended', fmtTime(d.completed_at)));
  card.appendChild(facts);
  if (d.authorisation_note) {
    card.appendChild(el('p', 'why', d.authorisation_note));
  }
  if (d.last_error && d.status !== 'CANCELLED') {
    card.appendChild(el('p', 'help warn', d.last_error));
  }
  if (after) card.appendChild(detonationActions(d, after));
  return card;
}

/* ── sending to the configured sandbox ──────────────────────────────────
 *
 * A detonation can be SENT to one operator-configured CAPEv2. The send is
 * made by the sandbox worker, never by this page, and only the encrypted
 * archive a download produces ever leaves. The target's exposure and
 * ceiling are the operator's declarations; the analyst picks the CAPE
 * network route and, where the operator lists them, the analysis machine.
 * A live route or machine, or an exposed target, needs a second person's
 * sign-off in the product. */

const DETONATION_STATUS = {
  PENDING: ['recorded', 'chip'],
  AUTHORISED: ['recorded, authoriser named', 'chip'],
  AWAITING_SIGNOFF: ['awaiting sign-off', 'chip warn'],
  QUEUED: ['queued', 'chip'],
  SUBMITTED: ['sent', 'chip'],
  REPORTED: ['reported', 'chip ok'],
  FAILED: ['failed', 'chip bad'],
  REFUSED: ['refused', 'chip bad'],
  DECLINED: ['declined', 'chip bad'],
  CANCELLED: ['cancelled', 'chip'],
};

/** The words for a CAPE network route, by its class. */
export function routeWords(route, klass) {
  return klass === 'LIVE'
    ? route + ': live, the sample can reach its operators, who may notice'
    : route + ': isolated, the sample reaches nothing';
}

/** The send form, for a sandbox the operator configured. `state` is the
 *  card's `sandbox` block: whether this sample may be sent now, and why
 *  not, from the one eligibility reader. */
function sandboxSendForm(s, people, state) {
  const sb = (smpPolicy && smpPolicy.sandbox) || {};
  const form = el('div', 'stack');
  form.appendChild(el('hr', 'rule'));
  form.appendChild(el('h3', 'h-xs', 'Send to ' + sb.name));
  form.appendChild(el('p', 'help' + (sb.exposure_level === 'NONE' ? '' : ' warn'),
    'Exposure ' + String(sb.exposure_level || '').toLowerCase() + ', declared by '
    + 'the operator. ' + (sb.exposure_words || '')));
  form.appendChild(el('p', 'help', 'Nothing above TLP:' + sb.ceiling
    + ', and nothing compartmented, is sent. What leaves is the encrypted '
    + 'archive a download produces, never the raw file.'));
  if (state && !state.eligible) {
    form.appendChild(el('p', 'help warn', 'This sample cannot be sent: '
      + state.reason));
    return form;
  }
  const route = el('select', 'select');
  opts(route, (sb.network_routes || []).map((r) => [r.route,
    routeWords(r.route, r.class)]), sb.default_network_route);
  const routeField = el('label', 'field');
  routeField.appendChild(el('span', 'label', 'Network route'));
  routeField.appendChild(route);
  form.appendChild(routeField);
  const machines = sb.machines || [];
  const machine = el('select', 'select');
  // With a live machine listed, the API refuses a send that names none, since the sandbox
  // could choose the live one unsigned.
  const hasLive = machines.some((m) => m.class === 'LIVE');
  const isolated = machines.find((m) => m.class !== 'LIVE');
  opts(machine, (hasLive ? [] : [['', 'the sandbox chooses']]).concat(machines.map((m) => [m.machine,
    m.machine + (m.class === 'LIVE' ? ': live network attachment' : ': isolated')])),
  hasLive ? ((isolated || machines[0]).machine) : '');
  const machineField = el('label', 'field');
  machineField.appendChild(el('span', 'label', 'Analysis machine'));
  machineField.appendChild(machine);
  if (machines.length) form.appendChild(machineField);
  const extra = el('details', 'authorise-form');
  extra.appendChild(el('summary', null, 'Package, timeout and platform'));
  const extraForm = el('div', 'stack');
  const pkg = el('input', 'input');
  pkg.type = 'text';
  pkg.spellcheck = false;
  pkg.placeholder = 'a CAPE package, for example exe or dll';
  const pkgField = el('label', 'field');
  pkgField.appendChild(el('span', 'label', 'Package'));
  pkgField.appendChild(pkg);
  extraForm.appendChild(pkgField);
  const timeout = el('input', 'input');
  timeout.type = 'number';
  timeout.min = '30';
  timeout.max = '1200';
  timeout.value = String(sb.timeout_s || 180);
  const timeoutField = el('label', 'field');
  timeoutField.appendChild(el('span', 'label', 'Analysis timeout in seconds'));
  timeoutField.appendChild(timeout);
  extraForm.appendChild(timeoutField);
  const platform = el('select', 'select');
  opts(platform, [['', 'as the package implies'], ['windows', 'Windows'],
    ['linux', 'Linux']], '');
  const platformField = el('label', 'field');
  platformField.appendChild(el('span', 'label', 'Platform'));
  platformField.appendChild(platform);
  extraForm.appendChild(platformField);
  extra.appendChild(extraForm);
  form.appendChild(extra);

  const authWrap = el('div', 'stack');
  const auth = el('select', 'select');
  const signers = (people && people.detonation_authorisers) || [];
  opts(auth, signers.length
    ? [['', 'Choose who signs it off…']].concat(signers.map(personOption))
    : [['', 'Nobody else can sign this off']], '');
  auth.disabled = !signers.length;
  const authField = el('label', 'field');
  authField.appendChild(el('span', 'label', 'Signed off by'));
  authField.appendChild(auth);
  authWrap.appendChild(authField);
  const note = el('textarea', 'input');
  note.rows = 2;
  note.placeholder = 'why this send is acceptable: this is what a later review reads';
  const noteField = el('label', 'field');
  noteField.appendChild(el('span', 'label', 'Why'));
  noteField.appendChild(note);
  authWrap.appendChild(noteField);
  authWrap.appendChild(el('p', 'help warn', 'The person you name approves it in '
    + 'the product within 72 hours, or nothing is sent.'));
  form.appendChild(authWrap);
  const classOf = (value, list, key) => (list.find((x) => x[key] === value) || {}).class;
  const needsSignoff = () => sb.exposure_level !== 'NONE'
    || classOf(route.value, sb.network_routes || [], 'route') === 'LIVE'
    || classOf(machine.value, machines, 'machine') === 'LIVE';
  const paint = () => show(authWrap, needsSignoff());
  route.addEventListener('change', paint);
  machine.addEventListener('change', paint);
  paint();

  const msg = el('p', 'msg');
  msg.hidden = true;
  const btn = el('button', 'btn', 'Ask the worker to send it');
  btn.type = 'button';
  btn.addEventListener('click', async () => {
    const payload = { mode: 'submit', network_route: route.value };
    if (machine.value) payload.machine = machine.value;
    if (pkg.value.trim()) payload.package = pkg.value.trim();
    if (platform.value) payload.platform = platform.value;
    if (timeout.value) payload.timeout_s = Number(timeout.value);
    if (needsSignoff()) {
      if (!auth.value || !note.value.trim()) {
        setMsg(msg, 'Choose who signs it off and say why.');
        msg.className = 'msg bad';
        return;
      }
      payload.authorised_by = auth.value;
      payload.note = note.value.trim();
    }
    btn.disabled = true;
    const token = caseToken();
    let out;
    try {
      out = await smpSend(() => api('/samples/' + encodeURIComponent(s.id)
        + '/detonation', { method: 'POST', json: payload }),
      'Asking for a send', () => caseChanged(token));
    } catch (err) {
      setMsg(msg, smpRefusal(err, 'Sending to the sandbox needs the '
        + 'detonation permission.'));
      msg.className = 'msg bad';
      btn.disabled = false;
      return;
    }
    if (!out) {
      setMsg(msg, 'Nothing was asked for. It needs a sign-in from the last 15 '
        + 'minutes; press the button again to be asked for one.');
      msg.className = 'msg warn';
      btn.disabled = false;
      return;
    }
    await openSample(s.id);
    banner('Send requested', out.notice, out.signoff_required ? 'warn' : 'ok');
  });
  form.appendChild(msg);
  form.appendChild(btn);
  return form;
}

/** Cancel, approve or decline one request from its row, when this viewer
 *  may: its requester or its named authoriser cancels; the authoriser
 *  approves or declines. The server decides again. */
export function detonationActions(d, after) {
  const actions = el('div', 'row-actions');
  const msg = el('p', 'msg');
  msg.hidden = true;
  const mine = d.requested_by_id === state.userId;
  const signer = d.authorised_by_id === state.userId;
  const live = d.status === 'AWAITING_SIGNOFF' || d.status === 'QUEUED';
  const act = (label, path, json, what, cls) => {
    const b = el('button', 'btn small' + (cls ? ' ' + cls : ''), label);
    b.type = 'button';
    b.addEventListener('click', async () => {
      b.disabled = true;
      const token = caseToken();
      try {
        const out = await smpSend(() => api('/samples/detonations/'
          + encodeURIComponent(d.id) + path, { method: 'POST', json }),
        what, () => caseChanged(token));
        if (out) await after();
        else b.disabled = false;
      } catch (err) {
        setMsg(msg, smpRefusal(err, ''));
        msg.className = 'msg bad';
        b.disabled = false;
      }
    });
    actions.appendChild(b);
  };
  if (d.mode === 'SUBMIT' && live && (mine || signer)) {
    act('Cancel', '/cancel', undefined, 'Cancelling a detonation', 'danger');
  }
  if (d.mode === 'SUBMIT' && signer && d.status === 'AWAITING_SIGNOFF') {
    act('Approve', '/sign-off', { approve: true }, 'Signing off a detonation');
    act('Decline', '/sign-off', { approve: false }, 'Declining a detonation');
  }
  const box = el('div', 'stack');
  if (actions.childNodes.length) box.appendChild(actions);
  box.appendChild(msg);
  return box;
}
