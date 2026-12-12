/* Administration, egress. */

import {
  $, ApiError, NO_VALUE, agree, clear, countOf, el, fmtBytes, fmtTime, opts, setMsg, show,
  tlpChip, visibleText,
} from './core.js';
import { api, fail } from './api.js';
import { listPending, refusalText, showLoadFailure } from './failures.js';
import { fact, renderList } from './shared.js';
import { withStepUp } from './keys.js';
import { admStepUpAgain, admStepUpRefused, canEgressManage, selectAdminSub } from './admin.js';

/* --- Admin: egress ---------------------------------------------------------
 *
 * Where anything may leave this deployment, made visible and changeable in one place
 * (docs/00 decision 68): the egress proxy's state, the egress profiles persona traffic
 * leaves through (their policy and their sealed exit), the integration routes and the exact
 * destinations each may reach, and the connection log the proxy writes. GET /admin/egress
 * needs egress.log.read; every write needs egress.manage and a sign-in from the last 15
 * minutes (withStepUp).
 *
 * An exit's address and credentials go to the server once and are sealed
 * for the proxy, which alone can open them: no field here is ever filled
 * from an answer, and the password field is emptied whatever the outcome.
 * A change that lets a profile reach further is asked about first, with
 * what it costs: every collection authority recorded before it stops
 * working until a second person confirms a new one.
 */
const EGR_STEP_UP_WHY = 'Egress changes need a sign-in from the last 15 minutes. '
  + 'Nothing on screen changes.';

const EGR = {
  gen: 0,            // the read on screen, so a slower earlier one is dropped
  overview: null,    // the last GET /admin/egress
  notes: new Map(),  // profile or route id -> { text, kind }
};

const EGR_EVENT_WORDS = {
  OPEN: 'Opened', REFUSED: 'Refused', PREAUTH: 'Refused before sign-in',
  REWRAP: 'Sealed again',
};

const EGR_KIND_WORDS = {
  RESIDENTIAL: 'Residential', DATACENTRE: 'Datacentre', VPN: 'VPN', TOR: 'Tor',
};

function egrSay(text) { $('egr-say').textContent = text; }

function egrStepUp(call) {
  return canEgressManage ? withStepUp(EGR_STEP_UP_WHY, call) : call();
}

/** Lines of a textarea, trimmed, blanks dropped. */
function egrLines(text) {
  return String(text || '').split(/[\r\n,]+/).map((s) => s.trim()).filter(Boolean);
}

function egrPorts(text) {
  return String(text || '').split(/[\s,]+/).filter(Boolean).map(Number);
}

export async function loadEgress() {
  const gen = ++EGR.gen;
  show($('egr-refused'), false);
  show($('egr-signin'), false);
  listPending('egr-prof-list', 'egr-prof-empty');
  listPending('egr-route-list', 'egr-route-empty');
  let overview = null;
  let failure = null;
  try {
    overview = await api('/admin/egress');
  } catch (err) {
    failure = err;
  }
  if (gen !== EGR.gen) return;
  if (!overview) {
    paintEgressRefused(failure);
    return;
  }
  EGR.overview = overview;
  renderEgressStatus(overview);
  paintEgressForms(overview);
  $('egr-notice').textContent = overview.notice || '';
  /* Retired profiles and routes stay on the record (a name is unique for
     life), folded under one line so the live ones are what the section
     shows. */
  const profiles = overview.profiles || [];
  renderList('egr-prof-list', 'egr-prof-empty', profiles.filter((p) => !p.retired),
             egressProfileCard);
  paintEgressRetired('egr-prof-retired', profiles.filter((p) => p.retired),
                     egressProfileCard, 'retired profile', 'retired profiles');
  const hidden = $('egr-prof-hidden');
  hidden.textContent = overview.withheld
    ? 'and ' + countOf(overview.withheld, 'profile', 'profiles')
      + ' you are not cleared to see, shown by name and state only'
    : '';
  show(hidden, overview.withheld > 0);
  const routes = overview.routes || [];
  renderList('egr-route-list', 'egr-route-empty', routes.filter((r) => !r.retired),
             egressRouteCard);
  paintEgressRetired('egr-route-retired', routes.filter((r) => r.retired),
                     egressRouteCard, 'retired route', 'retired routes');
  fillEgressLogRoutes(overview);
  await loadEgressLog();
}

/** The retired rows under one folded line. */
function paintEgressRetired(id, rows, build, one, many) {
  const box = $(id + '-list');
  clear(box);
  for (const row of rows) box.appendChild(build(row));
  $(id + '-sum').textContent = countOf(rows.length, one, many);
  show($(id), rows.length > 0);
}

function paintEgressRefused(err) {
  for (const id of ['egr-prof-list', 'egr-route-list', 'egr-log']) clear($(id));
  const refused = $('egr-refused');
  if (err instanceof ApiError && err.status === 403) {
    refused.textContent = refusalText(err, 'Egress is read by an administrator or '
      + 'a Security officer.');
    show(refused, true);
    return;
  }
  showLoadFailure('egr-prof-empty', 'The egress configuration', err, loadEgress);
}

/** The proxy's state in words, and the way to the readiness rows. */
function renderEgressStatus(overview) {
  const box = $('egr-status');
  clear(box);
  const p = overview.proxy || {};
  let text;
  if (p.mode === 'proxy') {
    text = 'Egress proxy at ' + p.address + ' (HTTP CONNECT and SOCKS5).';
  } else if (p.mode === 'development') {
    text = 'Development: no egress proxy is configured, so the network boundary is not in '
      + 'force.';
  } else if (p.mode === 'production_without_proxy') {
    text = 'Production without an egress proxy: nothing can leave.';
  } else {
    text = p.problem || 'The egress proxy setting cannot be used.';
  }
  text += p.seal_key_id
    ? ' Sealing key ' + p.seal_key_id + '.'
    : ' No sealing key is set, so exits cannot be sealed here.';
  box.appendChild(el('p', 'egr-status-text', text));
  const go = el('button', 'btn ghost small', 'Go to Readiness');
  go.type = 'button';
  go.addEventListener('click', () => selectAdminSub('readiness'));
  box.appendChild(go);
}

function paintEgressForms(overview) {
  show($('egr-prof-box'), canEgressManage);
  show($('egr-route-box'), canEgressManage);
  const preset = (overview.presets || {}).telegram;
  show($('egr-preset-telegram'), !!preset);
  const help = $('egr-preset-help');
  help.textContent = preset ? preset.note : '';
  show(help, false);
  const names = $('egr-route-name');
  const current = names.value;
  const pairs = (overview.integrations || []).map((n) => [n, n]);
  for (const family of overview.families || []) {
    pairs.push([family, 'A lookup provider']);
  }
  opts(names, pairs, current || (pairs[0] && pairs[0][0]));
  show($('egr-route-key-box'), (names.value || '').endsWith('-'));
}

/** What a policy lets a profile reach, in one sentence. */
function egressPolicySummary(policy) {
  const parts = [];
  if (policy.any_public_host) parts.push('any public host');
  const suffixes = policy.allowed_host_suffixes || [];
  if (suffixes.length) {
    parts.push(countOf(suffixes.length, 'host suffix', 'host suffixes') + ' ('
      + suffixes.map(visibleText).join(', ') + ')');
  }
  const cidrs = policy.allowed_cidrs || [];
  if (cidrs.length) parts.push(countOf(cidrs.length, 'network', 'networks'));
  if (policy.allow_onion) parts.push('onion services');
  const ports = (policy.allowed_ports || []).join(', ');
  return (parts.length ? parts.join(', ') : 'nothing yet') + ', on '
    + agree((policy.allowed_ports || []).length, 'port', 'ports') + ' ' + ports;
}

/** Whether `next` lets the profile reach further than its current policy:
 *  the database decides (collect.egress_profile_reach), this only asks
 *  first. */
function egressWidens(p, next) {
  const now = p.policy || {};
  const within = (a, b) => (a || []).every((x) => (b || []).map(String).includes(String(x)));
  if (next.allowed_ports && !within(next.allowed_ports, now.allowed_ports)) return true;
  if (next.any_public_host && !now.any_public_host) return true;
  if (next.allowed_host_suffixes && !within(next.allowed_host_suffixes,
    now.allowed_host_suffixes)) return true;
  if (next.allowed_cidrs && !within(next.allowed_cidrs, now.allowed_cidrs)) return true;
  if (next.allow_onion && !now.allow_onion) return true;
  const order = ['CLEAR', 'GREEN', 'AMBER', 'AMBER_STRICT', 'RED'];
  if (next.ceiling && order.indexOf(next.ceiling) > order.indexOf(p.ceiling)) return true;
  return false;
}

/** The question a widening asks first, with its cost in authorities. */
function egressWidenQuestion(p, n, above) {
  const name = visibleText(p.name);
  const cost = n
    ? 'The ' + countOf(n, 'live authority', 'live authorities') + ' for its personas '
      + agree(n, 'was', 'were') + ' confirmed before this change, so none of them can '
      + 'be used again until a new authority is recorded and confirmed by a second '
      + 'person.'
    : 'Any collection authority recorded before this change stops working until a '
      + 'new one is recorded and confirmed by a second person.';
  return name + ' will reach further than before. ' + cost
    + (above ? ' Authorities above your clearance are affected too.' : '')
    + '\n\nWiden it?';
}

function egressProfileCard(p) {
  const card = el('div', 'card row-card egr-profile');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', visibleText(p.name)));
  const chips = el('span', 'chips');
  chips.appendChild(el('span', 'chip', EGR_KIND_WORDS[p.kind] || p.kind));
  chips.appendChild(el('span', 'chip', p.exit_kind ? 'Exit ' + p.exit_kind : 'No exit'));
  chips.appendChild(el('span', 'chip' + (p.retired ? '' : (p.is_active ? ' ok' : ' warn')),
    p.retired ? 'Retired' : (p.is_active ? 'On' : 'Off')));
  if (p.is_passive_default) chips.appendChild(el('span', 'chip flag', 'Passive default'));
  if (p.ceiling) chips.appendChild(tlpChip(p.ceiling));
  head.appendChild(chips);
  card.appendChild(head);
  if (p.withheld) {
    card.appendChild(el('p', 'help', 'Above your clearance: only its name, kind, '
      + 'exit and state are shown.'));
    return card;
  }
  const facts = el('div', 'facts');
  facts.appendChild(fact('reaches', egressPolicySummary(p.policy || {})));
  if (p.exit_kind === 'DIRECT') {
    facts.appendChild(fact('exit', 'leaves from this deployment\'s own address'));
  } else if (p.exit_kind) {
    facts.appendChild(fact('exit', p.exit_kind + ', sealed ' + fmtTime(p.exit_sealed_at)
      + (p.exit_sealed_by ? ' by ' + visibleText(p.exit_sealed_by) : '')
      + ' under key ' + (p.exit_seal_key_id || NO_VALUE)
      + '. The address and credentials cannot be shown again.'));
  }
  facts.appendChild(fact('reach changed', p.reach_changed_at
    ? fmtTime(p.reach_changed_at) : 'not since it was set up'));
  facts.appendChild(fact('personas', String(p.persona_count || 0)));
  facts.appendChild(fact('live authorities', String(p.live_authorities || 0)
    + (p.authorities_above_clearance ? ' and more above your clearance' : '')));
  card.appendChild(facts);
  if (p.cleartext_upstream_ack) {
    card.appendChild(el('p', 'msg warn', 'The exit\'s credentials and every target '
      + 'name cross the internet in clear to this provider.'));
  }
  if (p.policy && p.policy.resolve_at_proxy) {
    card.appendChild(el('p', 'msg warn', 'Every target name this persona visits is '
      + 'looked up by this platform\'s own resolver, which the exit is meant to hide.'));
  }
  const note = EGR.notes.get(p.id);
  const noteLine = el('p', 'msg adm-note' + (note ? ' ' + note.kind : ''),
    note ? note.text : '');
  noteLine.setAttribute('role', 'status');
  show(noteLine, !!note);
  card.appendChild(noteLine);
  if (!canEgressManage || p.retired) return card;
  const actions = el('div', 'row-actions');
  const slot = el('div', 'egr-slot');
  const toggle = (label, build) => {
    const btn = el('button', 'btn small', label);
    btn.type = 'button';
    btn.addEventListener('click', () => {
      const open = slot.firstChild && slot.firstChild.dataset.form === label;
      clear(slot);
      if (!open) {
        const form = build();
        form.dataset.form = label;
        slot.appendChild(form);
        const first = form.querySelector('input, select, textarea');
        if (first) first.focus();
      }
    });
    return btn;
  };
  actions.appendChild(toggle('Seal an exit', () => egressExitForm(p, noteLine)));
  actions.appendChild(toggle('Change the policy', () => egressPolicyForm(p, noteLine)));
  if (!p.is_passive_default && p.kind === 'DATACENTRE' && !p.persona_count) {
    const pd = el('button', 'btn small', 'Make passive default');
    pd.type = 'button';
    pd.addEventListener('click', () => setEgressPassiveDefault(p, pd, noteLine));
    actions.appendChild(pd);
  }
  const onoff = el('button', 'btn small', p.is_active ? 'Deactivate' : 'Activate');
  onoff.type = 'button';
  onoff.addEventListener('click', () => setEgressProfileActive(p, !p.is_active, onoff,
                                                               noteLine));
  actions.appendChild(onoff);
  actions.appendChild(toggle('Retire', () => egressRetireForm(p, noteLine)));
  card.appendChild(actions);
  card.appendChild(slot);
  return card;
}

/** Run one egress write behind the step-up gate; the outcome on `line`. */
async function egressAct(call, btn, line, done) {
  if (btn) btn.disabled = true;
  try {
    const body = await egrStepUp(call);
    if (!body) {
      egressNote(line, 'Not done. ' + admStepUpAgain(btn ? btn.textContent : ''), 'warn');
      return null;
    }
    const text = done(body);
    egrSay(text);
    await loadEgress();
    return body;
  } catch (err) {
    if (!(err instanceof ApiError)) { fail(err); return null; }
    egressNote(line, 'Not done. ' + (admStepUpRefused(err)
      ? admStepUpAgain(btn ? btn.textContent : '')
      : (err.detail || err.title)), 'bad');
    return null;
  } finally {
    if (btn) btn.disabled = false;
  }
}

function egressNote(line, text, kind) {
  if (!line) return;
  line.className = 'msg adm-note ' + (kind || '');
  setMsg(line, text);
  egrSay(text);
}

function egressPolicyForm(p, line) {
  const policy = p.policy || {};
  const form = el('form', 'stack row-inline egr-form');
  form.noValidate = true;
  const field = (label, input) => {
    const wrap = el('label', 'field');
    wrap.appendChild(el('span', 'label', label));
    wrap.appendChild(input);
    return wrap;
  };
  const ports = el('input');
  ports.type = 'text';
  ports.value = (policy.allowed_ports || []).join(', ');
  const any = el('input');
  any.type = 'checkbox';
  any.checked = !!policy.any_public_host;
  const anyLabel = el('label', 'check');
  anyLabel.append(any, ' Any public host');
  const suffixes = el('textarea');
  suffixes.rows = 3;
  suffixes.spellcheck = false;
  suffixes.value = (policy.allowed_host_suffixes || []).join('\n');
  const cidrs = el('textarea');
  cidrs.rows = 3;
  cidrs.spellcheck = false;
  cidrs.value = (policy.allowed_cidrs || []).join('\n');
  const ceiling = el('select', 'select');
  opts(ceiling, [['CLEAR', 'CLEAR'], ['GREEN', 'GREEN'], ['AMBER', 'AMBER'],
    ['AMBER_STRICT', 'AMBER STRICT'], ['RED', 'RED']], p.ceiling);
  const row = el('div', 'row-form');
  row.append(field('Ports', ports), field('Highest label', ceiling), anyLabel);
  form.append(row, field('Host suffixes, one a line', suffixes),
    field('Public networks, one a line', cidrs));
  let onion = null;
  let resolve = null;
  if (p.kind === 'TOR') {
    onion = el('input');
    onion.type = 'checkbox';
    onion.checked = !!policy.allow_onion;
    const l = el('label', 'check');
    l.append(onion, ' Onion services');
    form.appendChild(l);
  } else {
    resolve = el('input');
    resolve.type = 'checkbox';
    resolve.checked = !!policy.resolve_at_proxy;
    const l = el('label', 'check');
    l.append(resolve, ' Resolve target names at the proxy');
    form.appendChild(l);
  }
  const save = el('button', 'btn primary small', 'Save the policy');
  save.type = 'submit';
  form.appendChild(save);
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const body = {
      ceiling: ceiling.value,
      allowed_ports: egrPorts(ports.value),
      any_public_host: any.checked,
      allowed_host_suffixes: egrLines(suffixes.value),
      allowed_cidrs: egrLines(cidrs.value),
    };
    if (onion) body.allow_onion = onion.checked;
    if (resolve) body.resolve_at_proxy = resolve.checked;
    saveEgressPolicy(p, body, save, line);
  });
  return form;
}

async function saveEgressPolicy(p, body, btn, line) {
  if (egressWidens(p, body)
      && !window.confirm(egressWidenQuestion(p, p.live_authorities || 0,
                                             p.authorities_above_clearance))) {
    return;
  }
  await egressAct(() => api('/admin/egress/profiles/' + p.id + '/policy',
    { method: 'PATCH', json: body }), btn, line, (res) => {
    const text = res.widened
      ? 'Saved. It now reaches further than before: '
        + countOf(res.authorities_affected || 0, 'authority', 'authorities')
        + ' recorded before now ' + agree(res.authorities_affected || 0, 'no longer passes',
          'no longer pass') + '.'
      : 'Saved.';
    EGR.notes.set(p.id, { text: text, kind: 'ok' });
    return text;
  });
}

/** The exit form. Nothing is ever filled from the server; the password is
 *  emptied after the submit whatever came of it. */
function egressExitForm(p, line) {
  const form = el('form', 'stack row-inline egr-form egr-exit-form');
  form.noValidate = true;
  const kinds = p.kind === 'TOR' ? ['SOCKS5']
    : (p.kind === 'DATACENTRE' ? ['DIRECT', 'HTTPS', 'HTTP', 'SOCKS5']
      : ['HTTPS', 'HTTP', 'SOCKS5']);
  const group = el('fieldset', 'egr-kinds');
  group.appendChild(el('legend', 'label', 'Exit'));
  const radios = [];
  for (const kind of kinds) {
    const r = el('input');
    r.type = 'radio';
    r.name = 'egr-exit-' + p.id;
    r.value = kind;
    r.checked = kind === kinds[0];
    const l = el('label', 'check');
    l.append(r, ' ' + (kind === 'DIRECT' ? 'This deployment\'s own address' : kind));
    group.appendChild(l);
    radios.push(r);
  }
  const field = (label, input) => {
    const wrap = el('label', 'field');
    wrap.appendChild(el('span', 'label', label));
    wrap.appendChild(input);
    return wrap;
  };
  const host = el('input');
  host.type = 'text';
  host.autocomplete = 'off';
  host.spellcheck = false;
  const port = el('input');
  port.type = 'number';
  port.min = '1';
  port.max = '65535';
  const user = el('input');
  user.type = 'text';
  user.autocomplete = 'off';
  user.spellcheck = false;
  const pass = el('input');
  pass.type = 'password';
  pass.autocomplete = 'off';
  const ack = el('input');
  ack.type = 'checkbox';
  const ackLabel = el('label', 'check');
  ackLabel.append(ack, ' Send the exit\'s credentials in clear: they and every target '
    + 'name cross the internet in clear to this provider');
  const details = el('div', 'row-form');
  details.append(field('Host', host), field('Port', port), field('User name', user),
    field('Password', pass));
  const kind = () => (radios.find((r) => r.checked) || {}).value;
  const paint = () => {
    const k = kind();
    show(details, k !== 'DIRECT');
    show(ackLabel, (p.kind === 'RESIDENTIAL' || p.kind === 'VPN')
      && (k === 'HTTP' || k === 'SOCKS5'));
  };
  radios.forEach((r) => r.addEventListener('change', paint));
  const seal = el('button', 'btn primary small', 'Seal');
  seal.type = 'submit';
  form.append(group, details, ackLabel,
    el('p', 'help', 'Sealed for the egress proxy alone: once sealed, the address and '
      + 'credentials cannot be shown again, here or anywhere.'), seal);
  paint();
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const body = { exit_kind: kind(), cleartext_ack: ack.checked };
    if (body.exit_kind !== 'DIRECT') {
      body.host = host.value.trim();
      body.port = Number(port.value);
      body.username = user.value;
      body.password = pass.value;
    }
    try {
      await sealEgressExit(p, body, seal, line);
    } finally {
      pass.value = '';
      body.password = '';
    }
  });
  return form;
}

async function sealEgressExit(p, body, btn, line) {
  if (p.exit_kind && (p.live_authorities || 0) > 0
      && !window.confirm(visibleText(p.name) + ' has live authorities. Sealing another '
        + 'address, port, user name or kind makes it reach further than before, and '
        + 'those authorities stop working until new ones are confirmed; a password '
        + 'change alone does not.\n\nSeal it?')) {
    return;
  }
  await egressAct(() => api('/admin/egress/profiles/' + p.id + '/exit',
    { method: 'PUT', json: body }), btn, line, (res) => {
    const text = 'Sealed. ' + (res.notice || '')
      + (res.widened ? ' It now reaches further than before.' : '');
    EGR.notes.set(p.id, { text: text, kind: 'ok' });
    return text;
  });
}

async function setEgressPassiveDefault(p, btn, line) {
  await egressAct(() => api('/admin/egress/profiles/' + p.id + '/passive-default',
    { method: 'POST' }), btn, line, () => {
    const text = 'Feeds now leave through ' + visibleText(p.name) + '.';
    EGR.notes.set(p.id, { text: text, kind: 'ok' });
    return text;
  });
}

async function setEgressProfileActive(p, active, btn, line) {
  await egressAct(() => api('/admin/egress/profiles/' + p.id
    + (active ? '/activate' : '/deactivate'), { method: 'POST' }), btn, line, (res) => {
    const text = active ? 'Switched on.' + (res.widened ? ' Switching it on counts as '
      + 'reaching further: authorities recorded before now no longer pass.' : '')
      : 'Switched off.';
    EGR.notes.set(p.id, { text: text, kind: 'ok' });
    return text;
  });
}

function egressRetireForm(p, line) {
  const form = el('form', 'row-form row-inline egr-form');
  const reason = el('input');
  reason.type = 'text';
  reason.autocomplete = 'off';
  reason.minLength = 5;
  reason.placeholder = 'Why it is retired';
  const go = el('button', 'btn small danger', 'Retire it');
  go.type = 'submit';
  form.append(reason, go);
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    retireEgressProfile(p, reason.value.trim(), go, line);
  });
  return form;
}

async function retireEgressProfile(p, reason, btn, line) {
  if (reason.length < 5) {
    egressNote(line, 'Say why, in at least five characters.', 'bad');
    return;
  }
  await egressAct(() => api('/admin/egress/profiles/' + p.id + '/retire',
    { method: 'POST', json: { reason: reason } }), btn, line, (res) => {
    const text = 'Retired.' + (res.notice ? ' ' + res.notice : '');
    EGR.notes.set(p.id, { text: text, kind: 'ok' });
    return text;
  });
}

async function createEgressProfile(e) {
  e.preventDefault();
  const msg = $('egr-prof-msg');
  setMsg(msg, '');
  const ceiling = $('egr-prof-ceiling').value;
  if (!ceiling) {
    setMsg(msg, 'Choose the highest label this profile may carry.');
    return;
  }
  const kind = $('egr-prof-kind').value;
  const policy = {
    allowed_ports: egrPorts($('egr-prof-ports').value),
    any_public_host: $('egr-prof-any').checked,
    allowed_host_suffixes: egrLines($('egr-prof-suffixes').value),
    allowed_cidrs: egrLines($('egr-prof-cidrs').value),
    idle_timeout_s: Number($('egr-prof-idle').value),
    max_session_s: Number($('egr-prof-session').value),
    max_concurrent: Number($('egr-prof-conc').value),
  };
  if (kind === 'TOR') policy.allow_onion = $('egr-prof-onion').checked;
  else policy.resolve_at_proxy = $('egr-prof-resolve').checked;
  const btn = $('egr-prof-btn');
  btn.disabled = true;
  try {
    const made = await egrStepUp(() => api('/admin/egress/profiles', {
      method: 'POST',
      json: { name: $('egr-prof-name').value.trim(), kind: kind,
              region: $('egr-prof-region').value.trim() || null, ceiling: ceiling,
              policy: policy },
    }));
    if (!made) {
      setMsg(msg, 'Not added. ' + admStepUpAgain('Add profile'));
      return;
    }
    EGR.notes.set(made.id, { text: 'Added. Seal its exit next.', kind: 'ok' });
    $('egr-prof-form').reset();
    $('egr-prof-box').open = false;
    egrSay('Added.');
    await loadEgress();
  } catch (err) {
    if (err instanceof ApiError) {
      setMsg(msg, admStepUpRefused(err) ? 'Not added. ' + admStepUpAgain('Add profile')
        : (err.detail || err.title));
    } else { fail(err); }
  } finally {
    btn.disabled = false;
  }
}

/** The Telegram preset: its published IPv4 networks and ports. */
function applyEgressTelegramPreset() {
  const preset = ((EGR.overview || {}).presets || {}).telegram;
  if (!preset) return;
  $('egr-prof-ports').value = preset.ports.join(', ');
  $('egr-prof-cidrs').value = preset.cidrs.join('\n');
  $('egr-prof-suffixes').value = '';
  $('egr-prof-any').checked = false;
  const help = $('egr-preset-help');
  help.textContent = preset.note;
  show(help, true);
}

function egressRouteCard(r) {
  const card = el('div', 'card row-card egr-route');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title mono', r.name));
  const chips = el('span', 'chips');
  chips.appendChild(el('span', 'chip' + (r.retired ? '' : (r.is_active ? ' ok' : ' warn')),
    r.retired ? 'Retired' : (r.is_active ? 'On' : 'Off')));
  head.appendChild(chips);
  card.appendChild(head);
  card.appendChild(el('p', 'help', visibleText(r.description)));
  const facts = el('div', 'facts');
  facts.appendChild(fact('idle', r.idle_timeout_s + ' s'));
  facts.appendChild(fact('session', r.max_session_s + ' s'));
  facts.appendChild(fact('at once', String(r.max_concurrent)));
  card.appendChild(facts);
  const note = EGR.notes.get(r.id);
  const line = el('p', 'msg adm-note' + (note ? ' ' + note.kind : ''), note ? note.text : '');
  line.setAttribute('role', 'status');
  show(line, !!note);
  const live = (r.destinations || []).filter((d) => !d.retired);
  const list = el('div', 'egr-entries');
  if (!live.length) list.appendChild(el('p', 'empty', 'No destination: this route reaches nothing.'));
  for (const d of live) {
    const row = el('div', 'egr-entry');
    row.appendChild(el('code', 'mono', d.entry));
    if (d.private_network) {
      row.appendChild(el('span', 'chip', 'private network ' + d.private_network));
    }
    row.appendChild(el('span', 'help', visibleText(d.note)));
    if (canEgressManage && !r.retired) {
      const off = el('button', 'btn ghost small', 'Retire');
      off.type = 'button';
      off.addEventListener('click', () => retireEgressDestination(r, d, off, line));
      row.appendChild(off);
    }
    list.appendChild(row);
  }
  card.appendChild(list);
  card.appendChild(line);
  if (!canEgressManage || r.retired) return card;
  const form = el('form', 'row-form row-inline egr-form');
  const entry = el('input');
  entry.type = 'text';
  entry.autocomplete = 'off';
  entry.spellcheck = false;
  entry.placeholder = 'jira.corp.example@10.20.0.0/24:443';
  const why = el('input');
  why.type = 'text';
  why.autocomplete = 'off';
  why.placeholder = 'Why this destination is allowed';
  const add = el('button', 'btn small', 'Add destination');
  add.type = 'submit';
  form.append(entry, why, add);
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    addEgressDestination(r, entry.value.trim(), why.value.trim(), add, line);
  });
  card.appendChild(form);
  const actions = el('div', 'row-actions');
  const onoff = el('button', 'btn small', r.is_active ? 'Switch off' : 'Switch on');
  onoff.type = 'button';
  onoff.addEventListener('click', () => egressAct(() => api('/admin/egress/routes/' + r.id,
    { method: 'PATCH', json: { is_active: !r.is_active } }), onoff, line, () => {
    const text = r.is_active ? 'Switched off.' : 'Switched on.';
    EGR.notes.set(r.id, { text: text, kind: 'ok' });
    return text;
  }));
  const retireForm = el('form', 'row-form row-inline egr-form');
  const reason = el('input');
  reason.type = 'text';
  reason.autocomplete = 'off';
  reason.placeholder = 'Why the route is retired';
  const retire = el('button', 'btn small danger', 'Retire the route');
  retire.type = 'submit';
  retireForm.append(reason, retire);
  retireForm.addEventListener('submit', (e) => {
    e.preventDefault();
    const why = reason.value.trim();
    if (why.length < 5) {
      egressNote(line, 'Say why, in at least five characters.', 'bad');
      return;
    }
    egressAct(() => api('/admin/egress/routes/' + r.id + '/retire',
      { method: 'POST', json: { reason: why } }), retire, line, () => {
      const text = 'Retired. Nothing ' + r.name + ' sends can leave until a new route '
        + 'names its destination.';
      EGR.notes.set(r.id, { text: text, kind: 'ok' });
      return text;
    });
  });
  actions.append(onoff);
  card.append(actions, retireForm);
  return card;
}

async function addEgressDestination(r, entry, note, btn, line) {
  if (!entry || note.length < 5) {
    egressNote(line, 'Give the destination and why it is allowed, in at least five '
      + 'characters.', 'bad');
    return;
  }
  await egressAct(() => api('/admin/egress/routes/' + r.id + '/destinations',
    { method: 'POST', json: { entry: entry, note: note } }), btn, line, (res) => {
    const text = 'Added ' + res.entry + '.';
    EGR.notes.set(r.id, { text: text, kind: 'ok' });
    return text;
  });
}

async function retireEgressDestination(r, d, btn, line) {
  await egressAct(() => api('/admin/egress/routes/' + r.id + '/destinations/' + d.id
    + '/retire', { method: 'POST' }), btn, line, () => {
    const text = 'Retired ' + d.entry + '. An open connection to it closes within 30 '
      + 'seconds.';
    EGR.notes.set(r.id, { text: text, kind: 'ok' });
    return text;
  });
}

async function createEgressRoute(e) {
  e.preventDefault();
  const msg = $('egr-route-msg');
  setMsg(msg, '');
  let name = $('egr-route-name').value;
  if (name.endsWith('-')) {
    const key = $('egr-route-key').value.trim();
    if (!key) {
      setMsg(msg, 'Give the lookup provider\'s key.');
      return;
    }
    name += key;
  }
  const btn = $('egr-route-btn');
  btn.disabled = true;
  try {
    const made = await egrStepUp(() => api('/admin/egress/routes', {
      method: 'POST', json: { name: name, description: $('egr-route-desc').value.trim() },
    }));
    if (!made) {
      setMsg(msg, 'Not added. ' + admStepUpAgain('Add route'));
      return;
    }
    EGR.notes.set(made.id, { text: 'Added. Name its destinations next.', kind: 'ok' });
    $('egr-route-form').reset();
    $('egr-route-box').open = false;
    egrSay('Added.');
    await loadEgress();
  } catch (err) {
    if (err instanceof ApiError) {
      setMsg(msg, admStepUpRefused(err) ? 'Not added. ' + admStepUpAgain('Add route')
        : (err.detail || err.title));
    } else { fail(err); }
  } finally {
    btn.disabled = false;
  }
}

function fillEgressLogRoutes(overview) {
  const select = $('egr-log-route');
  const current = select.value;
  const pairs = [['', 'Every route']];
  for (const p of overview.profiles || []) {
    const id = p.is_passive_default ? 'persona:passive' : 'persona:' + p.id;
    pairs.push([id, visibleText(p.name)]);
  }
  for (const r of overview.routes || []) {
    if (!r.retired) pairs.push(['integration:' + r.name, r.name]);
  }
  opts(select, pairs, current);
}

async function loadEgressLog() {
  const params = new URLSearchParams();
  if ($('egr-log-route').value) params.set('route_id', $('egr-log-route').value);
  if ($('egr-log-event').value) params.set('event', $('egr-log-event').value);
  listPending('egr-log', 'egr-log-empty');
  let body;
  try {
    body = await api('/admin/egress/connections' + (params.toString()
      ? '?' + params.toString() : ''));
  } catch (err) {
    showLoadFailure('egr-log-empty', 'The connection log', err, loadEgressLog);
    return;
  }
  renderList('egr-log', 'egr-log-empty', body.rows || [], egressLogRow);
  const hidden = $('egr-log-hidden');
  /* The server says only whether the whole log holds rows above the reader, whatever route, event
     or window is chosen, and never how many: a count, polled, would say when hidden rows arrive.
     So the sentence names no number and does not read as hidden rows that match the filter. */
  const someWithheld = body.some_withheld === true;
  hidden.textContent = someWithheld
    ? 'The log also holds rows you are not cleared to see, which are not shown or counted. '
      + 'This notice is about the whole log, whatever route and event are chosen above.' : '';
  show(hidden, someWithheld);
}

function egressLogRow(row) {
  const card = el('div', 'card row-card compact egr-log-row');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'mono egr-when', fmtTime(row.occurred_at, true)));
  head.appendChild(el('span', 'chip' + (row.event === 'OPEN' ? ' ok'
    : (row.event === 'REFUSED' || row.event === 'PREAUTH' ? ' warn' : '')),
    EGR_EVENT_WORDS[row.event] || row.event));
  if (row.context_kind === 'stop') head.appendChild(el('span', 'chip flag', 'Stop'));
  if (row.route_kind === 'persona') head.appendChild(tlpChip(row.classification));
  head.appendChild(el('span', 'row-title', row.route_id));
  card.appendChild(head);
  const facts = el('div', 'facts');
  if (row.destination_withheld) {
    facts.appendChild(fact('destination', 'kept as a digest: it was not one this route '
      + 'names', 'muted'));
  } else if (row.dest_host) {
    facts.appendChild(fact('destination', visibleText(row.dest_host) + ':' + row.dest_port));
  }
  if (row.exit_kind) facts.appendChild(fact('exit', row.exit_kind));
  if (row.item_count !== null && row.item_count !== undefined) {
    facts.appendChild(fact('count', String(row.item_count)));
  }
  facts.appendChild(fact('why', row.reason_text));
  if (row.event === 'OPEN') {
    if (row.closed) {
      facts.appendChild(fact('sent', fmtBytes(row.closed.bytes_up)));
      facts.appendChild(fact('received', fmtBytes(row.closed.bytes_down)));
      facts.appendChild(fact('lasted', (row.closed.duration_ms / 1000).toFixed(1) + ' s'));
    }
    facts.appendChild(fact('ended', row.close_text, row.closed ? '' : 'warn'));
  }
  card.appendChild(facts);
  return card;
}

async function verifyEgressLog() {
  const out = $('egr-log-verified');
  const btn = $('egr-log-verify');
  btn.disabled = true;
  try {
    const res = await api('/admin/egress/connections/verify');
    out.className = 'msg ' + (res.first_break_seq === null ? 'ok' : 'bad');
    /* A reader the log withholds rows from is sent no row count: the chain's length less the
       rows shown would be how many were withheld. Every row is still checked. */
    const checked = res.rows === null ? 'every row' : countOf(res.rows, 'row', 'rows');
    setMsg(out, res.first_break_seq === null
      ? 'The chain holds: ' + checked + ' checked at ' + fmtTime(res.checked_at, true) + '.'
      : 'The chain breaks at row ' + res.first_break_seq + ': a row was changed or '
        + 'removed outside the egress proxy.');
  } catch (err) {
    out.className = 'msg bad';
    setMsg(out, err instanceof ApiError ? (err.detail || err.title) : String(err));
  } finally {
    btn.disabled = false;
  }
}

export function initEgress() {
  $('egr-prof-form').addEventListener('submit', createEgressProfile);
  $('egr-route-form').addEventListener('submit', createEgressRoute);
  $('egr-preset-telegram').addEventListener('click', applyEgressTelegramPreset);
  $('egr-prof-kind').addEventListener('change', () => {
    const tor = $('egr-prof-kind').value === 'TOR';
    show($('egr-prof-onion-box'), tor);
    $('egr-prof-resolve').disabled = tor;
    if (tor) $('egr-prof-resolve').checked = false;
  });
  $('egr-route-name').addEventListener('change', () => {
    show($('egr-route-key-box'), $('egr-route-name').value.endsWith('-'));
  });
  $('egr-log-refresh').addEventListener('click', loadEgressLog);
  $('egr-log-route').addEventListener('change', loadEgressLog);
  $('egr-log-event').addEventListener('change', loadEgressLog);
  $('egr-log-verify').addEventListener('click', verifyEgressLog);
  $('egr-signin').addEventListener('click', loadEgress);
}
