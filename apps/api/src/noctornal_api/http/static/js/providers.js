/* Administration, Providers. */

import { $, clear, el, fmtTime, opts, setMsg, show } from './core.js';
import { api } from './api.js';
import { listPending, listRefused, refusalText } from './failures.js';
import { prefField } from './inbox.js';
import { renderList } from './shared.js';
import { withStepUp } from './keys.js';

/* --- Administration, Providers --------------------------------------------- */

const PRV = { catalogue: [] };

export const PRV_EXPOSURE_CHIP = { NONE: 'exposure-NONE', VENDOR: 'exposure-VENDOR',
                            PUBLIC: 'exposure-PUBLIC' };

export function initProviders() {
  if (!$('prv-create')) return;
  $('prv-create').addEventListener('submit', createProvider);
  $('prv-adapter').addEventListener('change', providerAdapterPicked);
}

export async function loadProviders() {
  setMsg($('prv-msg'), '');
  listPending('prv-list', 'prv-empty');
  try {
    const got = await withStepUp('Administration, Providers needs a sign-in from '
      + 'the last 15 minutes.', () => Promise.all([api('/providers/catalogue'),
      api('/providers')]));
    if (!got) return;
    const [cat, list] = got;
    PRV.catalogue = cat.adapters || [];
    opts($('prv-adapter'), PRV.catalogue.map((a) => [a.key, a.display_name]),
      $('prv-adapter').value || (PRV.catalogue[0] && PRV.catalogue[0].key));
    providerAdapterPicked();
    const off = list.switch !== 'on';
    $('prv-switch').textContent = off ? 'Nothing is sent to any provider while '
      + 'NOCTORNAL_OUTBOUND_LOOKUPS is off on this host.' : '';
    show($('prv-switch'), off);
    renderList('prv-list', 'prv-empty', list.providers, providerCard);
  } catch (err) {
    clear($('prv-list'));
    listRefused('prv-empty', refusalText(err, 'The providers could not be read.'));
  }
}

function providerAdapterPicked() {
  const a = PRV.catalogue.find((x) => x.key === $('prv-adapter').value);
  if (!a) return;
  if (!$('prv-base-url').value && a.default_base_url) $('prv-base-url').value = a.default_base_url;
  if (!$('prv-q-minute').value && a.suggested_quota.minute) {
    $('prv-q-minute').value = a.suggested_quota.minute;
  }
  if (!$('prv-q-day').value && a.suggested_quota.day) $('prv-q-day').value = a.suggested_quota.day;
  if (!$('prv-q-month').value && a.suggested_quota.month) {
    $('prv-q-month').value = a.suggested_quota.month;
  }
}

function providerStatusWords(p) {
  if (p.status === 'LOCKED') return 'Locked: ' + p.locked_reason;
  if (p.cooldown_until) return 'Cooling down until ' + fmtTime(p.cooldown_until);
  return 'Healthy';
}

function providerCard(p) {
  const card = el('section', 'card prv-card');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', p.display_name));
  head.appendChild(el('span', 'chip ' + PRV_EXPOSURE_CHIP[p.exposure_level],
    p.exposure_level));
  head.appendChild(el('span', 'chip ' + (p.enabled ? 'ok' : 'subtle'),
    p.enabled ? 'enabled' : 'disabled'));
  if (p.retired_at) head.appendChild(el('span', 'chip subtle', 'retired'));
  card.appendChild(head);
  card.appendChild(el('p', 'help', p.consequence));
  const f = el('div', 'facts');
  f.appendChild(el('span', 'muted small', p.adapter + ' ' + p.adapter_version));
  f.appendChild(el('span', 'muted small', 'ceiling TLP:' + p.classification_ceiling));
  f.appendChild(el('span', 'mono small', p.base_url));
  if (p.private_cidr) {
    f.appendChild(el('span', 'muted small', 'answers from ' + p.private_cidr));
  }
  const windows = Object.entries(p.quota || {}).filter(([, v]) => v)
    .map(([k, v]) => v + ' per ' + k);
  f.appendChild(el('span', 'muted small', windows.length ? windows.join(', ')
    : 'no quota window'));
  f.appendChild(el('span', 'muted small', providerStatusWords(p)));
  card.appendChild(f);
  const s = p.secret || {};
  card.appendChild(el('p', 'muted small', s.held
    ? 'Key held, set by ' + (s.set_by_name || 'an account no longer listed') + ' on '
      + fmtTime(s.set_at) + ', rotate by ' + s.rotate_by
      + (s.origin_matches === false ? '. It was entered for another host.' : '.')
    : 'No key held.'));
  card.appendChild(el('p', 'muted small', p.route_words));
  if (p.open_change) card.appendChild(providerChangeCard(p));
  if (!p.retired_at) card.appendChild(providerActions(p));
  return card;
}

function providerChangeCard(p) {
  const c = p.open_change;
  const box = el('div', 'card prv-change');
  box.appendChild(el('p', 'help', 'A second administrator must approve '
    + (c.from_level === 'PUBLIC' && p.needs_exposure_approval
      ? 'determining this provider as ' + c.to_level
      : 'lowering this provider from ' + c.from_level + ' to ' + c.to_level)
    + '. Asked by ' + c.requested_by_name + ' on ' + fmtTime(c.requested_at)
    + ', lapses ' + fmtTime(c.expires_at) + '.'));
  /* What is approved is this destination and no other: moving the provider afterwards asks
     again. */
  box.appendChild(el('p', 'mono small', 'For ' + c.origin
    + (c.private_cidr ? ', answering from ' + c.private_cidr : '')));
  box.appendChild(el('p', 'why', c.basis));
  const row = el('div', 'row-form');
  const act = (label, path, json) => {
    const b = el('button', 'btn small', label);
    b.type = 'button';
    b.addEventListener('click', () => providerAct(p, path, json, label));
    row.appendChild(b);
  };
  if (c.yours) {
    act('Withdraw', '/exposure-changes/' + c.id + '/withdraw', undefined);
  } else {
    act('Approve', '/exposure-changes/' + c.id + '/decide', { approve: true });
    act('Decline', '/exposure-changes/' + c.id + '/decide', { approve: false });
  }
  box.appendChild(row);
  return box;
}

function providerActions(p) {
  const row = el('div', 'row-form');
  const add = (label, handler) => {
    const b = el('button', 'btn small', label);
    b.type = 'button';
    b.addEventListener('click', handler);
    row.appendChild(b);
  };
  if (!p.enabled) {
    add('Enable', () => providerAct(p, '/enable',
      { confirm_exposure: p.exposure_level }, 'Enable'));
  } else {
    add('Disable', () => {
      const reason = window.prompt('Why disable it?');
      if (reason) providerAct(p, '/disable', { reason: reason }, 'Disable');
    });
  }
  add('Replace key', () => providerKeyForm(p, row));
  if (p.status === 'LOCKED') {
    add('Unlock', () => {
      const reason = window.prompt('What was settled at the vendor?');
      if (reason) providerAct(p, '/unlock', { reason: reason }, 'Unlock');
    });
  }
  add('Test', () => providerAct(p, '/test', undefined, 'Test'));
  add('Retire', () => {
    const reason = window.prompt('Retiring destroys the key and is final. Why?');
    if (reason) providerAct(p, '/retire', { reason: reason }, 'Retire');
  });
  return row;
}

/** One password input per key field, cleared on every outcome and never
 *  kept anywhere but the input. */
function providerKeyForm(p, after) {
  const a = PRV.catalogue.find((x) => x.key === p.adapter);
  const form = el('form', 'row-form prv-key');
  const inputs = {};
  for (const name of (a ? a.secret_fields : ['api_key'])) {
    const input = el('input');
    input.type = 'password';
    input.autocomplete = 'off';
    input.spellcheck = false;
    inputs[name] = input;
    form.appendChild(prefField(name, input));
  }
  const save = el('button', 'btn small', 'Store sealed');
  save.type = 'submit';
  form.appendChild(save);
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fields = {};
    for (const [k, v] of Object.entries(inputs)) fields[k] = v.value;
    for (const v of Object.values(inputs)) v.value = '';
    await providerAct(p, '/secret', { fields: fields }, 'Store', 'PUT');
  });
  after.after(form);
}

async function providerAct(p, path, json, label, method) {
  const msg = $('prv-msg');
  try {
    const got = await withStepUp('Provider configuration needs a sign-in from the '
      + 'last 15 minutes.', () => api('/providers/' + p.id + path,
      { method: method || 'POST', json: json }));
    if (!got) return;
    msg.className = 'msg ok';
    setMsg(msg, got.notice || (label === 'Test' ? 'Test: ' + got.state
      + (got.http_status ? ', HTTP ' + got.http_status : '')
      + (got.outcome ? ', ' + got.outcome : '') + '.' : label + ': done.'));
    loadProviders();
  } catch (err) {
    msg.className = 'msg bad';
    setMsg(msg, refusalText(err, 'Nothing was changed.'));
  }
}

async function createProvider(e) {
  e.preventDefault();
  const msg = $('prv-create-msg');
  const num = (id) => ($(id).value ? Number($(id).value) : null);
  const body = {
    key: $('prv-key').value.trim(), display_name: $('prv-name').value.trim() || null,
    adapter: $('prv-adapter').value, base_url: $('prv-base-url').value.trim() || null,
    exposure_level: $('prv-exposure').value, exposure_basis: $('prv-basis').value.trim(),
    private_cidr: $('prv-cidr').value.trim() || null,   // NONE only
    quota_per_minute: num('prv-q-minute'), quota_per_day: num('prv-q-day'),
    quota_per_month: num('prv-q-month'),
  };
  if (!body.exposure_level) {
    msg.className = 'msg bad';
    setMsg(msg, 'Choose the exposure: it has no default.');
    return;
  }
  try {
    const got = await withStepUp('Provider configuration needs a sign-in from the '
      + 'last 15 minutes.', () => api('/providers', { method: 'POST', json: body }));
    if (!got) return;
    msg.className = 'msg ok';
    setMsg(msg, got.needs_exposure_approval ? 'Registered. A second administrator '
      + 'must approve its exposure before it can be enabled.' : 'Registered.');
    $('prv-create').reset();
    loadProviders();
  } catch (err) {
    msg.className = 'msg bad';
    setMsg(msg, refusalText(err, 'Nothing was registered.'));
  }
}
