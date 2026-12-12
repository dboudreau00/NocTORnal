/* The authority form and rows. */

import {
  $, ApiError, clear, el, fmtTime, pad2, setMsg, show, tlpChip, visibleText,
} from './core.js';
import { api, fail } from './api.js';
import { showLoadFailure } from './failures.js';
import { fact, renderList } from './shared.js';
import { rowForm, selectOption } from './ingest.js';
import {
  SRC, authorityChip, defaultLabel, heldRow, labelsUpTo, loadSources, personaLabel, urlHost,
} from './sources.js';
import { withStepUp } from './keys.js';

/* --- the authority form and rows -------------------------------------- */

/** YYYY-MM-DD for a date input, in UTC. */
function isoDay(d) {
  return d.getUTCFullYear() + '-' + pad2(d.getUTCMonth() + 1) + '-'
    + pad2(d.getUTCDate());
}

/** Shown when the authority listing loaded (the caller records them). */
export function paintAuthorityForm(visible) {
  show($('src-auth-box'), Boolean(visible));
  if (!visible) return;
  const persona = $('sa-persona');
  const keep = persona.value;
  clear(persona);
  persona.appendChild(selectOption('', 'No persona: read what the site shows to anyone'));
  for (const p of SRC.personas.filter((x) => x.status !== 'BURNED')) {
    persona.appendChild(selectOption(p.id, visibleText(p.handle)));
  }
  if ([...persona.children].some((o) => o.value === keep)) persona.value = keep;
  const labels = labelsUpTo(null);
  const cls = $('sa-class');
  const keepCls = cls.value;
  clear(cls);
  for (const t of labels) cls.appendChild(selectOption(t, t));
  cls.value = labels.includes(keepCls) ? keepCls : defaultLabel(labels);
  if (!$('sa-from').value) {
    const now = new Date();
    $('sa-from').value = isoDay(now);
    $('sa-until').value = isoDay(new Date(now.getTime() + 90 * 86400000));
  }
  paintAuthoritySources();
}

/** The sources an authority for this binding may cover: active, read by an
 *  authority parser, and bound as the authority is (read as the chosen
 *  persona, or with no persona). */
function authorityEligible(personaId) {
  return ((SRC.form && SRC.form.sources) || []).filter((s) => s.requires_authority
    && s.is_active
    && (personaId ? Boolean(s.persona && s.persona.id === personaId) : !s.persona));
}

/** A checkbox per source, in a check-list. */
function sourceChecks(box, sources) {
  for (const s of sources) {
    const label = el('label', 'field inline check');
    const tick = el('input');
    tick.type = 'checkbox';
    tick.value = s.id;
    label.appendChild(tick);
    label.appendChild(el('span', null, visibleText(s.name) + ' ('
      + (s.base_url ? visibleText(urlHost(s.base_url)) : s.kind) + ')'));
    box.appendChild(label);
  }
}

export function paintAuthoritySources() {
  show($('sa-member-field'), $('sa-scope-member').checked);
  const box = $('sa-sources');
  clear(box);
  const personaId = $('sa-persona').value;
  const eligible = authorityEligible(personaId);
  if (!eligible.length) {
    box.appendChild(el('p', 'muted small', personaId
      ? 'No source is read as this persona yet.'
      : 'No active source that needs an authority is read without a persona.'));
    return;
  }
  sourceChecks(box, eligible);
}

/** What stops the authority form from being sent, or null. */
function authorityFormProblem(persona, scope, sources, covers) {
  if (!persona && !sources.length) {
    return 'An authority with no persona covers sources: tick at least one.';
  }
  if (scope === 'MEMBER_READ' && !persona) return 'Reading as a member needs a persona.';
  if (scope === 'MEMBER_READ' && !$('sa-member').value.trim()) {
    return 'Reading as a member needs its own authority reference.';
  }
  if ($('sa-ref').value.trim().length < 3) {
    return 'The authority reference is at least 3 characters.';
  }
  if (covers.length <= 20) return 'Say what it covers, in more than 20 characters.';
  if (!$('sa-from').value || !$('sa-until').value) {
    return 'Give the dates it is valid from and until.';
  }
  return null;
}

export async function recordAuthority(e) {
  e.preventDefault();
  const err = $('sa-error');
  setMsg(err, '');
  setMsg($('sa-ok'), '');
  const persona = $('sa-persona').value || null;
  const scope = $('sa-scope-member').checked ? 'MEMBER_READ' : 'PUBLIC_READ';
  const sources = [...$('sa-sources').querySelectorAll('input:checked')]
    .map((i) => i.value);
  const covers = $('sa-covers').value.trim();
  const problem = authorityFormProblem(persona, scope, sources, covers);
  if (problem) { setMsg(err, problem); return; }
  const json = {
    persona_id: persona, scope,
    classification: $('sa-class').value,
    authority_ref: $('sa-ref').value.trim(),
    issued_by: $('sa-issuer').value.trim(),
    jurisdiction: $('sa-jur').value.trim(),
    legal_basis: $('sa-basis').value.trim(),
    member_authority_ref: scope === 'MEMBER_READ' ? $('sa-member').value.trim() : null,
    target_description: covers,
    /* Whole days in UTC: in force from the start of the first day to the
       end of the last. */
    valid_from: $('sa-from').value + 'T00:00:00Z',
    valid_until: $('sa-until').value + 'T23:59:59Z',
    source_ids: sources,
  };
  $('sa-btn').disabled = true;
  try {
    const out = await withStepUp('Recording an authority needs a recent sign-in.',
      () => api('/collection/authorities', { method: 'POST', json }));
    if (!out) return;
    for (const id of ['sa-ref', 'sa-issuer', 'sa-jur', 'sa-basis', 'sa-member',
                      'sa-covers', 'sa-from', 'sa-until']) {
      $(id).value = '';
    }
    setMsg($('sa-ok'), 'Recorded. A security officer confirms it, and each '
      + 'source under it, before anything is read.');
    loadSources();
  } catch (ex) {
    if (ex instanceof ApiError && ex.status >= 400 && ex.status < 500) {
      setMsg(err, ex.detail || ex.title);
    } else {
      fail(ex);
    }
  } finally {
    $('sa-btn').disabled = false;
  }
}

/** One source under an authority: its name, kind and the host it was
 *  recorded for, and the binding. Shared with the Oversight review. */
export function authorityTargetText(t) {
  // A Telegram target has no host: the confirmer is shown which chat it is and how it is
  // read, never only a typed name.
  const where = t.chat
    ? ', chat ' + visibleText(t.chat.durable_id)
      + (t.chat.username_at_resolve ? ' @' + visibleText(t.chat.username_at_resolve) : '')
      + (t.chat.title_at_resolve ? ', titled ' + visibleText(t.chat.title_at_resolve) : '')
      + (t.chat.access_mode === 'MEMBER' ? ', read as a member' : ', read without joining')
    : (t.source_host ? ', ' + visibleText(t.source_host) : '');
  const b = t.binding || {};
  const how = 'persona' in b ? 'as ' + personaLabel(b.persona)
    : 'No persona, through ' + (b.egress_profile
      ? visibleText(b.egress_profile.name) : 'no egress profile');
  return visibleText(t.source_name) + ' (' + t.source_kind + where + '), ' + how;
}

const TARGET_WORDS = {
  LIVE: ['confirmed', 'ok'],
  PENDING: ['waiting for a second person', 'warn'],
  REVOKED: ['revoked', 'bad'],
};

/** `stopped`: the authority itself is revoked or expired, so a source's
 *  own state under it says nothing more and is not drawn. */
function authorityTargetLine(t, stopped) {
  const line = el('div', 'row-head');
  line.appendChild(el('span', 'muted small', authorityTargetText(t)));
  if (stopped) return line;
  const [text, cls] = TARGET_WORDS[t.state] || [t.state, 'warn'];
  line.appendChild(el('span', 'chip ' + cls, text));
  if (t.state !== 'REVOKED' && (t.address_changed || t.binding_changed)) {
    const chip = el('span', 'chip bad', 'no longer covered');
    chip.title = t.address_changed
      ? 'The source’s address changed after this was recorded.'
      : 'Who reads the source changed after this was recorded.';
    line.appendChild(chip);
  }
  return line;
}

export function authorityRow(a) {
  const card = el('div', 'card row-card');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', visibleText(a.authority_ref)));
  head.appendChild(tlpChip(a.classification));
  head.appendChild(authorityChip(a));
  card.appendChild(head);
  card.appendChild(el('p', 'muted small', visibleText(a.scope_words || a.scope)));
  const facts = el('div', 'facts');
  facts.appendChild(fact('persona', a.persona ? personaLabel(a.persona) : 'No persona'));
  facts.appendChild(fact('issued by', visibleText(a.issued_by)));
  facts.appendChild(fact('valid', fmtTime(a.valid_from) + ' to '
    + fmtTime(a.valid_until)));
  facts.appendChild(fact('recorded by', visibleText(a.recorded_by_name)));
  if (a.confirmed_by_name) {
    facts.appendChild(fact('confirmed by', visibleText(a.confirmed_by_name)));
  }
  card.appendChild(facts);
  const targets = a.targets || [];
  const stopped = a.state === 'REVOKED' || a.state === 'EXPIRED';
  if (targets.length) {
    const list = el('div', 'rows');
    for (const t of targets) list.appendChild(authorityTargetLine(t, stopped));
    card.appendChild(list);
  } else if (a.persona) {
    card.appendChild(el('p', 'help', 'No sources: it allows the persona’s '
      + 'own acts and no read.'));
  }
  if (a.has_hidden_targets) {
    card.appendChild(el('p', 'help', 'Some sources under this authority are '
      + 'above your clearance.'));
  }
  if (stopped) return card;
  const actions = el('div', 'row-actions');
  const covered = new Set(targets.filter((t) => t.state !== 'REVOKED')
    .map((t) => t.source_id));
  const personaId = a.persona && !a.persona.hidden ? a.persona.id : null;
  const eligible = a.persona && a.persona.hidden ? []
    : authorityEligible(personaId).filter((s) => !covered.has(s.id));
  if (eligible.length) {
    const add = el('button', 'btn small ghost', 'Add sources');
    add.type = 'button';
    add.addEventListener('click', () => openAddTargets(card, a, eligible));
    actions.appendChild(add);
  }
  const revoke = el('button', 'btn small danger', 'Revoke');
  revoke.type = 'button';
  revoke.addEventListener('click', () => rowForm(card, {
    kind: 'revoke', submit: 'Revoke',
    help: 'Nothing is read under a revoked authority, and it cannot be undone.',
    fields: [{ label: 'Why', grow: true }],
    check: ([why]) => (why.trim().length < 5
      ? 'Say why, in at least 5 characters.' : null),
    submitFn: async ([why]) => {
      const out = await withStepUp('Revoking an authority needs a recent '
        + 'sign-in.', () => api('/collection/authorities/' + a.id + '/revoke',
        { method: 'POST', json: { reason: why.trim() } }));
      if (!out) throw Object.assign(new Error('cancelled'), { handled: true });
      loadSources();
    },
  }));
  actions.appendChild(revoke);
  card.appendChild(actions);
  return card;
}

/** Add sources under an authority: a checklist of those that fit its
 *  binding, each waiting for a security officer once added. */
function openAddTargets(card, a, eligible) {
  const open = card.querySelector('.row-inline');
  if (open) {
    const same = open.dataset.kind === 'add';
    open.remove();
    if (same) return;
  }
  const wrap = el('div', 'row-inline');
  wrap.dataset.kind = 'add';
  wrap.appendChild(el('p', 'help', 'Each source waits for a security officer '
    + 'to confirm it before it is read.'));
  const form = el('form', 'row-form');
  form.noValidate = true;
  const box = el('div', 'check-list');
  sourceChecks(box, eligible);
  form.appendChild(box);
  const go = el('button', 'btn small primary', 'Add');
  go.type = 'submit';
  const cancel = el('button', 'btn small ghost', 'Cancel');
  cancel.type = 'button';
  cancel.addEventListener('click', () => wrap.remove());
  form.appendChild(go);
  form.appendChild(cancel);
  wrap.appendChild(form);
  const msg = el('p', 'form-error');
  msg.setAttribute('role', 'alert');
  msg.hidden = true;
  wrap.appendChild(msg);
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const ids = [...box.querySelectorAll('input:checked')].map((i) => i.value);
    if (!ids.length) { setMsg(msg, 'Tick at least one source.'); return; }
    go.disabled = true;
    try {
      const out = await withStepUp('Adding a source to an authority needs a '
        + 'recent sign-in.', () => api('/collection/authorities/' + a.id
        + '/targets', { method: 'POST', json: { source_ids: ids } }));
      if (out) loadSources();
    } catch (err) {
      setMsg(msg, err instanceof ApiError ? (err.detail || err.title) : String(err));
    } finally {
      go.disabled = false;
    }
  });
  card.appendChild(wrap);
}

/** The Waiting on a person list, from the due read's three held lists.
 *  When that read failed, the list is unknown, not empty. */
export function paintHeld(body) {
  if (!body) {
    renderList('src-held', 'src-held-empty', [], heldRow);
    showLoadFailure('src-held-empty', 'The waiting list',
      new Error('it comes with the poll schedule read, which failed'), loadSources);
    return;
  }
  renderList('src-held', 'src-held-empty', [
    ...(body.refused || []), ...(body.waiting_on_persona || []),
    ...(body.awaiting_authority || [])], heldRow);
}

/** The exit a due authority source reads through, in words, from the
 *  source and persona listings. */
function srcExitWords(s) {
  const row = ((SRC.form && SRC.form.sources) || []).find((x) => x.id === s.id);
  if (row && row.egress_profile) {
    return 'egress profile ' + visibleText(row.egress_profile.name);
  }
  const p = s.persona && !s.persona.hidden
    ? SRC.personas.find((x) => x.id === s.persona.id) : null;
  if (p && p.egress_profile_name) {
    return 'egress profile ' + visibleText(p.egress_profile_name);
  }
  return 'its bound egress profile';
}

/** Poll now's confirmation for a source an authority covers: who reads it, through which
 *  exit, what the site sees, and how long and how fast. A persona-less read names the honest
 *  agent the site will log. */
export function authorityPollText(s, host) {
  if (s.persona) {
    return 'Poll ' + s.name + ' now?\n\n'
      + 'This reads ' + host + ' as persona ' + personaLabel(s.persona)
      + ', over ' + srcExitWords(s) + '. The site sees that account read it. '
      + 'Nothing is posted or sent.';
  }
  // With no egress proxy (development, and only with NOCTORNAL_FORUM_ALLOW_DIRECT set) a
  // forum read leaves from this server, and the confirmation must not name an exit it skips.
  const direct = (s.parser_key === 'xenforo' || s.parser_key === 'mybb')
    && Boolean(SRC.form && SRC.form.forum_reads_direct);
  return 'Poll ' + s.name + ' now?\n\n'
    + 'This reads ' + host + (direct ? ' from this server’s own address, with '
      + 'no egress proxy configured' : ' through ' + srcExitWords(s)) + ', identified '
    + 'honestly as a collector: this site will see NocTORnal-collector in its '
    + 'access logs. No persona signs in. At most ' + s.max_rps + ' requests '
    + 'per second, for at most ' + s.run_seconds + ' seconds.\n\n'
    + 'Whoever runs ' + host + ' can see the requests.';
}
