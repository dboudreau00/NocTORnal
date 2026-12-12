/* Telegram chats. */

import {
  $, ApiError, NO_VALUE, clear, countOf, el, fmtTime, setMsg, show, tlpChip, visibleText,
} from './core.js';
import { api, fail } from './api.js';
import { fact } from './shared.js';
import { rowForm, selectOption } from './ingest.js';
import {
  SRC, actCall, defaultLabel, labelsUpTo, loadSources, personaLabel, section, srcRun,
} from './sources.js';
import { withStepUp } from './keys.js';

/* --- Telegram chats ----------------------------------------------------
 *
 * A chat is looked up as its persona (an act Telegram sees) and added as a
 * source that persona reads; nothing is read until a second person has
 * confirmed it under the persona's authority. Adding, rebinding, marking
 * as a member chat and joining each tie a covert identity to a chat, so
 * each asks for a recent sign-in first; stopping and resuming never do.
 */

/** The last chat listing (rows and whether Telegram collection is on),
 *  and a sentence to show on one chat row after the reload an act causes. */
const TG = { body: null, flash: null };

export async function loadTelegramChats() {
  const body = await section('/collection/telegram/chats', 'src-tg', 'src-tg-empty',
    (b) => { TG.body = b; return b.chats; }, tgChatRow,
    'Telegram chats need collection.read.', loadSources);
  if (!body) TG.body = null;
  paintTelegramForm();
}

/** Telegram personas that can look a chat up: enrolled, and not burnt. */
function telegramPersonas() {
  return (SRC.personas || []).filter((p) => p.platform === 'TELEGRAM'
    && p.telegram && p.telegram.session_enrolled_at && p.status !== 'BURNED');
}

/** The Add a chat form: replaced by the server's sentence when Telegram
 *  collection is off, offered only to a caller who may bind a persona and
 *  poll, and with the labels the declared ceiling allows. */
function paintTelegramForm() {
  const tg = TG.body && TG.body.telegram;
  const sentence = tg ? tg.sentence : null;
  const off = $('src-tg-off');
  off.textContent = sentence ? visibleText(sentence) : '';
  show(off, Boolean(sentence));
  const form = SRC.form || {};
  const personas = telegramPersonas();
  show($('src-tg-box'), Boolean(tg && !sentence && form.can_bind
    && srcRun && srcRun.allowed && personas.length));
  if (!tg || sentence) return;
  const sel = $('stg-persona');
  const keep = sel.value;
  clear(sel);
  for (const p of personas) sel.appendChild(selectOption(p.id, visibleText(p.handle)));
  if (personas.some((p) => p.id === keep)) sel.value = keep;
  const cls = $('stg-class');
  const was = cls.value;
  clear(cls);
  const labels = labelsUpTo(tg.ceiling);
  for (const l of labels) cls.appendChild(selectOption(l, l));
  cls.value = labels.includes(was) ? was : defaultLabel(labels);
}

export async function addTelegramChat(e) {
  e.preventDefault();
  const err = $('stg-error');
  setMsg(err, '');
  setMsg($('stg-ok'), '');
  const persona = telegramPersonas().find((p) => p.id === $('stg-persona').value);
  const ref = $('stg-ref').value.trim();
  const name = $('stg-name').value.trim();
  const minutes = Number($('stg-every').value);
  if (!persona) { setMsg(err, 'Choose a Telegram persona with an enrolled session.'); return; }
  if (!ref) { setMsg(err, 'Give the chat as @name, t.me/name or its id.'); return; }
  if (name.length < 3) { setMsg(err, 'A name is at least 3 characters.'); return; }
  if (!Number.isInteger(minutes) || minutes < 5) {
    setMsg(err, 'A chat is polled at most once every 5 minutes.');
    return;
  }
  const egress = persona.egress_profile_name
    ? 'egress profile ' + visibleText(persona.egress_profile_name)
    : 'its own egress profile';
  if (!window.confirm('Look up ' + visibleText(ref) + ' now?\n\n'
      + 'This asks Telegram, as persona ' + visibleText(persona.handle) + ', over '
      + egress + ', which chat the name belongs to. Telegram records that this '
      + 'account looked it up. Nothing is joined and nothing is sent.')) return;
  const json = { persona_id: persona.id, ref, name,
    classification: $('stg-class').value,
    access_mode: $('stg-member').checked ? 'MEMBER' : 'PUBLIC_READ',
    poll_interval_s: minutes * 60 };
  $('stg-btn').disabled = true;
  try {
    const out = await withStepUp('Adding a Telegram chat needs a recent sign-in.',
      () => actCall('/collection/telegram/chats', { method: 'POST', json }));
    if (!out) return;
    $('stg-ref').value = '';
    $('stg-name').value = '';
    setMsg($('stg-ok'), [out.notice, out.next].filter(Boolean).join(' '));
    loadSources();
  } catch (ex) {
    if (ex instanceof ApiError && ex.status >= 400 && ex.status < 600) {
      setMsg(err, ex.detail || ex.title);
    } else {
      fail(ex);
    }
  } finally {
    $('stg-btn').disabled = false;
  }
}

/** Poll now's confirmation for a Telegram chat: which chat, as whom,
 *  through which exit, and what never leaves this server. */
export function telegramPollText(s, tg) {
  return 'Poll ' + visibleText(s.name) + ' now?\n\n'
    + 'This reads ' + visibleText(tg.chat) + ' through Telegram as persona '
    + personaLabel(s.persona) + ', over '
    + (tg.egress ? 'egress profile ' + visibleText(tg.egress) : 'its own egress profile')
    + '. Telegram sees this account read the chat. Nothing is sent, nothing is '
    + 'marked read, and no watch term leaves this server: matching happens '
    + 'here, after the messages arrive.';
}

function tgChatRow(c) {
  const card = el('div', 'card row-card');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', visibleText(c.name)));
  head.appendChild(el('span', 'chip', 'TELEGRAM'));
  head.appendChild(tlpChip(c.classification));
  const seen = Boolean(c.member_since_observed);
  head.appendChild(el('span', 'chip', c.access_mode === 'MEMBER'
    ? (seen ? 'member' : 'member, not joined yet') : 'public, not joined'));
  const live = Boolean(c.authority && c.authority.live);
  const auth = el('span', 'chip ' + (live ? 'ok' : 'bad'),
    live ? 'authority live' : 'no live authority');
  auth.title = visibleText((c.authority && c.authority.sentence) || '');
  head.appendChild(auth);
  if (!c.is_active) head.appendChild(el('span', 'chip', 'stopped'));
  if (c.blocked_reason) {
    const blocked = el('span', 'chip bad', 'blocked');
    blocked.title = visibleText(c.blocked_reason);
    head.appendChild(blocked);
  }
  card.appendChild(head);
  const facts = el('div', 'facts');
  facts.appendChild(fact('chat', visibleText(c.durable_id)));
  if (c.username_at_resolve) {
    facts.appendChild(fact('name at lookup', '@' + visibleText(c.username_at_resolve)));
  }
  if (c.title_at_resolve) {
    facts.appendChild(fact('title at lookup', visibleText(c.title_at_resolve)));
  }
  facts.appendChild(fact('persona', personaLabel(c.persona)));
  facts.appendChild(fact('egress', c.egress_profile_name
    ? visibleText(c.egress_profile_name) : NO_VALUE));
  facts.appendChild(fact('last message', c.last_message_id === null
    || c.last_message_id === undefined ? 'none read yet' : c.last_message_id));
  facts.appendChild(fact('deleted upstream',
    countOf(c.deleted_upstream || 0, 'message', 'messages')));
  if (c.joined) facts.appendChild(fact('joined', fmtTime(c.joined)));
  if (c.migrated_to) facts.appendChild(fact('became', visibleText(c.migrated_to), 'warn'));
  card.appendChild(facts);
  if (c.blocked_reason) {
    card.appendChild(el('p', 'why', 'The last poll could not run: '
      + visibleText(c.blocked_reason)));
  }
  if (TG.flash && TG.flash.id === c.source_id) {
    card.appendChild(el('p', 'form-ok', TG.flash.text));
    TG.flash = null;
  }
  const actions = telegramChatActions(card, c);
  if (actions.children.length) card.appendChild(actions);
  return card;
}

/** The verbs a chat row offers this caller: the persona acts only to one
 *  who may bind a persona and poll, stopping and resuming to one who may
 *  manage sources. */
function telegramChatActions(card, c) {
  const form = SRC.form || {};
  const actions = el('div', 'row-actions');
  const acts = Boolean(form.can_bind && srcRun && srcRun.allowed && c.is_active
    && !c.migrated_to && c.persona && !c.persona.hidden);
  const button = (text, cls, onClick) => {
    const b = el('button', 'btn small ' + cls, text);
    b.type = 'button';
    b.addEventListener('click', onClick);
    actions.appendChild(b);
    return b;
  };
  const reload = (text) => { TG.flash = { id: c.source_id, text }; loadSources(); };
  if (acts && c.access_mode === 'MEMBER' && !c.member_since_observed
      && c.peer_type !== 'CHAT' && c.username_at_resolve) {
    button('Join', 'ghost', () => openTelegramJoin(card, c, reload));
  }
  if (acts && c.access_mode === 'MEMBER' && !c.member_since_observed) {
    button('Check membership', 'ghost', async (e) => {
      e.target.disabled = true;
      try {
        const out = await actCall('/collection/telegram/chats/' + c.source_id
          + '/membership', { method: 'POST', json: {} });
        reload(out.notice || 'Checked.');
      } catch (err) {
        card.appendChild(el('p', 'form-error', err instanceof ApiError
          ? (err.detail || err.title) : String(err)));
      } finally {
        e.target.disabled = false;
      }
    });
  }
  if (acts && c.access_mode === 'PUBLIC_READ') {
    button('Mark as a member chat', 'ghost', () => rowForm(card, {
      kind: 'member', submit: 'Mark as a member chat',
      help: 'The chat is then read as a member, which needs a member authority. '
        + 'Its membership is checked at once; nothing is joined. It never '
        + 'goes back to a public chat.',
      fields: [{ label: 'Why', grow: true }],
      check: ([why]) => (why.trim().length < 5 ? 'Say why, in at least 5 characters.' : null),
      submitFn: async ([why]) => {
        const out = await withStepUp('Marking a member chat needs a recent sign-in.',
          () => actCall('/collection/telegram/chats/' + c.source_id + '/member',
            { method: 'POST', json: { reason: why.trim() } }));
        if (!out) throw Object.assign(new Error('cancelled'), { handled: true });
        reload(out.notice || 'Marked.');
      },
    }));
  }
  if (acts) {
    const others = telegramPersonas().filter((p) => p.id !== c.persona.id);
    if (others.length) {
      button('Change persona', 'ghost', () => rowForm(card, {
        kind: 'persona', submit: 'Change persona',
        help: 'The chat is looked up again as the new persona, which needs its own '
          + 'confirmed authority for this chat before the next poll.',
        fields: [{ label: 'Read as', options: others.map((p) => [p.id,
          visibleText(p.handle)]) }, { label: 'Why', grow: true }],
        check: ([, why]) => (why.trim().length < 5
          ? 'Say why, in at least 5 characters.' : null),
        submitFn: async ([persona, why]) => {
          const out = await withStepUp('Changing who reads a chat needs a recent '
            + 'sign-in.', () => actCall('/collection/telegram/chats/' + c.source_id
            + '/persona', { method: 'POST', json: { persona_id: persona,
            reason: why.trim() } }));
          if (!out) throw Object.assign(new Error('cancelled'), { handled: true });
          reload(out.notice || 'Changed.');
        },
      }));
    }
  }
  if (form.can_manage && !c.migrated_to) {
    const verb = c.is_active ? 'Stop reading' : 'Resume reading';
    button(verb, 'ghost', () => rowForm(card, {
      kind: 'active', submit: verb,
      help: c.is_active ? 'Nothing is read from a stopped chat.' : null,
      fields: [{ label: 'Why', grow: true }],
      check: ([why]) => (why.trim().length < 5 ? 'Say why, in at least 5 characters.' : null),
      submitFn: async ([why]) => {
        await api('/collection/telegram/chats/' + c.source_id
          + (c.is_active ? '/deactivate' : '/resume'),
        { method: 'POST', json: { reason: why.trim() } });
        loadSources();
      },
    }));
  }
  return actions;
}

/** Join a member chat as its persona: an overt act, acknowledged in so
 *  many words, with a note, behind a recent sign-in. */
function openTelegramJoin(card, c, reload) {
  const open = card.querySelector('.row-inline');
  if (open) {
    const same = open.dataset.kind === 'join';
    open.remove();
    if (same) return;
  }
  const wrap = el('div', 'row-inline');
  wrap.dataset.kind = 'join';
  wrap.appendChild(el('p', 'help', 'Joining is an overt act: the chat’s administrators can '
    + 'see this persona, and some groups announce every new member.'));
  const form = el('form', 'row-form');
  form.noValidate = true;
  const ack = el('label', 'field inline check');
  const tick = el('input');
  tick.type = 'checkbox';
  ack.appendChild(tick);
  ack.appendChild(el('span', null, 'I understand that joining is visible to the '
    + 'chat’s administrators'));
  form.appendChild(ack);
  const noteField = el('label', 'field grow');
  noteField.appendChild(el('span', 'label', 'Why it is joined'));
  const note = el('input');
  note.type = 'text';
  note.maxLength = 500;
  note.autocomplete = 'off';
  noteField.appendChild(note);
  form.appendChild(noteField);
  const go = el('button', 'btn small primary', 'Join');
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
    if (!tick.checked) {
      setMsg(msg, 'Tick the box: joining is visible to the chat’s administrators.');
      return;
    }
    if (note.value.trim().length < 10) {
      setMsg(msg, 'Say why it is joined, in at least 10 characters.');
      return;
    }
    go.disabled = true;
    try {
      const out = await withStepUp('Joining a chat needs a recent sign-in.',
        () => actCall('/collection/telegram/chats/' + c.source_id + '/join',
          { method: 'POST', json: { acknowledge_overt: true, note: note.value.trim() } }));
      if (out) reload(out.notice || 'Joined.');
    } catch (err) {
      setMsg(msg, err instanceof ApiError ? (err.detail || err.title) : String(err));
    } finally {
      go.disabled = false;
    }
  });
  card.appendChild(wrap);
}

/** A Telegram persona's active hours in UTC: outside them it rests and
 *  its chats wait. */
export function telegramWindowAction(card, p) {
  const actions = el('div', 'row-actions');
  const current = (p.telegram && p.telegram.active_window_utc) || '';
  const [from, until] = current ? current.split('-') : ['', ''];
  const btn = el('button', 'btn small ghost', 'Set active hours');
  btn.type = 'button';
  btn.addEventListener('click', () => rowForm(card, {
    kind: 'window', submit: 'Save',
    help: 'Outside these hours, in UTC, the persona rests and its chats wait. '
      + 'Leave both empty for none.',
    fields: [{ label: 'From (UTC, HH:MM)', value: from },
      { label: 'Until (UTC, HH:MM)', value: until }],
    check: ([a, b]) => {
      const hhmm = /^([01][0-9]|2[0-3]):[0-5][0-9]$/;
      if (!a.trim() && !b.trim()) return null;
      if (!hhmm.test(a.trim()) || !hhmm.test(b.trim()) || a.trim() === b.trim()) {
        return 'Both times as HH:MM in UTC, and not the same time.';
      }
      return null;
    },
    submitFn: async ([a, b]) => {
      const out = await withStepUp('Changing a persona’s active hours needs a '
        + 'recent sign-in.', () => api('/collection/telegram/personas/' + p.id
        + '/window', { method: 'POST',
        json: { active_window_utc: a.trim() ? a.trim() + '-' + b.trim() : null } }));
      if (!out) throw Object.assign(new Error('cancelled'), { handled: true });
      loadSources();
    },
  }));
  actions.appendChild(btn);
  return actions;
}
