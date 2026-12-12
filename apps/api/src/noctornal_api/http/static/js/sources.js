/* Collection sources, persona acts, bindings and run state. */

import {
  $, ApiError, NO_VALUE, TLP, clear, countOf, el, fmtDate, fmtTime, setMsg, show, state, tlpChip,
  visibleText,
} from './core.js';
import { api, fail } from './api.js';
import { listPending, listRefused, refusalText, showLoadFailure } from './failures.js';
import { selectTab } from './cases.js';
import { fact, renderList } from './shared.js';
import { rowForm, selectOption } from './ingest.js';
import { authorityPollText, authorityRow, paintAuthorityForm, paintHeld } from './authorities.js';
import { loadTelegramChats, telegramPollText, telegramWindowAction } from './telegram.js';
import { withStepUp } from './keys.js';
import { canAdmin } from './admin.js';

/* --- collection sources ------------------------------------------------ */

/** One section of a tab, loaded independently.
 *
 *  The sections need different permissions (`collection.read` for sources and runs,
 *  `collection_account.manage` for personas), and in a `Promise.all` the first 403 would
 *  reject the lot. A section the caller may not read says so where that section is, rather
 *  than blanking its neighbours.
 */
export async function section(path, listId, emptyId, pick, build, missing, retry) {
  listPending(listId, emptyId);
  try {
    const body = await api(path);
    renderList(listId, emptyId, pick(body) || [], build);
    return body;
  } catch (err) {
    renderList(listId, emptyId, [], build);
    if (err instanceof ApiError && (err.status === 403 || err.status === 404)) {
      listRefused(emptyId, refusalText(err, missing));
    } else {
      /* The shared notice rather than the error written into the empty element, where it
         would outlive the failure and caption the next genuinely empty read. */
      showLoadFailure(emptyId, 'This list', err, retry);
    }
    return null;
  }
}

/* --- persona acts -----------------------------------------------------
   A persona act runs in the collector, the one process that holds the
   persona key. Its route answers 202 with the act while the collector has
   not finished it; `actCall` then follows it on /collection/acts/{id} the
   way any slow answer is waited for, and answers what the route would
   have: the body, or the route's own refusal as an ApiError. Past
   ACT_PATIENCE_MS it answers `{queued: true, notice}`, and the act stays
   listed under Persona acts with its outcome. */
const ACT_PATIENCE_MS = 90000;

const ACT_QUEUED_TEXT = 'The collector has not run this yet. It is listed under '
  + 'Persona acts, with its outcome once it has run.';

export async function actCall(path, options) {
  const body = await api(path, options);
  if (!body || !body.queued || !body.act) return body;
  const until = Date.now() + ACT_PATIENCE_MS;
  while (Date.now() < until) {
    await new Promise((done) => { setTimeout(done, 2000); });
    const seen = await api('/collection/acts/' + encodeURIComponent(body.act.id));
    if (seen.problem) {
      throw new ApiError(seen.problem.status, seen.problem.title, seen.problem.detail);
    }
    if (seen.body) return seen.body;
  }
  return { queued: true, act: body.act, notice: ACT_QUEUED_TEXT };
}

/** One of the caller's persona acts: what, when, and how it ended. */
function personaActRow(a) {
  const card = el('div', 'card row-card');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', a.what));
  const cls = a.status === 'DONE' ? 'ok'
    : (a.status === 'PENDING' || a.status === 'RUNNING' ? 'warn' : 'bad');
  head.appendChild(el('span', 'chip ' + cls, a.status));
  card.appendChild(head);
  const facts = el('div', 'facts');
  facts.appendChild(fact('asked', fmtTime(a.requested_at)));
  if (a.started_at) facts.appendChild(fact('started', fmtTime(a.started_at)));
  if (a.finished_at) facts.appendChild(fact('finished', fmtTime(a.finished_at)));
  card.appendChild(facts);
  if (a.outcome) card.appendChild(el('p', 'why', a.outcome));
  if (a.status === 'PENDING') {
    const actions = el('div', 'row-actions');
    const stop = el('button', 'btn small ghost', 'Cancel');
    stop.type = 'button';
    stop.addEventListener('click', async () => {
      stop.disabled = true;
      try {
        await api('/collection/acts/' + encodeURIComponent(a.id) + '/cancel',
          { method: 'POST', json: {} });
        loadPersonaActs();
      } catch (err) {
        card.appendChild(el('p', 'form-error', err instanceof ApiError
          ? (err.detail || err.title) : String(err)));
      } finally {
        stop.disabled = false;
      }
    });
    actions.appendChild(stop);
    card.appendChild(actions);
  }
  return card;
}

function loadPersonaActs() {
  return section('/collection/acts?limit=25', 'src-acts', 'src-acts-empty',
    (b) => b.acts, personaActRow,
    '', loadSources);
}

/** Whether Poll now would be refused for this analyst, and why, from the
 *  due list's `run` block. Read before the rows are built, so each button is drawn
 *  in the state the server would answer it with. */
export let srcRun = null;

export async function loadSources() {
  /* Not the last read's answer: a due list that fails to load says
     nothing about whether a poll would run now. */
  srcRun = null;
  paintRunState(null);
  /* The never-polled line comes with the health read, so it waits with it. */
  listPending('src-never', 'src-never-empty');
  // The held list comes with the due read, the exit listing is asked afresh on each visit,
  // and the source listing is read before the authorities, whose rows offer the sources that
  // fit.
  listPending('src-held', 'src-held-empty');
  SRC.egress = null;
  SRC.personas = [];
  const sourcesRead = section('/collection/sources', 'src-all', 'src-all-empty',
    (b) => { SRC.form = b; return b.sources; }, sourceRow,
    'The source list needs collection.read.', loadSources)
    .then((body) => { if (!body) SRC.form = null; return body; });
  const [unhealthy, due, personas, , sources, authorities] = await Promise.all([
    section('/collection/sources/unhealthy', 'src-unhealthy',
      'src-unhealthy-empty', (b) => b.sources, unhealthyRow,
      'Source health needs collection.read.', loadSources)
      .then((body) => {
        /* Same response, second list. Never-polled is not an alert and must not pad one.
           When that response did not arrive the list is unknown, not "Every source has been
           polled." */
        if (!body) {
          renderList('src-never', 'src-never-empty', [], neverPolledRow);
          showLoadFailure('src-never-empty', 'The never-polled list',
            new Error('it comes with the source-health read, which failed'),
            loadSources);
          return body;
        }
        renderList('src-never', 'src-never-empty',
          body.never_polled || [], neverPolledRow);
        return body;
      }),
    section('/collection/sources/due', 'src-due', 'src-due-empty',
      (b) => { srcRun = b.run || null; paintRunState(srcRun); return b.due; },
      dueRow, 'The poll schedule needs collection.read.', loadSources)
      .then((body) => { paintHeld(body); return body; }),
    section('/collection/personas', 'src-personas', 'src-personas-empty',
      (b) => { SRC.personas = b.personas || []; return b.personas; },
      personaRow,
      '', loadSources),
    section('/collection/runs?limit=25', 'src-runs', 'src-runs-empty',
      (b) => b.runs, runRow, 'Run history needs collection.read.',
      loadSources),
    sourcesRead,
    sourcesRead.then(() => section('/collection/authorities', 'src-auth',
      'src-auth-empty', (b) => b.authorities, authorityRow,
      '', loadSources)),
  ]);
  // The forms, once the listings they are built from have answered.
  paintSourceForms(sources);
  paintPersonaForm(Boolean(personas));
  paintAuthorityForm(Boolean(authorities));
  // After the personas, whose Telegram rows the Add a chat form offers.
  loadTelegramChats();
  loadPersonaActs();
  $('src-counts').textContent = (due && unhealthy)
    ? ((due.due || []).length + ' due · '
       + (unhealthy.sources || []).length + ' unhealthy')
    : '';
}

/** The line above the due list when no poll can run: the blocking
 *  readiness checks in words, and the way to them for an administrator.
 *  The analyst learnt this from an error banner after pressing Poll now. */
function paintRunState(run) {
  const box = $('src-run-state');
  /* A reader who does not hold the collector's verb is told so here, in the pane: the title
     of a disabled button is never reached by a keyboard or shown on a touch screen. Not a
     warning: nothing is wrong, polling is simply another role's job. */
  const notTheirs = Boolean(run && run.allowed === false);
  const blocked = Boolean(run && run.allowed && run.ready === false);
  show(box, notTheirs || blocked);
  box.classList.toggle('warn', blocked);
  show($('src-run-readiness'), Boolean(blocked && canAdmin));
  if (notTheirs) {
    $('src-run-reason').textContent = 'Poll now needs the collector role, which your account '
      + 'does not hold.';
    return;
  }
  if (!blocked) return;
  const why = (run.blocking || []).map((b) => b.text);
  $('src-run-reason').textContent = 'Poll now is off: this deployment is not '
    + 'ready to collect, and the server refuses every poll until it is. '
    + (why.length ? 'Blocking: ' + why.join('; ') + '.' : '')
    + (canAdmin ? '' : ' An administrator settles these in Admin, under '
      + 'Readiness.');
}

export function openReadinessFromFeeds() {
  selectTab('admin');
  const list = $('rdy-list');
  if (list) list.scrollIntoView({ block: 'start' });
}

function unhealthyRow(s) {
  const card = el('div', 'card row-card');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', s.name));
  head.appendChild(el('span', 'chip bad', s.health));
  card.appendChild(head);
  const facts = el('div', 'facts');
  facts.appendChild(fact('consecutive failures', s.consecutive_failures, 'bad'));
  facts.appendChild(fact('last ok', s.last_ok_at ? fmtTime(s.last_ok_at) : 'never'));
  card.appendChild(facts);
  return card;
}

function neverPolledRow(s) {
  const card = el('div', 'card row-card compact');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', s.name));
  head.appendChild(el('span', 'chip', s.kind));
  card.appendChild(head);
  const facts = el('div', 'facts');
  facts.appendChild(fact('added', fmtDate(s.created_at)));
  card.appendChild(facts);
  return card;
}

/** How long ago a due time passed. Everything on the due list is due by definition, and a
 *  UTC timestamp alone leaves the reader to do the zone arithmetic. */
function dueAgo(iso) {
  const t = iso ? new Date(iso).getTime() : NaN;
  if (Number.isNaN(t)) return '';
  const mins = Math.round((Date.now() - t) / 60000);
  if (mins < 1) return ', now';
  if (mins < 60) return ', ' + countOf(mins, 'minute', 'minutes') + ' ago';
  const hours = Math.round(mins / 60);
  if (hours < 48) return ', ' + countOf(hours, 'hour', 'hours') + ' ago';
  return ', ' + countOf(Math.round(hours / 24), 'day', 'days') + ' ago';
}

/** The host a poll will touch, from the source URL, for the confirm. */
export function urlHost(url) {
  try {
    return new URL(url).host || String(url);
  } catch (_e) {
    return String(url || NO_VALUE);
  }
}

function dueRow(s) {
  const card = el('div', 'card row-card');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', s.name));
  head.appendChild(el('span', 'chip', s.kind));
  if (s.health && s.health !== 'OK') {
    head.appendChild(el('span', 'chip bad', s.health));
  }
  card.appendChild(head);
  const facts = el('div', 'facts');
  facts.appendChild(fact('due', fmtTime(s.due_at) + dueAgo(s.due_at)));
  // A Telegram chat has no host: its chat, the persona that reads it and that persona's exit
  // instead.
  const tgDue = s.kind === 'TELEGRAM' && s.telegram ? s.telegram : null;
  if (tgDue) {
    facts.appendChild(fact('chat', visibleText(tgDue.chat)));
    facts.appendChild(fact('persona', personaLabel(s.persona)));
    facts.appendChild(fact('egress', tgDue.egress ? visibleText(tgDue.egress)
      : 'the persona’s own'));
  } else {
    facts.appendChild(fact('host', visibleText(urlHost(s.base_url))));
  }
  facts.appendChild(fact('max rps', s.max_rps));
  facts.appendChild(fact('parser', s.parser_key));
  card.appendChild(facts);

  const actions = el('div', 'row-actions');
  const run = el('button', 'btn small', 'Poll now');
  run.type = 'button';
  /* Drawn in the state the server would answer it with. */
  if (srcRun && srcRun.allowed === false) {
    run.disabled = true;
    run.title = 'Only an account with the collector role can poll a source.';
  } else if (srcRun && srcRun.ready === false) {
    run.disabled = true;
    run.title = 'This deployment is not ready to collect: see the note above '
      + 'the list.';
  }
  run.addEventListener('click', async () => {
    /* A covert, externally visible act, so it is confirmed, and the confirm says exactly what
       will happen: which host is touched, from where, as whom, and how fast. */
    const host = urlHost(s.base_url);
    // An authority source says who reads it, through which exit and what the site sees.
    if (!window.confirm(tgDue ? telegramPollText(s, tgDue)
        : s.requires_authority ? authorityPollText(s, host)
        : 'Poll ' + s.name + ' now?\n\n'
        + 'This fetches ' + host + ' once, from this server’s own network '
        + 'address, identified honestly as a collector and not a browser. '
        + 'No persona signs in and no egress profile is applied: the '
        + (s.parser_key || 'source') + ' parser reads a public feed. Rate '
        + 'limit: ' + s.max_rps + ' requests per second.\n\n'
        + 'Whoever runs ' + host + ' can see the request.')) return;
    run.disabled = true;
    try {
      const body = await actCall('/collection/sources/' + s.id + '/run',
        { method: 'POST', json: {} });
      // A source a persona reads is polled by the collector; one it has not finished yet says
      // so rather than a count.
      const said = body.queued ? body.notice
        : (body.error || (body.items_new + ' new of ' + body.items_seen + ' seen'));
      card.appendChild(el('p', body.error ? 'form-error' : 'form-ok', said));
      /* A poll can succeed and still not have done everything it was asked to: a watch whose
         regex will not compile matches nothing, for ever, and reads like a watch that has not
         fired, so it is said while somebody is looking at this source. */
      for (const w of (body.warnings || [])) {
        card.appendChild(el('p', 'why bad', w));
      }
      loadSources();
    } catch (err) {
      if (err instanceof ApiError && err.status >= 400 && err.status < 500) {
        card.appendChild(el('p', 'form-error', 'Not polled: '
          + (err.detail || err.title)));
      } else {
        fail(err);
      }
    } finally { run.disabled = false; }
  });
  actions.appendChild(run);
  card.appendChild(actions);
  return card;
}

function personaRow(p) {
  const card = el('div', 'card row-card');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', p.handle || p.name || p.id));
  const cls = p.status === 'BURNED' ? 'bad'
    : (p.status === 'HEALTHY' ? 'ok' : 'warn');
  head.appendChild(el('span', 'chip ' + cls, p.status));
  if (p.platform) head.appendChild(authorityChip(p.authority));
  card.appendChild(head);
  const facts = el('div', 'facts');
  if (p.platform) facts.appendChild(fact('platform', p.platform));
  facts.appendChild(fact('last used',
    p.last_used_at ? fmtTime(p.last_used_at) : 'never'));
  if (p.cooldown_until) {
    facts.appendChild(fact('cooling until', fmtTime(p.cooldown_until), 'warn'));
  }
  // What the persona is on its platform, where it reads from, when, and whether its platform
  // has paused or locked it.
  if (p.platform_uid) facts.appendChild(fact('account', visibleText(p.platform_uid)));
  if (p.egress_profile_name) {
    facts.appendChild(fact('egress', visibleText(p.egress_profile_name)));
  }
  if (p.active_window_utc) {
    facts.appendChild(fact('active hours',
      p.active_window_utc.replace('-', ' to ') + ' UTC'));
  }
  if (p.sources_bound !== undefined) {
    facts.appendChild(fact('sources bound', p.sources_bound));
  }
  if (p.credential_stored !== undefined) {
    facts.appendChild(fact('credential', p.credential_stored ? 'enrolled' : 'none yet',
      p.credential_stored ? null : 'warn'));
  }
  if (p.machine_hold_until && new Date(p.machine_hold_until) > new Date()) {
    facts.appendChild(fact('paused by its platform until',
      fmtTime(p.machine_hold_until), 'warn'));
  }
  // A Telegram persona's session and chats.
  const tg = p.telegram || null;
  if (tg) {
    facts.appendChild(fact('session', tg.session_enrolled_at
      ? 'enrolled ' + fmtTime(tg.session_enrolled_at)
      : 'No session yet. An operator enrols one on the server.',
    tg.session_enrolled_at ? null : 'warn'));
    facts.appendChild(fact('chats', tg.chats_bound));
  }
  card.appendChild(facts);
  if (tg && tg.hold) {   // Telegram's own words for its hold or lock
    card.appendChild(el('p', 'why ' + (tg.hold.until ? 'warn' : 'bad'),
      visibleText(tg.hold.words)));
  }
  if (tg) {   // its active hours
    card.appendChild(telegramWindowAction(card, p));
  }
  if (p.machine_lock_code && !tg) {   // a Telegram row says it above
    card.appendChild(el('p', 'why bad', 'Locked by its platform. A new credential must be '
      + 'enrolled.'));
  }
  if (p.status === 'BURNED') {
    card.appendChild(el('p', 'why',
      'Terminal. Re-using a persona a forum admin has already flagged is how '
      + 'you burn the next one too.'));
  }
  return card;
}

/** A run's status chip. PARTIAL and RATE_LIMITED are warnings (the run
 *  did what it could and will be tried again); BLOCKED and FAILED are not
 *  (BLOCKED is a poll that could not run at all). */
const RUN_STATUS_CLASS = {
  OK: 'ok', PARTIAL: 'warn', RATE_LIMITED: 'warn', BLOCKED: 'bad', FAILED: 'bad',
};

function runRow(r) {
  const card = el('div', 'card row-card compact');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', r.source_name || r.source_id));
  /* PARTIAL is neither: the run stored everything it found but could not evaluate something,
     such as a dead watch pattern. 'bad' would bury it among real failures and 'ok' would hide
     the dead watch. `error_detail` below carries the reason. */
  head.appendChild(el('span', 'chip ' + (RUN_STATUS_CLASS[r.status] || 'bad'),
    r.status));
  card.appendChild(head);
  const facts = el('div', 'facts');
  // A run whose start was never recorded says so.
  facts.appendChild(fact('started', r.started_at ? fmtTime(r.started_at) : NO_VALUE));
  if (r.items_seen !== undefined) {
    facts.appendChild(fact('items', r.items_new + ' new / ' + r.items_seen
      + (r.items_deleted ? ', ' + r.items_deleted + ' gone upstream' : '')));
  }
  // Who asked for it, and as whom it read.
  if (r.requested_by_name) facts.appendChild(fact('asked by', visibleText(r.requested_by_name)));
  if (r.persona) facts.appendChild(fact('persona', personaLabel(r.persona)));
  if (r.notes && r.notes.length) {
    facts.appendChild(fact('Notes', r.notes.map((n) => visibleText(n)).join(' ')));
  }
  card.appendChild(facts);
  if (r.error_detail) card.appendChild(el('p', 'why', r.error_detail));
  return card;
}

/* --- sources, personas, bindings and authorities -----------------------
 *
 * Every forum and Telegram source needs a declared ceiling, an exit or a persona, and a
 * written authority recorded by one person and confirmed, with each source, by another,
 * before anything is read from it (docs/00 decision 69). These regions show what waits on a
 * person, every source with who reads it and through which exit, and the forms to add a
 * source, create a persona (with no credential: an operator enrols it on the server), change
 * who reads a source, and record an authority.
 */

/** What the last Sources, Personas and Authorities reads said, for the
 *  forms and the rows. `egress` is the exit listing, read once per pane
 *  visit when a form first needs it; `flash` is a sentence to show on one
 *  source row after the reload an action causes. */
export const SRC = { form: null, personas: [], egress: null, flash: null };

/** The labels the caller may put on something: their own clearance and
 *  below, and no higher than `cap` when one is given. */
export function labelsUpTo(cap) {
  const mine = Math.max(0, TLP.indexOf(state.clearance || 'CLEAR'));
  const top = cap && TLP.indexOf(cap) >= 0 ? Math.min(mine, TLP.indexOf(cap)) : mine;
  return TLP.slice(0, top + 1);
}

/** A default label for a select built from `labels`: AMBER when it is
 *  offered (the collection default), else the highest offered. */
export function defaultLabel(labels) {
  return labels.includes('AMBER') ? 'AMBER' : labels[labels.length - 1];
}

/** A persona as a row may name it: never the id or handle of one the
 *  caller may not see (the server sends `hidden` and a label instead). */
export function personaLabel(p) {
  if (!p) return 'no persona';
  if (p.hidden) return p.label || 'a persona you cannot see';
  return visibleText(p.handle);
}

/** The authority state of a source or a persona, as one chip. Shared by
 *  sourceRow, personaRow and authorityRow. */
export function authorityChip(a) {
  const st = a ? a.state : 'NONE';
  const words = {
    LIVE: ['in force until ' + fmtDate(a && a.valid_until) + ' UTC', 'ok'],
    PENDING: ['waiting for a second person', 'warn'],
    NOT_YET_VALID: ['not yet in force', 'warn'],
    EXPIRED: ['expired', 'bad'],
    REVOKED: ['revoked', 'bad'],
  };
  const [text, cls] = words[st] || ['no authority', 'bad'];
  const chip = el('span', 'chip ' + cls, text);
  chip.title = 'The written authority that covers reading this. A collection '
    + 'manager records it and a security officer confirms it.';
  return chip;
}

/** Why a held source waits, as its chip. */
const HELD_WORDS = {
  REFUSED: 'needs configuring',
  PERSONA: 'waits on its persona',
  AUTHORITY: 'waits on an authority',
};

export function heldRow(h) {
  const card = el('div', 'card row-card compact');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', visibleText(h.name)));
  head.appendChild(el('span', 'chip', h.kind));
  head.appendChild(el('span', 'chip warn', HELD_WORDS[h.reason] || h.reason));
  card.appendChild(head);
  card.appendChild(el('p', 'why', visibleText(h.sentence)));
  if (h.until || h.persona) {
    const facts = el('div', 'facts');
    if (h.until) facts.appendChild(fact('waits until', fmtTime(h.until)));
    if (h.persona) facts.appendChild(fact('persona', personaLabel(h.persona)));
    card.appendChild(facts);
  }
  return card;
}

/** The exit a source reads through, in words. */
function sourceExit(s) {
  if (s.egress_profile) return visibleText(s.egress_profile.name);
  if (s.persona) return 'the persona’s own';
  return s.requires_authority ? 'none bound' : 'the passive default';
}

function sourceRow(s) {
  const card = el('div', 'card row-card');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', visibleText(s.name)));
  head.appendChild(el('span', 'chip', s.kind));
  head.appendChild(tlpChip(s.classification));
  if (!s.is_active) head.appendChild(el('span', 'chip', 'deactivated'));
  if (s.health && !['OK', 'UNKNOWN'].includes(s.health)) {
    head.appendChild(el('span', 'chip bad', s.health));
  }
  if (s.requires_authority) head.appendChild(authorityChip(s.authority));
  card.appendChild(head);
  const facts = el('div', 'facts');
  facts.appendChild(fact('host', s.base_url ? visibleText(urlHost(s.base_url))
    : 'no address'));
  facts.appendChild(fact('parser', s.parser_key ? visibleText(s.parser_key) : 'none'));
  facts.appendChild(fact('reads as', personaLabel(s.persona)));
  facts.appendChild(fact('exit', sourceExit(s)));
  card.appendChild(facts);
  if (s.refusal) {
    card.appendChild(el('p', 'why bad', 'Not read: ' + visibleText(s.refusal)));
  } else if (s.blocked_reason) {
    card.appendChild(el('p', 'why', 'The last poll could not run: '
      + visibleText(s.blocked_reason)));
  }
  if (SRC.flash && SRC.flash.id === s.id) {
    card.appendChild(el('p', 'form-ok', SRC.flash.text));
    SRC.flash = null;
  }
  const form = SRC.form || {};
  const actions = el('div', 'row-actions');
  if (form.can_manage) {
    const verb = s.is_active ? 'Deactivate' : 'Activate';
    const toggle = el('button', 'btn small ghost', verb);
    toggle.type = 'button';
    toggle.addEventListener('click', () => rowForm(card, {
      kind: 'active', submit: verb,
      help: s.is_active ? 'Nothing is read from a deactivated source.' : null,
      fields: [{ label: 'Why', grow: true }],
      check: ([why]) => (why.trim().length < 5
        ? 'Say why, in at least 5 characters.' : null),
      submitFn: async ([why]) => {
        await api('/collection/sources/' + s.id
          + (s.is_active ? '/deactivate' : '/activate'),
        { method: 'POST', json: { reason: why.trim() } });
        loadSources();
      },
    }));
    actions.appendChild(toggle);
  }
  if (form.can_bind && s.requires_authority) {
    const bind = el('button', 'btn small ghost', 'Change who reads it');
    bind.type = 'button';
    bind.addEventListener('click', () => openBindForm(card, s));
    actions.appendChild(bind);
  }
  if (actions.children.length) card.appendChild(actions);
  return card;
}

/** The exit listing, read once per pane visit when a form first needs it.
 *  Empty, and asked again next time, when it cannot be read. */
async function srcEgress() {
  if (SRC.egress) return SRC.egress;
  try {
    const body = await api('/collection/egress-profiles');
    SRC.egress = body.egress_profiles || [];
    return SRC.egress;
  } catch (_err) {
    return [];
  }
}

/** The parser a source or the add form names, from the last listing. */
function srcAdapterFor(key) {
  return ((SRC.form && SRC.form.adapters) || []).find((a) => a.parser_key === key)
    || null;
}

/** Change who reads a source. A parser that reads through a persona takes
 *  a persona of its platform (the persona brings its own exit); any other
 *  authority parser takes an exit no persona holds. */
async function openBindForm(card, s) {
  const adapter = srcAdapterFor(s.parser_key) || {};
  const fields = [];
  if (adapter.persona_platform) {
    const options = SRC.personas
      .filter((p) => p.platform === adapter.persona_platform && p.status !== 'BURNED')
      .map((p) => [p.id, visibleText(p.handle)]);
    if (!options.length) options.push(['', 'No ' + adapter.persona_platform + ' persona']);
    fields.push({ label: 'Read as', options,
      value: s.persona && !s.persona.hidden ? s.persona.id : null });
  } else {
    const exits = await srcEgress();
    const options = [['', 'None']];
    for (const e of exits) {
      if (e.available || (s.egress_profile && e.id === s.egress_profile.id)) {
        options.push([e.id, visibleText(e.name)]);
      }
    }
    fields.push({ label: 'Egress profile', options,
      value: s.egress_profile ? s.egress_profile.id : '' });
  }
  fields.push({ label: 'Reading position',
    options: [['keep', 'Keep it'], ['reset', 'Start it afresh']] });
  fields.push({ label: 'Why', grow: true });
  rowForm(card, {
    kind: 'bind', submit: 'Change who reads it',
    help: 'The authority recorded for the old binding stops covering this '
      + 'source at once: the new binding needs its own confirmed authority '
      + 'before the next poll.',
    fields,
    check: (values) => (values[values.length - 1].trim().length < 5
      ? 'Say why, in at least 5 characters.' : null),
    submitFn: async ([choice, position, why]) => {
      const json = { reason: why.trim(), reset_cursor: position === 'reset' };
      if (adapter.persona_platform) json.collection_account_id = choice || null;
      else json.egress_profile_id = choice || null;
      const out = await withStepUp('Changing who reads a source needs a '
        + 'recent sign-in.', () => api('/collection/sources/' + s.id + '/binding',
        { method: 'POST', json }));
      if (!out) throw Object.assign(new Error('cancelled'), { handled: true });
      SRC.flash = { id: s.id, text: out.notice || 'Changed.' };
      SRC.egress = null;
      loadSources();
    },
  });
}

/** Fill the Add a source form from the listing: the parsers, the kinds
 *  each reads, labels up to the caller's clearance and the declared
 *  ceiling, and the binding field the parser takes. */
function paintSourceForms(body) {
  show($('src-add-box'), Boolean(body && body.can_manage));
  if (!body || !body.can_manage) return;
  const parser = $('src-add-parser');
  const keep = parser.value;
  clear(parser);
  for (const a of body.adapters || []) {
    parser.appendChild(selectOption(a.parser_key, a.parser_key
      + (a.requires_authority ? ' (needs an authority)' : '')));
  }
  if ((body.adapters || []).some((a) => a.parser_key === keep)) parser.value = keep;
  paintSourceKinds();
}

export function paintSourceKinds() {
  const a = srcAdapterFor($('src-add-parser').value);
  const kind = $('src-add-kind');
  const keepKind = kind.value;
  clear(kind);
  const kinds = a && a.kinds.length ? a.kinds : ((SRC.form && SRC.form.kinds) || []);
  for (const k of kinds) kind.appendChild(selectOption(k, SOURCE_KIND_WORDS[k] || k));
  if (kinds.includes(keepKind)) kind.value = keepKind;
  paintSourceLabels();
  paintForumFields(a);
  const withPersona = Boolean(a && a.persona_platform);
  const withExit = Boolean(a && a.requires_authority && !a.persona_platform);
  show($('src-add-persona-field'), withPersona);
  show($('src-add-egress-field'), withExit);
  if (withPersona) {
    const sel = $('src-add-persona');
    clear(sel);
    const mine = SRC.personas.filter((p) => p.platform === a.persona_platform
      && p.status !== 'BURNED');
    for (const p of mine) sel.appendChild(selectOption(p.id, visibleText(p.handle)));
    if (!mine.length) sel.appendChild(selectOption('', 'Create a persona first'));
  }
  if (withExit) {
    srcEgress().then((exits) => {
      const sel = $('src-add-egress');
      clear(sel);
      sel.appendChild(selectOption('', 'Choose later'));
      for (const e of exits.filter((x) => x.available)) {
        sel.appendChild(selectOption(e.id, visibleText(e.name)));
      }
    });
  }
}

/** The Classification select: the caller's clearance, capped for an
 *  authority parser at the ceiling declared for the chosen kind. */
export function paintSourceLabels() {
  const a = srcAdapterFor($('src-add-parser').value);
  const ceilings = (SRC.form && SRC.form.ceilings) || {};
  const cap = a && a.requires_authority ? ceilings[$('src-add-kind').value] : null;
  const labels = labelsUpTo(cap || null);
  const cls = $('src-add-class');
  const keep = cls.value;
  clear(cls);
  for (const t of labels) cls.appendChild(selectOption(t, t));
  cls.value = labels.includes(keep) ? keep : defaultLabel(labels);
}

export async function addSource(e) {
  e.preventDefault();
  const err = $('src-add-error');
  setMsg(err, '');
  setMsg($('src-add-ok'), '');
  const a = srcAdapterFor($('src-add-parser').value);
  if (!a) { setMsg(err, 'Choose a parser.'); return; }
  const name = $('src-add-name').value.trim();
  if (name.length < 3) { setMsg(err, 'Name the source, in at least 3 characters.'); return; }
  const every = Number($('src-add-every').value);
  if (!(every >= 1)) { setMsg(err, 'Poll every 1 minute or more.'); return; }
  const json = {
    kind: $('src-add-kind').value, name, parser_key: a.parser_key,
    base_url: $('src-add-url').value.trim() || null,
    classification: $('src-add-class').value,
    default_reliability: $('src-add-rel').value,
    poll_interval_s: Math.round(every * 60),
    jitter_pct: Number($('src-add-jitter').value),
    max_rps: Number($('src-add-rps').value),
  };
  if (a.persona_platform) json.collection_account_id = $('src-add-persona').value || null;
  if (a.requires_authority && !a.persona_platform) {
    json.egress_profile_id = $('src-add-egress').value || null;
  }
  // A forum parser's settings.
  const forum = forumConfig(a);
  if (forum.error) { setMsg(err, forum.error); return; }
  if (forum.config) json.parser_config = forum.config;
  const binds = Boolean(json.collection_account_id || json.egress_profile_id);
  const call = () => api('/collection/sources', { method: 'POST', json });
  $('src-add-btn').disabled = true;
  try {
    const out = binds
      ? await withStepUp('Binding a source to a persona or an exit needs a '
        + 'recent sign-in.', call)
      : await call();
    if (!out) return;
    $('src-add-name').value = '';
    $('src-add-url').value = '';
    setMsg($('src-add-ok'), 'Added. ' + (out.next || ''));
    SRC.egress = null;
    loadSources();
  } catch (ex) {
    if (ex instanceof ApiError && ex.status >= 400 && ex.status < 500) {
      setMsg(err, ex.detail || ex.title);
    } else {
      fail(ex);
    }
  } finally {
    $('src-add-btn').disabled = false;
  }
}

/* The two forum parsers, the words for their source kinds, and the date and time formats the
   MyBB parser reads: exactly forum_parse.DATE_FORMATS and TIME_FORMATS on the server
   (test_forum_ui holds the lists equal). A MyBB board prints its own zone with no offset, so
   without the zone and both formats no posting time is stored rather than a guessed one. */
const FORUM_PARSERS = ['xenforo', 'mybb'];

const SOURCE_KIND_WORDS = { XENFORO: 'XenForo forum', MYBB: 'MyBB forum' };

const MYBB_DATE_FORMATS = ['m-d-Y', 'd-m-Y', 'Y-m-d', 'm/d/Y', 'd/m/Y', 'Y/m/d',
  'd.m.Y', 'm.d.Y', 'M j, Y', 'F j, Y', 'j M Y', 'j F Y'];

const MYBB_TIME_FORMATS = ['h:i A', 'g:i A', 'h:i a', 'g:i a', 'H:i', 'G:i'];

/** Show the settings a forum parser reads, and MyBB's zone and formats
 *  for MyBB alone. */
function paintForumFields(a) {
  const forum = Boolean(a && FORUM_PARSERS.includes(a.parser_key));
  const mybb = Boolean(a && a.parser_key === 'mybb');
  for (const id of ['src-add-pages-field', 'src-add-recheck-field',
    'src-add-members-field', 'src-add-forum-help']) show($(id), forum);
  for (const id of ['src-add-zone-field', 'src-add-datefmt-field',
    'src-add-timefmt-field']) show($(id), mybb);
  // The example address the markup carries, per parser (index.html).
  const url = $('src-add-url');
  if (!url.dataset.hintDefault) url.dataset.hintDefault = url.placeholder;
  const hints = $('src-add-forum-help').dataset;
  url.placeholder = (forum && (a.parser_key === 'mybb' ? hints.hintMybb
    : hints.hintXenforo)) || url.dataset.hintDefault;
  for (const [id, list] of [['src-add-datefmt', MYBB_DATE_FORMATS],
    ['src-add-timefmt', MYBB_TIME_FORMATS]]) {
    const sel = $(id);
    if (sel.children.length) continue;
    for (const f of list) sel.appendChild(selectOption(f, f));
  }
}

/** A forum parser's settings from the form, or the sentence refusing
 *  them: the same bounds the server's validate_config holds. */
function forumConfig(a) {
  if (!a || !FORUM_PARSERS.includes(a.parser_key)) return { config: null };
  const whole = (id, low, high) => {
    const n = Number($(id).value);
    return Number.isInteger(n) && n >= low && n <= high ? n : null;
  };
  const pages = whole('src-add-pages', 2, 20);
  if (pages === null) return { error: 'Pages per poll is a whole number from 2 to 20.' };
  const recheck = whole('src-add-recheck', 0, 5);
  if (recheck === null) return { error: 'Pages rechecked is a whole number from 0 to 5.' };
  const members = whole('src-add-members', 0, 10);
  if (members === null) {
    return { error: 'Member pages per poll is a whole number from 0 to 10.' };
  }
  const config = { page_budget: pages, recheck_pages: recheck, member_pages: members };
  if (a.parser_key === 'mybb') {
    const zone = $('src-add-zone').value.trim();
    if (!zone) {
      return { error: 'Give the board’s time zone, as its settings name it, '
        + 'such as Europe/Riga.' };
    }
    config.timezone = zone;
    config.date_format = $('src-add-datefmt').value;
    config.time_format = $('src-add-timefmt').value;
  }
  return { config };
}

/** The persona form: the platforms some parser reads through, the exits
 *  nothing else holds, and the browser identity only for a parser that
 *  reads the web as the persona. Shown when the persona listing loaded. */
async function paintPersonaForm(visible) {
  const platforms = [...new Set(((SRC.form && SRC.form.adapters) || [])
    .map((a) => a.persona_platform).filter(Boolean))];
  show($('src-persona-none'), Boolean(visible && SRC.form && !platforms.length));
  show($('src-persona-box'), Boolean(visible && platforms.length));
  if (!visible || !platforms.length) return;
  const sel = $('sp-platform');
  const keep = sel.value;
  clear(sel);
  for (const p of platforms) sel.appendChild(selectOption(p, p));
  if (platforms.includes(keep)) sel.value = keep;
  paintPersonaIdentity();
  const exits = await srcEgress();
  const ex = $('sp-egress');
  clear(ex);
  /* One persona, one exit, and never an exit a persona-less source reads
     through (docs/04): two identities seen from one address are linked. */
  /* `persona_available` also counts a source the listing may not name, which `sources`
     cannot. */
  for (const e of exits.filter((x) => x.available && !x.sources
      && x.persona_available !== false)) {
    ex.appendChild(selectOption(e.id, visibleText(e.name)));
  }
  if (!ex.children.length) ex.appendChild(selectOption('', 'No free egress profile'));
}

export function paintPersonaIdentity() {
  const platform = $('sp-platform').value;
  show($('sp-ua-field'), ((SRC.form && SRC.form.adapters) || [])
    .some((a) => a.persona_platform === platform && a.persona_http));
  show($('sp-tg-device'), platform === 'TELEGRAM');
}

/* A Telegram persona's device, field by field: what Telegram is told instead of this server's
   platform string. */
const TG_DEVICE_FIELDS = [
  ['device_model', 'sp-tg-model', 'device model', 1, 64],
  ['system_version', 'sp-tg-system', 'system version', 1, 64],
  ['app_version', 'sp-tg-app', 'app version', 1, 32],
  ['lang_code', 'sp-tg-lang', 'language code', 2, 8],
  ['system_lang_code', 'sp-tg-syslang', 'system language code', 2, 16],
];

/** The device fields into `fingerprint`, or the first sentence refusing
 *  them (the server says the same). */
function telegramDevice(fingerprint) {
  for (const [key, id, words, low, high] of TG_DEVICE_FIELDS) {
    const value = $(id).value.trim();
    if (value.length < low || value.length > high) {
      return 'A Telegram persona records its ' + words + ', ' + low + ' to '
        + high + ' characters.';
    }
    fingerprint[key] = value;
  }
  return null;
}

export async function createPersona(e) {
  e.preventDefault();
  const err = $('sp-error');
  setMsg(err, '');
  setMsg($('sp-ok'), '');
  const handle = $('sp-handle').value.trim();
  if (handle.length < 2) { setMsg(err, 'A handle is at least 2 characters.'); return; }
  if (!$('sp-egress').value) {
    setMsg(err, 'Choose an egress profile nothing else reads through.');
    return;
  }
  const fingerprint = {};
  if (!$('sp-ua-field').hidden && $('sp-ua').value.trim()) {
    fingerprint.user_agent = $('sp-ua').value.trim();
  }
  if ($('sp-lang').value.trim()) fingerprint.accept_language = $('sp-lang').value.trim();
  const from = $('sp-from').value;
  const to = $('sp-to').value;
  if (Boolean(from) !== Boolean(to)) {
    setMsg(err, 'Active hours need both a start and an end, or neither.');
    return;
  }
  if (from && to) fingerprint.active_window_utc = from + '-' + to;
  // A Telegram persona's device.
  if ($('sp-platform').value === 'TELEGRAM') {
    const problem = telegramDevice(fingerprint);
    if (problem) { setMsg(err, problem); return; }
  }
  const json = { handle, platform: $('sp-platform').value,
    egress_profile_id: $('sp-egress').value, fingerprint,
    notes: $('sp-notes').value.trim() || null };
  $('sp-btn').disabled = true;
  try {
    const out = await withStepUp('Creating a persona needs a recent sign-in.',
      () => api('/collection/personas', { method: 'POST', json }));
    if (!out) return;
    for (const id of ['sp-handle', 'sp-ua', 'sp-lang', 'sp-from', 'sp-to', 'sp-notes']) {
      $(id).value = '';
    }
    for (const [, id] of TG_DEVICE_FIELDS) $(id).value = '';
    setMsg($('sp-ok'), out.notice || 'Created.');
    SRC.egress = null;
    loadSources();
  } catch (ex) {
    if (ex instanceof ApiError && ex.status >= 400 && ex.status < 500) {
      setMsg(err, ex.detail || ex.title);
    } else {
      fail(ex);
    }
  } finally {
    $('sp-btn').disabled = false;
  }
}
