/* What the collector wrote: hits, watches and collected documents. */

import {
  $, ApiError, caseChanged, caseToken, clear, countOf, el, fmtTime, infoTip, onCaseSwitch, setMsg,
  show, state, visibleText,
} from './core.js';
import { api, cpath, fail } from './api.js';
import { clearLoadFailure, listRefused, refusalText, showLoadFailure } from './failures.js';
import { liftApprover, liftWaiting } from './evidence.js';
import { loadEmbeddingStatus, similarControl } from './search.js';
import { LIFT_TAKES } from './merge.js';
import { fact, renderList } from './shared.js';
import { rowForm, selectOption } from './ingest.js';
import { withStepUp } from './keys.js';

/* --- wiring ------------------------------------------------------------ */

/* --- Collected: what the collector wrote --------------------------------
 *
 * `collect.document` and `collect.watch_hit`, so a watch that fired is something to open,
 * not a count on a run card. Two lists, loaded independently and never in one
 * `Promise.all`: hits are case-scoped behind `collection.read` on the case, documents are
 * global behind the same permission globally. Those are different checks and one can be
 * refused while the other succeeds.
 */
/* The hits go on a case switch and load when the sub-tab is entered, so one case's excerpts
 * never show under another's header and an Acknowledge never posts one case's hit id to
 * another's path. The global documents list below is not case-scoped and keeps its own
 * Load. */
const COL_HITS_NOT_LOADED = 'Not loaded for this case yet.';

export async function loadWatchHits() {
  if (!state.caseId) return;
  const unack = $('col-hits-unack').checked;
  const token = caseToken();
  try {
    const q = new URLSearchParams({ limit: '100' });
    if (unack) q.set('unacknowledged_only', 'true');
    const body = await api(cpath('/collection/watch-hits') + '?' + q.toString());
    if (caseChanged(token)) return;
    const hits = body.hits || [];
    renderList('col-hits-list', 'col-hits-empty', hits, watchHitRow);
    $('col-hits-counts').textContent = hits.length
      ? countOf(hits.length, 'hit', 'hits') + ', ' + (body.unacknowledged || 0)
        + ' unread'
      : '';
    /* Said as the polls' matches, because the Ingest queue beside this tab scores partner
       feed records on the same watches' selectors, and "no watch has matched anything" would
       contradict a queue row saying one had. */
    if (!hits.length) {
      $('col-hits-empty').textContent = unack
        ? 'Nothing unacknowledged on this case.'
        : 'No poll has matched a watch on this case yet. Feed records that match '
          + 'are in the Ingest queue.';
    }
  } catch (err) {
    if (caseChanged(token)) return;
    renderList('col-hits-list', 'col-hits-empty', [], watchHitRow);
    $('col-hits-counts').textContent = '';
    if (err instanceof ApiError && (err.status === 403 || err.status === 404)) {
      listRefused('col-hits-empty', refusalText(
        err, 'Watch hits need collection.read on this case.'));
      return;
    }
    /* The shared failure notice, so this pane offers the same Retry as
       every other one. */
    $('col-hits-empty').textContent = COL_HITS_NOT_LOADED;
    showLoadFailure('col-hits-empty', "This case's watch hits", err,
      loadWatchHits);
  }
}

function watchHitRow(h) {
  const card = el('div', 'card row-card');
  const head = el('div', 'row-head');
  if (h.score !== null && h.score !== undefined) {
    head.appendChild(el('span', 'score' + (h.score >= 0.8 ? ' hot' : ''),
      Number(h.score).toFixed(2)));
  }
  /* A forum title is attacker-chosen text. */
  head.appendChild(el('span', 'row-title',
    visibleText(h.title || '(untitled)')));
  if (!h.acknowledged_at) head.appendChild(el('span', 'chip warn', 'unread'));
  if (h.suppressed) {
    const chip = el('span', 'chip', 'suppressed');
    chip.title = h.suppress_reason || 'suppressed by alert hygiene';
    head.appendChild(chip);
  }
  head.appendChild(el('span', 'chip small', h.classification));
  card.appendChild(head);

  const facts = el('div', 'facts');
  facts.appendChild(fact('watch', visibleText(h.watch_name)));
  facts.appendChild(fact('author', visibleText(h.author_handle)));
  facts.appendChild(fact('posted', fmtTime(h.posted_at)));
  // The collector writes matched_on as a list of reasons ("regex:...", "selector:..."),
  // which renders as the reasons themselves; a dict is still accepted for any legacy row.
  const why = Array.isArray(h.matched_on)
    ? h.matched_on : Object.keys(h.matched_on || {});
  facts.appendChild(fact('matched', why.join(', ')));
  card.appendChild(facts);

  if (h.excerpt) card.appendChild(el('p', 'muted small', visibleText(h.excerpt)));
  /* The URL is DISPLAYED and never linked: fetching attacker
     infrastructure from an analyst's browser announces the investigation
     (docs/19) and hands over a referer. Same rule as the capture pane. */
  if (h.external_url) {
    card.appendChild(el('p', 'mono small', visibleText(h.external_url)));
  }
  if (h.suppressed && h.suppress_reason) {
    card.appendChild(el('p', 'help', 'Suppressed: ' + h.suppress_reason));
  }

  /* The two responses the help says a drowned watch and a quiet one need: Unsuppress puts
     back a hit alert hygiene hid wrongly; Suppress takes a noisy thread out with the reason
     the next analyst reads. */
  const hygiene = el('div', 'row-actions');
  if (h.suppressed) {
    const back = el('button', 'btn ghost small', 'Unsuppress');
    back.type = 'button';
    back.title = 'Put this hit back in the queue. The reason is cleared; '
      + 'the audit trail keeps it.';
    back.addEventListener('click', async () => {
      back.disabled = true;
      try {
        await api(cpath('/collection/watch-hits/' + encodeURIComponent(h.id)
                        + '/unsuppress'), { method: 'POST' });
        loadWatchHits();
      } catch (err) {
        back.disabled = false;
        card.appendChild(el('p', 'form-error', 'Not unsuppressed: '
          + (err instanceof ApiError ? (err.detail || err.title) : String(err))));
      }
    });
    hygiene.appendChild(back);
  } else {
    const hush = el('button', 'btn ghost small', 'Suppress…');
    hush.type = 'button';
    hush.title = 'Take this hit out of the queue, with a reason the list '
      + 'shows. It stays listed, marked suppressed.';
    hush.addEventListener('click', () => rowForm(card, {
      kind: 'suppress', submit: 'Suppress',
      fields: [{ label: 'Why it is noise', grow: true,
                 placeholder: 'the same recurring thread' }],
      check: ([why]) => (why.trim().length < 5
        ? 'A suppression has to say why, in at least five characters.'
        : null),
      submitFn: async ([why]) => {
        await api(cpath('/collection/watch-hits/' + encodeURIComponent(h.id)
                        + '/suppress'), { method: 'POST',
                                          json: { reason: why.trim() } });
        loadWatchHits();
      },
    }));
    hygiene.appendChild(hush);
  }
  if (!h.acknowledged_at) {
    const ack = el('button', 'btn ghost small', 'Acknowledge');
    ack.type = 'button';
    ack.addEventListener('click', async () => {
      ack.disabled = true;
      try {
        await api(cpath('/collection/watch-hits/' + encodeURIComponent(h.id)
                        + '/acknowledge'), { method: 'POST' });
        loadWatchHits();
      } catch (err) { ack.disabled = false; fail(err); }
    });
    /* One row of verbs, so a Suppress form opens below all of them. */
    hygiene.insertBefore(ack, hygiene.firstChild);
  } else {
    card.appendChild(el('p', 'muted small',
      'Acknowledged ' + fmtTime(h.acknowledged_at)));
  }
  card.appendChild(hygiene);
  return card;
}

/* --- Watches -----------------------------------------------------------
 *
 * The list is case-scoped behind `collection.read` on the case, like the hits; the form is
 * drawn only for a caller who holds `watch.manage` (the listing says so), and the server
 * refuses it for anyone else and on a read-only case. The Add a watch box is one of
 * CASE_CONTENT_CONTROLS, so a closed case turns it off as it does every other write.
 *
 * What a watch looks at is a note for the people reading the list; the
 * collector reads the SOURCE's address. A Telegram chat is the exception:
 * it is named by its typed id, and choosing the Telegram source fills the
 * id in from the listing, so it cannot be mistyped or aimed at a chat the
 * source does not read.
 */
const WATCH_KIND_WORDS = {
  BOARD: 'Board', THREAD: 'Thread', USER: 'User profile', CHANNEL: 'Channel',
  FEED: 'Feed', SEARCH: 'Search', TELEGRAM_CHAT: 'Telegram chat',
};

const WATCH_CHAT_KIND = 'TELEGRAM_CHAT';

const COL_WATCHES_NOT_LOADED = 'Not loaded for this case yet.';

/* The priorities the Edit form offers, as the Add form's markup words them. */
const WATCH_PRIORITIES = [['1', '1 (most urgent)'], ['2', '2'], ['3', '3'], ['4', '4'], ['5', '5 (least urgent)']];

/* The longest repeat window the server takes, in minutes (a week). */
const WATCH_MAX_MINUTES = 10080;

/* The last listing, for the form: the sources it may offer. Dropped with
   the case, so one case's source list is never offered on the next. */
const WATCH = { form: null };

export async function loadWatches() {
  if (!state.caseId) return;
  const token = caseToken();
  try {
    const body = await api(cpath('/collection/watches'));
    if (caseChanged(token)) return;
    const rows = body.watches || [];
    WATCH.form = body;
    /* `can_create` is the global `watch.manage` answer. The same verb gates Stop, Resume and Edit,
       so the listing says it once and the name is left as it is. */
    renderList('col-watch-list', 'col-watch-empty', rows,
      (w) => watchRow(w, body.can_create));
    $('col-watch-counts').textContent = rows.length
      ? countOf(rows.length, 'watch', 'watches') : '';
    if (!rows.length) {
      $('col-watch-empty').textContent = body.can_create
        ? 'No watch is set on this case yet. Add one below.'
        : 'No watch is set on this case yet.';
    }
    paintWatchForm(body);
  } catch (err) {
    if (caseChanged(token)) return;
    renderList('col-watch-list', 'col-watch-empty', [], watchRow);
    $('col-watch-counts').textContent = '';
    WATCH.form = null;
    show($('col-watch-box'), false);
    if (err instanceof ApiError && (err.status === 403 || err.status === 404)) {
      listRefused('col-watch-empty', refusalText(
        err, 'Watches need collection.read on this case.'));
      return;
    }
    $('col-watch-empty').textContent = COL_WATCHES_NOT_LOADED;
    showLoadFailure('col-watch-empty', "This case's watches", err,
      loadWatches);
  }
}

/** The thinning time in the unit it was given in. */
function watchWindowText(seconds) {
  const s = Number(seconds);
  if (s === 0) return 'none: a hit for every match';
  if (s % 60 === 0) {
    return 'one hit per thread each ' + countOf(s / 60, 'minute', 'minutes');
  }
  return 'one hit per thread each ' + countOf(s, 'second', 'seconds');
}

function watchRow(w, may) {
  const card = el('div', 'card row-card');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', visibleText(w.name)));
  head.appendChild(el('span', 'chip small',
    WATCH_KIND_WORDS[w.target_kind] || visibleText(w.target_kind)));
  head.appendChild(el('span', 'chip small', 'priority ' + w.priority));
  if (!w.is_active) {
    head.appendChild(el('span', 'chip', 'stopped'));
    /* Read once, so behind an "i" and not on the row every visit. */
    head.appendChild(infoTip('Stopped: it matches nothing and its patterns cost nothing. '
      + 'Resume it to task it again.', 'About a stopped watch'));
  }
  if (!w.source_active) {
    const chip = el('span', 'chip warn', 'source paused');
    chip.title = 'Nothing is read from this watch’s source until it is '
      + 'activated, so the watch cannot fire.';
    head.appendChild(chip);
  }
  card.appendChild(head);

  const facts = el('div', 'facts');
  facts.appendChild(fact('source', visibleText(w.source_name)));
  facts.appendChild(fact(w.target_kind === WATCH_CHAT_KIND ? 'chat' : 'looks at',
    visibleText(w.target_ref)));
  facts.appendChild(fact('thinning', watchWindowText(w.suppress_window_s)));
  facts.appendChild(fact('last hit', w.last_hit_at ? fmtTime(w.last_hit_at) : 'none yet'));
  card.appendChild(facts);

  const terms = el('div', 'facts');
  let named = 0;
  for (const [label, list] of [['keywords', w.keywords], ['selectors', w.selectors],
    ['patterns', w.regexes]]) {
    if (!list || !list.length) continue;
    terms.appendChild(fact(label, list.map((t) => visibleText(t)).join(', ')));
    named += 1;
  }
  if (named) {
    card.appendChild(terms);
  } else {
    /* The documented difference (docs/04): a chat watch with no term is the
       chat itself, and any other kind with none matches nothing. */
    card.appendChild(el('p', 'help', w.target_kind === WATCH_CHAT_KIND
      ? 'No term: this watch fires on every message of its chat.'
      : 'No term: this watch matches nothing.'));
  }
  /* A poll's warning names a watch by its id. */
  card.appendChild(el('p', 'muted small mono', 'Watch ' + w.id));
  if (may) card.appendChild(watchActions(card, w));
  return card;
}

/** Stop or Resume, and Edit, for a caller who holds `watch.manage`. Stop carries no `case-write`,
 *  so it stays live on a read-only case: the collector keeps matching a closed case's watches, and
 *  Stop is the only way to quieten them. Resume and Edit carry it, and a closed case turns them off
 *  as it does every other write. */
function watchActions(card, w) {
  const actions = el('div', 'row-actions');
  const name = visibleText(w.name);
  let note = null;
  /* One POST, then the list is read again; a refusal is said on the row, and a fault is not
     swallowed. */
  const move = (btn, verb, failed) => async () => {
    btn.disabled = true;
    if (note) { note.remove(); note = null; }
    try {
      await api(cpath('/collection/watches/' + encodeURIComponent(w.id) + '/' + verb),
        { method: 'POST' });
      loadWatches();
    } catch (err) {
      btn.disabled = false;
      if (!(err instanceof ApiError)) { fail(err); return; }
      note = el('p', 'form-error', failed + ': ' + (err.detail || err.title));
      card.appendChild(note);
    }
  };
  if (w.is_active) {
    const stop = el('button', 'btn ghost small', 'Stop');
    stop.type = 'button';
    stop.title = 'Stop this watch. It matches nothing from the next poll of its source, '
      + 'and its hits stay listed.';
    stop.setAttribute('aria-label', 'Stop ' + name);
    stop.addEventListener('click', move(stop, 'stop', 'Not stopped'));
    actions.appendChild(stop);
  } else {
    const resume = el('button', 'btn small case-write', 'Resume');
    resume.type = 'button';
    resume.title = 'Task this watch again from the next poll of its source.';
    resume.setAttribute('aria-label', 'Resume ' + name);
    resume.addEventListener('click', move(resume, 'resume', 'Not resumed'));
    actions.appendChild(resume);
  }
  const edit = el('button', 'btn ghost small case-write', 'Edit…');
  edit.type = 'button';
  edit.setAttribute('aria-label', 'Edit ' + name);
  edit.addEventListener('click', () => editWatchForm(card, w));
  actions.appendChild(edit);
  return actions;
}

/** What a filled-in Edit form changes about the watch as it was drawn, and the sentence that
 *  refuses it: only the fields that differ are sent, so two managers who edit different fields do
 *  not overwrite each other. The rules are the Add form's. A repeat window that is not a whole
 *  number of minutes (the API takes seconds) is left alone until the person changes it. */
function watchEdit(w, values) {
  const [name, keywords, selectors, regexes, priority, minutes] = values;
  const json = {};
  const lines = (text) => text.split('\n').map((line) => line.trim()).filter(Boolean);
  const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  if (name.trim() !== w.name) {
    json.name = name.trim();
    if (json.name.length < 3) {
      return { json, problem: 'Name the watch, in at least 3 characters.' };
    }
  }
  const lists = ['keywords', 'selectors', 'regexes'];
  const typed = { keywords, selectors, regexes };
  for (const key of lists) {
    const now = lines(typed[key]);
    if (!same(now, w[key] || [])) json[key] = now;
  }
  if (w.target_kind !== WATCH_CHAT_KIND && lists.some((key) => key in json)
      && !lists.some((key) => (key in json ? json[key] : (w[key] || [])).length)) {
    return { json, problem: 'Give the watch a keyword, a selector or a pattern, or it '
      + 'matches nothing.' };
  }
  if (Number(priority) !== w.priority) json.priority = Number(priority);
  if (minutes.trim() !== String(w.suppress_window_s / 60)) {
    const m = Number(minutes);
    if (!(minutes.trim() !== '' && Number.isInteger(m) && m >= 0 && m <= WATCH_MAX_MINUTES)) {
      return { json, problem: 'Thin repeats for a whole number of minutes, from 0 to '
        + WATCH_MAX_MINUTES + '.' };
    }
    if (m * 60 !== w.suppress_window_s) json.suppress_window_s = m * 60;
  }
  return { json, problem: Object.keys(json).length ? null : 'Nothing changed.' };
}

/** The Edit form, in the row. It is filled from the watch's own lists and name, never from what
 *  the row shows: the row draws terms through `visibleText`, which rewrites a deceptive character
 *  as `<U+202E>`, and saving that rewrite would store it as a term. */
function editWatchForm(card, w) {
  const lines = (list) => (list || []).join('\n');
  rowForm(card, {
    kind: 'edit-watch', write: ' case-write', submit: 'Save',
    help: 'The source and what it looks at cannot be changed. To aim a watch somewhere '
      + 'else, stop it and add a new one.',
    fields: [
      { label: 'Name', grow: true, value: w.name },
      { label: 'Keywords, one per line', grow: true, multiline: true, rows: 4,
        value: lines(w.keywords) },
      { label: 'Selectors, one per line', grow: true, multiline: true, rows: 4,
        value: lines(w.selectors) },
      { label: 'Patterns, one per line', grow: true, multiline: true, rows: 4,
        value: lines(w.regexes) },
      { label: 'Priority', options: WATCH_PRIORITIES, value: String(w.priority) },
      { label: 'Thin repeats on a thread (minutes)', value: String(w.suppress_window_s / 60) },
    ],
    check: (values) => watchEdit(w, values).problem,
    submitFn: async (values) => {
      await api(cpath('/collection/watches/' + encodeURIComponent(w.id)),
        { method: 'PATCH', json: watchEdit(w, values).json });
      loadWatches();
    },
  });
}

/** The add form, once a listing has said whether the caller may use it. */
function paintWatchForm(body) {
  const may = Boolean(body && body.can_create);
  show($('col-watch-box'), may);
  if (!may) return;
  const kind = $('col-watch-kind');
  if (!kind.children.length) {
    for (const k of body.kinds || []) {
      kind.appendChild(selectOption(k, WATCH_KIND_WORDS[k] || k));
    }
  }
  paintWatchSources();
}

/** The sources the form offers: every source the caller may see, or for a
 *  chat watch the Telegram sources that read a chat. */
export function paintWatchSources() {
  const chat = $('col-watch-kind').value === WATCH_CHAT_KIND;
  const select = $('col-watch-source');
  const keep = select.value;
  clear(select);
  const sources = ((WATCH.form && WATCH.form.sources) || [])
    .filter((s) => !chat || (s.kind === 'TELEGRAM' && s.chat));
  for (const s of sources) {
    select.appendChild(selectOption(s.id,
      visibleText(s.name) + (s.is_active ? '' : ' (paused)')));
  }
  if (!sources.length) {
    select.appendChild(selectOption('', chat ? 'No Telegram chat is added'
      : 'No source is available'));
  }
  if (sources.some((s) => s.id === keep)) select.value = keep;
  show($('col-watch-chat-help'), chat);
  paintWatchRef();
}

/** The target field: a chat's id is the source's own and not typed; any
 *  other kind's is the person's note. */
export function paintWatchRef() {
  const ref = $('col-watch-ref');
  const chat = $('col-watch-kind').value === WATCH_CHAT_KIND;
  $('col-watch-ref-label').textContent = chat ? 'Chat' : 'Address or id';
  ref.readOnly = chat;
  /* The example addresses are the markup's (the script carries none). */
  if (!ref.dataset.hintNote) ref.dataset.hintNote = ref.placeholder;
  ref.placeholder = chat ? ref.dataset.hintChat : ref.dataset.hintNote;
  if (chat) {
    const source = (((WATCH.form && WATCH.form.sources) || [])
      .find((s) => s.id === $('col-watch-source').value));
    ref.value = (source && source.chat) || '';
    ref.dataset.filled = 'yes';
  } else if (ref.dataset.filled === 'yes') {
    /* What the chat mode wrote is not kept as a note for another kind. */
    ref.value = '';
    delete ref.dataset.filled;
  }
}

/** A textarea's lines as a list of terms: trimmed, none empty. */
function watchLines(id) {
  return $(id).value.split('\n').map((line) => line.trim()).filter(Boolean);
}

export async function addWatch(e) {
  e.preventDefault();
  const err = $('col-watch-error');
  setMsg(err, '');
  setMsg($('col-watch-ok'), '');
  const source = $('col-watch-source').value;
  if (!source) { setMsg(err, 'Choose the source this watch reads.'); return; }
  const name = $('col-watch-name').value.trim();
  if (name.length < 3) { setMsg(err, 'Name the watch, in at least 3 characters.'); return; }
  const kind = $('col-watch-kind').value;
  const chat = kind === WATCH_CHAT_KIND;
  const ref = $('col-watch-ref').value.trim();
  if (!ref) {
    setMsg(err, chat ? 'Choose a Telegram source that reads a chat.'
      : 'Say what the watch looks at: an address or an id.');
    return;
  }
  const keywords = watchLines('col-watch-keywords');
  const selectors = watchLines('col-watch-selectors');
  const regexes = watchLines('col-watch-regexes');
  if (!chat && !(keywords.length || selectors.length || regexes.length)) {
    setMsg(err, 'Give the watch a keyword, a selector or a pattern, or it '
      + 'matches nothing.');
    return;
  }
  const minutes = Number($('col-watch-window').value);
  if (!(Number.isInteger(minutes) && minutes >= 0 && minutes <= 10080)) {
    setMsg(err, 'Thin repeats for a whole number of minutes, from 0 to 10080.');
    return;
  }
  const json = {
    source_id: source, name, target_kind: kind, target_ref: ref,
    keywords, selectors, regexes,
    priority: Number($('col-watch-priority').value),
    suppress_window_s: minutes * 60,
  };
  const token = caseToken();
  $('col-watch-btn').disabled = true;
  try {
    const out = await api(cpath('/collection/watches'), { method: 'POST', json });
    if (caseChanged(token)) return;
    $('col-watch-name').value = '';
    for (const id of ['col-watch-keywords', 'col-watch-selectors',
      'col-watch-regexes']) $(id).value = '';
    setMsg($('col-watch-ok'), 'Added. ' + (out.next || ''));
    loadWatches();
  } catch (ex) {
    if (caseChanged(token)) return;
    if (ex instanceof ApiError && ex.status >= 400 && ex.status < 500) {
      setMsg(err, ex.detail || ex.title);
    } else {
      fail(ex);
    }
  } finally {
    $('col-watch-btn').disabled = false;
  }
}

export async function loadCollectedDocuments() {
  const triage = $('col-doc-triage').value;
  // Whether a row can offer Similar; read once, cached.
  await loadEmbeddingStatus();
  try {
    const q = new URLSearchParams({ limit: '100' });
    if (triage) q.set('triage_state', triage);
    const body = await api('/collection/documents?' + q.toString());
    const docs = body.documents || [];
    // Whether the caller may place a legal hold (docs/00 decision 74).
    const canHold = Boolean(body.can_hold);
    renderList('col-doc-list', 'col-doc-empty', docs,
      (d) => collectedDocRowWithSimilar(d, canHold));
    $('col-doc-counts').textContent = docs.length
      ? countOf(docs.length, 'document', 'documents') : '';
    if (!docs.length) {
      $('col-doc-empty').textContent =
        'Nothing collected yet at your clearance.';
    }
  } catch (err) {
    renderList('col-doc-list', 'col-doc-empty', [], collectedDocRow);
    $('col-doc-counts').textContent = '';
    if (err instanceof ApiError && err.status === 403) {
      listRefused('col-doc-empty', refusalText(
        err, 'Collected documents need collection.read.'));
      return;
    }
    showLoadFailure('col-doc-empty', 'The collected documents', err,
      loadCollectedDocuments);
  }
}

function collectedDocRow(d, canHold) {
  const card = el('div', 'card row-card compact');
  /* So a notice about the document's hold can bring its card into view. */
  card.id = 'cdoc-' + d.id;
  card.tabIndex = -1;
  const head = el('div', 'row-head');
  const tgm = d.telegram || null;   // a Telegram message's capture record
  head.appendChild(el('span', 'row-title', visibleText(d.title
    || (tgm ? 'Telegram message' : '(untitled)'))));
  head.appendChild(el('span', 'chip small', d.triage_state));
  if (tgm && tgm.is_service) head.appendChild(el('span', 'chip small', 'service message'));
  if (tgm && tgm.media_kind) {
    const media = el('span', 'chip small', 'media not collected');
    media.title = 'Media in Telegram chats is not downloaded. Open the message on '
      + 'the persona’s device if it matters.';
    head.appendChild(media);
  }
  head.appendChild(el('span', 'chip small', d.classification));
  // A captured document's compartments.
  for (const c of d.compartments || []) {
    head.appendChild(el('span', 'chip small compartment', visibleText(c)));
  }
  if (d.is_deleted_upstream) {
    const chip = el('span', 'chip warn', 'deleted upstream');
    chip.title = 'Gone from the source since capture. This copy is why '
               + 'collection persists what it reads.';
    head.appendChild(chip);
  }
  // A person's hold on it and its earlier versions.
  if (d.legal_hold) {
    const hold = el('span', 'chip warn', 'on legal hold');
    hold.title = 'A legal hold stops every deletion of this document and its '
      + 'earlier versions.';
    head.appendChild(hold);
  }
  card.appendChild(head);
  const facts = el('div', 'facts');
  facts.appendChild(fact('source', visibleText(d.source_name)));
  // A Telegram author is the name at capture and the typed id.
  facts.appendChild(fact('author', tgm && tgm.sender_uid
    ? visibleText([tgm.sender_handle || d.author_handle, tgm.sender_uid]
      .filter(Boolean).join(', '))
    : visibleText(d.author_handle)));
  facts.appendChild(fact('posted', fmtTime(d.posted_at)));
  if (d.version > 1) facts.appendChild(fact('version', d.version));
  if (tgm && (tgm.fwd_from_uid || tgm.fwd_from_name)) {
    facts.appendChild(fact('forwarded from', visibleText(
      [tgm.fwd_from_name, tgm.fwd_from_uid].filter(Boolean).join(', '))));
  }
  if (tgm && tgm.edit_date) facts.appendChild(fact('edited', fmtTime(tgm.edit_date)));
  card.appendChild(facts);
  if (d.excerpt) {
    card.appendChild(el('p', 'muted small', visibleText(d.excerpt)));
  }
  /* Says the excerpt is an excerpt. Without it a truncated post reads as
     a short one, and "the thread said nothing more" is a finding. */
  if (d.truncated) {
    card.appendChild(el('p', 'help',
      'Excerpt of ' + d.body_length + ' characters.'));
  }
  if (d.external_url) {
    card.appendChild(el('p', 'mono small', visibleText(d.external_url)));
  }
  // The hold's reason, when the server sent it.
  if (d.legal_hold && d.legal_hold_reason) {
    card.appendChild(el('p', 'help', 'Held: ' + visibleText(d.legal_hold_reason)));
  }
  if (canHold) card.appendChild(documentHoldActions(card, d));
  // A forum post's signature, quotes and reactions, or a member's profile, kept beside the
  // text.
  if (d.source_kind === 'XENFORO' || d.source_kind === 'MYBB') {
    card.appendChild(forumDetailsControl(d));
  }
  return card;
}

/** "Forum details" under a collected forum
 *  document: read on request, under the same labels as the document, and
 *  drawn as facts. The signature is said to describe the author, because
 *  it is repeated on every post the author writes. */
function forumDetailsControl(d) {
  const box = el('div', 'row-actions');
  const btn = el('button', 'btn small ghost', 'Forum details');
  btn.type = 'button';
  const out = el('div', 'facts');
  out.hidden = true;
  btn.addEventListener('click', async () => {
    if (!out.hidden) { out.hidden = true; return; }
    btn.disabled = true;
    try {
      const f = await api('/collection/documents/' + d.id + '/forum');
      clear(out);
      for (const node of forumDetailFacts(f)) out.appendChild(node);
      out.hidden = false;
    } catch (ex) {
      if (ex instanceof ApiError && ex.status === 404) {
        clear(out);
        out.appendChild(el('p', 'help', 'No forum details are kept for this document.'));
        out.hidden = false;
      } else {
        fail(ex);
      }
    } finally {
      btn.disabled = false;
    }
  });
  box.appendChild(btn);
  box.appendChild(out);
  return box;
}

/** The facts a forum details answer draws, in order. */
function forumDetailFacts(f) {
  const facts = [];
  if (f.kind === 'member') {
    const p = f.profile || {};
    if (p.title) facts.push(fact('title', visibleText(p.title)));
    for (const [k, v] of Object.entries(p.fields || {})) {
      facts.push(fact(visibleText(k), visibleText(v)));
    }
    if (!facts.length) facts.push(el('p', 'help', 'The profile showed no fields.'));
    return facts;
  }
  facts.push(fact('signature', f.signature_text ? visibleText(f.signature_text) : 'none'));
  if (f.signature_text) {
    facts.push(el('p', 'help', 'A signature is repeated on every post its author '
      + 'writes: it describes the author, and is not an observation per post.'));
  }
  const quoted = f.quoted_post_refs || [];
  facts.push(fact('quotes', quoted.length ? quoted.map(visibleText).join(', ') : 'none'));
  const r = f.reactions || {};
  if (r.count) {
    const names = (r.reactors || []).map(visibleText).join(', ');
    facts.push(fact('reactions', countOf(r.count, 'reaction', 'reactions')
      + (names ? ', shown: ' + names : '')));
  }
  if (f.observed_at) facts.push(fact('seen', fmtTime(f.observed_at)));
  return facts;
}

/** Place a hold on a collected document, or take a lift's steps (decision 229), each with a
 *  reason behind the step-up gate (docs/00 decision 74). A document belongs to no case, so a
 *  colleague's request to lift its hold is approved or refused here, on its card, through the
 *  deployment-wide decide route; the listing sends `lift_request` only to a reader cleared for
 *  every version, as both people must be. */
function documentHoldActions(card, d) {
  const actions = el('div', 'row-actions');
  const after = 'Once lifted, this document and its earlier versions follow their '
    + 'retention rule again, unless a case that cites them is held.';
  const lr = d.legal_hold ? d.lift_request : null;
  if (!d.legal_hold) {
    actions.appendChild(documentHoldForm(card, 'Place a legal hold',
      'A hold stops every deletion of this document and its earlier versions until it is '
      + 'lifted.',
      (why) => api('/retention/documents/' + d.id + '/legal-hold',
        { method: 'POST', json: { on: true, reason: why } })));
  } else if (!lr) {
    actions.appendChild(documentHoldForm(card, 'Ask for a second signature to lift',
      after + ' ' + LIFT_TAKES + ' Say why: it is what your colleague decides on.',
      (why) => api('/retention/documents/' + d.id + '/legal-hold/lift-requests',
        { method: 'POST', json: { justification: why } })));
  } else if (lr.state === 'APPROVED' && lr.mine) {
    actions.appendChild(documentHoldForm(card, 'Lift the legal hold (approved by '
      + liftApprover(lr) + ')',
      after + ' The approval is spent once, and the reason is kept in the audit log.',
      (why) => api('/retention/documents/' + d.id + '/legal-hold', { method: 'POST',
        json: { on: false, reason: why, approval_request_id: lr.id } })));
  } else {
    actions.appendChild(liftWaiting(lr, {
      withdraw: () => api('/approvals/' + lr.id + '/withdraw', { method: 'POST' }),
      reload: loadCollectedDocuments,
      decide: (box) => documentLiftDecision(box, lr),
    }));
  }
  return actions;
}

/** One step of a document's hold: a written reason, the step-up gate, the list again. */
function documentHoldForm(card, verb, help, send) {
  const btn = el('button', 'btn small ghost', verb);
  btn.type = 'button';
  btn.addEventListener('click', () => rowForm(card, {
    kind: 'hold', submit: verb, help: help,
    fields: [{ label: 'Why', grow: true }],
    check: ([why]) => (why.trim().length < 5
      ? 'Say why, in at least 5 characters.' : null),
    submitFn: async ([why]) => {
      const out = await withStepUp('A legal hold needs a recent sign-in.',
        () => send(why.trim()));
      if (!out) throw Object.assign(new Error('cancelled'), { handled: true });
      loadCollectedDocuments();
    },
  }));
  return btn;
}

/** Approve and Refuse on a colleague's request to lift a document's hold, each with a note and a
 *  recent sign-in, as every second signature takes. */
function documentLiftDecision(box, lr) {
  for (const [label, approve] of [['Approve the lift', true], ['Refuse the lift', false]]) {
    const b = el('button', 'btn small ghost', label);
    b.type = 'button';
    b.addEventListener('click', async () => {
      const note = window.prompt(label + '?\n\n' + visibleText(lr.justification)
        + '\n\nA note is recorded with the decision.');
      if (note === null) return;
      b.disabled = true;
      try {
        const out = await withStepUp('A second signature needs a recent sign-in.',
          () => api('/approvals/' + lr.id + '/decide', { method: 'POST',
            json: { approve: approve, note: note || null } }));
        if (!out) { b.disabled = false; return; }
        loadCollectedDocuments();
      } catch (err) {
        b.disabled = false;
        fail(err);
      }
    });
    box.appendChild(b);
  }
}

/** A collected document's row with its Similar control: documents like this one, opened
 *  under the row. */
function collectedDocRowWithSimilar(d, canHold) {
  const card = collectedDocRow(d, canHold);
  card.appendChild(similarControl('document', d.id));
  return card;
}

/** The roles this panel may grant: the same set as `iam_admin.GRANTABLE_ROLES`, which the
 *  server enforces, asserted against it by `test_ui_invariants.py`. SERVICE is deliberately
 *  absent on both sides: it is a machine identity.
 */
export const GRANTABLE_ROLES = ['ANALYST', 'CASE_OWNER', 'COLLECTOR', 'CONTRIBUTOR',
                         'LIAISON', 'MALWARE_ANALYST', 'READ_ONLY',
                         'REVIEWER', 'SECURITY_OFFICER', 'SYS_ADMIN'];

/** Registers what this module hooks into the case switch, once every module is loaded. */
export function registerCollected() {
  onCaseSwitch(() => {
    clear($('col-hits-list'));
    $('col-hits-counts').textContent = '';
    $('col-hits-empty').textContent = COL_HITS_NOT_LOADED;
    show($('col-hits-empty'), true);
    clearLoadFailure('col-hits-empty');
  });

  onCaseSwitch(() => {
    clear($('col-watch-list'));
    $('col-watch-counts').textContent = '';
    $('col-watch-empty').textContent = COL_WATCHES_NOT_LOADED;
    show($('col-watch-empty'), true);
    clearLoadFailure('col-watch-empty');
    /* The box and what was typed in it go with the case: a selector typed for
       one case is not left in the form of the next. */
    $('col-watch-form').reset();
    $('col-watch-box').open = false;
    show($('col-watch-box'), false);
    setMsg($('col-watch-error'), '');
    setMsg($('col-watch-ok'), '');
    WATCH.form = null;
  });
}
