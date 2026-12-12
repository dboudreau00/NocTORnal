/* Dead letters and replay. */

import {
  $, ApiError, NO_VALUE, caseChanged, caseToken, clear, countOf, el, fmtTime, onCaseSwitch,
  shortId, show, state, visibleText,
} from './core.js';
import { api, fail } from './api.js';
import {
  clearLoadFailure, listPending, listRefused, refusalText, showLoadFailure,
} from './failures.js';
import { fact, renderList, whenText } from './shared.js';
import { loadIngestQueue, rowForm, selectOption } from './ingest.js';
import { confirmIdentity } from './session.js';

/* --- dead letters ------------------------------------------------------ */

/* The tab exists to spot a partner that changed its schema. So: this case's feeds by default,
   every feed on request, the feed and key on each row, grouped by feed and error, filterable
   by feed with that feed's 24-hour rate, the withheld rows said out loud, and Repair and
   replay. */

/** Every feed seen on this case's dead letters, so the Feed filter keeps
 *  its other choices while it narrows the list (the Category filter's
 *  defect, not repeated here). */
/* `intoCase`: whether this reader's replay may name a case at all
   (the listing's scope.replay_into_case). An operator without the
   analyst's replay verb replays an unattached fragment into quarantine
   only. */
const DL = { feeds: new Map(), flash: null, intoCase: false };

function paintDlFeedOptions() {
  const sel = $('dl-feed');
  const keep = sel.value;
  clear(sel);
  sel.appendChild(selectOption('', 'Every feed'));
  for (const [id, label] of DL.feeds) sel.appendChild(selectOption(id, label));
  sel.value = DL.feeds.has(keep) ? keep : '';
}

/** A dead letter's cases by code, from the case list this session read.
 *  A case missing from it is still one the caller reads (the server
 *  named it), so it is said without a code rather than dropped. */
export function caseCodesText(ids) {
  const codes = (ids || []).map((id) => {
    const c = (state.cases || []).find((x) => x.id === id);
    return c ? c.code : 'a case you read';
  });
  return codes.join(', ') || NO_VALUE;
}

export async function loadDeadLetters() {
  listPending('dl-list', 'dl-empty');
  const params = new URLSearchParams({ limit: '100' });
  const scoped = !$('dl-all').checked && Boolean(state.caseId);
  if (scoped) params.set('case_id', state.caseId);
  const feed = $('dl-feed').value;
  if (feed) params.set('api_key_id', feed);
  const token = caseToken();
  try {
    const body = await api('/ingest/dead-letters?' + params.toString());
    if (caseChanged(token)) return;
    const rows = body.dead_letters || [];
    for (const d of rows) {
      if (d.api_key_id && !DL.feeds.has(d.api_key_id)) {
        DL.feeds.set(d.api_key_id, (d.feed || 'unnamed feed')
          + ' (key ' + (d.key_id || NO_VALUE) + ')');
      }
    }
    paintDlFeedOptions();
    DL.intoCase = Boolean(body.scope && body.scope.replay_into_case);
    renderList('dl-list', 'dl-empty', rows, deadLetterRow);
    renderDlGroups(rows);
    let counts = body.count
      ? countOf(body.count, 'unparsed fragment', 'unparsed fragments')
        + (scoped ? ' from this case’s feeds' : ' from every feed you read')
      : '';
    if (feed && typeof body.dead_letter_rate_24h === 'number') {
      counts += (counts ? '. ' : '') + 'This feed, last 24 hours: '
        + Math.round(body.dead_letter_rate_24h * 100)
        + '% of what it sent failed to parse';
    }
    /* Said once above the list rather than as a greyed button on every
       card: a reader who cannot replay learns who can. */
    if (rows.length && !rows.some((d) => d.can_replay)) {
      counts += (counts ? '. ' : '') + 'Your roles can read these but not '
        + 'repair and replay them: analysts and lead investigators can';
    }
    $('dl-counts').textContent = counts;
    paintDlWithheld(body.scope || {});
    if (!rows.length) {
      $('dl-empty').textContent = feed
        ? 'Nothing from this feed has failed to parse.'
        : scoped
          ? 'Nothing from this case’s feeds has failed to parse.'
          : 'Nothing has failed to parse in any feed you read.';
    }
    showDlFlash();
  } catch (err) {
    if (caseChanged(token)) return;
    renderList('dl-list', 'dl-empty', [], deadLetterRow);
    clear($('dl-groups'));
    show($('dl-withheld'), false);
    $('dl-counts').textContent = '';
    if (err instanceof ApiError && err.status === 403) {
      /* Either verb opens the listing: ingest.read for the caller's own scope, ingest.manage
         for the quarantine rows too. */
      listRefused('dl-empty', refusalText(err,
        'This needs ingest.read, or ingest.manage for the quarantine.'));
      return;
    }
    if (err instanceof ApiError && err.status === 404) {
      $('dl-empty').textContent = feed
        ? 'That feed fed none of the cases you read, so its dead letters '
          + 'are not listed.'
        : 'You do not read this case’s ingest queue, so its dead letters are not listed.';
      return;
    }
    /* A failed read must not leave the last list standing, or say "Nothing has failed to
       parse." */
    showLoadFailure('dl-empty', 'The dead-letter list', err, loadDeadLetters);
    fail(err);
  }
}

/** Say what the listing left out. The server sets `unattached_withheld` when the caller holds
 *  the operator verb and their sign-in is older than the step-up window, so they are not
 *  handed a listing that looks complete. A fresh sign-in is offered in place. */
function paintDlWithheld(scope) {
  const box = $('dl-withheld');
  clear(box);
  if (!scope.unattached_withheld) { show(box, false); return; }
  box.appendChild(el('p', null, 'Dead letters attached to no case are not '
    + 'listed: they need a sign-in from the last 15 minutes, and yours is '
    + 'older. This list is not complete.'));
  const again = el('button', 'btn ghost small', 'Sign in again to list them');
  again.type = 'button';
  again.addEventListener('click', async () => {
    const ok = await confirmIdentity('Dead letters attached to no case need '
      + 'a sign-in from the last 15 minutes.');
    if (ok) {
      $('dl-all').checked = true;
      loadDeadLetters();
    }
  });
  box.appendChild(again);
  show(box, true);
}

/** Rows grouped by feed and error, with a count: a rising count on one
 *  feed and one error is the partner who changed their schema. */
function renderDlGroups(rows) {
  const box = $('dl-groups');
  clear(box);
  const groups = new Map();
  for (const d of rows) {
    const key = (d.api_key_id || '') + '|' + d.error_class;
    if (!groups.has(key)) {
      groups.set(key, { feed: d.feed, keyId: d.key_id,
                        error: d.error_class, n: 0 });
    }
    groups.get(key).n += 1;
  }
  if (!rows.length) return;
  for (const g of Array.from(groups.values()).sort((a, b) => b.n - a.n)) {
    box.appendChild(el('p', 'why', visibleText(g.feed || 'unnamed feed')
      + ' (key ' + (g.keyId || NO_VALUE) + '): ' + g.error + ', '
      + countOf(g.n, 'fragment', 'fragments')));
  }
}

function showDlFlash() {
  const f = DL.flash;
  DL.flash = null;
  if (!f) return;
  const card = Array.from(document.querySelectorAll('#dl-list .row-card'))
    .find((c) => c.dataset.deadLetterId === f.id);
  if (card) {
    card.appendChild(el('p', 'form-ok', f.text));
    card.scrollIntoView({ block: 'nearest' });
  }
}

/** Where a repaired dead letter may go: the "Put it in" options and the one selected first.
 *  A row that belongs to a case goes back into its case or into quarantine, never into
 *  whichever case happens to be open: the server refuses a move between cases, as attach
 *  does, and with "All my feeds" ticked the open case is often not the row's. An unattached
 *  row has no case to leave and may go into the open one. Pure, so the test runs it: `open`
 *  is { id, code } of the open case, `intoCase` whether this reader may name a case at all,
 *  and `codeOf` names any other case. */
function replayTargets(d, open, intoCase, codeOf) {
  const openId = open && open.id;
  const own = !intoCase ? []
    : d.unattached ? (openId ? [openId] : []) : (d.case_ids || []);
  const options = own.map((id) => [id, id === openId
    ? 'This case' + (open.code ? ' (' + open.code + ')' : '') : codeOf(id)]);
  options.push(['', 'No case: quarantine']);
  const value = d.unattached || !own.length ? ''
    : (own.includes(openId) ? openId : own[0]);
  return { options, value };
}

function deadLetterRow(d) {
  const card = el('div', 'card row-card');
  card.dataset.deadLetterId = d.id;
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', d.error_class));
  if (d.classification) {
    head.appendChild(
      el('span', 'chip tlp-' + d.classification, d.classification));
  }
  if (d.replayed_at) head.appendChild(el('span', 'chip ok', 'replayed'));
  card.appendChild(head);

  const facts = el('div', 'facts');
  facts.appendChild(fact('feed', visibleText(d.feed || 'unnamed feed')));
  facts.appendChild(fact('key id', d.key_id || NO_VALUE));
  facts.appendChild(fact('case', d.unattached ? 'not attached to any case'
    : caseCodesText(d.case_ids), d.unattached ? 'muted' : ''));
  facts.appendChild(fact('when', fmtTime(d.occurred_at)));
  facts.appendChild(fact('expires', whenText(d.retain_until)));
  card.appendChild(facts);

  if (d.error_detail) card.appendChild(el('p', 'why', d.error_detail));
  if (d.replayed_at) {
    card.appendChild(el('p', 'why', 'Resolved ' + fmtTime(d.replayed_at)
      + ': ' + (d.resolution || 'replayed') + '. The fragment below is the '
      + 'original, kept.'));
  }

  if (d.fragment_withheld) {
    card.appendChild(el('p', 'help warn',
      'Recorded before the redactor existed, so this fragment is verbatim '
      + 'and is withheld. scripts/redact_dead_letters.py --apply is the '
      + 'repair.'));
  } else if (d.fragment) {
    /* textContent, never innerHTML: this is attacker-supplied input that failed to parse, the
       least trustworthy string in the system. `visibleText` on top, because textContent stops
       it executing but not lying: a bidi override would reorder the fragment on screen, and
       somebody reads it to work out what the feed sent. */
    const pre = el('pre', 'fragment mono-sm', visibleText(d.fragment));
    pre.title = 'Structurally redacted: keys, types and lengths only.';
    card.appendChild(pre);
  }

  /* Repair and replay, offered only where the server would take it (`can_replay`:
     ingest.replay, or the operator on an unattached row). The original stays on the card
     above the repair and in the table: what arrived and what was made of it are different
     facts. */
  if (d.can_replay && !d.replayed_at && !d.fragment_withheld) {
    const actions = el('div', 'row-actions');
    const replay = el('button', 'btn small', 'Repair and replay…');
    replay.type = 'button';
    replay.title = 'Type the record as it should have arrived and make a '
      + 'queue record of it. The original fragment is kept.';
    const codeOf = (id) => {
      const c = (state.cases || []).find((x) => x.id === id);
      return c ? c.code : 'Case ' + shortId(id);
    };
    const into = replayTargets(d, { id: state.caseId,
      code: state.caseRec ? state.caseRec.code : '' }, DL.intoCase, codeOf);
    replay.addEventListener('click', () => rowForm(card, {
      kind: 'replay', submit: 'Replay',
      help: 'The fragment is redacted: take the values from the partner or the batch’s raw '
        + 'object. The repair must be one JSON object.',
      fields: [
        { label: 'Repaired record', grow: true, multiline: true, rows: 6,
          placeholder: '{ "key": "value" }' },
        { label: 'Put it in', options: into.options, value: into.value },
      ],
      check: ([text]) => (!text.trim() ? 'Type the repaired record first.'
        : null),
      submitFn: async ([text, caseId]) => {
        const out = await api('/ingest/dead-letters/' + d.id + '/replay', {
          method: 'POST', json: { repaired: text, case_id: caseId || null } });
        const where = !caseId ? ', in quarantine.'
          : caseId === state.caseId ? ', in this case’s ingest queue.'
            : ', in the ingest queue of ' + codeOf(caseId) + '.';
        DL.flash = { id: d.id, text: 'Replayed as record '
          + shortId(out.record_id) + where };
        loadDeadLetters();
        if (caseId && caseId === state.caseId) loadIngestQueue();
      },
    }));
    actions.appendChild(replay);
    card.appendChild(actions);
  }
  return card;
}

/** Registers what this module hooks into the case switch, once every module is loaded. */
export function registerDeadletters() {
  onCaseSwitch(() => {
    DL.feeds = new Map();
    DL.flash = null;
    paintDlFeedOptions();
    $('dl-all').checked = false;
    clear($('dl-list'));
    clear($('dl-groups'));
    clear($('dl-withheld'));
    show($('dl-withheld'), false);
    $('dl-counts').textContent = '';
    show($('dl-empty'), false);
    clearLoadFailure('dl-empty');
  });
}
