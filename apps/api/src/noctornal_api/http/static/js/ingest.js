/* The ingest queue. */

import {
  $, ApiError, NO_VALUE, agree, caseChanged, caseToken, clear, copyable, countOf, el, fmtBytes,
  fmtDate, fmtTime, num, onCaseSwitch, plainName, setMsg, show, state, visibleText,
} from './core.js';
import { api, fail } from './api.js';
import {
  clearLoadFailure, listPending, listRefused, refusalText, showEmptyState, showLoadFailure,
} from './failures.js';
import { caseReadOnly } from './cases.js';
import { daysFromNow, fact, labelChips, renderList, whenText } from './shared.js';
import { caseCodesText } from './deadletters.js';

/* --- ingest queue ------------------------------------------------------ */

/** How the classifier arrived at a category, in words. The raw enum
 *  (STRUCTURE_NESTED) is the classifier's vocabulary, and under a bare
 *  "confidence" label the percentage reads as confidence in the
 *  intelligence. */
const CATEGORY_SOURCE_WORDS = {
  DECLARED: 'as the feed declared it',
  STRUCTURE: 'from its structure',
  STRUCTURE_NESTED: 'from its nested structure',
  CONTENT: 'from its content',
  ANALYST: 'set by an analyst',
};

function categoryGuessText(confidence, source) {
  return Math.round(Number(confidence) * 100) + '% '
    + (CATEGORY_SOURCE_WORDS[source] || 'by ' + String(source || 'unknown'));
}

/** The four triage states, in the words the Collected list uses. */
const TRIAGE_WORDS = {
  NEW: 'new', TRIAGED: 'triaged', LINKED: 'linked', DISCARDED: 'discarded',
};

/** Queue state that outlives one render: the facets of the last read,
 *  the categories the database accepts, and a message to show on a row
 *  after the reload an action causes (`showIngestFlash`). */
const ING = { known: [], flash: null, badgeRefusedFor: null };

export function selectOption(value, label) {
  const o = el('option', null, label);
  o.value = value;
  return o;
}

function resetIngestFilters() {
  const sel = $('ing-category');
  clear(sel);
  sel.appendChild(selectOption('', 'All'));
  sel.value = '';
  $('ing-triage').value = 'NEW';
  $('ing-dupes').checked = false;
}

/** The Category options, from counts over the whole queue rather than from the page the
 *  filter just narrowed, so choosing one leaves the others available. The chosen one is kept
 *  even at zero, so a filter never vanishes from its own select. */
function paintCategoryOptions(facets) {
  const sel = $('ing-category');
  const keep = sel.value;
  const counts = (facets && facets.categories) || {};
  const cats = Object.keys(counts);
  if (keep && !cats.includes(keep)) cats.push(keep);
  clear(sel);
  sel.appendChild(selectOption('', facets
    ? 'All (' + facets.total + ')' : 'All'));
  for (const c of cats.sort()) {
    sel.appendChild(selectOption(c, plainName(c) + ' (' + (counts[c] || 0) + ')'));
  }
  sel.value = keep;
}

/** The Feeds rail badge: this case's records that match a watched
 *  selector and nobody has triaged, so a hit surfaces without opening Feeds. */
export function paintFeedsBadge(facets) {
  const badge = $('feeds-badge');
  /* Not on a read-only case: record triage refuses there, so the badge would be a count
     nobody could clear. */
  const n = facets && !caseReadOnly()
    ? Number(facets.watched_untriaged || 0) : 0;
  badge.textContent = n > 99 ? '99+' : String(n);
  badge.title = countOf(n, 'feed record', 'feed records') + ' '
    + agree(n, 'matches', 'match') + ' a watched selector and '
    + agree(n, 'needs', 'need') + ' triage'
    + (state.caseRec ? ' on ' + state.caseRec.code : '');
  show(badge, n > 0);
}

/** Counted on case open, as the triage and sample badges are, with one small read
 *  (`limit=1`: the facets carry the count). A caller without `ingest.read` is refused once and
 *  not asked again this session: each refusal writes an AUTHZ_DENIED row, and a hum of those
 *  from ordinary case switching drowns the probing signal (`loadQuarantine` latches too). */
export async function refreshFeedsBadge() {
  if (!state.caseId) return;
  if (ING.badgeRefusedFor && ING.badgeRefusedFor === state.userId) return;
  const token = caseToken();
  try {
    const body = await api('/ingest/records?' + new URLSearchParams({
      case_id: state.caseId, limit: '1' }).toString());
    if (caseChanged(token)) return;
    paintFeedsBadge(body.facets);
  } catch (err) {
    if (caseChanged(token)) return;
    show($('feeds-badge'), false);
    if (err instanceof ApiError && err.status === 403) {
      ING.badgeRefusedFor = state.userId;
    }
  }
}

/** What the empty queue says, in terms of the filters that emptied it: "Nothing in the queue
 *  for this case." under a filter would be a claim about the whole queue. */
function ingestEmptyText(total) {
  const cat = $('ing-category').value;
  const tri = $('ing-triage').value;
  const what = cat ? cat + ' records' : 'records';
  let text;
  if (tri === 'NEW') {
    text = cat ? 'No ' + what + ' on this case need triage.'
      : 'Nothing on this case needs triage.';
  } else if (tri) {
    text = 'No ' + what + ' on this case are ' + TRIAGE_WORDS[tri] + '.';
  } else {
    text = cat ? 'No ' + what + ' for this case.'
      : 'Nothing in the queue for this case.';
  }
  if ((cat || tri) && total) {
    text += ' The queue holds ' + countOf(total, 'record', 'records')
      + ' in all.';
  }
  return text;
}

/** The count line, in terms of what is shown: under Needs triage it is
 *  how many need it, under another filter how many of the whole queue are
 *  shown, and with folded copies on, how many of the rows are copies (the
 *  Category counts are of records, not of copies). */
function ingestCountText(count, rows, total, cat, tri) {
  if (!count) return cat || tri ? 'filtered' : '';
  const of = total !== null && total !== undefined
    ? ', of ' + total + ' on this case' : '';
  if (tri === 'NEW' && !cat) {
    return countOf(count, 'record', 'records') + ' '
      + agree(count, 'needs', 'need') + ' triage' + of;
  }
  if (cat || tri) {
    return countOf(count, 'record', 'records') + ' shown (filtered)' + of;
  }
  const copies = rows.filter((r) => r.is_duplicate).length;
  return countOf(count, 'record', 'records') + (copies
    ? ', ' + countOf(copies, 'of them a folded copy', 'of them folded copies')
    : '');
}

/** Folded copies directly under the record they fold into, when both are on the page, rather
 *  than wherever the score sort puts them. A copy whose primary is not listed stays where the
 *  score put it, and says what it is a copy of. */
function foldUnderPrimaries(records) {
  const ids = new Set(records.map((r) => r.id));
  const under = new Map();
  const top = [];
  for (const r of records) {
    if (r.is_duplicate && r.duplicate_of && ids.has(r.duplicate_of)) {
      if (!under.has(r.duplicate_of)) under.set(r.duplicate_of, []);
      under.get(r.duplicate_of).push(Object.assign({}, r, { folded_under: true }));
    } else {
      top.push(r);
    }
  }
  const out = [];
  const placed = new Set();
  const place = (r) => {
    if (placed.has(r.id)) return;
    placed.add(r.id);
    out.push(r);
    for (const d of under.get(r.id) || []) place(d);
  };
  top.forEach(place);
  /* A copy of a copy whose chain never reaches a listed primary: shown,
     never lost. */
  for (const list of under.values()) list.forEach(place);
  return out;
}

export async function loadIngestQueue() {
  if (!state.caseId) return;
  const params = new URLSearchParams({ case_id: state.caseId, limit: '100' });
  const cat = $('ing-category').value;
  const tri = $('ing-triage').value;
  if (cat) params.set('category', cat);
  if (tri) params.set('triage_state', tri);
  if ($('ing-dupes').checked) params.set('include_duplicates', 'true');
  const token = caseToken();
  listPending('ing-list', 'ing-empty');
  try {
    const body = await api('/ingest/records?' + params.toString());
    if (caseChanged(token)) return;
    const facets = body.facets || null;
    if (facets && Array.isArray(facets.known)) ING.known = facets.known;
    const rows = foldUnderPrimaries(body.records || []);
    renderList('ing-list', 'ing-empty', rows, ingestRow);
    paintCategoryOptions(facets);
    paintFeedsBadge(facets);
    const filtered = Boolean(cat || tri);
    const total = facets ? facets.total : null;
    $('ing-counts').textContent = ingestCountText(body.count, rows, total,
      cat, tri);
    if (!rows.length) $('ing-empty').textContent = ingestEmptyText(total);
    show($('ing-clear-filter'), filtered && !rows.length && Boolean(total));
    showIngestFlash(state.quarantineVisible === false);
  } catch (err) {
    /* 403 is not a fault: most roles do not hold `ingest.read`, and a
       banner on every tab open would train people to dismiss banners. */
    if (caseChanged(token)) return;
    if (err instanceof ApiError && err.status === 403) {
      renderList('ing-list', 'ing-empty', [], ingestRow);
      listRefused('ing-empty', refusalText(
        err, 'Reading a case queue needs ingest.read on this case.'));
      return;
    }
    /* Not "Nothing in the queue for this case." */
    renderList('ing-list', 'ing-empty', [], ingestRow);
    $('ing-counts').textContent = '';
    showLoadFailure('ing-empty', "This case's ingest queue", err,
      loadIngestQueue);
    fail(err);
  }
  /* Probed once per session, not on every queue load. `ingest.manage` is SYS_ADMIN-only, so
     for every other role this 403s, and deps.py writes a permanent AUTHZ_DENIED audit row
     (invariant 6) before raising: a hum of those from tab switching drowns the probing signal
     a security officer watches. */
  if (state.quarantineVisible !== false) loadQuarantine();
}

/** The result of the last action, on the row it was about when the row
 *  is still listed, otherwise above the list, so a rescore that changes nothing still answers. */
function showIngestFlash(final) {
  const f = ING.flash;
  if (!f) return;
  const card = Array.from(document.querySelectorAll(
    '#ing-list .row-card, #ing-quarantine-list .row-card'))
    .find((c) => c.dataset.recordId === f.id);
  /* Kept until a render that holds the row, or the last render of the
     pass: the case queue renders first and the quarantine list after it,
     so a message about a quarantined row waits for its own list. */
  if (!card && !final) return;
  ING.flash = null;
  setMsg($('ing-flash'), '');
  if (card) {
    card.appendChild(el('p', f.bad ? 'form-error' : 'form-ok', f.text));
    card.scrollIntoView({ block: 'nearest' });
  } else {
    setMsg($('ing-flash'), f.text + (f.gone ? ' ' + f.gone : ''));
  }
}

/** Every term of a record's score, in words: "+10 selector
 *  northgate.example (watch demo-selectors)", "+2 high-risk category
 *  STEALER_LOG", so every point of the score has a named reason. */
function scoreTerms(detail, recordCase) {
  const d = detail || {};
  /* A watch that is not the record's own case's is flagged with the case
     it belongs to. Only a quarantined record is scored against those
     (routing it is the point), and the server has already withheld any
     the reader is not on. */
  const whose = (w) => (w.case_id && w.case_id !== recordCase
    ? ' on ' + caseCodesText([w.case_id]) : '');
  if (!Array.isArray(d.terms)) {
    const n = Number(d.watched_selector_hits || 0);
    return n ? [countOf(n, 'watched selector match', 'watched selector matches')
      + ', scored before the reasons were kept: Rescore names it'] : [];
  }
  return d.terms.map((t) => {
    const pts = (Number(t.points) > 0 ? '+' : '') + num(t.points, 0);
    if (t.term === 'selector') {
      if (t.hidden) return pts + ' a selector watched on a case you are not on';
      const names = (t.watches || []).map((w) => visibleText(w.name) + whose(w));
      return pts + ' selector ' + visibleText(t.selector)
        + (names.length ? ' (watch ' + names.join(', ') + ')' : '');
    }
    if (t.term === 'category') return pts + ' high-risk category ' + t.category;
    if (t.term === 'duplicate') return pts + ' folded duplicate';
    return pts + ' ' + String(t.term);
  });
}

/** How many copies were folded into a record and who sent them. Corroboration is what an
 *  analyst grades on, and a resend through a mirror is not one.
 *
 *  Counted per feed from `duplicate_sources`; resends, other feeds and unseen copies are said
 *  apart, and "not a second source" only when every copy is a readable resend.
 *  Near-duplicate matching runs across the whole deployment, so unseen copies are the
 *  ordinary case. */
function copiesText(r) {
  const n = Number(r.duplicate_count || 0);
  const sources = Array.isArray(r.duplicate_sources) ? r.duplicate_sources : [];
  const copiesIn = (list) => list.reduce((a, s) => a + Number(s.copies || 0), 0);
  const others = sources.filter((s) => !s.this_feed);
  const resends = copiesIn(sources.filter((s) => s.this_feed));
  const fromOthers = copiesIn(others);
  const unseen = Math.max(0, n - resends - fromOthers);
  const head = countOf(n, 'copy', 'copies');
  if (n > 0 && resends === n) {
    return head + ', all from this feed: '
      + agree(n, 'a resend', 'resends') + ', not a second source';
  }
  const names = others.map((s) => visibleText(s.feed)).join(', ');
  const otherFeeds = others.length === 1 ? 'another feed'
    : countOf(others.length, 'other feed', 'other feeds');
  const unseenFeeds = agree(unseen, 'a feed', 'feeds') + ' not shown here';
  if (!resends && !unseen) return head + ', from ' + otherFeeds + ': ' + names;
  if (!resends && !fromOthers) {
    return head + ' you cannot see, from ' + unseenFeeds;
  }
  const parts = [];
  if (resends) parts.push(resends + ' resent by this feed');
  if (fromOthers) parts.push(fromOthers + ' from ' + otherFeeds + ' (' + names + ')');
  if (unseen) parts.push(unseen + ' you cannot see, from ' + unseenFeeds);
  return head + ': ' + parts.join('; ');
}

function duplicateOfText(r) {
  if (r.duplicate_of) {
    return 'duplicate of the record received '
      + fmtTime(r.duplicate_of_received_at) + ' from '
      + visibleText(r.duplicate_of_feed || 'a feed')
      + (r.folded_under ? ', above' : '');
  }
  return 'folded duplicate of a record you cannot see';
}

function triageLine(r) {
  if (!r.triage_state || r.triage_state === 'NEW') return null;
  const who = (r.triage_by ? ' by ' + visibleText(r.triage_by) : '')
    + (r.triage_at ? ' at ' + fmtTime(r.triage_at) : '');
  if (r.triage_state === 'DISCARDED') {
    return 'Discarded' + who + ': ' + visibleText(r.triage_reason || '');
  }
  if (r.triage_state === 'LINKED') {
    return 'Linked to ' + visibleText(r.triage_linked_to || 'something')
      + who + '.';
  }
  return 'Triaged' + who + '.';
}

function ingestRow(r) {
  const card = el('div', 'card row-card' + (r.folded_under ? ' row-folded' : ''));
  card.dataset.recordId = r.id;
  const head = el('div', 'row-head');
  const score = el('span', 'score' + (r.priority >= 10 ? ' hot' : ''),
    r.priority.toFixed(1));
  score.title = 'Triage score. The watched-selector term dominates on '
    + 'purpose: a hit should surface in seconds and a generic combo list '
    + 'should sink.';
  head.appendChild(score);
  const title = el('span', 'row-title', plainName(r.category));
  title.title = r.category;
  head.appendChild(title);
  head.appendChild(labelChips(r));
  if (r.triage_state && r.triage_state !== 'NEW') {
    head.appendChild(el('span', 'chip' + (r.triage_state === 'DISCARDED'
      ? '' : ' ok'), TRIAGE_WORDS[r.triage_state] || r.triage_state));
  }
  card.appendChild(head);

  const facts = el('div', 'facts');
  /* The classifier's guess at a CATEGORY, said as one. "CONFIDENCE 70%
     STRUCTURE" read as confidence in the intelligence. A corrected
     category keeps the machine's output beside it. */
  if (r.category_source === 'ANALYST') {
    facts.appendChild(fact('category', 'set by an analyst'));
    if (r.category_was) {
      facts.appendChild(fact('classifier said', r.category_was.category
        + ', ' + categoryGuessText(r.category_was.confidence,
          r.category_was.source)));
    }
  } else {
    const guess = fact('category guess',
      categoryGuessText(r.category_confidence, r.category_source));
    guess.title = 'How sure the classifier is that this record is a '
      + r.category + '. It grades the guess at a file type, never the '
      + 'intelligence. Correct category fixes a wrong one.';
    facts.appendChild(guess);
  }
  facts.appendChild(fact('feed', visibleText(r.feed)));
  facts.appendChild(fact('received', fmtTime(r.received_at)));
  facts.appendChild(fact('expires', whenText(r.retain_until),
    daysFromNow(r.retain_until) < 0 ? 'bad' : ''));
  if (r.credential_count) {
    facts.appendChild(fact('credentials', r.credential_count, 'warn'));
  }
  if (r.duplicate_count) {
    const f = fact('folded copies', copiesText(r));
    f.title = 'Folded, not dropped. Copies from the same feed are a '
      + 'resend and do not corroborate anything.';
    facts.appendChild(f);
  }
  if (r.is_duplicate) facts.appendChild(fact('', duplicateOfText(r), 'muted'));
  card.appendChild(facts);

  const triaged = triageLine(r);
  if (triaged) card.appendChild(el('p', 'why', triaged));

  /* WHY it scored what it scored. A score with no reason is a number an
     analyst learns to ignore. */
  const terms = scoreTerms(r.priority_detail, r.case_id);
  if (terms.length) {
    card.appendChild(el('p', 'why', terms.join(' · ')));
  } else if (r.priority_detail && Array.isArray(r.priority_detail.terms)) {
    card.appendChild(el('p', 'why', 'Nothing scored: no watched selector in it.'));
  }

  const actions = el('div', 'row-actions');
  const button = (label, title, handler, cls) => {
    const b = el('button', 'btn small' + (cls || ''), label);
    b.type = 'button';
    if (title) b.title = title;
    b.addEventListener('click', () => handler(b));
    actions.appendChild(b);
    return b;
  };
  /* `case-write` on what a read-only case refuses: triage and a category correction on a
     record in the case's own queue. A quarantined record belongs to no case, so its row stays
     live whatever the open case's state. Open, Rescore and Credentials are reads, or a score
     the server recomputes on a closed case too. */
  const write = r.case_id ? ' case-write' : '';
  const verb = (label, title, handler) => button(label, title, handler, write);
  const open = button('Open', 'The record’s metadata, its custody and '
    + 'the shape of its payload. Never a value.',
    (b) => toggleRecordDetail(r, card, b));
  open.setAttribute('aria-expanded', 'false');

  /* The triage verbs: a record that surfaced on a watched selector can be marked dealt with,
     so it leaves the top and the next analyst does not re-read it. */
  if (r.triage_state !== 'TRIAGED') {
    verb('Mark triaged', 'Looked at, nothing to do yet. It leaves Needs '
      + 'triage.', () => setRecordTriage(r, 'TRIAGED'));
  }
  if (r.triage_state !== 'LINKED') {
    verb('Link…', 'Record what this was linked to: an entity, a '
      + 'proposal or an exhibit.', () => rowForm(card, {
      kind: 'link', submit: 'Mark linked', write,
      fields: [{ label: 'Linked to', grow: true,
                 placeholder: 'the entity, proposal or exhibit' }],
      check: ([to]) => (to.trim().length < 3
        ? 'Say what it was linked to, in at least three characters.' : null),
      submitFn: ([to]) => applyTriage(r, 'LINKED', { linked_to: to }),
    }));
  }
  if (r.triage_state !== 'DISCARDED') {
    verb('Discard…', 'Noise, with the reason the next analyst reads '
      + 'instead of the record.', () => rowForm(card, {
      kind: 'discard', submit: 'Discard', write,
      fields: [{ label: 'Why it is noise', grow: true }],
      check: ([why]) => (why.trim().length < 5
        ? 'A discard has to say why, in at least five characters.' : null),
      submitFn: ([why]) => applyTriage(r, 'DISCARDED', { reason: why }),
    }));
  }
  if (r.triage_state && r.triage_state !== 'NEW') {
    verb('Back to new', 'Undo the triage decision. The decision stays in '
      + 'the audit trail.', () => setRecordTriage(r, 'NEW'));
  }

  const rescore = button('Rescore', 'The score depends on watch selectors, '
    + 'which change. A record ingested before a selector was added scored '
    + 'zero against it.', () => rescoreRecord(r, rescore));

  if (ING.known.length) {
    verb('Correct category…', 'The category decides the record’s '
      + 'retention, its handling rules and its score. The classifier’s '
      + 'guess is kept beside the correction.', () => rowForm(card, {
      kind: 'category', submit: 'Correct', write,
      fields: [
        { label: 'Category', value: r.category,
          options: ING.known.map((c) => [c, c]) },
        { label: 'Why the classifier was wrong', grow: true },
      ],
      check: ([c, why]) => (c === r.category ? 'Pick a different category.'
        : why.trim().length < 5
          ? 'Say why, in at least five characters: corrections are '
            + 'training data and the reason is the label.' : null),
      submitFn: async ([c, why]) => {
        const out = await api('/ingest/records/' + r.id + '/category', {
          method: 'POST', json: { category: c, reason: why } });
        ING.flash = { id: r.id, text: 'Category corrected to ' + c
          + '. The classifier’s ' + r.category + ' is kept on the row. '
          + (out.retain_until === null
            /* A record with no expiry keeps none: a date on it would be a destruction
               decision, which is retention's to make. */
            ? 'This record has no expiry, and a correction does not give '
              + 'it one.'
            : out.retain_until_kept ? 'The expiry stays '
              + fmtDate(out.retain_until) + ': a correction never brings it '
              + 'forward.' : 'The expiry is now ' + fmtDate(out.retain_until)
              + ', the new category’s clock from arrival.') };
        reloadQueues(r);
      },
    }));
  }

  if (r.credential_count) {
    button('Credentials (masked)', null, () => showCredentials(r, card));
  }
  /* Attach, for the operator on the quarantine list: the help has always
     said attaching is the fix, and nothing could (queue-is-a-dead-end). */
  if (r.quarantined) {
    const cases = attachTargets();
    if (cases.length) {
      button('Attach to case…', 'Put it under a case’s authority. Its '
        + 'expiry stays the category’s.', () => rowForm(card, {
        kind: 'attach', submit: 'Attach',
        fields: [
          /* The open case only when it is offered: a read-only one is
             not, and a value no option has leaves the picker blank. */
          { label: 'Case', value: cases.some((c) => c.id === state.caseId)
            ? state.caseId : cases[0].id,
            options: cases.map((c) => [c.id, c.code + ' · ' + c.title]) },
          { label: 'Why it belongs there', grow: true },
        ],
        check: ([, why]) => (why.trim().length < 5
          ? 'Say why it belongs to that case, in at least five characters.'
          : null),
        submitFn: async ([caseId, why]) => {
          await api('/ingest/records/' + r.id + '/attach', {
            method: 'POST', json: { case_id: caseId, reason: why } });
          const target = cases.find((c) => c.id === caseId);
          ING.flash = { id: r.id, text: 'Attached to '
            + (target ? target.code : 'the case') + '.',
            gone: 'It has left quarantine' + (caseId === state.caseId
              ? ' and is in this case’s queue.' : '.') };
          reloadQueues(r);
        },
      }));
    }
  }
  card.appendChild(actions);
  return card;
}

/** The cases a quarantined record may be attached to: every case this viewer was given whose
 *  content is not read-only. `caseReadOnly` reads each case's own `read_only`, so there is no
 *  second copy of the status rule here. */
function attachTargets() {
  return (state.cases || []).filter((c) => !caseReadOnly(c));
}

/** Reload what an action changed. The case queue reloads the quarantine
 *  list after itself when the caller sees it, so one call covers both; a
 *  second quarantine read racing the first could redraw the list over the
 *  message the first had just put on its row. */
function reloadQueues() {
  loadIngestQueue();
}

/** Record a triage decision and reload. Throws a refusal, for a row
 *  form to show beside itself. */
async function applyTriage(r, stateName, extra) {
  await api('/ingest/records/' + r.id + '/triage', {
    method: 'POST', json: Object.assign({ state: stateName }, extra || {}) });
  const filter = $('ing-triage').value;
  ING.flash = { id: r.id, text: stateName === 'NEW' ? 'Back to new.'
    : 'Marked ' + TRIAGE_WORDS[stateName] + '.',
    gone: filter && filter !== stateName
      ? 'It has left this view; Show: Everything lists it.' : '' };
  reloadQueues(r);
}

/** The one-press verbs (Mark triaged, Back to new): a refusal is said on
 *  the row, since there is no form to say it beside. */
async function setRecordTriage(r, stateName) {
  try {
    await applyTriage(r, stateName);
  } catch (err) {
    if (err && err.handled) return;
    ING.flash = { id: r.id, bad: true, text: 'Not changed: '
      + (err instanceof ApiError ? (err.detail || err.title) : String(err)) };
    showIngestFlash(true);
  }
}

async function rescoreRecord(r, btn) {
  btn.disabled = true;
  try {
    const out = await api('/ingest/records/' + r.id + '/score', { method: 'POST' });
    const before = Number(out.priority_before);
    const after = Number(out.priority);
    const hits = Number((out.priority_detail
      && out.priority_detail.watched_selector_hits) || 0);
    ING.flash = { id: r.id, text: before === after
      ? 'Rescored: unchanged at ' + after.toFixed(1) + '.'
      : 'Rescored: ' + before.toFixed(1) + ' to ' + after.toFixed(1) + ' ('
        + countOf(hits, 'watched selector', 'watched selectors') + ').' };
    reloadQueues(r);
  } catch (err) {
    fail(err);
  } finally {
    btn.disabled = false;
  }
}

export async function rescoreAll() {
  if (!state.caseId) return;
  const btn = $('ing-rescore-all');
  btn.disabled = true;
  try {
    const out = await api('/ingest/records/rescore', {
      method: 'POST', json: { case_id: state.caseId } });
    setMsg($('ing-flash'), 'Rescored ' + countOf(out.scored, 'record', 'records')
      + ': ' + out.changed + ' changed, ' + out.newly_hit + ' newly '
      + agree(out.newly_hit, 'matches', 'match') + ' a watched selector.');
    loadIngestQueue();
  } catch (err) {
    if (err instanceof ApiError && err.status >= 400 && err.status < 500) {
      setMsg($('ing-flash'), 'Not rescored: ' + (err.detail || err.title));
    } else {
      fail(err);
    }
  } finally {
    btn.disabled = false;
  }
}

/** A small form inside a row: the fields a verb needs, its own Cancel,
 *  and the refusal next to it rather than in a banner. Pressing the same
 *  verb again closes it; another verb replaces it. */
export function rowForm(card, spec) {
  const open = card.querySelector('.row-inline');
  if (open) {
    const same = open.dataset.kind === spec.kind;
    open.remove();
    if (same) return;
  }
  /* `spec.write` is the opening verb's ' case-write', so a form still open
     when its case turns read-only is turned off with the verb. */
  const wrap = el('div', 'row-inline' + (spec.write || ''));
  wrap.dataset.kind = spec.kind;
  if (spec.help) wrap.appendChild(el('p', 'help', spec.help));
  const form = el('form', 'row-form');
  form.noValidate = true;
  const inputs = [];
  for (const f of spec.fields) {
    const label = el('label', 'field' + (f.grow ? ' grow' : ''));
    label.appendChild(el('span', 'label', f.label));
    let input;
    if (f.options) {
      input = el('select', 'select');
      for (const [value, text] of f.options) {
        input.appendChild(selectOption(value, text));
      }
    } else if (f.multiline) {
      input = el('textarea', 'mono');
      input.rows = f.rows || 5;
      input.spellcheck = false;
    } else {
      input = el('input');
      input.type = 'text';
      input.autocomplete = 'off';
    }
    if (f.value !== undefined && f.value !== null) input.value = f.value;
    if (f.placeholder) input.placeholder = f.placeholder;
    label.appendChild(input);
    form.appendChild(label);
    inputs.push(input);
  }
  const go = el('button', 'btn small primary', spec.submit);
  go.type = 'submit';
  const cancel = el('button', 'btn small ghost', 'Cancel');
  cancel.type = 'button';
  form.appendChild(go);
  form.appendChild(cancel);
  wrap.appendChild(form);
  const msg = el('p', 'form-error');
  msg.setAttribute('role', 'alert');
  msg.hidden = true;
  wrap.appendChild(msg);
  cancel.addEventListener('click', () => wrap.remove());
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const values = inputs.map((i) => i.value);
    const problem = spec.check ? spec.check(values) : null;
    if (problem) { setMsg(msg, problem); return; }
    go.disabled = true;
    try {
      await spec.submitFn(values);
      wrap.remove();
    } catch (err) {
      if (err && err.handled) return;
      setMsg(msg, err instanceof ApiError ? (err.detail || err.title)
        : String(err));
    } finally {
      go.disabled = false;
    }
  });
  card.appendChild(wrap);
  inputs[0].focus();
}

/** Open: one record's metadata, never its payload (queue-is-a-dead-end).
 *  Custody first (the batch, its digest, when it arrived and was parsed),
 *  then why it scored, the SHAPE of the payload (keys, and each value's
 *  type and length), the copies folded into it, and its history. */
async function toggleRecordDetail(r, card, btn) {
  const open = card.querySelector('.row-detail');
  if (open) {
    open.remove();
    btn.setAttribute('aria-expanded', 'false');
    return;
  }
  const box = el('div', 'row-detail');
  card.appendChild(box);
  btn.setAttribute('aria-expanded', 'true');
  box.appendChild(el('p', 'help', 'Reading the record’s metadata.'));
  try {
    const d = await api('/ingest/records/' + r.id);
    clear(box);
    box.appendChild(el('p', 'help', d.notice || ''));
    const b = d.batch || {};
    const f = el('div', 'facts');
    f.appendChild(fact('arrived', fmtTime(b.received_at, true)));
    f.appendChild(fact('parsed', fmtTime(b.parsed_at, true)));
    f.appendChild(fact('format', b.detected_format || NO_VALUE));
    f.appendChild(fact('batch size', fmtBytes(Number(b.raw_bytes))));
    f.appendChild(fact('parser', b.parser_version || NO_VALUE));
    f.appendChild(fact('key id', (d.key_id || NO_VALUE)
      + (b.key_environment ? ' (' + b.key_environment + ')' : '')));
    f.appendChild(fact('feed declared', b.key_declared_category || NO_VALUE));
    box.appendChild(f);
    for (const [label, value] of [['record id', d.id], ['batch id', b.id],
      ['raw batch sha-256', b.raw_sha256]]) {
      const line = el('p', 'help adm-id');
      line.appendChild(el('span', 'fact-k', label));
      line.appendChild(value
        ? copyable(el('code', 'mono', value), value, label)
        : el('code', 'mono', NO_VALUE));
      box.appendChild(line);
    }
    const terms = scoreTerms(d.priority_detail, d.case_id);
    if (terms.length) {
      box.appendChild(el('p', 'why', 'Score ' + Number(d.priority).toFixed(1)
        + ': ' + terms.join(' · ')));
    }
    box.appendChild(el('p', 'label', 'Payload shape (no values)'));
    box.appendChild(el('pre', 'fragment mono-sm',
      visibleText(JSON.stringify(d.payload_shape, null, 2))));
    if ((d.copies || []).length) {
      box.appendChild(el('p', 'label', 'Copies folded into it'));
      for (const c of d.copies) {
        box.appendChild(el('p', 'help', fmtTime(c.received_at) + ' from '
          + visibleText(c.feed) + (c.feed === d.feed ? ' (this feed)' : '')));
      }
    }
    if ((d.history || []).length) {
      box.appendChild(el('p', 'label', 'History'));
      for (const h of d.history) box.appendChild(el('p', 'help', historyText(h)));
    }
  } catch (err) {
    clear(box);
    box.appendChild(el('p', 'form-error', err instanceof ApiError
      ? (err.detail || err.title) : String(err)));
  }
}

function historyText(h) {
  const d = h.detail || {};
  const who = fmtTime(h.at) + (h.by ? ', ' + visibleText(h.by) : '') + ': ';
  if (h.action === 'INGEST_RECORD_ATTACHED') {
    return who + 'attached to a case. ' + visibleText(d.reason || '');
  }
  if (h.action === 'INGEST_CATEGORY_CORRECTED') {
    const was = d.from || {};
    return who + 'category corrected from ' + (was.category || NO_VALUE)
      + ' to ' + (d.to || NO_VALUE) + '. ' + visibleText(d.reason || '');
  }
  const word = TRIAGE_WORDS[d.state] || String(d.state || '').toLowerCase();
  return who + 'marked ' + word
    + (d.linked_to ? ', linked to ' + visibleText(d.linked_to) : '')
    + (d.reason ? '. ' + visibleText(d.reason) : '.');
}

/** The masked view. **Never a value** — that is a separate, audited act
 *  requiring a live authorisation, and it is not a button on a queue. */
async function showCredentials(record, card) {
  let box = card.querySelector('.cred-box');
  if (box) { box.remove(); return; }
  box = el('div', 'cred-box');
  card.appendChild(box);
  try {
    const body = await api('/ingest/records/' + record.id + '/credentials');
    box.appendChild(el('p', 'help', body.notice || ''));
    for (const c of body.credentials) {
      const line = el('div', 'facts');
      line.appendChild(fact('kind', c.kind));
      line.appendChild(fact('service', c.service_domain));
      line.appendChild(fact('captured', fmtDate(c.captured_at)));
      line.appendChild(fact('value held', c.value_held ? 'yes' : 'not retained'));
      if (c.reveal_count) line.appendChild(fact('revealed', c.reveal_count, 'warn'));
      box.appendChild(line);
    }
    if (!body.credentials.length) {
      box.appendChild(el('p', 'empty', 'No credentials on this record.'));
    }
  } catch (err) {
    box.appendChild(el('p', 'form-error',
      err instanceof ApiError ? (err.detail || err.title) : String(err)));
  }
}

async function loadQuarantine() {
  const box = $('ing-quarantine-box');
  listPending('ing-quarantine-list', 'ing-quarantine-empty');
  try {
    const body = await api('/ingest/quarantine?limit=50');
    show(box, true);
    renderList('ing-quarantine-list', 'ing-quarantine-empty',
      body.records, ingestRow);
    showIngestFlash(true);
  } catch (err) {
    showIngestFlash(true);
    /* Latch only on the refusal this was written for. `ingest.manage` is SYS_ADMIN-only, so
       for every other role this 403s for the whole session, and re-probing would hum
       AUTHZ_DENIED into the signal a security officer reads for probing. Nothing else is
       durable: a network drop, a 502, a 503 or a 429 must not hide the section as if it were a
       permission fact. */
    if (err instanceof ApiError && err.status === 403
        && !/re-authentication/i.test(err.detail || '')) {
      show(box, false);
      state.quarantineVisible = false;
      return;
    }
    /* A step-up expiry is recoverable and stays unlatched, as before. */
    const stepUp = err instanceof ApiError
      && /re-authentication/i.test(err.detail || '');
    if (stepUp) {
      show(box, false);
      return;
    }
    /* Everything else: the caller may well hold the permission and we do
       not know what is in there. Say so rather than hiding it — an empty
       section reads as "nothing unattached", which is a claim about the
       data we are in no position to make. */
    show(box, true);
    renderList('ing-quarantine-list', 'ing-quarantine-empty', [], ingestRow);
    /* The shared notice, with a Retry, rather than the failure written into the empty line,
       where the next answer could not reach it. */
    showLoadFailure('ing-quarantine-empty', 'The unattached queue', err,
      loadQuarantine);
  }
}

/** Registers what this module hooks into the case switch, once every module is loaded. */
export function registerIngest() {
  /* The queue is filtered to one case (`case_id` below), so it goes on the switch like the
     other case-scoped lists, and so do its filters and the rail badge: a Category chosen on one
     case would empty the next case's queue. */
  onCaseSwitch(() => {
    clear($('ing-list'));
    $('ing-counts').textContent = '';
    showEmptyState('ing-empty', false);
    clearLoadFailure('ing-empty');
    resetIngestFilters();
    ING.flash = null;
    setMsg($('ing-flash'), '');
    show($('ing-clear-filter'), false);
    show($('feeds-badge'), false);
  });
}
