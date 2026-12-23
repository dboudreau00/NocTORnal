/* The evidence pane: exhibits, custody rows, export, production and upload. */

import {
  $, ANOTHER_ACCOUNT_REFUSED, API, ApiError, NO_VALUE, agree, caseChanged, caseToken, clear,
  copyText, copyable, countOf, el, fmtBytes, fmtDate, fmtTime, onCaseSwitch, setMsg, shortId,
  show, state, tlpChip, typeName, visibleText,
} from './core.js';
import {
  api, confirmCookieAccount, cpath, endForAnotherAccount, fail, headersAs, inlineProblem,
  problemOf, signedIn,
} from './api.js';
import {
  banner, clearLoadFailure, closeClause, failureReason, refusalText, showLoadFailure,
} from './failures.js';
import { selectTab } from './cases.js';
import { similarControl } from './search.js';
import { edgeById, labelOf, selectEdge, selectNode } from './inspector.js';
import { lockExtensionWords } from './caseview.js';
import { refreshEvidencePickers } from './create.js';
import { LIFT_TAKES } from './merge.js';
import { fact } from './shared.js';
import { rowForm } from './ingest.js';
import { withStepUp } from './keys.js';
import { caseCodeNow } from './pgp.js';
import { dcpRuns } from './deception.js';
import { selectGovSub } from './ops.js';
import { fetchFromSampleOrigin } from './sample_actions.js';
import { SESSION, confirmIdentity, sessionRefusedRaw, stepUpStale } from './session.js';

/* ── evidence ─────────────────────────────────────────────────────────── */

/* The exhibit register, a page at a time: `GET /evidence` (routers/evidence.py `register`) is
 * one page with the case's totals, and the attach pickers read `GET /evidence/index`, every
 * exhibit's title, so an early seizure never drops out of them. `state.evidence` is that index:
 * the pickers and the inspector's linker read it and nothing else. */
const EV_PAGE = 50;

const evView = { offset: 0, q: '', unbacked: false, only: null, page: null };

let evSeq = 0;

/** The exhibit focusEvidence jumped to, marked on the next page that lands.
 *  Selecting the tab re-reads the register (c13), and that read draws over
 *  a mark made on the page before it. */
let evFocus = null;

/** Where the jump into the register started, for the way back: the pane, what was selected in it,
 *  how far it and the inspector were scrolled, the control pressed, and the register's own view
 *  before the jump replaced it. Null when the register was opened by its tab. */
let evReturn = null;

/** The register request for what the pane is showing. `only` is one
 *  exhibit asked for by id (search, an assertion card), and wins. */
function evidenceQuery(view) {
  const q = new URLSearchParams();
  q.set('limit', String(EV_PAGE));
  q.set('offset', String(view.offset));
  if (view.only) {
    q.set('evidence_id', view.only);
  } else {
    if (view.q) q.set('q', view.q);
    if (view.unbacked) q.set('backs_nothing', 'true');
  }
  return '?' + q.toString();
}

/* `pageOnly` when only the page moved (paging, a filter, a focus): the
   index the pickers read has not changed, so it is not fetched again. */
export async function loadEvidence(opts) {
  const o = opts || {};
  const token = caseToken();
  const seq = ++evSeq;
  try {
    if (!state.evidencePolicy) {
      /* The cap is the deployment's, not the case's, so it is read once
         and shown beside the picker: an analyst learns the limit before
         choosing a file, not from a 413 after the upload. */
      state.evidencePolicy = await api(cpath('/evidence/policy'));
      renderEvidencePolicy();
    }
    const [page, index] = await Promise.all([
      api(cpath('/evidence' + evidenceQuery(evView))),
      o.pageOnly ? Promise.resolve(null) : api(cpath('/evidence/index')),
    ]);
    if (caseChanged(token)) return;
    if (index) {
      /* Kept even when a newer page request overtook this one: the index
         does not depend on the page, and the newer request did not ask
         for it. E1: the pickers stay in step, so an exhibit uploaded a
         moment ago is immediately attachable. */
      state.evidence = index.items || [];
      state.evidenceTotal = Number(index.total) || 0;
      refreshEvidencePickers();
    }
    if (seq !== evSeq) return;
    clearLoadFailure('ev-empty');
    evView.page = page;
    renderEvidence();
    const focus = o.focus || evFocus;
    const jumped = evFocus !== null;
    evFocus = null;
    if (focus && markFocusedExhibit(focus) && jumped) focusExhibitTitle(focus);
  } catch (err) {
    if (caseChanged(token) || seq !== evSeq) return;
    showLoadFailure('ev-empty', "This case's exhibits", err, loadEvidence);
    fail(err);
  }
}

/** The register page again, when it is on screen: each card's forward trace and the count
 *  line's "backs nothing" are the server's answer at read time, so a link, claim or retraction
 *  made beside the register must re-read them. Selecting the tab re-reads the page too
 *  (selectTab). Only the page: the index the pickers read is unchanged. */
export function reloadRegisterIfShown() {
  if (state.tab !== 'evidence' || !state.caseId) return Promise.resolve();
  return loadEvidence({ pageOnly: true });
}

function renderEvidencePolicy() {
  const p = state.evidencePolicy;
  /* One line: the size cap and that an exhibit is written once and locked. How the lock is counted, and what
     protects the bytes after it, is in the manual. */
  setMsg($('ev-cap'), !p ? '' :
    'Exhibits up to ' + fmtBytes(p.max_bytes) + '. Each is written once and locked until the case\'s retention date.');
}

/** What the count line says: how many exhibits there are, which of them are on screen, and how
 *  many back nothing. A page is never presented as the whole. */
function registerCountText(page, view) {
  const total = Number(page.total) || 0;
  if (!total) return '';
  const shown = (page.items || []).length;
  const held = countOf(total, 'exhibit', 'exhibits');
  if (view.only) {
    return shown
      ? 'Showing one of the ' + held + ' in the case.'
      : 'That exhibit is not in this case, or is above your clearance. '
        + 'The case holds ' + held + ' you can see.';
  }
  /* Said beside every page, except one already filtered to them. */
  const idle = page.backs_nothing && !view.unbacked
    ? ' ' + countOf(page.backs_nothing, 'exhibit', 'exhibits') + ' in the case '
      + agree(page.backs_nothing, 'backs', 'back') + ' nothing on the live graph.'
    : '';
  const words = view.q ? ' matching "' + visibleText(view.q) + '"' : '';
  const matching = Number(page.matching) || 0;
  if ((words || view.unbacked) && !matching) {
    return 'No exhibit' + (words ? words.replace(' matching', ' matches') : '')
      + (view.unbacked ? (words ? ' and backs nothing' : ' backs nothing') : '')
      + '. The case holds ' + held + '.';
  }
  const filter = words + (view.unbacked
    ? ' that ' + agree(matching, 'backs', 'back') + ' nothing' : '');
  const whole = shown >= matching && page.offset === 0;
  let range;
  if (whole && matching === 1) range = 'the one exhibit';
  else if (whole) range = 'all ' + countOf(matching, 'exhibit', 'exhibits');
  else {
    range = (page.offset + 1) + ' to ' + (page.offset + shown) + ' of '
      + countOf(matching, 'exhibit', 'exhibits');
  }
  const order = shown > 1 ? ', most recently acquired first.' : '.';
  if (filter) {
    return 'Showing ' + range + filter + ', of ' + held + ' in the case'
      + order + idle;
  }
  return 'Showing ' + range + ' in the case' + order + idle;
}

/** What the pane says about locks that end before the case's retention date, from the
 *  register's count over every page this reader may see; '' when there are none. Without it an
 *  exhibit whose lock fell short would sit deletable at the store with only a chip's tooltip
 *  to say so. */
function shortLocksText(page) {
  const n = Number(page && page.locks_short) || 0;
  if (!n) return '';
  return countOf(n, 'exhibit', 'exhibits') + ' in the case '
    + agree(n, 'is', 'are') + ' held by the store for less time than the '
    + 'case is retained, so a delete would be accepted before the '
    + 'retention date.';
}

/** The confirmation the control asks: the date named, and that it cannot
 *  be taken back. */
function lengthenLocksQuestion(page) {
  const n = Number(page.locks_short) || 0;
  return 'Lengthen the storage lock on ' + countOf(n, 'exhibit', 'exhibits')
    + ' to ' + fmtTime(page.lock_target, true) + '?\n\n'
    + 'That is the case\'s retention date, or as far toward it as this '
    + 'deployment sets a lock in one step. It applies to every live exhibit '
    + 'in the case whose lock ends sooner. Nobody can shorten a storage lock '
    + 'once it is set: not an administrator, and not the dual-control purge.';
}

function renderShortLocks(page) {
  const text = shortLocksText(page);
  setMsg($('ev-locks-text'), text);
  show($('ev-locks'), !!text);
  /* The words for every reader, the control for one who holds case.update,
     the verb that moves the date and commits the same thing. */
  show($('ev-locks-go'), !!text && !!page.may_lock && !!page.lock_target);
}

async function lengthenLocks() {
  const page = evView.page;
  if (!page || !page.locks_short || !page.lock_target) return;
  if (!window.confirm(lengthenLocksQuestion(page))) return;
  const btn = $('ev-locks-go');
  const msg = $('ev-locks-msg');
  btn.disabled = true;
  msg.className = 'msg';
  setMsg(msg, '');
  const token = caseToken();
  try {
    const out = await api(cpath('/evidence/locks'), { method: 'POST' });
    if (caseChanged(token)) return;
    const words = lockExtensionWords(out);
    if (words && words[1]) msg.className = 'msg warn';
    setMsg(msg, words ? words[0] : 'Every lock you can see already holds until '
      + fmtTime(out.lock_ends_at, true) + '.');
    await loadEvidence({ pageOnly: true });
  } catch (err) {
    if (caseChanged(token)) return;
    if (err && err.handled) return;
    msg.className = 'msg bad';
    setMsg(msg, 'Not lengthened: ' + (err instanceof ApiError && err.status === 403
      ? refusalText(err, 'Lengthening the locks needs case.update on the case.')
      : err instanceof ApiError ? (err.detail || err.title) : String(err)));
  } finally {
    btn.disabled = false;
  }
}

function renderEvidence() {
  const list = $('ev-list');
  const page = evView.page;
  if (!page) {
    clear(list);
    return;
  }
  const cards = document.createDocumentFragment();
  for (const ev of page.items || []) {
    cards.appendChild(exhibitCardWithSimilar(ev, page));
  }
  list.replaceChildren(cards);
  setMsg($('ev-count'), registerCountText(page, evView));
  renderShortLocks(page);
  show($('ev-empty'), (Number(page.total) || 0) === 0);
  /* With nothing held yet, the way to add the first exhibit is open. */
  if ((Number(page.total) || 0) === 0) $('ev-box').open = true;
  const shown = (page.items || []).length;
  const older = page.offset + shown < (Number(page.matching) || 0);
  $('ev-prev').hidden = !!evView.only || page.offset === 0;
  $('ev-next').hidden = !!evView.only || !older;
  $('ev-all').hidden = !evView.only;
  show($('ev-pager'), !!evView.only || page.offset > 0 || older);
}

function markFocusedExhibit(evidenceId) {
  for (const other of document.querySelectorAll('.ev-item.focused')) {
    other.classList.remove('focused');
  }
  const item = $('ev-' + evidenceId);
  if (!item) return false;
  item.classList.add('focused');
  item.scrollIntoView({ block: 'start' });   // under the pane's pinned head (scroll-margin)
  return true;
}

/** The acquisition methods as the upload form names them. */
const EV_METHODS = { MANUAL_UPLOAD: 'Manual upload', COLLECTOR: 'Collector',
                     LEGAL: 'Legal process' };

function methodName(key) { return EV_METHODS[key] || String(key || NO_VALUE); }

/** The storage-lock chip: [className, text, title], or null for none.
 *
 *  The chip carries the lock's date, turns into a warning once the lock cannot be counted on,
 *  and says what protects the bytes after that; the lock follows the case's retention date,
 *  and one that still ends first says so. The lock ends at an instant part way through its last
 *  day: where the record carries the instant (`lock_ends_at`) the title names it; where it
 *  carries only the day, the server stops counting on the lock from the start of that day and
 *  the chip says so rather than claiming the lock has ended. */
export function lockChip(ev) {
  if (ev.purged_at || !ev.is_worm_locked) return null;
  const after = 'After it ends the case\'s retention date, '
    + (ev.legal_hold ? 'the legal hold on this exhibit ' : 'any legal hold ')
    + 'and the dual-control purge protect the bytes; the store itself no '
    + 'longer refuses.';
  /* The lock follows the case's retention date, from lodging and when the date is extended. One
     that still ends first says so, and where it can be lengthened. */
  const fixed = 'The lock runs to the case\'s retention date, as far ahead '
    + 'as the deployment sets one, for at least a fixed period from lodging, '
    + 'and is lengthened when that date is extended. ';
  const short = ev.lock_short_of_case
    ? 'It ends before the case\'s retention date, so the store would accept a '
      + 'delete the case still forbids; the Evidence pane can lengthen it. '
    : '';
  if (!ev.lock_until) {
    return ['chip flag', 'WORM', 'Written once under a storage lock. This '
      + 'record does not carry the date the lock ends. ' + short + after];
  }
  const day = fmtDate(ev.lock_until);
  const exact = ev.lock_ends_at ? fmtTime(ev.lock_ends_at, true) : '';
  if (ev.lock_lapsed && exact) {
    return ['chip warn', 'WORM lock ended ' + day, 'The storage lock ended at '
      + exact + '. The object store no longer refuses to replace or delete '
      + 'these bytes. ' + short + after];
  }
  if (ev.lock_lapsed) {
    return ['chip warn', 'WORM lock not counted on from ' + day, 'The storage '
      + 'lock ends on ' + day + ' (UTC), at a time of day this record does not '
      + 'carry, so it is not counted on from the start of that day: the '
      + 'object store may already accept a replacement or a delete. ' + short
      + after];
  }
  const until = exact
    ? 'until ' + exact
    : 'until some time on ' + day + ' (UTC; this record does not carry the '
      + 'time of day, so do not rely on the lock on that day itself)';
  return ['chip flag', 'WORM until ' + day, 'Write-once storage: ' + until
    + ' the object store refuses to replace or delete these bytes, whoever '
    + 'asks. ' + (short || fixed) + after];
}

/** "acquired": when the material was obtained, and who lodged it. A time nobody stated is said
 *  to be the lodging time rather than passed off as the acquisition. */
function acquiredText(ev) {
  const who = ev.acquired_by_name ? visibleText(ev.acquired_by_name)
    : 'account ' + shortId(ev.acquired_by);
  return (ev.acquired_at_stated
    ? fmtTime(ev.acquired_at)
    : 'at lodging, no earlier time stated,') + ' by ' + who;
}

/** The newest integrity check on the custody record, as a line: [className, text]. Kept on the
 *  card so a Verify's verdict survives the next render. */
function lastCheckText(check) {
  if (!check) {
    /* "since it was uploaded": the ACQUIRED row's read-back is the check this counts from, and
       "acquired" on the card is the stated time. */
    return ['help ev-last', 'Not verified since it was uploaded.'];
  }
  const who = check.by_name ? visibleText(check.by_name) : 'an account';
  if (check.ok === false) {
    return ['help ev-last fail', 'Last check ' + fmtTime(check.at, true)
      + ' by ' + who + ': HASH MISMATCH, the stored bytes did not match the '
      + 'recorded digest.'];
  }
  return ['help ev-last', 'Last verified ' + fmtTime(check.at, true) + ' by '
    + who + ': the digest matched.'];
}

/** A labelled value drawn from the server's defanged runs: a source or an
 *  authority is typed text and often a URL, so it is never drawn raw. */
function runsFact(label, runs) {
  const wrap = el('span', 'fact');
  wrap.appendChild(el('span', 'fact-k', label));
  const v = el('span', 'fact-v');
  dcpRuns(v, runs);
  wrap.appendChild(v);
  return wrap;
}

/** A full identifier, selectable and copyable: the whole SHA-256, and the exhibit id the
 *  custody verifier asks for. */
export function exhibitIdLine(label, value, what) {
  const row = el('div', 'ev-id');
  row.appendChild(el('span', 'fact-k', label));
  row.appendChild(copyable(el('span', 'mono ev-digest', value || NO_VALUE),
                           value || null, what));
  return row;
}

/* How "backs" is counted, in the words the tooltip gives. */
const BACKS_RULE = 'Counted the way the canvas marks an element as '
  + 'evidenced: a live claim carries this exhibit, or it is linked to the '
  + 'element directly, on an entity or relationship you can see.';

/** What rests on the exhibit: a count that opens into the entities and relationships, each one
 *  a way into the inspector, or a plain statement that nothing does. */
function backsLine(ev) {
  const box = el('div', 'ev-backs');
  const n = Number(ev.backs_nodes) || 0, e = Number(ev.backs_edges) || 0;
  /* A purged exhibit backs nothing, by the projection's rule: an element cannot rest on bytes
     the record says are gone. The server counts it so; the line says why, rather than reading as
     an exhibit nobody used. */
  if (ev.purged_at) {
    const gone = el('span', 'ev-backs-none', 'Purged, so nothing on the '
      + 'live graph rests on it now. Where it was attached, the inspector '
      + 'still lists it, marked as purged.');
    gone.title = BACKS_RULE;
    box.appendChild(gone);
    return box;
  }
  if (!n && !e) {
    const none = el('span', 'ev-backs-none',
      'Nothing on the live graph rests on this exhibit.');
    none.title = BACKS_RULE;
    box.appendChild(none);
    return box;
  }
  const parts = [];
  if (n) parts.push(countOf(n, 'entity', 'entities'));
  if (e) parts.push(countOf(e, 'relationship', 'relationships'));
  const btn = el('button', 'btn ghost small', 'Backs ' + parts.join(' and '));
  btn.type = 'button';
  btn.title = BACKS_RULE;
  btn.setAttribute('aria-expanded', 'false');
  const listBox = el('div', 'ev-backs-list');
  listBox.hidden = true;
  btn.addEventListener('click', () => toggleBacks(ev, btn, listBox));
  box.appendChild(btn);
  box.appendChild(listBox);
  return box;
}

async function toggleBacks(ev, btn, box) {
  if (!box.hidden) {
    box.hidden = true;
    btn.setAttribute('aria-expanded', 'false');
    return;
  }
  box.hidden = false;
  btn.setAttribute('aria-expanded', 'true');
  clear(box);
  box.appendChild(el('p', 'help', 'Loading…'));
  const token = caseToken();
  try {
    const out = await api(cpath('/evidence/' + ev.id + '/backs'));
    if (caseChanged(token)) return;
    clear(box);
    for (const item of out.items || []) box.appendChild(backedButton(item));
    if (out.truncated) {
      box.appendChild(el('p', 'help', 'Showing the first '
        + (out.items || []).length + ' of '
        + countOf(out.nodes + out.edges, 'element', 'elements') + '.'));
    }
    if (!(out.items || []).length) {
      box.appendChild(el('p', 'help', 'Nothing on the live graph rests on '
        + 'it now. The count was taken when the list loaded.'));
    }
  } catch (err) {
    if (caseChanged(token)) return;
    clear(box);
    box.appendChild(el('p', 'form-error', 'What this exhibit backs could not '
      + 'be loaded.'));
    fail(err);
  }
}

/** One backed element as a button into the inspector. Labels are data an
 *  attacker may have chosen, so they are de-fanged like every label. */
function backedButton(item) {
  const via = (item.via || []).map((v) => v === 'LINK' ? 'a link' : 'a claim')
    .join(' and ');
  const text = item.kind === 'edge'
    ? visibleText(item.src_label) + ' ' + item.edge_type + ' '
      + visibleText(item.dst_label)
    : visibleText(item.label) + ' (' + typeName(item.node_type) + ')';
  const b = el('button', 'btn ghost small ev-backed', text + (via ? ', by ' + via : ''));
  b.type = 'button';
  b.setAttribute('aria-label', 'Open ' + text + ' in the inspector');
  b.addEventListener('click', () => {
    if (item.kind === 'edge') selectEdge(item.id);
    else selectNode(item.id);
    selectTab('graph');
  });
  return b;
}

function exhibitCard(ev, page) {
  const item = el('div', 'ev-item' + (ev.purged_at ? ' purged' : ''));
  item.id = 'ev-' + ev.id;
  const top = el('div', 'ev-top');
  top.appendChild(el('span', 'ev-title', visibleText(ev.title)));
  top.appendChild(tlpChip(ev.classification));
  const chips = [lockChip(ev)];
  if (ev.legal_hold) {
    chips.push(['chip flag', 'LEGAL HOLD', 'Under a legal hold: nothing may '
      + 'destroy these bytes while it stands, whatever the retention dates '
      + 'say.']);
  }
  if (ev.is_hostile_markup) {
    chips.push(['chip warn', 'attacker markup', 'Attacker-authored markup '
      + '(an email, a captured page or a HAR). Its metadata, digest and '
      + 'custody are shown here; its bytes are never served from this '
      + 'origin.']);
  }
  if (ev.purged_at) {
    chips.push(['chip bad', 'PURGED ' + fmtDate(ev.purged_at), 'Destroyed '
      + 'under the case\'s retention by the dual-control purge. The record, '
      + 'its digest and its custody stay.']);
  }
  for (const c of chips) {
    if (!c) continue;
    const chip = el('span', c[0], c[1]);
    chip.title = c[2];
    top.appendChild(chip);
  }
  item.appendChild(top);

  /* What it is and where it came from on the left, the two strings somebody will compare on the
     right. */
  const about = el('div', 'ev-about');
  const ids = el('div', 'ev-ids');
  const body = el('div', 'ev-body');
  body.appendChild(about);
  body.appendChild(ids);
  item.appendChild(body);
  const facts = el('div', 'facts ev-facts');
  facts.appendChild(fact('type', ev.media_type));
  facts.appendChild(fact('size', fmtBytes(ev.byte_size)));
  facts.appendChild(fact('method', methodName(ev.acquisition_method)));
  facts.appendChild(fact('acquired', acquiredText(ev),
                         ev.acquired_at_stated ? null : 'warn'));
  /* The server's receipt, apart from the acquisition: the custody log's
     ACQUIRED row carries this same instant. */
  facts.appendChild(fact('lodged', fmtTime(ev.lodged_at, true)));
  if ((ev.source_segments || []).length) {
    facts.appendChild(runsFact('source', ev.source_segments));
  }
  if ((ev.authority_segments || []).length) {
    facts.appendChild(runsFact('authority', ev.authority_segments));
  }
  if ((ev.description_segments || []).length) {
    const desc = el('p', 'ev-desc');
    dcpRuns(desc, ev.description_segments);
    about.appendChild(desc);
  }
  about.appendChild(facts);
  /* Why it is held, for the people who place and lift holds: the server sends the text to
     nobody else. */
  if (ev.legal_hold && ev.legal_hold_reason) {
    about.appendChild(el('p', 'help', 'Held: ' + visibleText(ev.legal_hold_reason)));
  }
  ids.appendChild(exhibitIdLine('SHA-256', ev.sha256, 'the SHA-256 digest'));
  ids.appendChild(exhibitIdLine('Exhibit id', ev.id, 'the exhibit id'));
  const foot = el('div', 'ev-foot');
  const standing = el('div', 'ev-standing');
  standing.appendChild(backsLine(ev));
  const lastCls = lastCheckText(ev.last_check);
  const last = el('p', lastCls[0], lastCls[1]);
  standing.appendChild(last);
  foot.appendChild(standing);
  item.appendChild(foot);

  /* No in-page render control here, and no download of attacker markup from this origin: those
     bytes are only served from the separate sample origin (invariant 10, docs/19), where
     "Produce" fetches them. A non-hostile exhibit is exported through the step-up gate. Either
     writes an EXPORTED custody row. */
  const actions = el('div', 'ev-actions');
  const verdict = el('span', 'ev-verdict');
  verdict.setAttribute('role', 'status');
  const custodyBox = el('div', 'custody');
  custodyBox.hidden = true;
  /* A row's account-id copy button (renderCustodyRow), handled here once
     rather than per row, since the log is re-rendered on every refresh. */
  custodyBox.addEventListener('click', (e) => {
    const b = e.target && e.target.closest && e.target.closest('.custody-id');
    if (!b) return;
    e.stopPropagation();
    copyText(b.value, b);
  });
  if (!ev.purged_at) {
    /* "(logged)": a Verify is a permanent custody entry in the analyst's name, not a harmless
       check. */
    const bVerify = el('button', 'btn small', 'Verify (logged)');
    bVerify.type = 'button';
    bVerify.title = 'Re-reads the stored bytes and compares them with the '
      + 'recorded digest. The check is written to this exhibit\'s custody '
      + 'record in your name, for good.';
    bVerify.setAttribute('aria-label', 'Verify the stored digest of '
      + visibleText(ev.title) + '. The check is logged to its custody record.');
    bVerify.addEventListener('click',
      () => verifyExhibit(ev, bVerify, verdict, last, custodyBox));
    actions.appendChild(bVerify);
  }
  const bCustody = el('button', 'btn small', 'Custody');
  bCustody.type = 'button';
  bCustody.setAttribute('aria-expanded', 'false');
  bCustody.setAttribute('aria-label', 'Show chain of custody for '
    + visibleText(ev.title));
  bCustody.addEventListener('click', () => {
    if (!custodyBox.hidden) {
      custodyBox.hidden = true;
      bCustody.setAttribute('aria-expanded', 'false');
      return;
    }
    bCustody.setAttribute('aria-expanded', 'true');
    loadCustody(ev, custodyBox);
  });
  actions.appendChild(bCustody);
  if (page.may_export && !ev.purged_at) {
    if (ev.is_hostile_markup) {
      /* Attacker markup: this origin refuses its bytes (docs/19 section 1.1), so the sample
         origin produces it, on a one-shot ticket minted here, in the Lab's password-protected
         archive. */
      const bProduce = el('button', 'btn small', 'Produce through the sample origin…');
      bProduce.type = 'button';
      bProduce.title = 'Save this exhibit to this computer for disclosure, in '
        + 'a password-protected archive served by the separate sample origin, '
        + 'never by this one. Needs a recent sign-in, and writes an EXPORTED '
        + 'entry to the custody record in your name.';
      bProduce.addEventListener('click', async () => {
        bProduce.disabled = true;
        try { await produceExhibit(ev, verdict, custodyBox); }
        finally { bProduce.disabled = false; }
      });
      actions.appendChild(bProduce);
    } else {
      const bExport = el('button', 'btn small', 'Export for disclosure…');
      bExport.type = 'button';
      bExport.title = 'Save the verified bytes to this computer for '
        + 'disclosure. Needs a recent sign-in, and writes an EXPORTED entry '
        + 'to the custody record in your name.';
      bExport.addEventListener('click', async () => {
        bExport.disabled = true;
        try { await exportExhibit(ev, verdict, custodyBox); }
        finally { bExport.disabled = false; }
      });
      actions.appendChild(bExport);
    }
  }
  if (page.may_audit) {
    /* The custody verifier asks for an exhibit id; this carries it there for an account that
       may run the verifier. */
    const bChain = el('button', 'btn ghost small', 'Verify the custody chain');
    bChain.type = 'button';
    bChain.addEventListener('click', () => {
      selectTab('governance');
      if (selectGovSub) selectGovSub('audit');
      const input = $('custody-evidence-id');
      input.value = ev.id;
      input.focus();
    });
    actions.appendChild(bChain);
  }
  /* A hold on this exhibit, for a reader who may place and lift one. A
     destroyed exhibit has nothing left to hold. */
  if (page.may_hold && !ev.purged_at) {
    actions.appendChild(exhibitHoldButton(ev, item));
  }
  actions.appendChild(verdict);
  foot.appendChild(actions);
  item.appendChild(custodyBox);
  return item;
}

/** Place a legal hold on an exhibit, or take a lift's steps (decision 229): ask for a second
 *  signature, wait for it, and lift with it once a colleague has approved. Each step with a reason
 *  behind the step-up gate, built as the collected document's is (`documentHoldActions`). The
 *  routes decide for themselves; this only offers the control to a reader whose register said
 *  `may_hold`, and draws the open request the register sent (`lift_request`). A reader of the
 *  register is cleared for the exhibit, as both people must be. Holds are governance, so the
 *  control stays on a CLOSED case. */
function exhibitHoldButton(ev, card) {
  const after = 'Once lifted, this exhibit follows the case\'s retention date again, unless '
    + 'the case itself is held.';
  if (!ev.legal_hold) {
    return exhibitHoldForm(ev, card, 'Place a legal hold',
      'A hold stops every deletion of this exhibit, whatever the case\'s retention date says, '
      + 'until it is lifted. It needs a written reason and a sign-in from the last 15 minutes, '
      + 'and the reason is kept in the audit log.',
      (why) => api('/retention/legal-hold', { method: 'POST', json: {
        evidence_id: ev.id, on: true, reason: why } }));
  }
  const lr = ev.lift_request;
  if (!lr) {
    return exhibitHoldForm(ev, card, 'Ask for a second signature to lift',
      after + ' ' + LIFT_TAKES + ' Say why: it is what your colleague decides on.',
      (why) => api('/retention/legal-hold/lift-requests', { method: 'POST', json: {
        evidence_id: ev.id, justification: why } }));
  }
  if (lr.state === 'APPROVED' && lr.mine) {
    return exhibitHoldForm(ev, card, 'Lift the legal hold (approved by '
      + liftApprover(lr) + ')',
      after + ' The approval is spent once, and the reason is kept in the audit log.',
      (why) => api('/retention/legal-hold', { method: 'POST', json: {
        evidence_id: ev.id, on: false, reason: why, approval_request_id: lr.id } }));
  }
  return liftWaiting(lr, {
    withdraw: () => api(cpath('/approvals/' + lr.id + '/withdraw'), { method: 'POST' }),
    reload: () => loadEvidence({ pageOnly: true, focus: ev.id }),
    review: () => { state.approvalTarget = lr.id; selectTab('triage'); },
  });
}

/** One step of an exhibit's hold: a written reason, the step-up gate, then the register again. */
function exhibitHoldForm(ev, card, verb, help, send) {
  const btn = el('button', 'btn small ghost', verb);
  btn.type = 'button';
  btn.setAttribute('aria-label', verb + ' on ' + visibleText(ev.title));
  btn.addEventListener('click', () => rowForm(card, {
    kind: 'hold', submit: verb, help: help,
    fields: [{ label: 'Why', grow: true }],
    check: ([why]) => (why.trim().length < 5
      ? 'Say why, in at least 5 characters.' : null),
    submitFn: async ([why]) => {
      const token = caseToken();
      const out = await withStepUp('A legal hold needs a recent sign-in.',
        () => send(why.trim()));
      if (!out) throw Object.assign(new Error('cancelled'), { handled: true });
      if (caseChanged(token)) return;
      loadEvidence({ pageOnly: true, focus: ev.id });
    },
  }));
  return btn;
}

/** Who approved a lift, for the words that name them. */
export function liftApprover(lr) {
  return visibleText(lr.decided_by_name || 'a colleague');
}

/** An open lift the reader takes no step on with a reason: their own, waiting for a second person
 *  (with Withdraw); a colleague's they are asked to sign (`how.review`, or the Approve and Refuse
 *  `how.decide` draws); or one approved for the colleague who asked, who lifts it. */
export function liftWaiting(lr, how) {
  const box = el('span', 'lift-state');
  if (lr.state === 'PENDING' && lr.mine) {
    box.appendChild(el('span', 'muted small', 'Waiting for a second person until '
      + fmtTime(lr.expires_at) + '.'));
    const w = el('button', 'btn ghost small', 'Withdraw the request');
    w.type = 'button';
    w.addEventListener('click', async () => {
      if (!window.confirm('Withdraw the request to lift this hold?\n\nThe hold stays, and '
          + 'lifting it would need a new request.')) return;
      w.disabled = true;
      try {
        await how.withdraw();
        how.reload();
      } catch (err) {
        w.disabled = false;
        fail(err);
      }
    });
    box.appendChild(w);
    return box;
  }
  if (lr.state === 'PENDING') {
    box.appendChild(el('span', 'muted small', visibleText(lr.requested_by_name
      || 'A colleague') + ' asks for your second signature to lift this hold, until '
      + fmtTime(lr.expires_at) + ': ' + visibleText(lr.justification)));
    if (how.decide) {
      how.decide(box);
    } else {
      const r = el('button', 'btn small ghost', 'Review the request to lift this hold');
      r.type = 'button';
      r.addEventListener('click', how.review);
      box.appendChild(r);
    }
    return box;
  }
  box.appendChild(el('span', 'muted small', 'Approved by ' + liftApprover(lr) + '. '
    + visibleText(lr.requested_by_name || 'The colleague who asked')
    + ' lifts it, until ' + fmtTime(lr.expires_at) + '.'));
  return box;
}

/** An exhibit's card with its Similar control: exhibits like this one, by title and
 *  description, opened under it. */
function exhibitCardWithSimilar(ev, page) {
  const item = exhibitCard(ev, page);
  if (!ev.purged_at) item.appendChild(similarControl('evidence', ev.id));
  return item;
}

async function verifyExhibit(ev, button, verdict, last, custodyBox) {
  const token = caseToken();
  button.disabled = true;
  verdict.className = 'ev-verdict';
  verdict.textContent = 'Verifying…';
  try {
    const out = await api(cpath('/evidence/' + ev.id + '/verify'),
                          { method: 'POST' });
    if (caseChanged(token)) return;
    verdict.className = 'ev-verdict ' + (out.ok ? 'ok' : 'fail');
    verdict.textContent = out.ok
      ? 'Digest matches the record. The check is on the custody record.'
      : 'HASH MISMATCH: the stored bytes do not match the recorded digest.';
    const line = lastCheckText({ at: new Date().toISOString(), ok: out.ok,
                                 by_name: 'you' });
    last.className = line[0];
    last.textContent = line[1];
    /* An open log shows the entry this check just wrote, rather than the
       rows it held before (verify-writes-custody-silently). */
    if (!custodyBox.hidden) loadCustody(ev, custodyBox);
  } catch (err) {
    if (caseChanged(token)) return;
    verdict.className = 'ev-verdict fail';
    verdict.textContent = 'Verification could not be completed.';
    fail(err);
  } finally { button.disabled = false; }
}

async function loadCustody(ev, box) {
  clear(box);
  box.hidden = false;
  box.appendChild(el('p', 'help', 'Loading custody log…'));
  /* A case switch mid-read must not land this exhibit's log in the next case's pane. */
  const token = caseToken();
  try {
    const log = await api(cpath('/evidence/' + ev.id + '/custody'));
    if (caseChanged(token)) return;
    clear(box);
    if (!log.length) {
      box.appendChild(el('p', 'empty', 'No custody entries recorded.'));
    }
    for (const c of log) box.appendChild(renderCustodyRow(c));
  } catch (err) {
    if (caseChanged(token)) return;
    clear(box);
    box.appendChild(el('p', 'form-error', 'Custody log unavailable.'));
    fail(err);
  }
}

/** Why an export did not happen, from the server's problem. The server's
 *  sentence comes first, and what the analyst can do about it after. */
function exportRefusalText(status, p) {
  const said = (p && (p.detail || p.title)) || 'the request was refused';
  if (status === 409 && p && p.title === 'Integrity check failed') {
    return 'Not exported: HASH MISMATCH. The stored bytes no longer match '
      + 'the recorded digest, so nothing was released; the mismatch is on '
      + 'the custody record and has raised an integrity alarm.';
  }
  if (status === 409) return 'Not exported: ' + said;
  if (status === 400) {
    return 'Refused, and recorded in the audit log: ' + said + ' Material at '
      + 'AMBER_STRICT or RED, and compartmented material, does not leave the '
      + 'platform as a file.';
  }
  if (status === 403) {
    return 'Not exported: ' + closeClause(said) + ' Exporting an exhibit '
      + 'needs the evidence.export permission on this case, which comes with '
      + 'the Lead investigator role.';
  }
  if (status === 429) {
    return 'Not exported: too many exports in a short time. Wait a minute '
      + 'and try again.';
  }
  return 'Not exported: ' + said;
}

/** The saved file's name: the digest it is custody-tracked under, and the
 *  title's extension when it has one, so the file and the record meet. */
function exportFileName(ev) {
  const ext = /\.([A-Za-z0-9]{1,8})$/.exec(String(ev.title || ''));
  return 'exhibit-' + String(ev.sha256 || ev.id).slice(0, 16)
    + (ext ? '.' + ext[1].toLowerCase() : '');
}

/** Export one exhibit for disclosure through `POST .../export`: step-up gated, egress checked,
 *  and writing an EXPORTED custody row, so disclosure never goes round the custody record.
 *
 *  A raw fetch, because the answer is the file's bytes, which `api()` reads as text: through
 *  `sessionRefusedRaw` like every such request. The sign-in the gate needs is asked for first
 *  when this tab knows it has lapsed, and once more if the server says so. */
async function exportExhibit(ev, msg, custodyBox) {
  if (!window.confirm('Export "' + visibleText(ev.title) + '" for '
      + 'disclosure?\n\nThe stored bytes are checked against the recorded '
      + 'digest and saved to this computer, and an EXPORTED entry is '
      + 'written to the exhibit\'s custody record in your name, for good. '
      + 'Material at AMBER_STRICT or RED, and compartmented material, is '
      + 'refused and the refusal recorded.')) return;
  const token = caseToken();
  for (let attempt = 0; attempt < 2; attempt += 1) {
    if (stepUpStale()) {
      const ok = await confirmIdentity('Exporting an exhibit needs a sign-in '
        + 'from the last 15 minutes.');
      if (caseChanged(token)) return;
      if (!ok || !signedIn()) {
        msg.className = 'ev-verdict fail';
        msg.textContent = 'Not exported. Exporting needs a sign-in from the '
          + 'last 15 minutes; press Export again to be asked for one.';
        return;
      }
    }
    msg.className = 'ev-verdict';
    msg.textContent = 'Exporting…';
    /* `api()`'s question, asked here because this fetch does not go through it: a custody row
       is written in the name of whoever the cookie pair holds, which must be who this tab shows.
       Another account ends this workspace (`confirmCookieAccount`) and nothing is sent. */
    try {
      await confirmCookieAccount();
    } catch (_e) {
      msg.className = 'ev-verdict fail';
      msg.textContent = 'Not exported: nothing was sent.';
      return;
    }
    if (caseChanged(token)) return;
    const sentAt = Date.now();
    let res;
    try {
      res = await fetch(API + cpath('/evidence/' + ev.id + '/export'), {
        method: 'POST', headers: headersAs('POST', SESSION.userId),
        credentials: 'same-origin' });
    } catch (_e) {
      msg.className = 'ev-verdict fail';
      msg.textContent = 'Not exported: the request did not complete.';
      return;
    }
    if (caseChanged(token)) return;
    if (await sessionRefusedRaw(res, sentAt, msg, 'Not exported')) return;
    if (!res.ok) {
      const p = await problemOf(res);
      if (res.status === 403 && attempt === 0
          && /re-authenticat/i.test(p.detail || '')) {
        /* The gate shut sooner than this tab knew: ask, and try once more. */
        SESSION.stepUpUntil = 0;
        continue;
      }
      msg.className = 'ev-verdict fail';
      msg.textContent = exportRefusalText(res.status, p);
      /* The pair moved after the question above: the server refused, and the workspace ends as
         the question would have ended it. */
      if (res.status === 409 && p.title === ANOTHER_ACCOUNT_REFUSED) endForAnotherAccount();
      return;
    }
    const blob = await res.blob();
    if (caseChanged(token)) return;
    const url = URL.createObjectURL(blob);
    const link = el('a');
    link.href = url;
    link.download = exportFileName(ev);
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    msg.className = 'ev-verdict ok';
    msg.textContent = 'Exported as ' + exportFileName(ev) + '. An EXPORTED '
      + 'entry is on the custody record in your name.';
    if (!custodyBox.hidden) loadCustody(ev, custodyBox);
    return;
  }
}

/** The saved archive's name: the digest the exhibit is custody-tracked
 *  under. Never the title's extension: the archive holds attacker markup,
 *  and the name the analyst sees must not invite opening it as a page. */
function productionFileName(ev) {
  return 'exhibit-' + String(ev.sha256 || ev.id).slice(0, 16) + '.zip';
}

/** Produce an exhibit of attacker markup. Its bytes leave only from the separate sample origin,
 *  through the gate a Lab download passes (docs/19 section 1.1), so this is `downloadSample`'s
 *  two legs: a one-shot ticket minted here through `api()` (the cookie, the CSRF double-submit,
 *  the export gate and its step-up), then spent at the sample origin by a request with no cookie
 *  and no header of ours, the ticket in a form body, to the absolute URL the mint returned. What
 *  comes back is the Lab's archive (ZIP, password "infected"), so the markup cannot be
 *  double-clicked open into a browser. */
async function produceExhibit(ev, msg, custodyBox) {
  if (!window.confirm('Produce "' + visibleText(ev.title) + '" for '
      + 'disclosure?\n\nIt is attacker-authored markup, so the separate sample '
      + 'origin serves it, never this one, in a password-protected archive '
      + '(password "infected"). The stored bytes are checked against the '
      + 'recorded digest, and an EXPORTED entry is written to the exhibit\'s '
      + 'custody record in your name, for good. Material at AMBER_STRICT or '
      + 'RED, and compartmented material, is refused and the refusal '
      + 'recorded.')) return;
  const token = caseToken();
  msg.className = 'ev-verdict';
  msg.textContent = 'Requesting a production ticket…';
  let minted;
  try {
    minted = await withStepUp('Producing an exhibit needs a sign-in from the '
      + 'last 15 minutes.', () => api(cpath('/evidence/' + ev.id
      + '/production-ticket'), { method: 'POST' }));
  } catch (err) {
    if (caseChanged(token)) return;
    msg.className = 'ev-verdict fail';
    msg.textContent = err instanceof ApiError
      ? exportRefusalText(err.status, { title: err.title, detail: err.detail })
      : 'Not exported: the request did not complete.';
    return;
  }
  if (caseChanged(token)) return;
  if (!minted) {
    msg.className = 'ev-verdict fail';
    msg.textContent = 'Not exported. Producing needs a sign-in from the last '
      + '15 minutes; press Produce again to be asked for one.';
    return;
  }
  msg.textContent = 'Fetching the archive from the sample origin…';
  let res;
  try {
    /* No header and no cookie: the ticket is the whole credential, and a
       header of ours would make this a preflighted request (`downloadSample`
       says why). The URL is the mint's, bounded by the CSP's connect-src. */
    res = await fetchFromSampleOrigin(minted.download_url, {
      method: 'POST',
      body: new URLSearchParams({ ticket: minted.ticket }),
      credentials: 'omit',
    });
  } catch (_e) {
    msg.className = 'ev-verdict fail';
    msg.textContent = 'Not exported: the request to the sample origin did not '
      + 'complete.';
    return;
  }
  if (caseChanged(token)) return;
  if (!res.ok) {
    const p = await problemOf(res);
    msg.className = 'ev-verdict fail';
    msg.textContent = exportRefusalText(res.status, p);
    return;
  }
  const blob = await res.blob();
  if (caseChanged(token)) return;
  const url = URL.createObjectURL(blob);
  const link = el('a');
  link.href = url;
  link.download = productionFileName(ev);
  document.body.appendChild(link);
  link.click();
  link.remove();
  /* Revoked at once, as the Lab's: an object URL left alive is attacker
     markup reachable from this origin for as long as the tab is open. */
  setTimeout(() => URL.revokeObjectURL(url), 0);
  msg.className = 'ev-verdict ok';
  msg.textContent = 'Produced as ' + productionFileName(ev) + ', password '
    + '"infected". An EXPORTED entry is on the custody record in your name.';
  if (!custodyBox.hidden) loadCustody(ev, custodyBox);
}

/* The authority field is offered with Legal process, the one method that rests on an
   instrument. */
function syncEvidenceMethod() {
  show($('ev-authority-field'), $('ev-method').value === 'LEGAL');
}

function findEvidence(event) {
  if (event && event.preventDefault) event.preventDefault();
  evView.q = $('ev-q').value.trim();
  evView.unbacked = $('ev-unbacked').checked;
  evView.only = null;
  evView.offset = 0;
  loadEvidence({ pageOnly: true });
}

export function wireEvidencePane() {
  $('ev-method').addEventListener('change', syncEvidenceMethod);
  syncEvidenceMethod();
  $('ev-find').addEventListener('submit', findEvidence);
  $('ev-unbacked').addEventListener('change', findEvidence);
  $('ev-prev').addEventListener('click', () => {
    evView.offset = Math.max(0, evView.offset - EV_PAGE);
    loadEvidence({ pageOnly: true });
  });
  $('ev-next').addEventListener('click', () => {
    evView.offset += EV_PAGE;
    loadEvidence({ pageOnly: true });
  });
  $('ev-all').addEventListener('click', () => {
    evView.only = null;
    evView.offset = 0;
    loadEvidence({ pageOnly: true });
  });
  $('ev-locks-go').addEventListener('click', lengthenLocks);
  $('ev-return-go').addEventListener('click', returnFromEvidence);
}

/** The integrity chip on one custody row: [className, text, title], or null for no chip. Three
 *  states, never two: `false` (the stored bytes did not match, the tamper alarm) and `null` (this
 *  row attests no check) must never read alike on the record that goes to court, so they are
 *  compared with `=== true` / `=== false` on purpose, never by truthiness. */
function custodyHashChip(action, verified) {
  if (verified === true) {
    return ['chip good', 'hash verified',
      'The stored bytes matched the recorded digest when this row was written.'];
  }
  if (verified === false) {
    return ['chip bad', 'HASH MISMATCH',
      'The stored bytes did NOT match the recorded digest when this row was '
      + 'written. The exhibit\'s integrity is in question. The mismatch '
      + 'raised an integrity alarm in the audit log, and this row keeps it '
      + 'on the custody record permanently.'];
  }
  if (action === 'ACQUIRED') {
    /* NULL on ACQUIRED: the digest of the bytes as received is on the record, but this row does
       not attest a read-back of the stored object. New acquisitions write TRUE (evidence.py
       ingest); a re-acquisition of bytes already held, and older rows, stay NULL. */
    return ['chip stale', 'digest recorded',
      'The SHA-256 of the bytes as received is recorded. This row does not '
      + 'attest a read-back of the stored object: the bytes were already '
      + 'held, or the row predates that record. Verify checks them now.'];
  }
  return null;
}

/** One custody row. Separate from the click handler so the three chip
 *  states can be rendered by a test (test_inspector_evidence_ui.py). */
function renderCustodyRow(c) {
  const row = el('div', 'custody-row' + (c.hash_verified === false ? ' bad' : ''));
  row.appendChild(el('span', null, c.action));
  /* To the second, in UTC and saying so: two rows of one exhibit seconds apart read as one time
     at minute precision. */
  row.appendChild(el('span', 'when', fmtTime(c.occurred_at, true)));
  /* A person, not an eight-hex id: the log answers "who touched this exhibit". The id stays in
     the title, and is the text only when the account does not resolve. */
  const who = c.actor_name
    ? el('span', 'small', 'by ' + visibleText(c.actor_name))
    : el('span', 'mono small', 'account ' + shortId(c.actor_id));
  who.title = 'Account ' + c.actor_id;
  row.appendChild(who);
  /* The account id beside the name, to copy: the ledger holds the id, and a tooltip cannot be
     selected. The click is handled once on the custody box (`exhibitCard`), so this row stays a
     plain render a test can run. */
  if (c.actor_name && c.actor_id) {
    const copy = el('button', 'copy-btn custody-id', '⎘');
    copy.type = 'button';
    copy.value = c.actor_id;
    copy.title = 'Copy the account id ' + c.actor_id;
    copy.setAttribute('aria-label', 'Copy the account id of '
      + visibleText(c.actor_name));
    row.appendChild(copy);
  }
  const chip = custodyHashChip(c.action, c.hash_verified);
  if (chip) {
    const flag = el('span', chip[0], chip[1]);
    flag.title = chip[2];
    row.appendChild(flag);
  }
  /* What the row itself records, last, so the chips keep their places. Without it a
     re-acquisition of bytes already held reads like the original ACQUIRED row. */
  const d = c.detail || {};
  const said = c.detail ? custodyDetailText(c.action, d) : '';
  const runs = [['source', d.source_segments], ['authority', d.authority_segments]]
    .filter((x) => x[1] && x[1].length);
  if (said || runs.length) {
    const what = el('span', 'custody-what', said);
    runs.forEach(([label, segs], i) => {
      what.appendChild(el('span', null, (said || i ? ', ' : '') + label + ' '));
      dcpRuns(what, segs);
    });
    row.appendChild(what);
  }
  return row;
}

/** A custody row's own detail as a phrase, '' when it says nothing more
 *  than its action. Pure, so the phrases can be held by a test. */
function custodyDetailText(action, d) {
  const bits = [];
  if (action === 'ACQUIRED') {
    if (d.deduplicated) bits.push('re-acquired: identical bytes were already held');
    if (d.acquisition_method) bits.push('via ' + methodName(d.acquisition_method));
    if (d.acquired_at_stated && d.acquired_at) {
      bits.push('obtained ' + fmtTime(d.acquired_at, true));
    }
    if (Number.isFinite(d.bytes)) bits.push(fmtBytes(d.bytes));
    /* The storage lock's exact end, recorded at lodging: the record that goes to court says how
       long the store refused a delete. */
    if (d.lock_ends_at) bits.push('locked in storage until ' + fmtTime(d.lock_ends_at, true));
  }
  if (action === 'HASH_VERIFIED') {
    if (d.on_read) bits.push('found on a read of the bytes');
    if (d.sha256_ok === false) bits.push('SHA-256 differs');
    if (d.blake3_ok === false) bits.push('BLAKE3 differs');
  }
  /* How attacker markup left: from the sample origin, in the Lab's archive. */
  if (action === 'EXPORTED' && d.via === 'sample_origin') {
    bits.push('produced through the sample origin, in a password-protected archive');
  }
  /* A restore into a new store: bytes that matched every recorded digest, lodged again, under
     the lock that object holds. */
  if (action === 'RESTORED') {
    bits.push('re-lodged from a backup after its bytes matched the recorded digests');
    if (d.lock_ends_at) bits.push('locked in storage until ' + fmtTime(d.lock_ends_at, true));
  }
  /* The case's retention was extended past the lock, and the lock with it. */
  if (action === 'LOCK_EXTENDED') {
    if (d.lock_ends_at) bits.push('locked in storage until ' + fmtTime(d.lock_ends_at, true));
    if (d.previous_lock_ends_at) {
      bits.push('was until ' + fmtTime(d.previous_lock_ends_at, true));
    }
    if (d.case_retention_until) {
      /* Stopped by the deployment's horizon short of the date: the row says so rather than
         claiming it met it. */
      bits.push((d.capped_at_horizon
        ? 'toward the case\'s retention date '
        : 'to meet the case\'s retention date ')
        + fmtDate(d.case_retention_until)
        + (d.capped_at_horizon ? ', as far as one step sets it' : ''));
    }
  }
  return bits.join(', ');
}

export async function uploadEvidence(event) {
  event.preventDefault();
  const errBox = $('ev-error'), okBox = $('ev-result');
  setMsg(errBox, ''); setMsg(okBox, '');
  const file = $('ev-file').files[0];
  const title = $('ev-title').value.trim();
  if (!file) { setMsg(errBox, 'Choose a file to lodge as an exhibit.'); return; }
  if (!title) { setMsg(errBox, 'An exhibit needs a title.'); return; }
  const cap = state.evidencePolicy && state.evidencePolicy.max_bytes;
  if (cap && file.size > cap) {
    /* The server refuses this before reading a byte (413); saying so
       here saves the upload. The server stays the authority: a stale
       policy here changes a sentence, never what is accepted. */
    setMsg(errBox, 'This file is ' + fmtBytes(file.size) + '; this deployment '
      + 'accepts an exhibit up to ' + fmtBytes(cap) + ' and would refuse it. '
      + 'Do not split it: the digest of the whole is what custody attests.');
    return;
  }
  /* Provenance, checked here as well as at the server so the analyst reads the reason beside
     the field. */
  const method = $('ev-method').value;
  const authority = $('ev-authority').value.trim();
  if (method === 'LEGAL' && !authority) {
    setMsg(errBox, 'Legal process needs its authority reference: the warrant, '
      + 'production order or other instrument the material was obtained under.');
    return;
  }
  let acquiredAt = null;
  const acquiredRaw = $('ev-acquired').value;
  if (acquiredRaw) {
    /* Labelled UTC and read as UTC, as "Observed at" is (`observedAtUtc`):
       a datetime-local carries no zone, and `new Date(value)` would read it
       in the browser's. */
    const when = new Date(acquiredRaw + 'Z');
    if (Number.isNaN(when.getTime())) {
      setMsg(errBox, 'Acquired at is not a date and time.');
      return;
    }
    if (when.getTime() > Date.now() + 5 * 60 * 1000) {
      setMsg(errBox, 'Acquired at is in the future. It is when the material '
        + 'was obtained, in UTC.');
      return;
    }
    acquiredAt = when.toISOString();
  }
  const form = new FormData();
  form.append('file', file);
  form.append('title', title);
  form.append('acquisition_method', method);
  form.append('classification', $('ev-class').value);
  if (acquiredAt) form.append('acquired_at', acquiredAt);
  const source = $('ev-source').value.trim();
  if (source) form.append('source_url', source);
  /* Only with Legal process, where the field is offered: a reference
     typed before the method changed is not sent under another method. */
  if (method === 'LEGAL') form.append('authority_ref', authority);
  const description = $('ev-desc').value.trim();
  if (description) form.append('description', description);
  /* An exhibit lodged is in custody for good, so where it went is said even when the answer
     lands after a switch, in a banner naming that case, not in this case's cleared form. */
  const token = caseToken();
  const code = caseCodeNow();
  try {
    const out = await api(cpath('/evidence'), { method: 'POST', form: form });
    if (caseChanged(token)) {
      banner('Exhibit lodged in ' + code, 'sha256 ' + out.sha256 + '. You had '
        + 'moved to another case before the reply arrived, so it is not '
        + 'shown here.', 'warn');
      return;
    }
    setMsg(okBox, 'Lodged. sha256 ' + out.sha256 +
      (out.deduplicated ? '. Identical bytes were already held, so the '
        + 'existing exhibit was reused; this acquisition is its own entry '
        + 'on that exhibit\'s custody record.' : ''));
    for (const id of ['ev-file', 'ev-title', 'ev-desc', 'ev-source',
                      'ev-authority', 'ev-acquired']) {
      $(id).value = '';
    }
    await loadEvidence();
  } catch (err) {
    if (caseChanged(token)) {
      banner('Lodging an exhibit in ' + code + ' failed', failureReason(err));
      return;
    }
    inlineProblem(errBox, err);
  }
}

/** Move the keyboard to the exhibit a jump landed on, once its card is the one that stays. Left
 *  alone when the analyst has already gone somewhere else in the pane. */
function focusExhibitTitle(evidenceId) {
  const at = document.activeElement;
  if (at && at !== document.body && $('pane-evidence').contains(at)
      && at !== $('ev-return-go')) return;
  const title = $('ev-' + evidenceId).querySelector('.ev-title');
  if (!title) return;
  title.tabIndex = -1;
  title.focus({ preventScroll: true });
}

/** What the way back is called: the entity or the tie the jump was made from when it was pressed
 *  in the inspector, otherwise the pane by its caption in the rail. */
function returnName(place) {
  const sel = place.selection;
  if (place.fromInspector && sel) {
    if (sel.kind === 'node') return labelOf(sel.id);
    const e = edgeById(sel.id);
    if (e) return visibleText(e.src_label) + ' → ' + visibleText(e.dst_label);
  }
  return $('tab-' + place.tab).querySelector('.rail-cap').textContent;
}

function rememberReturn() {
  const from = document.activeElement;
  evReturn = {
    tab: state.tab,
    selection: state.selection ? Object.assign({}, state.selection) : null,
    fromInspector: !!from && $('inspector').contains(from),
    control: from,
    paneTop: $('pane-' + state.tab).scrollTop,
    inspectorTop: $('inspector').scrollTop,
    view: { offset: evView.offset, q: evView.q, unbacked: evView.unbacked, only: evView.only },
  };
  $('ev-return-go').textContent = '← Back to ' + returnName(evReturn);
  show($('ev-return'), true);
}

/** Called when another pane is chosen: the way back belongs to one visit. */
export function dropEvidenceReturn() {
  evReturn = null;
  show($('ev-return'), false);
}

/** Back to the claim: the pane, its selection, both scroll positions and the control that was
 *  pressed. The graph's camera was never moved, so it is where it was left. */
function returnFromEvidence() {
  const back = evReturn;
  if (!back) return;
  Object.assign(evView, back.view);
  $('ev-q').value = back.view.q;
  $('ev-unbacked').checked = back.view.unbacked;
  const now = state.selection;
  if (back.selection && !(now && now.kind === back.selection.kind && now.id === back.selection.id)) {
    (back.selection.kind === 'node' ? selectNode : selectEdge)(back.selection.id);
  }
  selectTab(back.tab);   // drops the way back
  $('pane-' + back.tab).scrollTop = back.paneTop;
  $('inspector').scrollTop = back.inspectorTop;
  const target = back.control && back.control.isConnected ? back.control
    : (back.fromInspector ? $('insp-label') : $('tab-' + back.tab));
  target.focus({ preventScroll: true });
}

export function focusEvidence(evidenceId) {
  /* A jump made from inside the register keeps the way back it already has. */
  if (state.tab && state.tab !== 'evidence') rememberReturn();
  if (!$('ev-' + evidenceId)) {
    /* Not on the page on screen: the register is asked for that one exhibit, with "Show every
       exhibit" to go back. */
    evView.only = evidenceId;
    evView.offset = 0;
    /* The filter is not what is on screen now, so it is not left looking
       as if it were; "Show every exhibit" goes back to the whole list. */
    evView.q = '';
    evView.unbacked = false;
    $('ev-q').value = '';
    $('ev-unbacked').checked = false;
  }
  /* Selecting the tab re-reads the page, and that read marks the exhibit when it lands. It is
     marked at once as well when it is already drawn, so the jump does not wait on the network. */
  evFocus = evidenceId;
  selectTab('evidence');
  markFocusedExhibit(evidenceId);
}

/** Registers what this module hooks into the case switch, once every module is loaded. */
export function registerEvidence() {
  onCaseSwitch(() => {
    evSeq += 1;
    evFocus = null;
    dropEvidenceReturn();
    Object.assign(evView, { offset: 0, q: '', unbacked: false, only: null,
                            page: null });
    state.evidenceTotal = 0;
    $('ev-q').value = '';
    $('ev-unbacked').checked = false;
    setMsg($('ev-count'), '');
    show($('ev-pager'), false);
    show($('ev-locks'), false);
    setMsg($('ev-locks-msg'), '');
    /* The provenance typed for the case being left goes with it, as the file and title do: an
       authority reference written into another case's custody record could never be withdrawn. */
    for (const id of ['ev-desc', 'ev-source', 'ev-authority', 'ev-acquired']) {
      $(id).value = '';
    }
  });
}
