/* Deception records: phishing captures, BEC email and vishing calls. */

import {
  $, ApiError, NO_VALUE, TLP, caseChanged, caseToken, clear, copyable, countOf, el, fmtDate,
  fmtTime, onCaseSwitch, opts, setMsg, show, state, visibleText,
} from './core.js';
import { api, cpath } from './api.js';
import { banner, listRefused, refusalText, showLoadFailure } from './failures.js';
import { selectTab } from './cases.js';
import { reduceMotion } from './sociogram.js';
import { loadTriage } from './triage.js';
import { fact, labelChips, renderList } from './shared.js';
import { selectDeceptionSub } from './ops.js';
import { humanBytes } from './samples.js';

/* --- deception: phishing captures, BEC email, vishing calls ------------
 *
 * docs/19. The pane's whole design is one rule applied three times:
 * SHOW WHAT THE ATTACKER CHOSE, MARKED AS SUCH, NEXT TO WHAT THE
 * INFRASTRUCTURE PROVED.
 *
 *  - Every URL is defanged and rendered as text, never as an anchor. A
 *    live href is one mis-click from fetching attacker infrastructure
 *    from this machine, which is a drive-by surface AND tells the actor
 *    the investigation exists.
 *  - No message body is rendered. An HTML email loads remote images; the
 *    tracking pixel fires from this organisation's IP. The extracted plain
 *    text is shown only as the server's defanged runs (`body_segments`),
 *    never from `body_text`, which keeps the sender's live URLs.
 *  - The Received chain is drawn recipient-first with the trust boundary
 *    marked, and every hop below it (further from the recipient) is
 *    greyed and labelled "claimed".
 *  - A screenshot's <img> src is built from an /api/v1/ path and never from a value in the
 *    response; a test enforces it.
 */

function dcpUrl(value) {
  /* No URL is said in words and offers nothing to copy. */
  if (!value) return el('span', 'muted', NO_VALUE);
  /* Defanged, monospaced, and deliberately NOT an anchor. */
  const shown = visibleText(value);
  const span = el('span', 'mono defanged', shown);
  span.title = 'Defanged and non-clickable on purpose. Fetching this from '
    + 'an analyst workstation would announce the investigation.';
  /* Copies the DEFANGED form. That is what belongs in a report, and a
     re-fanged URL on the clipboard is a working link one careless paste
     from a browser. */
  return copyable(span, shown, 'the defanged URL');
}

/* The two detail cards, and which row each one is showing.
 *
 * This is the one way either card opens, so no open path can forget to scroll it into view
 * or to move focus to its heading. `seq` is per open, so a slow reply for the capture opened
 * first cannot land on top of the one opened second; `token` is the case-switch token, so it
 * cannot land under another case's header either. */
const DCP_DETAIL = {
  cap: { box: 'dcp-cap-detail', body: 'dcp-cap-body',
    title: 'dcp-cap-title', blank: 'Capture' },
  eml: { box: 'dcp-eml-detail', body: 'dcp-eml-body',
    title: 'dcp-eml-title', blank: 'Message' },
};

const dcpOpen = { cap: null, eml: null };

let dcpOpenSeq = 0;

function dcpDetailOpen(kind, id, opener) {
  const d = DCP_DETAIL[kind];
  const box = $(d.box);
  const body = $(d.body);
  const heading = $(d.title);
  dcpOpenSeq += 1;
  dcpOpen[kind] = { id, seq: dcpOpenSeq, opener: opener || null };
  clear(body);
  heading.textContent = d.blank;
  show(box, true);
  dcpMarkOpen(kind);
  body.appendChild(el('p', 'muted', 'Loading…'));
  /* Focus without letting it scroll, then scroll on purpose: the card opens below the list,
     usually under the fold, and a focus-driven scroll puts the heading wherever the browser
     likes. `nearest`, because a card holding only "Loading" is too short to bring to the top;
     dcpDetailSettle brings it up once its content has arrived. */
  heading.focus({ preventScroll: true });
  box.scrollIntoView({ block: 'nearest', behavior: reduceMotion ? 'auto' : 'smooth' });
  return { token: caseToken(), seq: dcpOpenSeq };
}

/** The open record's row keeps its first line and its facts; the card below says the rest, once. */
function dcpMarkOpen(kind) {
  const cur = dcpOpen[kind];
  for (const row of $(DCP_LISTS[kind].list).querySelectorAll('[data-record-id]')) {
    const on = !!cur && row.dataset.recordId === cur.id;
    row.classList.toggle('is-open', on);
    if (on) row.setAttribute('aria-current', 'true');
    else row.removeAttribute('aria-current');
  }
}

/** The card's content has arrived: bring its top to the top of the pane,
 *  so what shows is the chain and not the row it was opened from. */
function dcpDetailSettle(kind) {
  $(DCP_DETAIL[kind].box).scrollIntoView({
    block: 'start', behavior: reduceMotion ? 'auto' : 'smooth' });
}

/** Has a newer open, a close or a case switch overtaken this read? */
function dcpDetailStale(kind, ticket) {
  const cur = dcpOpen[kind];
  return caseChanged(ticket.token) || !cur || cur.seq !== ticket.seq;
}

export function dcpDetailClose(kind, restoreFocus) {
  const d = DCP_DETAIL[kind];
  const was = dcpOpen[kind];
  dcpOpen[kind] = null;
  dcpMarkOpen(kind);
  show($(d.box), false);
  /* Emptied, not only hidden: a hidden card still holding case A's
     infrastructure is one `show()` away from presenting it as case B's. */
  clear($(d.body));
  $(d.title).textContent = d.blank;
  if (restoreFocus && was && was.opener && was.opener.isConnected) {
    was.opener.focus();
  }
}

/** A reload that no longer returns the open row closes its card. */
function dcpDetailKeepIfListed(kind, rows) {
  const cur = dcpOpen[kind];
  if (cur && !rows.some((r) => r.id === cur.id)) dcpDetailClose(kind);
}

/* The three lists and the empty-state line each one rests on. `blank` is
   index.html's own text (a test holds the two equal): a refusal writes
   over that line, and the next case's successful load has to put it back
   or a case with no captures would go on saying "needs evidence.read". */
/* Each empty state says how records arrive, so a new case's pane looks empty rather than
   broken. */
const DCP_LISTS = {
  cap: { list: 'dcp-cap-list', empty: 'dcp-cap-empty',
    counts: 'dcp-cap-counts', blank: 'No captures recorded. Record one above, or send one to the ingest API.',
    noun: ['capture', 'captures'] },
  eml: { list: 'dcp-eml-list', empty: 'dcp-eml-empty',
    counts: 'dcp-eml-counts', blank: 'No messages recorded. Upload one above, or send one to the ingest API.',
    noun: ['message', 'messages'] },
  call: { list: 'dcp-call-list', empty: 'dcp-call-empty',
    counts: 'dcp-call-counts', blank: 'No calls recorded. Record one above, or send one to the ingest API.',
    noun: ['call', 'calls'] },
};

/** A list with nothing in it and nothing claimed about it: no rows, no
 *  count, and no "No captures recorded." either, because until the new
 *  case's read returns nobody knows that (invariant 12). */
function dcpListReset(kind) {
  const d = DCP_LISTS[kind];
  clear($(d.list));
  $(d.counts).textContent = '';
  $(d.empty).textContent = d.blank;
  $(d.empty).classList.remove('pending', 'refused');
  show($(d.empty), false);
}

/** A read came back: its rows, its count, and the resting empty line. */
function dcpListRender(kind, rows, build) {
  const d = DCP_LISTS[kind];
  $(d.counts).textContent = rows.length + ' '
    + d.noun[rows.length === 1 ? 0 : 1];
  $(d.empty).textContent = d.blank;
  renderList(d.list, d.empty, rows, build);
  if (DCP_DETAIL[kind]) dcpMarkOpen(kind);
}

/* Free text as the server's defanged runs (`defang_text`), each URL run
 * marked the way the URL list marks one, so a reader can tell the
 * defanger's characters from the writer's. `room` caps the characters
 * drawn; the return says whether anything was cut, so the caller can say
 * so (invariant 12). The one way this pane draws typed text that may hold
 * a link: the email body and the analysts' notes both come through here. */
export function dcpRuns(parent, runs, room) {
  let left = room === undefined ? Infinity : room;
  let cut = false;
  for (const run of runs) {
    if (left <= 0) { cut = true; break; }
    const whole = visibleText(run.text);
    const text = whole.slice(0, left);
    if (text.length < whole.length) cut = true;
    left -= text.length;
    if (run.defanged) {
      const span = el('span', 'defanged', text);
      span.title = 'Defanged by this system, not by the writer.';
      parent.appendChild(span);
    } else {
      parent.appendChild(document.createTextNode(text));
    }
  }
  return cut;
}

/* An analyst's note on a capture or a call, labelled and attributed: a note is a person's
 * statement, not the system's, so it is drawn apart from the `.why` lines.
 *
 * Drawn from `note_segments` and never from `note`: an analyst recording what the victim
 * clicked pastes the link, and every URL in this pane is defanged. */
function dcpNote(runs, author, when) {
  if (!runs || !runs.length) return null;
  const box = el('div', 'analyst-note');
  const head = el('p', 'analyst-note-head');
  head.appendChild(el('span', 'fact-k', 'Analyst note'));
  const by = author ? 'by ' + visibleText(author) : 'author not recorded';
  const at = when ? fmtTime(when) : '';
  head.appendChild(el('span', 'muted small', at ? by + ', ' + at : by));
  box.appendChild(head);
  const text = el('p', 'analyst-note-text');
  dcpRuns(text, runs);
  box.appendChild(text);
  return box;
}

/* ── across the three channels ────────────────────────────────────────────
 *
 * One actor can run a phishing kit, a BEC mail and a spoofed call from one VPS. Each record
 * carries `also_seen` from the server (computed over what this reader may see), drawn as
 * "also seen in" lines whose buttons open the other record, and `proposable`, the INFRA and
 * LURE entities its durable fields can propose into Triage. A value the sender typed is
 * marked as such. */
const DCP_SUBTAB = { capture: 'captures', email: 'emails', call: 'calls' };

let dcpPendingCall = null;

/** Open another record of this case: its sub-tab, then the record. A call
 *  has no card of its own, so its row is brought into view and focused
 *  once the list has loaded (`loadDeceptionCalls`). An email jump clears
 *  the Reply-To filter, which would otherwise hide the very message asked
 *  for and close its card on the list's reload. */
function dcpJump(channel, id) {
  if (channel === 'email') $('dcp-divergent').checked = false;
  if (channel === 'call') dcpPendingCall = id;
  if (selectDeceptionSub) selectDeceptionSub(DCP_SUBTAB[channel]);
  if (channel === 'capture') openCapture(id, null);
  if (channel === 'email') openDeceptionEmail(id, null);
}

/* ── deception records in case search ────────────────────────────────────
 *
 * The Search pane asks `/deception/search` beside its own columns, so an address finds the
 * phishing page, the message or the call it sat on, and lists those records under them; a
 * click opens the record here. It keeps its own sequence number and case token, so a reply
 * for a search the analyst replaced, or a case they left, is dropped as the columns' are. */
let dcpSearchSeq = 0;

const DCP_SEARCH_TITLE = { capture: 'Web capture', email: 'Email', call: 'Call' };

export function clearDeceptionSearch() {
  dcpSearchSeq += 1;
  const box = $('search-deception');
  if (box) clear(box);
}

export async function searchDeceptionRecords(q) {
  const box = $('search-deception');
  if (!box) return;
  const token = caseToken();
  const seq = ++dcpSearchSeq;
  clear(box);
  box.appendChild(el('p', 'help', 'Searching…'));
  let page;
  try {
    page = await api(cpath('/deception/search?limit=50&q=' + encodeURIComponent(q)));
  } catch (err) {
    if (caseChanged(token) || seq !== dcpSearchSeq) return;
    clear(box);
    box.appendChild(el('p', 'empty', refusalText(err,
      'Deception records need evidence.read on this case.')));
    return;
  }
  if (caseChanged(token) || seq !== dcpSearchSeq) return;
  clear(box);
  const hits = (page && page.hits) || [];
  if (page && page.too_short) {
    box.appendChild(el('p', 'empty', 'Deception records are searched from '
      + 'three characters up.'));
    return;
  }
  if (!hits.length) {
    box.appendChild(el('p', 'empty', 'No web capture, message or call in this '
      + 'case carries a host, address or URL containing that.'));
    return;
  }
  const total = Number.isFinite(page.total) ? page.total : hits.length;
  box.appendChild(el('p', 'hit-count', hits.length < total
    ? 'Showing ' + hits.length + ' of ' + countOf(total, 'record', 'records')
      + ', whole-value matches first. Narrow the query to reach the rest.'
    : countOf(total, 'record', 'records') + ', whole-value matches first.'));
  for (const hit of hits) box.appendChild(dcpSearchHit(hit));
}

/** One record as a hit: what it is, what matched and where, and when. The
 *  values are the defanged forms: this is the Deception pane's material,
 *  under its promise that no URL on screen is live. */
function dcpSearchHit(hit) {
  const b = el('button', 'hit');
  b.type = 'button';
  const main = el('span', 'hit-main');
  main.appendChild(el('span', 'hit-label', (DCP_SEARCH_TITLE[hit.channel]
    || hit.channel_words) + ': ' + visibleText(hit.label)));
  for (const m of hit.matches || []) {
    main.appendChild(el('span', 'hit-via', visibleText(m.value_defanged)
      + ' (' + m.where + (m.claimed ? ', as the sender gave it' : '') + ')'));
  }
  b.appendChild(main);
  if (hit.at) b.appendChild(el('span', 'hit-when', fmtTime(hit.at)));
  b.title = 'Open this ' + hit.channel_words + ' in Deception';
  b.addEventListener('click', () => {
    selectTab('deception');
    dcpJump(hit.channel, hit.id);
  });
  return b;
}

function dcpAlsoSeen(row) {
  const seen = row.also_seen || [];
  if (!seen.length) return null;
  const box = el('div', 'also-seen');
  box.appendChild(el('p', 'fact-k', 'Also seen in this case'));
  for (const s of seen) {
    const line = el('p', 'also-seen-line');
    /* The defanged form, and that is what is copied: see `copyable`. */
    line.appendChild(copyable(el('span', 'mono', visibleText(s.value_defanged)),
      s.value_defanged, s.kind === 'ip' ? 'the address' : 'the host'));
    line.appendChild(el('span', 'muted small', 'here: ' + s.here
      + (s.here_claimed ? ' (as the sender gave it)' : '')));
    line.appendChild(el('span', 'muted small', 'also in'));
    for (const o of s.elsewhere) {
      const go = el('button', 'btn small also-seen-go', o.channel_words
        + ', ' + o.where + (o.claimed ? ' (as the sender gave it)' : ''));
      go.type = 'button';
      go.title = 'Open that ' + o.channel_words;
      go.addEventListener('click', () => dcpJump(o.channel, o.id));
      line.appendChild(go);
    }
    box.appendChild(line);
  }
  return box;
}

const DCP_NODE_WORDS = { INFRA: 'Infrastructure', LURE: 'Lure' };

/** The record's proposals, each with its reason and a Propose button.
 *  `kind` is the path segment (`captures`, `emails`, `calls`). The server
 *  derives the entity from the stored record; the button names only its
 *  key. Nothing reaches the graph until somebody accepts it in Triage. */
function dcpProposeBar(kind, row) {
  const cands = row.proposable || [];
  if (!cands.length) return null;
  const box = el('details', 'propose-bar');
  box.appendChild(el('summary', null, 'Propose to the graph ('
    + countOf(cands.length, 'suggestion', 'suggestions') + ')'));
  box.appendChild(el('p', 'help', 'Each goes to Triage as a suggestion.'));
  for (const c of cands) {
    const line = el('div', 'selector-row');
    line.appendChild(el('span', 'chip', DCP_NODE_WORDS[c.node_type] || c.node_type));
    line.appendChild(el('span', 'mono', visibleText(c.label_defanged || c.label)));
    line.appendChild(el('span', 'muted small', c.why));
    const out = el('span', 'muted small');
    /* `case-write`: a proposal is case content, refused on a read-only case. */
    const go = el('button', 'btn small case-write', 'Propose');
    go.type = 'button';
    go.addEventListener('click', async () => {
      go.disabled = true;
      let r;
      try {
        r = await api(cpath('/deception/' + kind + '/'
          + encodeURIComponent(row.id) + '/propose'), {
          method: 'POST', json: { key: c.key },
        });
      } catch (err) {
        out.textContent = refusalText(err, 'Proposing needs evidence.upload '
          + 'on this case.');
        go.disabled = false;
        return;
      }
      out.textContent = r.created ? 'Queued for review in Triage.'
        : (r.state === 'IN_GRAPH' ? 'Already an entity in this case.'
          : 'Already proposed (' + String(r.state || '').toLowerCase() + ').');
      /* The Triage badge learns that work arrived. */
      if (r.created) loadTriage();
    });
    line.appendChild(go);
    line.appendChild(out);
    box.appendChild(line);
  }
  return box;
}

/* A failed deception load must not leave the previous case's rows on screen, under the new
 * case's header and TLP chip. A 403 is the likely path, not the rare one: all three
 * endpoints gate on `evidence.read`. No third state is needed, unlike the graph's UNKNOWN: an
 * empty list plus a named refusal already says "not known".
 */
function deceptionLoadFailed(err, kind, rowFn, need, retry) {
  const d = DCP_LISTS[kind];
  /* Clear BEFORE reporting. Reporting first and returning is exactly how
     the stale rows survived. */
  renderList(d.list, d.empty, [], rowFn);
  /* A stale "12 captures" is the same lie in miniature. */
  $(d.counts).textContent = '';
  /* The open detail card belongs to a row that is no longer on screen.
     Calls have no detail card. */
  if (DCP_DETAIL[kind]) dcpDetailClose(kind);
  /* "needs evidence.read" only for a refusal: a 503 is not a permission the analyst lacks. */
  if (err instanceof ApiError && err.status === 403) {
    listRefused(d.empty, refusalText(err, need));
    return;
  }
  showLoadFailure(d.empty, 'The ' + d.noun[1] + ' list', err, retry);
}

/* Each loader drops a reply that a case switch overtook. "Loading" goes in the count first,
   because after a switch the list is empty on purpose (dcpListReset) and an empty list with
   no word beside it reads as a case with nothing in it. */
export async function loadCaptures() {
  if (!state.caseId) return;
  const token = caseToken();
  $('dcp-cap-counts').textContent = 'Loading…';
  let data;
  try {
    data = await api(cpath('/deception/captures'));
  } catch (err) {
    if (caseChanged(token)) return;
    deceptionLoadFailed(err, 'cap', captureRow, 'Reading deception captures '
      + 'needs evidence.read on this case.', loadCaptures);
    return;
  }
  if (caseChanged(token)) return;
  const rows = data.captures || [];
  dcpListRender('cap', rows, captureRow);
  dcpDetailKeepIfListed('cap', rows);
}

/** The hop a capture ended on: where the kit was actually served from. */
function lastHop(c) {
  const hops = c.hops || [];
  return hops.length ? hops[hops.length - 1] : null;
}

function captureRow(c) {
  const card = el('div', 'card row-card');
  card.dataset.captureId = c.id;
  card.dataset.recordId = c.id;
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-glyph', '⚑'));
  head.appendChild(dcpUrl(c.requested_url_defanged));
  if (c.is_live === false) head.appendChild(el('span', 'chip', 'dead'));
  if (c.is_live === true) head.appendChild(el('span', 'chip bad', 'live'));
  if (c.submitted_input) {
    /* Named for who submitted: "input submitted" alone reads as a statement about the victim,
       and its absence as "the victim typed nothing". */
    const chip = el('span', 'chip bad', 'analyst submitted input');
    chip.title = 'An analyst entered credentials or other input into this '
      + 'page under a recorded authority (legal item L5). It says nothing '
      + 'about what the victim entered.';
    head.appendChild(chip);
  }
  head.appendChild(labelChips(c));
  card.appendChild(head);

  const facts = el('div', 'facts');
  facts.appendChild(fact('method', c.capture_method));
  facts.appendChild(fact('status', c.http_status));
  facts.appendChild(fact('captured',
    fmtTime(c.captured_at)));
  if (c.tls_spki_sha256) {
    const f = fact('TLS key', c.tls_spki_sha256.slice(0, 12) + '…');
    f.title = 'The certificate public-key hash. Phishing infrastructure '
      + 'rotates domains constantly and keys rarely, so this outlives the '
      + 'domain and is the durable identifier for pivoting.';
    facts.appendChild(f);
  }
  /* Where the page was served from, and in which network: the hosting ASN is a durable web
     identifier (docs/19). */
  const end = lastHop(c);
  if (end && end.resolved_ip) {
    facts.appendChild(fact('served from', end.resolved_ip
      + (end.asn ? ', AS' + end.asn : '')));
  }
  if (!c.egress_profile_id
      && !['ANALYST_UPLOAD', 'VICTIM_SUPPLIED', 'PASSIVE_FEED']
        .includes(c.capture_method)) {
    facts.appendChild(fact('egress', 'undeclared', 'muted'));
  }
  card.appendChild(facts);

  if (c.final_url_defanged
      && c.final_url_defanged !== c.requested_url_defanged) {
    const p = el('p', 'why');
    p.appendChild(el('span', 'fact-k', 'redirected to'));
    p.appendChild(dcpUrl(c.final_url_defanged));
    card.appendChild(p);
  }
  const note = dcpNote(c.note_segments, c.captured_by_name, c.captured_at);
  if (note) card.appendChild(note);
  const seen = dcpAlsoSeen(c);
  if (seen) card.appendChild(seen);
  const propose = dcpProposeBar('captures', c);
  if (propose) card.appendChild(propose);
  const open = el('button', 'btn subtle', 'Open');
  open.type = 'button';
  open.setAttribute('aria-controls', 'dcp-cap-detail');
  open.addEventListener('click', () => openCapture(c.id, open));
  card.appendChild(open);
  return card;
}

async function openCapture(id, opener) {
  const ticket = dcpDetailOpen('cap', id, opener);
  const body = $('dcp-cap-body');
  let c;
  try {
    c = await api(cpath('/deception/captures/' + encodeURIComponent(id)));
  } catch (err) {
    if (dcpDetailStale('cap', ticket)) return;
    clear(body);
    body.appendChild(el('p', 'msg bad', refusalText(err,
      'Reading a capture needs evidence.read.')));
    return;
  }
  if (dcpDetailStale('cap', ticket)) return;
  clear(body);
  $('dcp-cap-title').textContent = 'Capture ' + id.slice(0, 8);

  /* First, because it is the context the rest is read in: in the demo it
     is the only record that the victim had already entered credentials. */
  const note = dcpNote(c.note_segments, c.captured_by_name, c.captured_at);
  if (note) body.appendChild(note);

  /* The screenshot. The src is an API path built HERE from the capture
     id; nothing out of the response body reaches it. The endpoint
     re-derives the content type from the magic bytes and refuses anything
     that is not a raster image, so a DOM mislabelled image/png cannot
     arrive here. */
  if (c.screenshot_evidence_id) {
    const shot = el('img', 'capture-shot');
    shot.src = '/api/v1/cases/' + encodeURIComponent(state.caseId)
      + '/deception/captures/' + encodeURIComponent(id) + '/screenshot';
    shot.alt = 'Screenshot of the captured page';
    shot.loading = 'lazy';
    shot.referrerPolicy = 'no-referrer';
    body.appendChild(shot);
  } else {
    body.appendChild(el('p', 'muted', 'No screenshot on this capture.'));
  }

  if (c.dom_evidence_id) {
    const note = el('p', 'why');
    note.textContent = 'The page DOM is held as evidence and is not shown. '
      + 'It is attacker-authored code, so it is download-only from the '
      + 'separate sample origin.';
    body.appendChild(note);
  }

  const facts = el('div', 'facts');
  facts.appendChild(fact('method', c.capture_method));
  facts.appendChild(fact('tool', c.capture_tool));
  facts.appendChild(fact('status', c.http_status));
  /* The kit wrote the title, so it is read defanged like every other
     string the attacker authored. */
  facts.appendChild(fact('title',
    visibleText(c.page_title_defanged || 'not recorded')));
  body.appendChild(facts);

  /* The certificate and the other identifiers that outlive the domain. The issue date, read
     against the case's first lure, is one of the two strongest phishing signals docs/19
     names: a certificate issued days before the first message is infrastructure built for
     the job. The favicon hash is the standard clustering pivot for phishing kits. */
  if (c.tls_subject || c.tls_spki_sha256 || c.tls_not_before || c.favicon_hash) {
    const tls = el('div', 'card sub-card');
    tls.appendChild(el('h3', 'h-xs', 'TLS certificate and page identifiers'));
    const tf = el('div', 'facts');
    tf.appendChild(fact('subject', visibleText(c.tls_subject || NO_VALUE)));
    tf.appendChild(fact('issuer', visibleText(c.tls_issuer || NO_VALUE)));
    tf.appendChild(fact('issued', fmtDate(c.tls_not_before)));
    tf.appendChild(fact('not after', fmtDate(c.tls_not_after)));
    tls.appendChild(tf);
    const age = certificateAge(c);
    if (age) tls.appendChild(el('p', 'why', age));
    if (c.tls_spki_sha256) {
      const line = el('div', 'hash-line');
      line.appendChild(el('span', 'fact-k', 'key hash'));
      const k = el('code', 'mono selectable', c.tls_spki_sha256);
      k.title = 'SPKI SHA-256: pivot on this, not the domain.';
      line.appendChild(copyable(k, c.tls_spki_sha256, 'the TLS key hash'));
      tls.appendChild(line);
    }
    if (c.favicon_hash) {
      const line = el('div', 'hash-line');
      line.appendChild(el('span', 'fact-k', 'favicon hash'));
      const k = el('code', 'mono selectable', visibleText(c.favicon_hash));
      k.title = 'The favicon\'s MMH3 hash, the usual way phishing kits are '
        + 'clustered. Weak on its own: a stock framework icon is shared by '
        + 'thousands of unrelated sites.';
      line.appendChild(copyable(k, c.favicon_hash, 'the favicon hash'));
      tls.appendChild(line);
    }
    body.appendChild(tls);
  }

  const hops = c.hops || [];
  if (hops.length) {
    const chain = el('div', 'card sub-card');
    chain.appendChild(el('h3', 'h-xs',
      'Redirect chain (' + countOf(hops.length, 'hop', 'hops') + ')'));
    for (const h of hops) {
      const row = el('p', 'hop-row');
      row.appendChild(el('span', 'fact-k', String(h.seq)));
      row.appendChild(dcpUrl(h.url_defanged));
      if (h.http_status) {
        row.appendChild(el('span', 'chip', String(h.http_status)));
      }
      if (h.resolved_ip) {
        row.appendChild(el('span', 'mono small', h.resolved_ip));
      }
      /* The hosting network and the server's own banner, per hop: the
         landing page and the redirector sitting in the sending VPS's AS
         is a finding. */
      if (h.asn) {
        const as = el('span', 'chip subtle', 'AS' + h.asn);
        as.title = 'The autonomous system the address was routed in when '
          + 'captured: which network hosted this hop.';
        row.appendChild(as);
      }
      if (h.server_header_defanged) {
        row.appendChild(el('span', 'muted small',
          'server ' + visibleText(h.server_header_defanged)));
      }
      if (h.hop_kind) row.appendChild(el('span', 'chip subtle', h.hop_kind));
      chain.appendChild(row);
    }
    body.appendChild(chain);
  }

  if (c.submitted_input) {
    const l5 = el('p', 'msg bad');
    l5.textContent = 'An analyst submitted input to this page. Authority: '
      + (c.submission_authority_ref || '(not recorded)');
    body.appendChild(l5);
  }
  const seen = dcpAlsoSeen(c);
  if (seen) body.appendChild(seen);
  const propose = dcpProposeBar('captures', c);
  if (propose) body.appendChild(propose);
  dcpDetailSettle('cap');
}

/** Whole days from one instant or UTC day to another. */
function daysBetween(from, to) {
  const a = new Date(from).getTime();
  const b = new Date(to).getTime();
  if (!Number.isFinite(a) || !Number.isFinite(b)) return null;
  return Math.round((b - a) / 86400000);
}

/* Which time dated the first lure (`DeceptionService.first_lure`): the
 * recipient relay's Received time, when it was recorded here, or when the
 * network says the call started. */
const LURE_BASIS_WORDS = {
  received: 'received',
  recorded: 'recorded',
  started: 'placed',
};

/** The certificate's issue date in words: against the case's first lure,
 *  and its age when the page was captured. */
function certificateAge(c) {
  if (!c.tls_not_before) return null;
  const parts = [];
  const lure = c.first_lure;
  if (lure) {
    const d = daysBetween(c.tls_not_before, lure.at);
    /* Dated by what infrastructure recorded, never by the sender's Date header, and the words
       say which time it was. */
    const how = LURE_BASIS_WORDS[lure.basis] || 'of';
    const when = 'the first lure in this case (the ' + lure.channel_words
      + ' ' + how + ' ' + fmtDate(lure.at) + ')';
    if (d === 0) parts.push('issued the same day as ' + when);
    else if (d > 0) parts.push('issued ' + countOf(d, 'day', 'days') + ' before ' + when);
    else if (d !== null) parts.push('issued ' + countOf(-d, 'day', 'days') + ' after ' + when);
  }
  const age = daysBetween(c.tls_not_before, c.captured_at);
  if (age !== null && age >= 0) {
    parts.push(countOf(age, 'day', 'days') + ' old when captured');
  }
  if (!parts.length) return null;
  const text = parts.join(', ');
  return text.charAt(0).toUpperCase() + text.slice(1) + '.';
}

export async function loadDeceptionEmails() {
  if (!state.caseId) return;
  const token = caseToken();
  $('dcp-eml-counts').textContent = 'Loading…';
  let data;
  try {
    data = await api(cpath('/deception/emails')
      + ($('dcp-divergent').checked ? '?divergent_only=true' : ''));
  } catch (err) {
    if (caseChanged(token)) return;
    deceptionLoadFailed(err, 'eml', emailRow, 'Reading deception messages '
      + 'needs evidence.read on this case.', loadDeceptionEmails);
    return;
  }
  if (caseChanged(token)) return;
  const rows = data.emails || [];
  dcpListRender('eml', rows, emailRow);
  dcpDetailKeepIfListed('eml', rows);
}

/* A message, split the way a call is split: what the sender typed (display name, From,
 * Reply-To) marked as such, next to what the infrastructure proved, such as the host the
 * recipient's own relay saw connect (docs/19's "first trusted Received hop"). The same three
 * builders draw the row and the top of the detail card, so the two cannot drift apart. */
function emailSignalChips(m) {
  const chips = [];
  if (m.from_replyto_divergent) {
    const chip = el('span', 'chip bad', 'From != Reply-To');
    chip.title = 'A reply to this message goes somewhere other than where '
      + 'it claims to be from. The classic BEC tell.';
    chips.push(chip);
  }
  if (m.reply_to_is_freemail) {
    chips.push(el('span', 'chip bad', 'free-mail reply'));
  }
  if (m.from_returnpath_divergent) {
    /* Amber, not red: bulk mail sent through a provider diverges here
       legitimately, so this is a signal to weigh and not the tell that
       From != Reply-To is. */
    const chip = el('span', 'chip warn', 'From != Return-Path');
    chip.title = 'The envelope sender the receiving server recorded is at a '
      + 'different domain from the From: header. Ordinary for mail sent '
      + 'through a bulk provider; in a message claiming to be from a '
      + 'colleague it means the From: was not the sending system’s.';
    chips.push(chip);
  }
  if (m.display_name_impersonates) {
    const chip = el('span', 'chip bad',
      'impersonates ' + visibleText(m.display_name_impersonates));
    chip.title = 'Recorded by the analyst who filed this message: the party '
      + 'the display name imitates. An analyst’s reading of the lure, '
      + 'not something the headers prove.';
    chips.push(chip);
  }
  return chips;
}

function emailSaw(m) {
  const shown = el('div', 'card sub-card presented-block');
  shown.appendChild(el('h3', 'h-xs', 'What the recipient saw'));
  /* Display name and address are two facts, never concatenated.
     "Jane Okafor, CFO <attacker@evil.example>" read as one string is
     exactly how a display name gets mistaken for an identity. */
  const f = el('div', 'facts');
  if (m.header_from_display_defanged) {
    f.appendChild(fact('display name',
      visibleText(m.header_from_display_defanged)));
  }
  f.appendChild(fact('from', visibleText(m.header_from || 'not present')));
  if (m.header_reply_to) {
    f.appendChild(fact('reply-to', visibleText(m.header_reply_to)));
  }
  const to = m.header_to || [];
  if (to.length) f.appendChild(fact('to', to.map(visibleText).join(', ')));
  const cc = m.header_cc || [];
  if (cc.length) f.appendChild(fact('cc', cc.map(visibleText).join(', ')));
  if (m.date_header) {
    const d = fact('date', fmtTime(m.date_header));
    d.title = 'The Date: header the sender wrote, shown in UTC. The time the '
      + 'recipient’s relay observed is under what the infrastructure '
      + 'proved.';
    f.appendChild(d);
  }
  /* The defanged form only. The kit writes the Message-ID, and
     `<a@pay.evil.example/verify>` gives a "host" with a path, which every
     chat client links. */
  if (m.message_id_domain_defanged) {
    const k = fact('message-id host', visibleText(m.message_id_domain_defanged));
    k.title = 'The domain in the Message-ID. Generated by the sending kit, '
      + 'so it fingerprints the kit and never the sender.';
    f.appendChild(k);
  }
  const warn = el('span', 'chip bad', 'attacker-chosen');
  warn.title = 'Every header here was written by whoever sent the message. '
    + 'The display name and From are the lure; none of them is an identity.';
  f.appendChild(warn);
  shown.appendChild(f);
  return shown;
}

function emailProved(m) {
  const real = el('div', 'card sub-card durable-block');
  real.appendChild(el('h3', 'h-xs', 'What the infrastructure proved'));
  const f = el('div', 'facts');
  const origin = m.sending_host;
  if (origin) {
    /* The HELO name is the sender's choice, recorded as given, so it is read in its defanged
       form like every other string the sender wrote: an EHLO name can carry a path. */
    const where = [origin.host_defanged ? visibleText(origin.host_defanged)
      : null, origin.ip].filter(Boolean).join(' ');
    const host = fact('sending host', where || 'not recorded');
    /* "Below it, further from the recipient": the chain is drawn hop 0 first, so "above"
       would point at the organisation's own hops. */
    host.title = 'Received hop ' + origin.seq + ': the host that connected to '
      + visibleText(origin.observed_by_defanged || 'the recipient’s relay')
      + ', written by that relay. Every hop below it in the chain, further '
      + 'from the recipient, is a claim; this line is an observation.';
    f.appendChild(host);
    if (origin.boundary_confirmed !== true) {
      /* Unknown is said as unknown (invariant 12). At hop 0 the stored
         chain cannot tell a configured single-MX estate from the parser's
         default, and in the default case this host can be the recipient's
         OWN internal relay. */
      const chip = el('span', 'chip warn', 'boundary not confirmed');
      chip.title = 'The trust boundary is hop 0, which is also where it '
        + 'falls when nobody has named the recipient’s mail servers '
        + '(NOCTORNAL_TRUSTED_MTA_HOSTS). If none were named, this host may '
        + 'be the recipient’s own relay rather than the sender.';
      f.appendChild(chip);
    }
    if (origin.received_at) {
      f.appendChild(fact('received', fmtTime(origin.received_at)));
    }
  } else {
    f.appendChild(fact('sending host', 'no Received chain', 'muted'));
  }
  if (m.envelope_from) {
    f.appendChild(fact('envelope from', visibleText(m.envelope_from)));
  }
  if (m.header_return_path) {
    const rp = fact('return-path', visibleText(m.header_return_path));
    rp.title = 'Written by the receiving server from the SMTP envelope. It '
      + 'is authenticated only where SPF passed for its domain.';
    f.appendChild(rp);
  }
  if ((m.envelope_from || m.header_return_path) && m.spf_result !== 'PASS') {
    /* The relay recorded the envelope sender faithfully, but the sender chose it, and only a
       passing SPF check ties it to its domain. Said on the face of the block, because in a
       block headed "proved" a bounce domain that failed SPF would read as proven. */
    const spf = m.spf_result || 'not checked';
    const chip = el('span', 'chip warn', 'envelope unauthenticated: SPF '
      + spf);
    chip.title = 'The receiving server recorded this envelope sender as the '
      + 'sending system gave it. Without a passing SPF check for its '
      + 'domain it is the sender’s claim, observed, and not proof of where '
      + 'the message came from.';
    f.appendChild(chip);
  }
  real.appendChild(f);

  const auth = el('div', 'facts');
  auth.appendChild(authChip('SPF', m.spf_result));
  auth.appendChild(authChip('DKIM', m.dkim_result));
  auth.appendChild(authChip('DMARC', m.dmarc_result));
  if (recordedBeforeStamp(m)) {
    const legacy = el('span', 'chip warn', 'recorded before the mail stamp');
    legacy.title = 'These results were recorded before this deployment read '
      + 'only stamped headers, on where the header sat in the message. The '
      + 'sender may have written them.';
    auth.appendChild(legacy);
  }
  if (m.dkim_domain) {
    const d = fact('authenticated', m.dkim_domain);
    d.title = 'DKIM PASSED for this domain: the only cryptographically '
      + 'authenticated field in an email.';
    auth.appendChild(d);
  }
  real.appendChild(auth);
  return real;
}

function emailRow(m) {
  const card = el('div', 'card row-card');
  card.dataset.recordId = m.id;
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-glyph', '✉'));
  /* `subject_defanged`, never `subject`: the sender wrote it, and a lure
     links from the subject line as readily as from the body. */
  head.appendChild(el('span', 'row-title',
    visibleText(m.subject_defanged || '(no subject)')));
  for (const chip of emailSignalChips(m)) head.appendChild(chip);
  head.appendChild(labelChips(m));
  card.appendChild(head);

  card.appendChild(emailSaw(m));
  card.appendChild(emailProved(m));

  if ((m.parse_gaps || []).length) {
    const gaps = el('p', 'why gaps',
      m.parse_gaps.length + ' parse gap'
      + (m.parse_gaps.length === 1 ? '' : 's'));
    gaps.title = m.parse_gaps.map((g) => g.step + ': ' + g.reason).join('\n');
    card.appendChild(gaps);
  }
  const seen = dcpAlsoSeen(m);
  if (seen) card.appendChild(seen);
  const propose = dcpProposeBar('emails', m);
  if (propose) card.appendChild(propose);
  const open = el('button', 'btn subtle', 'Open');
  open.type = 'button';
  open.setAttribute('aria-controls', 'dcp-eml-detail');
  open.addEventListener('click', () => openDeceptionEmail(m.id, open));
  card.appendChild(open);
  return card;
}

/* A verdict with no basis was stored before 0197, under the positional rule a sender can satisfy
   (docs/19 section 2.1). */
function recordedBeforeStamp(m) {
  return Boolean(m.spf_result || m.dkim_result || m.dmarc_result) && !m.auth_basis;
}

function authChip(name, result) {
  const wrap = el('span', 'fact');
  wrap.appendChild(el('span', 'fact-k', name));
  if (!result) {
    /* Invariant 12 on screen: "nobody checked" and "it failed" must not
       look the same. */
    const chip = el('span', 'chip subtle', 'not checked');
    /* A header the sender may have written is not a verdict, so it is kept and not read; the
       parse gaps say so. Only a header this deployment's mail server stamped is read (docs/19
       section 2.1). */
    chip.title = 'No Authentication-Results header that this deployment\'s '
      + 'own mail server stamped said anything about ' + name + ': the '
      + 'message carries no valid mail stamp, or no stamp key is configured. '
      + 'That is an absence, not a failure.';
    wrap.appendChild(chip);
    return wrap;
  }
  /* Only FAIL and SOFTFAIL are adverse. TEMPERROR means the receiving MTA could not complete
     the check (a DNS timeout at delivery), PERMERROR that the published record is malformed,
     NONE that the domain publishes no policy: none is the mail failing authentication, and
     painting them red would report an inconclusive check as an adverse result. */
  const adverse = result === 'FAIL' || result === 'SOFTFAIL';
  const inconclusive = result === 'TEMPERROR' || result === 'PERMERROR';
  const chip = el('span',
    'chip ' + (result === 'PASS' ? 'good' : adverse ? 'bad'
      : inconclusive ? 'warn' : 'subtle'),
    result);
  chip.title = result === 'PASS'
    ? name + ' passed.'
    : adverse
      ? name + ' FAILED: the check ran and the message did not pass.'
      : inconclusive
        ? name + ' could not be completed by the receiving MTA (' + result
          + '). This is not a failure and not a pass: it is unknown.'
        : name + ' returned ' + result + ': no policy or no verdict. '
          + 'An absence, not a failure.';
  wrap.appendChild(chip);
  return wrap;
}

async function openDeceptionEmail(id, opener) {
  const ticket = dcpDetailOpen('eml', id, opener);
  const body = $('dcp-eml-body');
  let m;
  try {
    m = await api(cpath('/deception/emails/' + encodeURIComponent(id)));
  } catch (err) {
    if (dcpDetailStale('eml', ticket)) return;
    clear(body);
    body.appendChild(el('p', 'msg bad', refusalText(err,
      'Reading a message needs evidence.read.')));
    return;
  }
  if (dcpDetailStale('eml', ticket)) return;
  clear(body);
  $('dcp-eml-title').textContent = visibleText(m.subject_defanged || 'Message');

  /* The row's signals again, at the top of the card: once the card is
     scrolled into view its row is usually off screen. */
  const signals = emailSignalChips(m);
  if (signals.length) {
    const line = el('div', 'chips');
    for (const chip of signals) line.appendChild(chip);
    body.appendChild(line);
  }
  body.appendChild(emailSaw(m));
  body.appendChild(emailProved(m));

  const hops = m.hops || [];
  if (hops.length) {
    const chain = el('div', 'card sub-card');
    chain.appendChild(el('h3', 'h-xs', 'Received chain'));
    const note = el('p', 'help');
    /* The chain is drawn recipient-first, hop 0 at the top, so the hops written outside the
       organisation are drawn below the boundary row, although docs/19 calls a higher `seq`
       "above". "Further from the recipient" reads the same in any orientation, so it is said
       as well. */
    const confirmed = !!(m.sending_host && m.sending_host.boundary_confirmed);
    const anyClaimed = hops.some((x) => x.is_attacker_writable);
    /* The note points at the line only when the line is drawn (a chain with a hop below the
       boundary), and says "assumed" when the boundary is, where the line reads "Trust is
       assumed to end here". */
    note.textContent = 'Read from the top: hop 0 is the receiving organisation’s own server. '
      + (!anyClaimed
        ? 'No hop here sits below the trust boundary.'
        : (confirmed
          ? 'Hops below the trust boundary were written outside this organisation.'
          : 'Nobody named this organisation’s mail servers, so the trust '
            + 'boundary is assumed to be hop 0.'));
    chain.appendChild(note);
    /* The boundary hop's chip is neutral, not green, since on the attacker's own VPS green
       would read as "trusted host": it says this is the true sending host, as the recipient's
       relay observed it, and a labelled rule under it says where trust ends. With the
       boundary only assumed at hop 0 (nobody named the recipient's mail servers) the chip and
       the rule say "assumed", because that host can be the recipient's own relay. */
    /* Hosts in their defanged forms: below the boundary every word of a
       line is the sender's, and a `from` or `by` with a path is a URL. */
    for (const h of hops) {
      const row = el('p',
        'hop-row' + (h.is_attacker_writable ? ' claimed' : ''));
      row.appendChild(el('span', 'fact-k', String(h.seq)));
      row.appendChild(el('span', 'mono',
        visibleText(h.from_host_defanged || '?')));
      if (h.from_ip) row.appendChild(el('span', 'mono small', h.from_ip));
      row.appendChild(el('span', 'muted small', 'by'));
      row.appendChild(el('span', 'mono',
        visibleText(h.by_host_defanged || '?')));
      if (h.is_trusted_boundary) {
        const by = visibleText(h.by_host_defanged || 'the recipient’s relay');
        const chip = el('span', 'chip boundary-chip', confirmed
          ? 'true sending host, observed by ' + by
          : 'sending host if the boundary is here, observed by ' + by);
        chip.title = confirmed
          ? 'The host that connected to ' + by + ', written by that relay: '
            + 'an observation, not a claim. It is where the message really '
            + 'came from.'
          : 'Nobody named the recipient’s mail servers, so the boundary is '
            + 'assumed to be hop 0, and this host may be the recipient’s own '
            + 'internal relay rather than the sender.';
        row.appendChild(chip);
      }
      if (h.is_attacker_writable) {
        row.appendChild(el('span', 'chip bad', 'claimed'));
      }
      chain.appendChild(row);
      if (h.is_trusted_boundary && anyClaimed) {
        chain.appendChild(el('p', 'trust-rule', confirmed
          ? 'Trust ends here: the rows below were written by the sender and '
            + 'can say anything.'
          : 'Trust is assumed to end here, at hop 0: treat every row below '
            + 'as the sender’s to write.'));
      }
    }
    body.appendChild(chain);
  }

  if (m.has_html_body) {
    const warn = el('p', 'why');
    warn.textContent = 'This message has an HTML body. It is held in the '
      + 'exhibit and is never rendered: doing so would load the sender’s '
      + 'remote images and fire their tracking pixel from this network.';
    body.appendChild(warn);
  }
  /* The body, from the server's defanged runs and never from `body_text`: this is the block
     an analyst selects and pastes into a ticket, where a live URL is auto-linked one click
     from attacker infrastructure. Each URL run carries the same `.defanged` mark as the list.
     A payload without runs shows no body at all rather than falling back to the live text. */
  const runs = m.body_segments || [];
  if (runs.length) {
    const pre = el('pre', 'body-text mono');
    const cut = dcpRuns(pre, runs, 20000);
    body.appendChild(pre);
    if (cut) {
      /* Invariant 12: cut short is said, not silent. */
      body.appendChild(el('p', 'help',
        'Shown to 20,000 characters. The whole message is in the exhibit.'));
    }
  }

  const urls = m.extracted_urls_defanged || [];
  if (urls.length) {
    const urlBox = el('div', 'card sub-card');
    urlBox.appendChild(el('h3', 'h-xs',
      'URLs in the body (' + urls.length + ')'));
    for (const u of urls) {
      const p = el('p', 'hop-row');
      p.appendChild(dcpUrl(u));
      urlBox.appendChild(p);
    }
    body.appendChild(urlBox);
  }

  const atts = m.attachments || [];
  if (atts.length) {
    const attBox = el('div', 'card sub-card');
    attBox.appendChild(el('h3', 'h-xs',
      'Attachments (' + atts.length + ')'));
    for (const a of atts) {
      const p = el('p', 'hop-row');
      /* Same bidi treatment as the lab pane: substituted, not isolated. */
      const name = el('bdi', 'mono', visibleText(a.filename || '(unnamed)'));
      name.dir = 'ltr';
      p.appendChild(name);
      p.appendChild(el('span', 'muted small', a.media_type || '?'));
      /* A NULL size means the part could not be decoded, and `humanBytes`
         renders that as a bare em-dash — which sits one column away from a
         real "0 B" and reads the same at a glance. Say it in words. The
         reason is in the parse gaps above. */
      if (a.byte_size === null || a.byte_size === undefined) {
        const unknown = el('span', 'chip warn', 'size unknown');
        unknown.title = 'This part could not be decoded, so its size and '
          + 'hash were never established. It is NOT an empty attachment. '
          + 'See the parse gaps.';
        p.appendChild(unknown);
      } else {
        p.appendChild(el('span', 'muted small', humanBytes(a.byte_size)));
      }
      p.appendChild(el('span', 'chip subtle',
        a.sample_id ? 'in the lab' : 'metadata only'));
      attBox.appendChild(p);
    }
    body.appendChild(attBox);
  }
  const seen = dcpAlsoSeen(m);
  if (seen) body.appendChild(seen);
  const propose = dcpProposeBar('emails', m);
  if (propose) body.appendChild(propose);
  dcpDetailSettle('eml');
}

export async function loadDeceptionCalls() {
  if (!state.caseId) return;
  const token = caseToken();
  $('dcp-call-counts').textContent = 'Loading…';
  let data;
  try {
    data = await api(cpath('/deception/calls'));
  } catch (err) {
    if (caseChanged(token)) return;
    deceptionLoadFailed(err, 'call', callRow, 'Reading deception calls '
      + 'needs evidence.read on this case.', loadDeceptionCalls);
    return;
  }
  if (caseChanged(token)) return;
  dcpListRender('call', data.calls || [], callRow);
  /* A jump from another record's "also seen in" lands here: a call has no
     card, so its row is brought into view and takes focus. */
  if (dcpPendingCall) {
    const id = dcpPendingCall;
    dcpPendingCall = null;
    for (const row of $('dcp-call-list').querySelectorAll('.row-card')) {
      const on = row.dataset.callId === id;
      row.classList.toggle('is-target', on);
      if (on) {
        row.tabIndex = -1;
        row.focus({ preventScroll: true });
        row.scrollIntoView({ block: 'start', behavior: reduceMotion ? 'auto' : 'smooth' });
      }
    }
  }
}

/* What each STIR/SHAKEN level lets a reader conclude, in plain words: with attestation C the
   originating carrier vouches for nothing about the caller. */
const ATTESTATION_WORDS = {
  A: 'Attestation A: the originating carrier knows the caller and vouches '
    + 'that they may use this number.',
  B: 'Attestation B: the originating carrier knows the customer who placed '
    + 'the call, but not that they may use this number.',
  C: 'Attestation C: the call came in through a gateway, and the carrier '
    + 'vouches for nothing about the caller.',
};

function attestationLine(d) {
  const att = d.stir_shaken_attestation;
  if (!att) {
    return 'No STIR/SHAKEN attestation arrived with this call: the network '
      + 'vouched for nothing about the caller.';
  }
  return (ATTESTATION_WORDS[att] || 'Attestation ' + att + '.')
    + (d.stir_shaken_verified
      ? ' Its signature was checked and held.'
      : ' Nobody checked its signature, so even that is only a claim.');
}

function fmtDuration(seconds) {
  const n = Number(seconds);
  if (seconds === null || seconds === undefined || !Number.isFinite(n)) {
    return NO_VALUE;
  }
  const m = Math.floor(n / 60);
  const s = n % 60;
  return (m ? m + ' min ' : '') + s + ' s';
}

const DISPOSITION_WORDS = {
  ANSWERED: 'answered', NO_ANSWER: 'not answered', BUSY: 'busy',
  VOICEMAIL: 'voicemail', REJECTED: 'rejected', FAILED: 'failed',
};

function callRow(c) {
  const card = el('div', 'card row-card');
  card.dataset.callId = c.id;
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-glyph', '☎'));
  head.appendChild(el('span', 'row-title',
    fmtTime(c.started_at)));
  head.appendChild(el('span', 'chip subtle', c.record_source));
  if (c.recording_evidence_id) {
    const chip = el('span', 'chip bad', 'recording held');
    chip.title = 'Intercepted content, retained under a recorded lawful '
      + 'basis (legal item L4): ' + (c.recording_lawful_basis || '');
    head.appendChild(chip);
  }
  head.appendChild(labelChips(c));
  card.appendChild(head);

  /* THE layout decision in this pane. The two blocks are visually
     separate and separately labelled, because a single "caller" column
     is how a spoofed number ends up attributed to a real subscriber. */
  const shown = el('div', 'card sub-card presented-block');
  shown.appendChild(el('h3', 'h-xs', 'What the victim saw'));
  const sf = el('div', 'facts');
  /* The number exactly as the handset displayed it; E.164 is the
     secondary value. It showed the E.164 form under "what the victim
     saw", which is not what the victim saw. */
  sf.appendChild(fact('number', visibleText(c.presented.number
    || c.presented.number_e164 || NO_VALUE)));
  if (c.presented.number && c.presented.number_e164
      && c.presented.number_e164 !== c.presented.number) {
    sf.appendChild(fact('as E.164', c.presented.number_e164, 'muted'));
  }
  sf.appendChild(fact('name', visibleText(c.presented.name || NO_VALUE)));
  const warn = el('span', 'chip bad', 'attacker-chosen');
  warn.title = 'Caller ID and CNAM are set by the calling party. This is '
    + 'the attack, not a detail, and it never becomes a selector.';
  sf.appendChild(warn);
  shown.appendChild(sf);
  card.appendChild(shown);

  /* "What the network recorded", neutral: the carrier's words are observations of what it
     did, and how far it vouches for the caller is the attestation, said in words beneath.
     The call's source address is the one a case's three channels can share. */
  const d = c.durable || {};
  const real = el('div', 'card sub-card recorded-block');
  real.appendChild(el('h3', 'h-xs', 'What the network recorded'));
  const rf = el('div', 'facts');
  rf.appendChild(fact('trunk', d.originating_trunk));
  rf.appendChild(fact('P-Asserted-Identity', d.p_asserted_identity));
  rf.appendChild(fact('carrier', d.carrier_name));
  rf.appendChild(fact('source address', c.source_ip));
  rf.appendChild(fact('number called', c.called_number_e164));
  rf.appendChild(fact('length', fmtDuration(c.duration_seconds)));
  rf.appendChild(fact('outcome', DISPOSITION_WORDS[c.disposition]
    || (c.disposition ? c.disposition.toLowerCase() : NO_VALUE)));
  if (c.sip_call_id) rf.appendChild(fact('SIP Call-ID', visibleText(c.sip_call_id)));
  const att = d.stir_shaken_attestation;
  const attWrap = el('span', 'fact');
  attWrap.appendChild(el('span', 'fact-k', 'STIR/SHAKEN'));
  attWrap.appendChild(el('span',
    'chip ' + (!att ? 'subtle' : (att === 'A' && d.stir_shaken_verified
      ? 'good' : (att === 'C' ? 'bad' : 'warn'))),
    !att ? 'none' : att + (d.stir_shaken_verified ? ', verified' : ', not verified')));
  rf.appendChild(attWrap);
  real.appendChild(rf);
  real.appendChild(el('p', 'help', attestationLine(d)));
  card.appendChild(real);

  /* The selector candidates, on the row as rows: type, value, strength
     and every reason. They lived only in a hover title on a line that did
     not look interactive, out of reach of a keyboard or a touch screen,
     and the same SIP URI was listed twice (the server now merges it). */
  const cands = c.selector_candidates || [];
  if (cands.length) {
    const list = el('div', 'selector-list');
    list.appendChild(el('span', 'fact-k', countOf(cands.length,
      'selector candidate', 'selector candidates')
      + ', from what the network recorded'));
    for (const x of cands) {
      const line = el('div', 'selector-row');
      line.appendChild(el('span', 'chip', x.selector_type));
      line.appendChild(copyable(el('code', 'mono selectable', visibleText(x.value)),
        x.value, 'the selector'));
      line.appendChild(el('span', 'chip subtle', x.strength));
      line.appendChild(el('span', 'muted small',
        (x.reasons && x.reasons.length ? x.reasons : [x.why]).join('; ')));
      list.appendChild(line);
    }
    card.appendChild(list);
  }
  /* On a call the note is where the pretext lives. */
  const note = dcpNote(c.note_segments, c.recorded_by_name, c.recorded_at);
  if (note) card.appendChild(note);
  const seen = dcpAlsoSeen(c);
  if (seen) card.appendChild(seen);
  const propose = dcpProposeBar('calls', c);
  if (propose) card.appendChild(propose);
  return card;
}

/* ── recording deception evidence from the console ───────────────────────
 *
 * Three forms post captures, messages and calls, for the usual intake (a forwarded phishing
 * mail, a reported spoofed call). The legal fields are enforced here as the table's CHECKs
 * enforce them: input entered into a phishing page needs its written authority (L5), and a
 * call recording needs its lawful basis (L4), so neither is sent without the other. */

/** A new record's classification: from the case's floor up. The server
 *  refuses one above the analyst's clearance, with a sentence. */
function dcpClassOptions(id) {
  const caseClass = state.caseRec ? state.caseRec.classification : 'AMBER';
  const floor = Math.max(0, TLP.indexOf(caseClass));
  opts($(id), TLP.filter((_t, i) => i >= floor).map((t) => [t, t]),
    TLP[floor]);
}

/** The case's exhibits of one media family, for a picker. */
async function dcpExhibitOptions(selectId, prefix, noneWords) {
  const select = $(selectId);
  const token = caseToken();
  opts(select, [['', 'Loading the exhibits…']], '');
  let list;
  try {
    /* The attach pickers' own index, not the capped list, which stops at 200 exhibits. */
    const index = await api(cpath('/evidence/index'));
    list = (index && index.items) || [];
  } catch (_e) {
    if (caseChanged(token)) return;
    opts(select, [['', 'The exhibits could not be read']], '');
    return;
  }
  if (caseChanged(token)) return;
  const fit = (list || []).filter((e) =>
    String(e.media_type || '').toLowerCase().startsWith(prefix));
  opts(select, [['', noneWords]].concat(fit.map((e) => [e.id,
    visibleText(e.title) + ' (' + e.media_type + ')'])), '');
}

function dcpFormMsg(id, text, kind) {
  const msg = $(id);
  setMsg(msg, text);
  msg.className = 'msg' + (kind ? ' ' + kind : '');
}

/** Every field of one form back to empty, and the form folded. */
function dcpResetForm(detailsId) {
  const box = $(detailsId);
  for (const input of box.querySelectorAll('input, textarea')) {
    if (input.type === 'checkbox') input.checked = false;
    else input.value = '';
  }
  for (const select of box.querySelectorAll('select')) select.selectedIndex = 0;
  for (const msg of box.querySelectorAll('.msg')) setMsg(msg, '');
  /* The two legal fields go back to hidden with the boxes that open them. */
  for (const f of box.querySelectorAll('#dcp-capf-authority-field, '
    + '#dcp-callf-basis-field')) show(f, false);
  box.open = false;
}

/** The redirect chain, one hop per line: the URL first, then any of an
 *  HTTP status, an address and an AS number, in any order. */
function parseHopLines(text) {
  const hops = [];
  const lines = String(text || '').split('\n').map((l) => l.trim()).filter(Boolean);
  for (let i = 0; i < lines.length; i += 1) {
    const [url, ...rest] = lines[i].split(/\s+/);
    const hop = { url, hop_kind: i === 0 ? 'REQUESTED' : 'HTTP_30X' };
    for (const tok of rest) {
      if (/^\d{3}$/.test(tok)) hop.http_status = Number(tok);
      else if (/^AS\d+$/i.test(tok)) hop.asn = tok.toUpperCase();
      else if (/^[0-9.]+$/.test(tok) || tok.includes(':')) hop.resolved_ip = tok;
      else {
        return { error: 'Hop ' + (i + 1) + ': "' + tok + '" is not a status, '
          + 'an address or an AS number.' };
      }
    }
    hops.push(hop);
  }
  return { hops };
}

async function saveCapture() {
  const url = $('dcp-capf-url').value.trim();
  if (!url) {
    dcpFormMsg('dcp-capf-msg', 'The requested URL is required.', 'bad');
    $('dcp-capf-url').focus();
    return;
  }
  const chain = parseHopLines($('dcp-capf-hops').value);
  if (chain.error) {
    dcpFormMsg('dcp-capf-msg', chain.error, 'bad');
    $('dcp-capf-hops').focus();
    return;
  }
  const submitted = $('dcp-capf-submitted').checked;
  const authority = $('dcp-capf-authority').value.trim();
  if (submitted && !authority) {
    dcpFormMsg('dcp-capf-msg', 'Input entered into a phishing page, canary '
      + 'credentials included, needs the written authority it was done '
      + 'under (legal item L5).', 'bad');
    $('dcp-capf-authority').focus();
    return;
  }
  const status = $('dcp-capf-status').value;
  const text = (id) => $(id).value.trim() || null;
  const token = caseToken();
  const btn = $('dcp-capf-save');
  btn.disabled = true;
  try {
    await api(cpath('/deception/captures'), {
      method: 'POST',
      json: {
        requested_url: url,
        capture_method: $('dcp-capf-method').value,
        final_url: text('dcp-capf-final'),
        http_status: status ? Number(status) : null,
        page_title: text('dcp-capf-title'),
        hops: chain.hops,
        tls_subject: text('dcp-capf-tls-subject'),
        tls_issuer: text('dcp-capf-tls-issuer'),
        tls_not_before: text('dcp-capf-tls-from'),
        tls_not_after: text('dcp-capf-tls-to'),
        tls_spki_sha256: text('dcp-capf-spki'),
        favicon_hash: text('dcp-capf-favicon'),
        screenshot_evidence_id: $('dcp-capf-shot').value || null,
        submitted_input: submitted,
        submission_authority_ref: submitted ? authority : null,
        note: text('dcp-capf-note'),
        classification: $('dcp-capf-class').value,
      },
    });
  } catch (err) {
    if (caseChanged(token)) return;
    dcpFormMsg('dcp-capf-msg', refusalText(err, 'Recording a capture needs '
      + 'evidence.upload on this case.'), 'bad');
    btn.disabled = false;
    return;
  }
  btn.disabled = false;
  if (caseChanged(token)) return;
  dcpResetForm('dcp-cap-new');
  await loadCaptures();
  banner('Capture recorded', 'The capture is on the list below, with its '
    + 'chain and anything it shares with the rest of the case.', null);
}

async function saveEmail() {
  const file = $('dcp-emlf-file').files[0];
  if (!file) {
    dcpFormMsg('dcp-emlf-msg', 'Choose the .eml file first.', 'bad');
    return;
  }
  const form = new FormData();
  form.append('file', file);
  form.append('direction', $('dcp-emlf-direction').value);
  form.append('classification', $('dcp-emlf-class').value);
  const who = $('dcp-emlf-impersonates').value.trim();
  if (who) form.append('display_name_impersonates', who);
  const token = caseToken();
  const btn = $('dcp-emlf-save');
  btn.disabled = true;
  dcpFormMsg('dcp-emlf-msg', 'Uploading…');
  let out;
  try {
    out = await api(cpath('/deception/emails'), { method: 'POST', form });
  } catch (err) {
    if (caseChanged(token)) return;
    dcpFormMsg('dcp-emlf-msg', refusalText(err, 'Uploading a message needs '
      + 'evidence.upload on this case.'), 'bad');
    btn.disabled = false;
    return;
  }
  btn.disabled = false;
  if (caseChanged(token)) return;
  dcpResetForm('dcp-eml-new');
  await loadDeceptionEmails();
  const gaps = (out.parse_gaps || []).length;
  banner('Message recorded', 'Kept as an exhibit and parsed'
    + (gaps ? ', with ' + countOf(gaps, 'parse gap', 'parse gaps')
      + ' recorded on its row' : '') + '.', gaps ? 'warn' : null);
}

async function saveCall() {
  const day = $('dcp-callf-day').value;
  const time = $('dcp-callf-time').value;
  if (!day || !time) {
    dcpFormMsg('dcp-callf-msg', 'When the call started is required: a UTC '
      + 'day and time.', 'bad');
    (day ? $('dcp-callf-time') : $('dcp-callf-day')).focus();
    return;
  }
  const recording = $('dcp-callf-recording').value;
  const basis = $('dcp-callf-basis').value.trim();
  if (recording && !basis) {
    dcpFormMsg('dcp-callf-msg', 'A call recording is intercepted content: '
      + 'record the lawful basis it was obtained under (legal item L4), or '
      + 'leave the recording out.', 'bad');
    $('dcp-callf-basis').focus();
    return;
  }
  const att = $('dcp-callf-att').value;
  if ($('dcp-callf-verified').checked && !att) {
    dcpFormMsg('dcp-callf-msg', 'A checked signature needs the attestation '
      + 'level it carried.', 'bad');
    $('dcp-callf-att').focus();
    return;
  }
  const text = (id) => $(id).value.trim() || null;
  const duration = $('dcp-callf-duration').value;
  const clock = time.length === 5 ? time + ':00' : time;
  const token = caseToken();
  const btn = $('dcp-callf-save');
  btn.disabled = true;
  try {
    await api(cpath('/deception/calls'), {
      method: 'POST',
      json: {
        /* Typed as UTC and sent as UTC: the labels say so. */
        started_at: day + 'T' + clock + 'Z',
        duration_seconds: duration === '' ? null : Number(duration),
        direction: $('dcp-callf-direction').value,
        record_source: $('dcp-callf-source').value,
        disposition: $('dcp-callf-disposition').value || null,
        presented_number: text('dcp-callf-shown'),
        presented_number_e164: text('dcp-callf-shown-e164'),
        presented_name: text('dcp-callf-shown-name'),
        originating_trunk: text('dcp-callf-trunk'),
        p_asserted_identity: text('dcp-callf-pai'),
        carrier_name: text('dcp-callf-carrier'),
        stir_shaken_attestation: att || null,
        stir_shaken_verified: $('dcp-callf-verified').checked,
        called_number_e164: text('dcp-callf-called'),
        source_ip: text('dcp-callf-ip'),
        sip_call_id: text('dcp-callf-callid'),
        sip_from_uri: text('dcp-callf-from'),
        sip_to_uri: text('dcp-callf-to'),
        recording_evidence_id: recording || null,
        recording_lawful_basis: recording ? basis : null,
        note: text('dcp-callf-note'),
        classification: $('dcp-callf-class').value,
      },
    });
  } catch (err) {
    if (caseChanged(token)) return;
    dcpFormMsg('dcp-callf-msg', refusalText(err, 'Recording a call needs '
      + 'evidence.upload on this case.'), 'bad');
    btn.disabled = false;
    return;
  }
  btn.disabled = false;
  if (caseChanged(token)) return;
  dcpResetForm('dcp-call-new');
  await loadDeceptionCalls();
  banner('Call recorded', 'The call is on the list below.', null);
}

/** Wired once, from the pane wiring below. Each form fills its pickers
 *  when it is opened, so a closed form costs nothing. */
export function wireDeceptionForms() {
  $('dcp-cap-new').addEventListener('toggle', () => {
    if (!$('dcp-cap-new').open) return;
    dcpClassOptions('dcp-capf-class');
    dcpExhibitOptions('dcp-capf-shot', 'image/', 'No screenshot');
  });
  $('dcp-eml-new').addEventListener('toggle', () => {
    if ($('dcp-eml-new').open) dcpClassOptions('dcp-emlf-class');
  });
  $('dcp-call-new').addEventListener('toggle', () => {
    if (!$('dcp-call-new').open) return;
    dcpClassOptions('dcp-callf-class');
    dcpExhibitOptions('dcp-callf-recording', 'audio/', 'No recording');
  });
  $('dcp-capf-submitted').addEventListener('change', () =>
    show($('dcp-capf-authority-field'), $('dcp-capf-submitted').checked));
  $('dcp-callf-recording').addEventListener('change', () =>
    show($('dcp-callf-basis-field'), !!$('dcp-callf-recording').value));
  $('dcp-capf-save').addEventListener('click', saveCapture);
  $('dcp-emlf-save').addEventListener('click', saveEmail);
  $('dcp-callf-save').addEventListener('click', saveCall);
}

/** Registers what this module hooks into the case switch, once every module is loaded. */
export function registerDeception() {
  /* An open capture or message, and all three lists, are cleared on every switch: selecting
     Deception on a case reloads only the subtab on screen, and one case's records must never
     sit under another's header and TLP chip. */
  onCaseSwitch(() => {
    dcpDetailClose('cap');
    dcpDetailClose('eml');
    dcpListReset('cap');
    dcpListReset('eml');
    dcpListReset('call');
    /* The three record forms too: a URL, a file or a caller's number typed
       on one case must not be recorded on the next. */
    dcpResetForm('dcp-cap-new');
    dcpResetForm('dcp-eml-new');
    dcpResetForm('dcp-call-new');
    dcpPendingCall = null;
  });

  onCaseSwitch(clearDeceptionSearch);
}
