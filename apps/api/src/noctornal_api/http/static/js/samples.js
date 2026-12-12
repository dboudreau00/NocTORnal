/* The sample list, badges, provenance and rows. */

import {
  $, ApiError, caseChanged, caseToken, clear, copyText, copyable, countOf, el, fmtBytes, fmtTime,
  onCaseSwitch, opts, setMsg, show, splitLead, state, visibleText,
} from './core.js';
import { api } from './api.js';
import { listPending, listRefused, refusalText, showLoadFailure } from './failures.js';
import { reduceMotion } from './sociogram.js';
import { fact, renderList } from './shared.js';
import { analysisRow, custodyPanel, sampleWorkPanel, smpPeople } from './sample_detail.js';
import { archivePanel, fuzzyHashLines, sampleTriagePanel, triageRowChip } from './sample_triage.js';
import { similarPanel } from './rules.js';
import { detonationPanel } from './detonation.js';
import { preservationPanel } from './sample_send.js';
import { sampleActions } from './sample_actions.js';
import {
  paintSubmitGate, smpBannerFolded, smpRememberBanner, smpStatusLine,
} from './sample_submit.js';

/* ── LAB: malware samples (invariant 10) ──────────────────────────────────
 *
 * "Samples never render, never execute. The binary is only ever an
 *  encrypted archive download from a SEPARATE ORIGIN."
 *
 * Everything below renders metadata through `textContent`. There is no innerHTML anywhere in
 * this section, no preview, no hex view and no iframe, so no `sandbox` attribute choice ever
 * arises.
 *
 * The attacker controls `original_filename`, `source_note` and every
 * string inside `findings`. They are displayed because an analyst needs
 * them; they are displayed as TEXT.
 */

export let smpPolicy = null;             // cached /samples/policy

/* Whether the queue spans every case this viewer can see or only the open
   case. The Lab sits in the case rail under a case header, so it lists
   that case's samples unless somebody asks for more. */
let smpAllCases = false;

/** The "all cases" switch of the sample list, set from the Operations wiring. */
export function setSmpAllCases(on) {
  smpAllCases = on;
}

/* ── the open sample: under its row, focused, and marked ─────────────────
 *
 * The card opens directly under the clicked row, takes focus on its heading, and the row
 * says it is the open one. Close puts focus back on that row's Open button.
 *
 * The card is ONE element that moves: into the list after its row, and
 * back to its place after the list (`smpParkDetail`) before anything
 * redraws the list, because emptying the list would otherwise take the
 * card out of the document with it. */
let smpOpen = null;               // { id, seq, opener } of the open card

let smpOpenSeq = 0;

function smpParkDetail() {
  const box = $('smp-detail');
  const home = $('smp-empty');
  if (box && home && box.previousElementSibling !== home) home.after(box);
}

/** Mark the open row and move the card under it. A row that is not in
 *  the list (filtered out, or rejected by the action just taken) leaves
 *  the card in its place after the list, still on screen. */
function smpPlaceDetail() {
  const id = smpOpen ? smpOpen.id : null;
  let row = null;
  for (const card of $('smp-list').querySelectorAll('.sample-card')) {
    const on = card.dataset.sampleId === id;
    card.classList.toggle('is-open', on);
    if (on) { card.setAttribute('aria-current', 'true'); row = card; }
    else card.removeAttribute('aria-current');
    const btn = card.querySelector('.smp-open');
    if (btn) btn.setAttribute('aria-expanded', on ? 'true' : 'false');
  }
  if (row) row.after($('smp-detail'));
  else smpParkDetail();
  /* The list is redrawn after every action on the card (assign, record, reject), and the
     Open button the card remembered goes with the old rows, so the redrawn row's own button
     takes its place as where Close puts focus. */
  if (smpOpen && row && !(smpOpen.opener && smpOpen.opener.isConnected)) {
    smpOpen.opener = row.querySelector('.smp-open') || null;
  }
}

export function smpCloseDetail(restoreFocus) {
  const was = smpOpen;
  smpOpen = null;
  smpOpenSeq += 1;
  smpParkDetail();
  const box = $('smp-detail');
  box.classList.remove('is-in');
  show(box, false);
  /* Emptied, not only hidden, as the deception cards are: a hidden card
     still holding one case's sample is one show() from the next case. */
  clear($('smp-detail-body'));
  $('smp-detail-title').textContent = 'Sample';
  smpPlaceDetail();
  if (!restoreFocus || !was) return;
  /* Back to the row's Open button; when the row has left the list (a
     rejected sample under the working-set filter), to the pane itself,
     never to the page, where a keyboard user starts again from the top. */
  if (was.opener && was.opener.isConnected) was.opener.focus();
  else $('pane-samples').focus({ preventScroll: true });
}

/** The submit form's case: the open case by default, or no case at all, said in words. A
 *  sample with no case is not listed by the case-scoped queue. */
export function fillSampleCase() {
  const select = $('smp-case');
  /* A read-only case cannot take a sample (the server answers 409), so it is not offered as
     the place to put one. The record's own `read_only`, which is what `caseReadOnly` trusts;
     every record this server sends carries it. */
  const rec = state.caseRec;
  const code = rec && rec.read_only !== true ? rec.code : null;
  const keep = select.value;
  const pairs = (code ? [['case', 'This case: ' + code]] : []).concat([
    ['none', 'No case: unattached, listed only under "All cases I can see"'],
  ]);
  opts(select, pairs, code && keep !== 'none' ? 'case' : 'none');
}

/** The rail badge counts what is waiting on the open case: quarantined or triaged, the work
 *  nobody has picked up, and it says in its title what it counts. Silent on failure, like
 *  the inbox counter: an analyst without `sample.read` gets no badge, not an error. Refused
 *  once, it is not asked again this session: `sample.read` is a global grant, and each
 *  refusal is an AUTHZ_DENIED row (as `refreshFeedsBadge`).
 */
const SAMPLE_BADGE = { refusedFor: null };

export async function refreshSampleBadge() {
  if (SAMPLE_BADGE.refusedFor && SAMPLE_BADGE.refusedFor === state.userId) {
    show($('samples-badge'), false);
    return;
  }
  const token = caseToken();
  const scoped = state.caseId;
  let rows;
  try {
    rows = (await api('/samples'
      + (scoped ? '?case_id=' + encodeURIComponent(scoped) : ''))).samples || [];
  } catch (err) {
    if (!caseChanged(token)) show($('samples-badge'), false);
    if (err instanceof ApiError && err.status === 403) {
      SAMPLE_BADGE.refusedFor = state.userId;
    }
    return;
  }
  if (caseChanged(token)) return;
  paintSampleBadge(rows);
}

function paintSampleBadge(rows) {
  const badge = $('samples-badge');
  const waiting = rows.filter(
    (s) => s.state === 'QUARANTINED' || s.state === 'TRIAGED').length;
  badge.textContent = waiting > 99 ? '99+' : String(waiting);
  badge.title = waiting + ' sample' + (waiting === 1 ? '' : 's')
    + (state.caseRec ? ' on ' + state.caseRec.code : '')
    + ' awaiting triage or assignment';
  show(badge, waiting > 0);
}

/* The words for each queue filter, used in the count line and in the empty state: "Nothing
   in the queue." under a Rejected filter would read as "nothing was ever rejected". */
export const SAMPLE_STATE_WORDS = {
  QUARANTINED: 'quarantined',
  TRIAGED: 'triaged',
  ASSIGNED: 'assigned',
  IN_ANALYSIS: 'in-analysis',
  REPORTED: 'reported',
  REJECTED: 'rejected',
};

/** Where the queue is looking, in words: the open case by its code, or
 *  every case the viewer's clearance reaches. */
function smpScopeText() {
  if (smpAllCases || !state.caseRec) return 'across every case you can see';
  return 'on ' + state.caseRec.code;
}

function sampleEmptyText(wanted) {
  const scope = smpScopeText();
  if (!wanted) {
    return 'Nothing is waiting ' + scope + ': no sample you are cleared to '
      + 'see is quarantined, triaged or assigned. Choose a state above to '
      + 'see finished or rejected work.';
  }
  return 'No ' + SAMPLE_STATE_WORDS[wanted] + ' samples ' + scope
    + ' that you are cleared to see.';
}

/** The queue. The state and the case go to the server, which filters, so every filter can
 *  show rows, rejected samples with their reasons included. Empty `state` means the working
 *  set. */
export async function loadSamples() {
  const wanted = $('smp-state').value;
  const token = caseToken();
  const params = new URLSearchParams();
  if (wanted) params.set('state', wanted);
  if (!smpAllCases && state.caseId) params.set('case_id', state.caseId);
  const qs = params.toString();
  const empty = $('smp-empty');
  listPending('smp-list', 'smp-empty');
  let body;
  try {
    body = await api('/samples' + (qs ? '?' + qs : ''));
  } catch (err) {
    if (caseChanged(token)) return;
    smpParkDetail();
    renderList('smp-list', 'smp-empty', [], sampleRow);
    /* A refusal in the line, anything else beside it with a Retry: a 503 printed there would
       read as the queue's answer. */
    if (err instanceof ApiError && (err.status === 403 || err.status === 404)) {
      listRefused('smp-empty', refusalText(err, 'The sample queue needs '
        + 'sample.read. The MALWARE_ANALYST role has it with no case access '
        + 'at all, on purpose.'));
    } else {
      showLoadFailure('smp-empty', 'The sample queue', err, loadSamples);
    }
    $('smp-counts').textContent = '';
    return;
  }
  if (caseChanged(token)) return;
  const rows = body.samples || [];
  /* The open card rides along: parked out of the list before it is
     redrawn, then put back under its row if the row is still listed. */
  smpParkDetail();
  renderList('smp-list', 'smp-empty', rows, sampleRow);
  smpPlaceDetail();
  empty.textContent = sampleEmptyText(wanted);
  $('smp-counts').textContent = rows.length
    ? rows.length + ' ' + (wanted ? SAMPLE_STATE_WORDS[wanted] + ' ' : '')
      + 'sample' + (rows.length === 1 ? '' : 's') + ' ' + smpScopeText()
    : '';
  /* The badge counts what is WAITING on this case, not what exists: a
     badge that includes finished work is a badge that never clears.
     Painted from this fetch when it is exactly that set, so acting on a
     sample updates it at once, and re-counted otherwise. */
  if (!wanted && !smpAllCases) paintSampleBadge(rows);
  else refreshSampleBadge();
}

/** Entropy reads as a bar because the number alone means nothing to
 *  anybody who does not do this daily: ~7.9 is packed or encrypted, ~5 is
 *  a plain PE, ~4 is text. */
function entropyMeter(value) {
  const wrap = el('span', 'meter', null);
  wrap.title = 'Shannon entropy over the whole file, 0 to 8. Above about 7.2 '
    + 'is usually packed, compressed or encrypted. It is a hint, not a '
    + 'verdict: a ZIP scores the same as a packer.';
  const bar = el('span', 'meter-bar');
  const fill = el('span', 'meter-fill');
  const pct = Math.max(0, Math.min(100, (value / 8) * 100));
  fill.style.width = pct.toFixed(1) + '%';
  if (value >= 7.2) fill.classList.add('hot');
  bar.appendChild(fill);
  wrap.appendChild(bar);
  wrap.appendChild(el('span', 'meter-val', value.toFixed(2)));
  return wrap;
}

export function stateChip(s) {
  const cls = {
    QUARANTINED: 'chip state-quarantined',
    TRIAGED: 'chip state-triaged',
    ASSIGNED: 'chip state-assigned',
    IN_ANALYSIS: 'chip state-analysis',
    REPORTED: 'chip state-reported',
    REJECTED: 'chip state-rejected',
  }[s] || 'chip';
  return el('span', cls, s.replace('_', ' ').toLowerCase());
}

/** The case a sample belongs to, named the way the rest of the console
 *  names cases: by CODE, from the case list this viewer was given. A case
 *  missing from that list is one they cannot open, and it says so. */
export function sampleCaseFact(caseId) {
  if (!caseId) {
    const f = fact('case', 'unattached', 'muted');
    f.title = 'Not attached to any case.';
    return f;
  }
  const c = (state.cases || []).find((x) => x.id === caseId);
  if (!c) {
    const f = fact('case', 'a case you cannot open', 'muted');
    f.title = 'The sample belongs to a case you have no access to. The Lab '
      + 'shows it because your clearance covers the sample, not because you '
      + 'can open the case.';
    return f;
  }
  const here = caseId === state.caseId;
  const f = fact('case', c.code, here ? null : 'warn');
  f.title = c.title + (here ? ' (the case you have open)' : ' (another case)');
  return f;
}

/** A person as the Lab names them: display name, email on hover. */
export function smpPerson(name, email) {
  const who = el('span', 'person', name || email || 'an account that no longer exists');
  if (email) who.title = email;
  return who;
}

export function personFact(label, name, email) {
  const f = el('span', 'fact');
  f.appendChild(el('span', 'fact-k', label));
  const v = el('span', 'fact-v');
  v.appendChild(smpPerson(name, email));
  f.appendChild(v);
  return f;
}

/** The attacker's filename, boxed and escaped.
 *
 *  The bidi override is substituted, not merely isolated: `dir="ltr"` and
 *  `unicode-bidi: isolate` set the base direction and leave an explicit
 *  U+202E doing its job, so "harmless<RLO>fdp.exe" would still render as "harmlessexe.pdf".
 *  Shared by the queue row and the detail card, so the card can say which file it is. */
function quarantinedFilename(name) {
  const shown = visibleText(name);
  const fn = el('p', 'filename-quarantine');
  fn.appendChild(el('span', 'fact-k', 'as submitted'));
  const value = el('bdi', 'mono', shown);
  value.dir = 'ltr';
  fn.appendChild(value);
  if (shown !== name) {
    const flag = el('span', 'chip bad', 'deceptive');
    flag.title = 'The filename contains characters that change how it '
      + 'renders without changing what it is: a bidi override, a '
      + 'zero-width character or a control. They are shown as escapes.';
    fn.appendChild(flag);
  }
  fn.title = 'The filename as the submitter supplied it. Stored for the '
    + 'record; never used as a path component, and never trusted to say '
    + 'what the file is.';
  return fn;
}

/* Triage gaps by the name of the check that never ran, keyed by the `step` of the
   {step, reason} the service writes. */
const TRIAGE_GAP_NAMES = {
  prohibited_content_screening: 'Prohibited-content screening',
  imphash: 'imphash',
  rich_header_hash: 'Rich header hash',
  ssdeep: 'ssdeep',
  tlsh: 'TLSH',
  yara: 'YARA',
  archive_expansion: 'Archive expansion',
  // Screened samples carry these two instead.
  prohibited_content_perceptual: 'Perceptual matching',
  prohibited_content_archive_members: 'Archive members',
};

const PROHIBITED_GAP = 'prohibited_content_screening';

/* What exact-hash screening did for this sample, on its Identity card, with the sentence
   that stops "no match" reading as "clean". */
const EXACT_HASH_SENTENCE = 'Screening compares exact hashes against the '
  + 'lists this deployment imported. No match does not mean the material is '
  + 'lawful to hold.';

function screeningLine(s) {
  const line = el('p', 'help screening-line');
  if (s.screening_outcome === 'NO_MATCH') {
    line.textContent = 'Screened ' + fmtTime(s.screened_at) + ' against '
      + (s.screening_lists_consulted
        ? countOf(s.screening_lists_consulted, 'hash list', 'hash lists')
        : 'the active hash lists') + ': no exact match.';
  } else {
    line.textContent = 'Not screened: no prohibited-content hash list is loaded.';
  }
  line.title = EXACT_HASH_SENTENCE;
  return line;
}

/* What each gap status means, in the card's words. A check that does not apply to this
   sample (not a PE, no Rich header) is listed apart, under "Does not apply", and never
   counted as a check not done. */
export const GAP_STATUS_WORDS = {
  pending: 'waiting for static triage',
  skipped: 'skipped',
  failed: 'failed',
  unavailable: 'not available in this deployment',
  not_applicable: 'does not apply',
};

export function gapStep(g) { return g.step || g.what || g.kind || ''; }

export function gapStatus(g) { return (g && g.status) || ''; }

/** The gaps that are checks not done: everything but "does not apply". */
function gapsNotDone(gaps) {
  return (gaps || []).filter((g) => gapStatus(g) !== 'not_applicable');
}

function gapName(g) {
  const step = gapStep(g);
  return TRIAGE_GAP_NAMES[step] || (step ? step.replace(/_/g, ' ')
    : 'An unnamed check');
}

/** Prohibited-content screening first: an analyst about to download or
 *  share a sample needs to see that nothing screened it for material
 *  whose possession is an offence before anything else on the card. */
function orderedGaps(gaps) {
  return [...(gaps || [])].sort((a, b) =>
    (gapStep(b) === PROHIBITED_GAP) - (gapStep(a) === PROHIBITED_GAP));
}

function gapSummary(gaps) {
  /* A check that does not apply is not a check left undone. */
  const list = gapsNotDone(gaps);
  const unscreened = list.some((g) => gapStep(g) === PROHIBITED_GAP);
  const others = list.length - (unscreened ? 1 : 0);
  const rest = countOf(others, 'other check', 'other checks') + ' not done';
  if (unscreened) {
    return 'Not screened for prohibited content' + (others ? ' · ' + rest : '');
  }
  return countOf(others, 'triage check', 'triage checks') + ' not done';
}

/* What happened to a rejected sample's bytes, in the words the row and the
   card use. The server derives it (`bytes_disposition`). */
export const DISPOSITION_TEXT = {
  preserved: ['preserved', 'chip ok',
    'Its encrypted bytes are in the preservation store under a legal hold, '
    + 'with their data key. Retrieval needs a Security Officer\'s '
    + 'authorisation naming the person who retrieves it.'],
  destroyed: ['destroyed', 'chip bad',
    'Its bytes and data key were destroyed. The row is the record.'],
  kept: ['bytes kept', 'chip warn',
    'The rejection was recorded without disposing of the bytes: they were '
    + 'left where they were.'],
};

function dispositionChip(s) {
  const d = DISPOSITION_TEXT[s.bytes_disposition];
  if (s.state !== 'REJECTED' || !d) return null;
  const chip = el('span', d[1], d[0]);
  chip.title = d[2];
  return chip;
}

/** The labels a sample is handled at, and where each came from.
 *
 *  The queue gates on the sample's labels composed with its case's, and the malware analyst
 *  holds no case access, so this chip is the only marking they see: without the case's
 *  compartments a sample's hash could go into a vendor lookup as if unrestricted. Inherited
 *  labels say so in the chip's own text, not only on hover, so a keyboard or touch reader
 *  gets it too. */
export function sampleLabelChips(s) {
  const chips = el('span', 'chips');
  const tlp = s.effective_classification || s.classification;
  if (tlp) {
    const chip = el('span', 'chip tlp-' + tlp,
      tlp + (s.classification_inherited ? ' (from its case)' : ''));
    chip.title = s.classification_inherited
      ? 'Handled at ' + tlp + ' because its case is. The sample itself was '
        + 'submitted at ' + s.classification + '.'
      : 'Handled at ' + tlp + '.';
    chips.appendChild(chip);
  }
  const inherited = new Set(s.inherited_compartments || []);
  for (const comp of s.effective_compartments || s.compartments || []) {
    const from = inherited.has(comp);
    const chip = el('span', 'chip compartment',
      comp + (from ? ' (from its case)' : ''));
    chip.title = from
      ? 'Compartment ' + comp + ', inherited from the sample\'s case. Only '
        + 'people read into it may see or handle this sample.'
      : 'Compartment ' + comp + ', on the sample itself.';
    chips.appendChild(chip);
  }
  return chips;
}

function sampleRow(s) {
  const card = el('div', 'card row-card sample-card');
  card.dataset.sampleId = s.id;
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-glyph hazard', '☢'));
  /* The HASH is the title, never the filename. The filename is
     attacker-controlled and putting it in the heading position invites it
     to be read as identity. */
  const title = el('span', 'row-title mono', s.sha256.slice(0, 16) + '…');
  title.title = s.sha256;
  /* The full digest, not the truncated display form: a 16-character
     prefix pasted into VirusTotal finds nothing. */
  head.appendChild(copyable(title, s.sha256, 'the full SHA-256'));
  head.appendChild(stateChip(s.state));
  const disposed = dispositionChip(s);
  if (disposed) head.appendChild(disposed);
  // Where static triage stands, on the row.
  const triaged = triageRowChip(s);
  if (triaged) head.appendChild(triaged);
  head.appendChild(sampleLabelChips(s));
  card.appendChild(head);

  const facts = el('div', 'facts');
  facts.appendChild(fact('type', s.file_type || 'unrecognised'));
  facts.appendChild(fact('size', humanBytes(s.byte_size)));
  if (s.entropy !== null && s.entropy !== undefined) {
    const f = el('span', 'fact');
    f.appendChild(el('span', 'fact-k', 'entropy'));
    f.appendChild(entropyMeter(s.entropy));
    facts.appendChild(f);
  }
  facts.appendChild(fact('submitted', fmtTime(s.submitted_at)));
  facts.appendChild(personFact('by', s.submitted_by_name, s.submitted_by_email));
  facts.appendChild(sampleCaseFact(s.case_id));
  card.appendChild(facts);

  if (s.original_filename) card.appendChild(quarantinedFilename(s.original_filename));
  /* Where it came from, truncated: the full note is on the card. Quoted, because it is the
     submitter's text and sometimes the attacker's. */
  if (s.source_note) {
    const note = s.source_note.length > 140
      ? s.source_note.slice(0, 139) + '…' : s.source_note;
    const p = el('p', 'why source-note-line');
    p.appendChild(el('span', 'fact-k', 'source'));
    p.appendChild(el('q', null, visibleText(note)));
    p.title = visibleText(s.source_note);
    card.appendChild(p);
  }

  if (gapsNotDone(s.triage_gaps).length) {
    const notDone = gapsNotDone(s.triage_gaps);
    const unscreened = notDone.some((g) => gapStep(g) === PROHIBITED_GAP);
    const gaps = el('p', 'why gaps' + (unscreened ? ' unscreened' : ''),
      gapSummary(s.triage_gaps));
    gaps.title = orderedGaps(notDone).map(gapName).join(', ')
      + '. A recorded gap reads as "nobody looked"; a NULL would read as a '
      + 'finding.';
    card.appendChild(gaps);
  }
  if (s.state === 'REJECTED' && s.reject_reason) {
    card.appendChild(el('p', 'why bad', 'Rejected: ' + s.reject_reason));
  }

  const actions = el('div', 'row-actions');
  const open = el('button', 'btn small smp-open', 'Open');
  open.type = 'button';
  open.setAttribute('aria-label', 'Open sample ' + s.sha256.slice(0, 16));
  open.setAttribute('aria-controls', 'smp-detail');
  open.setAttribute('aria-expanded', 'false');
  open.addEventListener('click', () => openSample(s.id, open));
  actions.appendChild(open);
  card.appendChild(actions);
  return card;
}

export function humanBytes(n) {
  if (n === null || n === undefined) return 'unknown';
  /* One unit rule across the console: fmtBytes, as the Evidence pane uses. */
  return fmtBytes(n);
}

/** Which file, whose, from where, and in what state: the detail card's header, so an
 *  analyst can confirm which sample they are about to reject. */
function sampleProvenance(s) {
  const box = el('div', 'card sub provenance');
  box.appendChild(el('h3', 'h-xs', 'Provenance'));
  if (s.original_filename) box.appendChild(quarantinedFilename(s.original_filename));
  else box.appendChild(el('p', 'muted small', 'No filename was submitted.'));

  const head = el('div', 'row-head');
  head.appendChild(stateChip(s.state));
  const disposed = dispositionChip(s);
  if (disposed) head.appendChild(disposed);
  if (s.legal_hold) {
    const hold = el('span', 'chip warn', 'legal hold');
    hold.title = 'This sample is under a legal hold. Nothing may destroy it.';
    head.appendChild(hold);
  }
  head.appendChild(sampleLabelChips(s));
  box.appendChild(head);

  const facts = el('div', 'facts');
  facts.appendChild(fact('type', s.file_type || 'unrecognised'));
  facts.appendChild(fact('size', humanBytes(s.byte_size)));
  if (s.entropy !== null && s.entropy !== undefined) {
    const f = el('span', 'fact');
    f.appendChild(el('span', 'fact-k', 'entropy'));
    f.appendChild(entropyMeter(s.entropy));
    facts.appendChild(f);
  }
  facts.appendChild(sampleCaseFact(s.case_id));
  facts.appendChild(personFact('submitted by', s.submitted_by_name,
    s.submitted_by_email));
  facts.appendChild(fact('submitted', fmtTime(s.submitted_at)));
  if (s.assigned_to) {
    facts.appendChild(personFact('assigned to', s.assigned_to_name,
      s.assigned_to_email));
  } else {
    facts.appendChild(fact('assigned to', 'nobody yet', 'muted'));
  }
  box.appendChild(facts);

  if (s.source_note) {
    const src = el('div', 'source-note');
    src.appendChild(el('span', 'fact-k', 'where it came from, as submitted'));
    src.appendChild(el('blockquote', 'source-quote', visibleText(s.source_note)));
    box.appendChild(src);
  } else {
    box.appendChild(el('p', 'muted small', 'No source note was recorded.'));
  }
  if (s.state === 'REJECTED' && s.reject_reason) {
    box.appendChild(el('p', 'why bad', 'Rejected: ' + s.reject_reason));
  }
  return box;
}

/** Open one sample's card under its row. `opener` is the button that
 *  asked, which Close gives focus back to; a re-open after an action on
 *  the card keeps the one it had. */
export async function openSample(id, opener) {
  const token = caseToken();
  const keep = smpOpen && smpOpen.id === id ? smpOpen.opener : null;
  smpOpenSeq += 1;
  const seq = smpOpenSeq;
  smpOpen = { id, seq, opener: opener || keep };
  /* A newer open, a Close or a case switch overtakes this read. */
  const stale = () => caseChanged(token) || !smpOpen || smpOpen.seq !== seq;
  const box = $('smp-detail');
  const body = $('smp-detail-body');
  const heading = $('smp-detail-title');
  smpPlaceDetail();
  clear(body);
  show(box, true);
  box.classList.remove('is-in');
  body.appendChild(el('p', 'muted', 'Loading…'));
  heading.textContent = 'Sample';
  heading.focus({ preventScroll: true });
  box.scrollIntoView({ block: 'nearest', behavior: reduceMotion ? 'auto' : 'smooth' });
  let data;
  try {
    data = await api('/samples/' + encodeURIComponent(id));
  } catch (err) {
    if (stale()) return;
    clear(body);
    body.appendChild(el('p', 'msg bad', refusalText(err,
      'Reading a sample needs sample.read.')));
    return;
  }
  if (stale()) return;
  requestAnimationFrame(() => box.classList.add('is-in'));
  clear(body);
  const s = data.sample;
  const you = data.you_may || {};
  heading.textContent = 'Sample ' + s.sha256.slice(0, 16) + '…';

  body.appendChild(sampleProvenance(s));

  /* --- hashes. Selectable, monospaced, one per line: these get pasted
     into other tools, and a hash that wrapped mid-string is a hash that
     gets pasted wrong. */
  const hashes = el('div', 'card sub');
  hashes.appendChild(el('h3', 'h-xs', 'Identity'));
  for (const [k, v] of [['SHA-256', s.sha256], ['SHA-1', s.sha1],
    ['MD5', s.md5]]) {
    if (!v) continue;
    const line = el('div', 'hash-line');
    line.appendChild(el('span', 'fact-k', k));
    const val = el('code', 'mono selectable', v);
    line.appendChild(val);
    const copy = el('button', 'btn tiny', 'Copy');
    copy.type = 'button';
    copy.setAttribute('aria-label', 'Copy the ' + k);
    copy.addEventListener('click', () => copyText(v, copy));
    line.appendChild(copy);
    hashes.appendChild(line);
  }
  // What static triage computed, each copyable.
  for (const line of fuzzyHashLines(s)) hashes.appendChild(line);
  hashes.appendChild(screeningLine(s));
  body.appendChild(hashes);

  /* --- what triage could not do, by the name of each check. Listed
     before the findings, because an analyst reading findings needs to
     know what was never looked at, and prohibited-content screening
     leads because it is the gap with legal consequences. */
  const gaps = orderedGaps(gapsNotDone(s.triage_gaps));
  const gapBox = el('div', 'card sub');
  gapBox.appendChild(el('h3', 'h-xs', 'Checks not done'));
  if (!gaps.length) {
    gapBox.appendChild(el('p', 'muted', 'None recorded.'));
  } else {
    const ul = el('ul', 'rules gap-list');
    for (const g of gaps) {
      const li = el('li', gapStep(g) === PROHIBITED_GAP ? 'gap-unscreened' : null);
      li.appendChild(el('strong', null, gapName(g)));
      // The status in words, before the reason.
      if (GAP_STATUS_WORDS[gapStatus(g)]) {
        li.appendChild(el('span', 'gap-status gap-' + gapStatus(g),
          GAP_STATUS_WORDS[gapStatus(g)]));
      }
      li.appendChild(document.createTextNode(': ' + (g.why || g.reason
        || 'no reason was recorded')));
      ul.appendChild(li);
    }
    gapBox.appendChild(ul);
    if (gaps.some((g) => gapStep(g) === PROHIBITED_GAP)) {
      gapBox.appendChild(el('p', 'help warn',
        'Nothing screened this sample for material whose possession is an '
        + 'offence. Treat it as unscreened before you download or share it.'));
    }
  }
  // What does not apply to this sample, listed last.
  const moot = (s.triage_gaps || []).filter((g) => gapStatus(g) === 'not_applicable');
  if (moot.length) {
    gapBox.appendChild(el('p', 'fact-k gap-na-head', 'Does not apply'));
    const ul = el('ul', 'rules gap-list gap-na');
    for (const g of moot) {
      const li = el('li');
      li.appendChild(el('strong', null, gapName(g)));
      li.appendChild(document.createTextNode(': ' + (g.reason
        || 'no reason was recorded')));
      ul.appendChild(li);
    }
    gapBox.appendChild(ul);
  }
  body.appendChild(gapBox);

  // The static-triage run, its findings, YARA, and the samples like this one.
  body.appendChild(sampleTriagePanel(s, data, you));
  // The archive this sample was cut from, or the members cut from it, and what the expansion
  // refused.
  const tree = archivePanel(s, data);
  if (tree) body.appendChild(tree);
  body.appendChild(similarPanel(s));

  /* --- the lab's own work: assign, then record what was found. */
  const people = you.analyse || you.detonate
    ? await smpPeople(s.id) : null;
  if (stale()) return;
  body.appendChild(sampleWorkPanel(s, you, people));

  /* --- findings */
  const anal = el('div', 'card sub');
  anal.appendChild(el('h3', 'h-xs', 'Analysis'));
  /* The static triage panel draws the machine STATIC and YARA rows; any other machine row (a
     sandbox run) stays here, named by what produced it. */
  const listed = (data.analyses || []).filter((a) => !(a.origin === 'machine'
    && (a.kind === 'STATIC' || a.kind === 'YARA' || a.kind === 'ARCHIVE')));
  if (!listed.length) {
    anal.appendChild(el('p', 'muted', 'Nothing recorded yet.'));
  } else {
    for (const a of listed) anal.appendChild(analysisRow(s, a, you));
  }
  body.appendChild(anal);

  body.appendChild(detonationPanel(s, data.detonations || [], you, people,
    data.sandbox));   // whether this sample may be sent

  if (s.bytes_disposition === 'preserved') {
    body.appendChild(preservationPanel(s, data.preservation || {}));
  }

  body.appendChild(custodyPanel(data.custody));

  body.appendChild(sampleActions(s));
  /* Brought to the top once its content is in, not while it holds only
     "Loading" and is too short to scroll there: its ROW at the top, with
     the card under it, so what is on screen says which sample this is.
     Focus stays on the heading, where the open put it. */
  const row = box.previousElementSibling;
  (row && row.classList.contains('is-open') ? row : box).scrollIntoView({
    block: 'start', behavior: reduceMotion ? 'auto' : 'smooth' });
}

export async function loadSamplePolicy() {
  const banner = $('smp-policy');
  try {
    smpPolicy = await api('/samples/policy');
  } catch (err) {
    setMsg(banner, refusalText(err, 'Could not read the policy status.'));
    banner.className = 'banner banner-legal';
    show(banner, true);
    return;
  }
  clear(banner);
  banner.className = 'banner banner-legal';
  const ok = smpPolicy.policy_declared && smpPolicy.sample_origin_configured;
  const fold = el('details', 'legal-fold');
  fold.open = !smpBannerFolded();
  const summary = el('summary', 'legal-summary');
  /* A title that is not the notice's own first sentence, or the banner says it twice. */
  summary.appendChild(ok ? el('strong', null, 'Sample handling')
    : el('strong', null, 'Restricted on this deployment'));
  summary.appendChild(document.createTextNode(' ' + smpStatusLine(smpPolicy)));
  fold.appendChild(summary);
  fold.addEventListener('toggle', () => smpRememberBanner(!fold.open));
  /* The notice once, as the server writes it. */
  fold.appendChild(el('p', 'legal-notice', smpPolicy.notice));
  const facts = el('div', 'facts');
  facts.appendChild(fact('policy',
    smpPolicy.policy_declared ? smpPolicy.policy_reference : 'not declared',
    smpPolicy.policy_declared ? 'ok' : 'bad'));
  facts.appendChild(fact('downloads',
    smpPolicy.sample_origin_configured ? 'from a separate origin' : 'off',
    smpPolicy.sample_origin_configured ? 'ok' : 'bad'));
  /* What a rejection does here, before anybody rejects. */
  const disposition = smpPolicy.rejected_sample_disposition;
  const rejectedFact = fact('rejected samples',
    disposition === 'preserve' ? 'preserved under a legal hold'
      : (disposition === 'destroy' ? 'destroyed' : 'not set'),
    disposition === 'preserve' ? 'ok' : (disposition === 'destroy' ? 'warn' : 'bad'));
  rejectedFact.title = disposition
    ? 'What happens to a rejected sample\'s bytes on this deployment.'
    : 'This deployment\'s setting is not one this build knows, so a '
      + 'rejection that disposes of the bytes is refused.';
  facts.appendChild(rejectedFact);
  fold.appendChild(facts);
  if (!ok) {
    fold.appendChild(el('p', 'help', 'Operators: Admin, Readiness names each '
      + 'setting that is missing.'));
  }
  banner.appendChild(fold);
  show(banner, true);
  paintSubmitGate();

  setMsg($('smp-cap'), Number.isFinite(smpPolicy.max_sample_bytes)
    ? 'Samples up to ' + fmtBytes(smpPolicy.max_sample_bytes) + '.'
    : '');
  const originBox = $('smp-origin');
  clear(originBox);
  originBox.appendChild(el('strong', null, 'This deployment: '));
  originBox.appendChild(document.createTextNode(
    smpPolicy.sample_origin
      ? 'downloads are fetched from the separate sample origin '
        + smpPolicy.sample_origin + ', never from this one.'
      : (splitLead(smpPolicy.sample_origin_problem, 0).lead
        || 'no separate sample origin is configured, so every download is refused.')));
}

/** Registers what this module hooks into the case switch, once every module is loaded. */
export function registerSamples() {
  /* Everything the Lab shows is scoped to the open case now, so a case
     switch clears it like any other pane: the queue, the counts, the badge
     and an open detail card would otherwise sit under the next case's
     header. The "all cases" choice goes back to this case's scope too. */
  onCaseSwitch(() => {
    smpAllCases = false;
    $('smp-all-cases').checked = false;
    /* Parked BEFORE the list is emptied: the card may sit inside it, under
       its row, and emptying the list would take the card with it. */
    smpCloseDetail(false);
    clear($('smp-list'));
    $('smp-counts').textContent = '';
    show($('smp-empty'), false);
    show($('samples-badge'), false);
    /* And the submit form: a file, and the note on where it came from, chosen on one case must
       not be sent from the next case's Lab. The case choice is rebuilt for the new case when
       the Submit tab is next opened. */
    $('smp-file').value = '';
    $('smp-note').value = '';
    clear($('smp-case'));
    for (const box of $('smp-compartments').querySelectorAll('input')) {
      box.checked = false;
    }
    setMsg($('smp-submit-msg'), '');
  });
}
