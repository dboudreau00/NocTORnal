/* PGP verification, keys, key directory lookups and co-participation. */

import {
  $, ApiError, NO_VALUE, agree, caseChanged, caseToken, clear, copyable, countOf, el, fmtTime,
  onCaseSwitch, opts, setMsg, shortId, show, state, visibleText,
} from './core.js';
import { api, cpath, fail, inlineProblem } from './api.js';
import {
  banner, clearLoadFailure, failureReason, listPending, listRefused, refusalText, refusedWords,
  showLoadFailure,
} from './failures.js';
import { paintWkdExposure } from './comms.js';
import { fact, labelChips, renderList } from './shared.js';
import { withStepUp } from './keys.js';

/* --- PGP verification and co-participation ------------------------------
 *
 * PGP is the one path here that produces a confirmation rather than a claim, so it is where
 * being wrong is worst: docs/10 says a CONFIRMED binding may carry weight in automatic
 * identity resolution. The outcomes are three visually distinct classes, not pass/fail:
 *
 *   VERIFIED              cryptographic evidence of control
 *   BAD_SIGNATURE,
 *   KEY_MISMATCH,
 *   VALUE_NOT_IN_PAYLOAD  checked, and it did not hold
 *   NO_VERIFIER           nobody checked
 *
 * "Nobody checked" and "checked and failed" must never look the same, or an unavailable
 * verifier reads as a refutation and an analyst discounts a real lead.
 */

const PGP_GOOD = 'VERIFIED';

const PGP_UNCHECKED = new Set(['NO_VERIFIER', 'KEY_UNAVAILABLE', 'MALFORMED']);

/* Outcomes shown amber rather than red: a failure to look, and UNATTRIBUTED, a good signature
   with a missing link. */
const PGP_WARN = new Set(['NO_VERIFIER', 'KEY_UNAVAILABLE', 'MALFORMED',
                          'UNATTRIBUTED']);

/* The browser refuses these before sending, in the server's own words: the data cap is
   MAX_MESSAGE_BYTES, the signature cap MAX_SIGNATURE_BYTES, and a key file is at most
   MAX_KEY_BYTES. */
const PGP_DATA_MAX = 1000000;

const PGP_SIG_MAX = 65536;

const PGP_KEY_MAX = 1000000;

/* What the Key select offers for a key pasted for one check only. */
const PGP_PASTE = '';

/** Bytes to base64: one binary string built in 0x8000-byte slices, then
 *  one btoa over the whole. A btoa per slice puts padding in the middle
 *  of the stream whenever a slice is not a multiple of three bytes, which
 *  the server rightly refuses as not base64. */
function bytesToBase64(buf) {
  const bytes = new Uint8Array(buf);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

/** A fingerprint in the groups of four it is printed in. */
function fprGroups(fpr) {
  const clean = String(fpr || '').replace(/\s+/g, '').toUpperCase();
  const out = [];
  for (let i = 0; i < clean.length; i += 4) out.push(clean.slice(i, i + 4));
  return out;
}

function fprLine(fpr, cls) {
  const line = el('code', 'pgpkey-fpr' + (cls ? ' ' + cls : ''));
  line.textContent = fprGroups(fpr).join(' ');
  return copyable(line, String(fpr || ''), 'fingerprint');
}

/** The bytes of a chosen file, or a refusal in the server's words when it
 *  is over `limit` (File.size, so nothing is read). Null when no file. */
async function readPgpFile(input, limit, what) {
  const file = input.files && input.files[0];
  if (!file) return null;
  if (file.size > limit) {
    throw new Error(what + ' is larger than ' + limit + ' bytes, which the '
      + 'server refuses.');
  }
  return new Uint8Array(await file.arrayBuffer());
}

/* ── which claim a check confirms ───────────────────────────────────── */

/** Choose the claim a check will confirm, from the queue. The identifier
 *  field takes the binding's durable value and is read-only: the server
 *  refuses any other value for a named binding. */
function choosePgpBinding(c) {
  state.pgpBinding = {
    id: c.channel_binding_id, platform_key: c.platform_key,
    observed_value: c.observed_value, durable_value: c.durable_value,
  };
  $('comms-pgp-binding-text').textContent = 'Confirms the claim: '
    + (c.platform_key || 'unknown platform') + ' '
    + visibleText(c.observed_value || c.durable_value || NO_VALUE);
  show($('comms-pgp-binding'), true);
  const confirms = $('comms-pgp-confirms');
  confirms.value = c.durable_value || '';
  confirms.readOnly = true;
  show($('comms-pgp-block-box'), true);
  loadPgpAttribution(c.channel_binding_id);
  $(pgpFormKind() === 'DETACHED' ? 'comms-pgp-sig' : 'comms-pgp-message').focus();
}

export function clearPgpBinding() {
  state.pgpBinding = null;
  show($('comms-pgp-binding'), false);
  $('comms-pgp-binding-text').textContent = '';
  const confirms = $('comms-pgp-confirms');
  confirms.readOnly = false;
  confirms.value = '';
  show($('comms-pgp-block-box'), false);
  opts($('comms-pgp-block'), [['', 'No contact block']], '');
  state.pgpBlocks = [];
  fillPgpKeySelect(state.pgpKeys || []);
}

/** The contact blocks that could tie a key to the chosen claim's holder,
 *  for the block select. Choosing one fills the fingerprint when it lists
 *  one. */
async function loadPgpAttribution(bindingId) {
  const sel = $('comms-pgp-block');
  opts(sel, [['', 'Loading the contact blocks…']], '');
  const token = caseToken();
  try {
    const body = await api(cpath('/comms/pgp/bindings/' + bindingId
      + '/attribution-blocks'));
    if (caseChanged(token)) return;
    const blocks = body.blocks || [];
    state.pgpBlocks = blocks;
    opts(sel, [['', blocks.length
      ? 'No contact block (the check will not confirm the claim)'
      : 'No contact block ties a key to this claim yet']]
      .concat(blocks.map((b) => [b.block_id,
        visibleText(b.publisher_handle || b.source_ref) + ', '
        + fmtTime(b.created_at) + ', '
        + (b.via === 'SAME_IDENTITY' ? 'published by this identity'
          : 'lists this identifier')])),
    blocks.length === 1 ? blocks[0].block_id : '');
    pgpBlockChosen();
  } catch (err) {
    if (caseChanged(token)) return;
    opts(sel, [['', 'The contact blocks could not be read']], '');
    fail(err);
  }
}

/** A chosen block narrows the key select to the confirmed keys whose
 *  fingerprint it lists, and fills the pasted-key fingerprint from it. */
export function pgpBlockChosen() {
  const id = $('comms-pgp-block').value;
  const b = (state.pgpBlocks || []).find((x) => x.block_id === id);
  const listed = b && b.fingerprints ? b.fingerprints : null;
  fillPgpKeySelect(state.pgpKeys || [], listed);
  if (listed && listed.length && $('comms-pgp-keysel').value === PGP_PASTE) {
    $('comms-pgp-fpr').value = listed[0];
  }
}

/* ── the Verify form ─────────────────────────────────────────────────── */

function pgpFormKind() {
  return $('comms-pgp-kind-detached').checked ? 'DETACHED' : 'CLEARSIGNED';
}

export function setPgpFormKind() {
  const detached = pgpFormKind() === 'DETACHED';
  show($('comms-pgp-clear-box'), !detached);
  show($('comms-pgp-detached-box'), detached);
}

export function pgpKeyChosen() {
  show($('comms-pgp-paste-box'), $('comms-pgp-keysel').value === PGP_PASTE);
}

/** The key select: confirmed, unretired registry keys by fingerprint and
 *  first user ID, and the default of a key pasted for this check only. */
export function fillPgpKeySelect(keys, onlyFingerprints) {
  const sel = $('comms-pgp-keysel');
  const was = sel.value;
  const usable = (keys || []).filter((k) => k.confirmation && !k.retirement
    && (!onlyFingerprints || onlyFingerprints.includes(k.fingerprint)));
  opts(sel, [[PGP_PASTE, 'Paste a key for this check only']].concat(
    usable.map((k) => [k.id, fprGroups(k.fingerprint).join(' ') + ', '
      + visibleText(k.user_ids && k.user_ids[0] ? k.user_ids[0].uid
        : 'no user ID')])),
  usable.some((k) => k.id === was) ? was : PGP_PASTE);
  pgpKeyChosen();
}

export async function verifyPgp(e) {
  e.preventDefault();
  const msg = $('comms-pgp-msg');
  const out = $('comms-pgp-out');
  setMsg(msg, '');
  clear(out);
  const token = caseToken();
  const form = pgpFormKind();
  const keyId = $('comms-pgp-keysel').value;
  const json = {
    form,
    confirms_value: $('comms-pgp-confirms').value.trim() || null,
    channel_binding_id: state.pgpBinding ? state.pgpBinding.id : null,
    contact_block_id: state.pgpBinding
      ? ($('comms-pgp-block').value || null) : null,
  };
  if (keyId === PGP_PASTE) {
    json.public_key = $('comms-pgp-key').value;
    json.claimed_fingerprint = $('comms-pgp-fpr').value.trim();
    json.claimed_fingerprint_source_ref = $('comms-pgp-fpr-ref').value.trim()
      || null;
  } else {
    json.pgp_key_id = keyId;
  }
  try {
    if (form === 'CLEARSIGNED') {
      json.signed_message = $('comms-pgp-message').value;
    } else {
      const sig = await readPgpFile($('comms-pgp-sig-file'), PGP_SIG_MAX,
        'The signature file');
      if (sig) json.signature_base64 = bytesToBase64(sig);
      else json.signature = $('comms-pgp-sig').value;
      const data = await readPgpFile($('comms-pgp-data-file'), PGP_DATA_MAX,
        'The signed file');
      if (data) json.signed_data_base64 = bytesToBase64(data);
      else json.signed_data = $('comms-pgp-data').value;
    }
  } catch (err) {
    setMsg(msg, err.message);
    return;
  }
  try {
    const body = await api(cpath('/comms/pgp/verify'), { method: 'POST', json });
    /* The verdict belongs to the case it was posted to; after a switch it
       would read as the new case's binding. */
    if (caseChanged(token)) return;
    out.appendChild(pgpOutcome(body));
    clearPgpBinding();
    loadUnverified();
  } catch (err) {
    if (caseChanged(token)) return;
    clearPgpBinding();
    loadUnverified();
    inlineProblem(msg, err);
  }
}

function pgpOutcome(body) {
  const outcome = body.outcome || 'MALFORMED';
  const card = el('div', 'card row-card');
  const head = el('div', 'row-head');
  const chip = el('span', 'chip '
    + (outcome === PGP_GOOD ? 'ok' : (PGP_WARN.has(outcome) ? 'warn' : 'bad')),
  outcome);
  head.appendChild(chip);
  head.appendChild(el('span', 'row-title',
    outcome === PGP_GOOD ? 'Cryptographic evidence of control'
      : (outcome === 'UNATTRIBUTED'
        ? 'Signed, but nothing on record ties the key to this binding\'s holder'
        : (PGP_UNCHECKED.has(outcome)
          ? 'Nobody checked, so this is not a finding about the evidence'
          : 'Checked, and it did not hold'))));
  if (body.form) head.appendChild(el('span', 'chip', body.form === 'DETACHED'
    ? 'detached signature' : 'clearsigned'));
  if (body.claimed_fingerprint_basis) {
    head.appendChild(el('span', 'chip', body.claimed_fingerprint_basis
      === 'CONFIRMED_KEY' ? 'key confirmed' : 'fingerprint stated at the check'));
  }
  card.appendChild(head);

  const facts = el('div', 'facts');
  if (body.signing_fingerprint) {
    facts.appendChild(fact('signed by',
      String(body.signing_fingerprint).slice(0, 16)));
  }
  if (body.signing_primary_fingerprint
      && body.signing_primary_fingerprint !== body.signing_fingerprint) {
    facts.appendChild(fact('signed by subkey',
      String(body.signing_fingerprint).slice(0, 16) + ' of key '
      + String(body.signing_primary_fingerprint).slice(0, 16)));
  }
  if (body.value_in_payload !== undefined) {
    facts.appendChild(fact('identifier inside the signed region',
      body.value_in_payload ? 'yes' : 'no',
      body.value_in_payload ? '' : 'bad'));
  }
  if (body.attribution) {
    facts.appendChild(fact('tied to the holder by', body.attribution
      === 'SAME_IDENTITY' ? 'the block\'s publisher' : 'the same block'));
  }
  if (body.binding_upgraded) {
    facts.appendChild(fact('binding', 'upgraded to CONFIRMED', 'warn'));
  }
  card.appendChild(facts);
  if (body.detail || body.note) {
    card.appendChild(el('p', 'why', body.detail || body.note));
  }
  if (PGP_UNCHECKED.has(outcome)) {
    card.appendChild(el('p', 'help warn',
      'A failure to LOOK, not a finding about the evidence. The binding '
      + 'stays CLAIMED and should be checked again when a verifier is '
      + 'available.'));
  }
  if (outcome === 'UNATTRIBUTED') {
    card.appendChild(el('p', 'help warn',
      'Cite the contact block where the holder publishes this fingerprint '
      + 'as their own. A key confirmed against a publication elsewhere '
      + 'needs that publication recorded as a contact block.'));
  }
  return card;
}

/* ── the recorded checks ────────────────────────────────────────────── */

export async function loadPgpLedger() {
  if (!state.caseId) return;
  const token = caseToken();
  listPending('comms-pgp-ledger', 'comms-pgp-ledger-empty');
  try {
    const body = await api(cpath('/comms/pgp'));
    if (caseChanged(token)) return;
    const rows = body.verifications || [];
    renderList('comms-pgp-ledger', 'comms-pgp-ledger-empty', rows, (v) => {
      const card = el('div', 'card row-card compact');
      const head = el('div', 'row-head');
      head.appendChild(el('span', 'chip ' + (v.outcome === PGP_GOOD ? 'ok'
        : (PGP_WARN.has(v.outcome) ? 'warn' : 'bad')), v.outcome));
      head.appendChild(el('span', 'row-title', fmtTime(v.verified_at)));
      head.appendChild(el('span', 'chip', v.form === 'DETACHED'
        ? 'detached' : 'clearsigned'));
      head.appendChild(el('span', 'chip', v.claimed_fingerprint_basis
        === 'CONFIRMED_KEY' ? 'key confirmed' : 'fingerprint stated'));
      card.appendChild(head);
      const facts = el('div', 'facts');
      facts.appendChild(fact('claimed', String(v.claimed_fingerprint).slice(0, 16)));
      if (v.signing_fingerprint) {
        facts.appendChild(fact('signed by', String(v.signing_fingerprint).slice(0, 16)));
      }
      if (v.attribution) facts.appendChild(fact('attribution', v.attribution));
      card.appendChild(facts);
      return card;
    });
    $('comms-pgp-ledger-count').textContent = countOf(rows.length, 'check',
      'checks');
    if (!rows.length) {
      $('comms-pgp-ledger-empty').textContent = 'No checks are recorded in '
        + 'this case, or none you may see.';
    }
  } catch (err) {
    if (caseChanged(token)) return;
    renderList('comms-pgp-ledger', 'comms-pgp-ledger-empty', [], () => el('div'));
    showLoadFailure('comms-pgp-ledger-empty', 'The recorded checks', err,
      loadPgpLedger);
  }
}

/* ── the case key registry ──────────────────────────────────────────── */

function pgpKeySource() {
  if ($('comms-pgpkey-src-wkd').checked) return 'WKD';
  return $('comms-pgpkey-src-file').checked ? 'FILE' : 'PASTE';
}

export function setPgpKeySource() {
  const src = pgpKeySource();
  show($('comms-pgpkey-import-box'), src !== 'WKD');
  show($('comms-pgpkey-paste-box'), src === 'PASTE');
  show($('comms-pgpkey-file-box'), src === 'FILE');
  show($('comms-pgpkey-wkd-form'), src === 'WKD');
}

/** The optional contact-block select of the import form: the case's
 *  blocks the analyst can see, from the published fingerprints read. */
export function fillPgpKeyBlocks(fingerprints) {
  const seen = new Map();
  for (const f of fingerprints || []) {
    if (!seen.has(f.block_id)) {
      seen.set(f.block_id, visibleText(f.publisher_handle || f.source_ref));
    }
  }
  opts($('comms-pgpkey-block'), [['', 'None']].concat(
    Array.from(seen.entries())), '');
}

export async function loadPgpKeys() {
  if (!state.caseId) return;
  const token = caseToken();
  listPending('comms-pgpkey-list', 'comms-pgpkey-empty');
  try {
    const [body, published] = await Promise.all([
      api(cpath('/comms/pgp/keys?include_retired=true')),
      api(cpath('/comms/pgp/published-fingerprints')),
    ]);
    if (caseChanged(token)) return;
    state.pgpKeys = body.keys || [];
    state.pgpPublished = published.fingerprints || [];
    renderList('comms-pgpkey-list', 'comms-pgpkey-empty', state.pgpKeys,
      renderPgpKey);
    fillPgpKeySelect(state.pgpKeys);
    fillPgpKeyBlocks(state.pgpPublished);
  } catch (err) {
    if (caseChanged(token)) return;
    renderList('comms-pgpkey-list', 'comms-pgpkey-empty', [], () => el('div'));
    if (err instanceof ApiError && err.status === 403) {
      listRefused('comms-pgpkey-empty', refusalText(
        err, 'This needs comms.read on the case.'));
      return;
    }
    showLoadFailure('comms-pgpkey-empty', 'The vendor keys', err, loadPgpKeys);
  }
}

/** One key: its fingerprint in groups of four, its user IDs (attacker
 *  text, so through visibleText and textContent only), where it came
 *  from, whether its fingerprint was confirmed and against what. */
function renderPgpKey(k) {
  const card = el('div', 'card row-card pgpkey-card');
  const head = el('div', 'row-head');
  head.appendChild(fprLine(k.fingerprint));
  head.appendChild(labelChips(k));
  if (k.revoked) head.appendChild(el('span', 'chip bad', 'revoked'));
  if (k.expired) head.appendChild(el('span', 'chip warn', 'expired'));
  if (k.retirement) head.appendChild(el('span', 'chip', 'retired'));
  const acq = k.acquisition || {};
  head.appendChild(el('span', 'chip', acq.source === 'WKD'
    ? 'looked up' : (acq.source === 'FILE' ? 'key file' : 'pasted')));
  card.appendChild(head);
  for (const u of k.user_ids || []) {
    card.appendChild(el('p', 'hint', visibleText(u.uid)));
  }
  const facts = el('div', 'facts');
  facts.appendChild(fact('algorithm', k.algorithm + (k.curve ? ' ' + k.curve
    : (k.bits ? ' ' + k.bits : ''))));
  facts.appendChild(fact('created', fmtTime(k.created)));
  facts.appendChild(fact('expires', k.expires ? fmtTime(k.expires) : 'never'));
  facts.appendChild(fact('subkeys', String((k.subkeys || []).length)));
  card.appendChild(facts);
  card.appendChild(el('p', 'hint', 'Obtained from '
    + visibleText(acq.source_ref || NO_VALUE)
    + (acq.filename ? ' (' + visibleText(acq.filename) + ')' : '')
    + ', added by ' + visibleText(acq.requested_by || NO_VALUE) + ' at '
    + fmtTime(acq.requested_at)));
  if (acq.looked_up_address) {
    card.appendChild(el('p', acq.names_looked_up_address ? 'hint' : 'hint warn',
      acq.names_looked_up_address
        ? 'A user ID names the address that was looked up.'
        : 'No user ID names the address that was looked up.'));
  }
  const conf = k.confirmation;
  if (!conf) {
    card.appendChild(el('span', 'chip warn', 'fingerprint not confirmed'));
  } else if (conf.against === 'CONTACT_BLOCK') {
    card.appendChild(el('span', 'chip ok', 'confirmed against contact block '
      + 'line ' + conf.line_no + ' by ' + visibleText(conf.confirmed_by)
      + ' at ' + fmtTime(conf.confirmed_at)));
  } else {
    card.appendChild(el('span', 'chip ok', 'confirmed against a publication '
      + 'elsewhere: ' + visibleText(conf.source_ref)));
  }
  if (k.retirement) {
    card.appendChild(el('p', 'hint', 'Retired at '
      + fmtTime(k.retirement.retired_at) + ': '
      + visibleText(k.retirement.reason)));
    return card;
  }
  const actions = el('div', 'row-actions');
  if (!conf) {
    const confirm = el('button', 'btn small case-write pgpkey-confirm-btn',
      'Confirm fingerprint…');
    confirm.type = 'button';
    confirm.addEventListener('click', () => openPgpKeyConfirm(card, k));
    actions.appendChild(confirm);
  } else {
    const use = el('button', 'btn small pgpkey-use-btn', 'Use for a check');
    use.type = 'button';
    use.addEventListener('click', () => usePgpKey(k));
    actions.appendChild(use);
  }
  const retire = el('button', 'btn ghost small case-write pgpkey-retire-btn',
    'Retire…');
  retire.type = 'button';
  retire.addEventListener('click', () => openPgpKeyRetire(card, k));
  actions.appendChild(retire);
  card.appendChild(actions);
  return card;
}

function usePgpKey(k) {
  const sel = $('comms-pgp-keysel');
  sel.value = k.id;
  pgpKeyChosen();
  $(pgpFormKind() === 'DETACHED' ? 'comms-pgp-sig' : 'comms-pgp-message').focus();
}

/** The live comparison of a published fingerprint with the key's, group
 *  by group. Informative only: the server decides. */
function paintFprComparison(box, published, fpr) {
  clear(box);
  const want = fprGroups(fpr);
  const got = fprGroups(String(published || '').replace(/^0x/i, ''));
  if (!got.length) return;
  want.forEach((g, i) => {
    box.appendChild(el('span', 'fpr-group ' + (got[i] === g ? 'match' : 'miss'),
      got[i] || '....'));
  });
}

function openPgpKeyConfirm(card, k) {
  if (card.querySelector('.pgpkey-panel')) return;
  const panel = el('div', 'row-detail pgpkey-panel case-write');
  const sel = el('select', 'select');
  const usable = (state.pgpPublished || []);
  opts(sel, [['', 'Type the published fingerprint instead']].concat(
    usable.map((f) => [f.entry_id, visibleText(f.observed_value) + ', line '
      + f.line_no + ' of ' + visibleText(f.publisher_handle || f.source_ref)
      + (f.usable ? '' : (f.why_not === 'KEY_ID_ONLY'
        ? ' (a key ID, not a fingerprint)' : ' (not a fingerprint)'))])), '');
  Array.from(sel.options).forEach((o) => {
    const f = usable.find((x) => x.entry_id === o.value);
    if (f && !f.usable) o.disabled = true;
  });
  const typed = el('input', 'input');
  typed.type = 'text';
  typed.spellcheck = false;
  typed.placeholder = 'The fingerprint as it was published';
  const ref = el('input', 'input');
  ref.type = 'text';
  ref.placeholder = 'Where it was published';
  const compare = el('div', 'fpr-compare');
  const statement = el('input', 'input');
  statement.type = 'text';
  statement.placeholder = 'Statement (optional)';
  const msg = el('p', 'msg');
  msg.hidden = true;
  const repaint = () => {
    const f = usable.find((x) => x.entry_id === sel.value);
    show(typed, !f);
    show(ref, !f);
    paintFprComparison(compare, f ? (f.fingerprint || f.observed_value)
      : typed.value, k.fingerprint);
  };
  sel.addEventListener('change', repaint);
  typed.addEventListener('input', repaint);
  const go = el('button', 'btn small primary case-write',
    'Confirm: this is the published key');
  go.type = 'button';
  go.addEventListener('click', () => confirmPgpKey(k, {
    entry: sel.value, typed: typed.value, ref: ref.value,
    statement: statement.value, msg }));
  const cancel = el('button', 'btn ghost small', 'Cancel');
  cancel.type = 'button';
  cancel.addEventListener('click', () => panel.remove());
  panel.append(el('span', 'label', 'Compare with what was published'),
    sel, typed, ref, compare, statement, msg, go, cancel);
  card.appendChild(panel);
  repaint();
}

async function confirmPgpKey(k, form) {
  setMsg(form.msg, '');
  const token = caseToken();
  const json = form.entry
    ? { contact_block_entry_id: form.entry }
    : { published_fingerprint: form.typed.trim(),
        source_ref: form.ref.trim() };
  json.statement = form.statement.trim() || null;
  try {
    await api(cpath('/comms/pgp/keys/' + k.id + '/confirm'),
      { method: 'POST', json });
    if (caseChanged(token)) return;
    loadPgpKeys();
  } catch (err) {
    if (caseChanged(token)) return;
    inlineProblem(form.msg, err);
  }
}

function openPgpKeyRetire(card, k) {
  if (card.querySelector('.pgpkey-panel')) return;
  const panel = el('div', 'row-detail pgpkey-panel case-write');
  const reason = el('input', 'input');
  reason.type = 'text';
  reason.placeholder = 'Why this key stands behind no new check';
  const msg = el('p', 'msg');
  msg.hidden = true;
  const go = el('button', 'btn small case-write', 'Retire the key');
  go.type = 'button';
  go.addEventListener('click', () => retirePgpKey(k, reason.value, msg));
  const cancel = el('button', 'btn ghost small', 'Cancel');
  cancel.type = 'button';
  cancel.addEventListener('click', () => panel.remove());
  panel.append(reason, msg, go, cancel);
  card.appendChild(panel);
}

async function retirePgpKey(k, reason, msg) {
  setMsg(msg, '');
  const token = caseToken();
  try {
    const body = await api(cpath('/comms/pgp/keys/' + k.id + '/retire'),
      { method: 'POST', json: { reason: reason.trim() } });
    if (caseChanged(token)) return;
    const n = (body.bindings_confirmed_with_it || []).length;
    if (n) {
      banner('Key retired', agree(n, 'binding you can see was',
        'bindings you can see were') + ' confirmed with this key. Nothing '
        + 'was demoted: review ' + (n === 1 ? 'it' : 'them')
        + ' in the channel list.', 'warn');
    }
    loadPgpKeys();
  } catch (err) {
    if (caseChanged(token)) return;
    inlineProblem(msg, err);
  }
}

export async function importPgpKey(e) {
  e.preventDefault();
  const msg = $('comms-pgpkey-msg');
  setMsg(msg, '');
  show($('comms-pgpkey-note'), false);
  const token = caseToken();
  const src = pgpKeySource();
  const json = {
    source: src,
    source_ref: $('comms-pgpkey-source-ref').value.trim(),
    classification: $('comms-pgpkey-class').value || null,
    contact_block_id: $('comms-pgpkey-block').value || null,
  };
  try {
    if (src === 'FILE') {
      const data = await readPgpFile($('comms-pgpkey-file'), PGP_KEY_MAX,
        'The key file');
      if (!data) { setMsg(msg, 'Choose the key file first.'); return; }
      json.data_base64 = bytesToBase64(data);
      json.filename = $('comms-pgpkey-file').files[0].name;
    } else {
      json.armor = $('comms-pgpkey-armor').value;
    }
  } catch (err) {
    setMsg(msg, err.message);
    return;
  }
  try {
    const body = await api(cpath('/comms/pgp/keys'), { method: 'POST', json });
    if (caseChanged(token)) return;
    if (body.raised_note) {
      $('comms-pgpkey-note').textContent = body.raised_note;
      show($('comms-pgpkey-note'), true);
    }
    setMsg(msg, body.already_imported
      ? 'That key is already recorded in this case, filed the same way.'
      : body.notice);
    $('comms-pgpkey-armor').value = '';
    $('comms-pgpkey-file').value = '';
    loadPgpKeys();
  } catch (err) {
    if (caseChanged(token)) return;
    inlineProblem(msg, err);
  }
}

/* ── Web Key Directory lookups ─────────────────────────────────────── */

const WKD_STATE_WORDS = {
  REQUESTED: 'waiting for a second person',
  EXPIRED: 'lapsed',
  DECLINED: 'declined',
  SENDING: 'started and never finished: the request may have left',
  FOUND: 'found',
  NOT_FOUND: 'no key there',
  FAILED: 'failed',
};

export function wkdExposure(domain) {
  return 'Approving sends a request from this deployment to the directory '
    + 'for ' + (domain || 'the address\'s domain') + '. Its operator learns '
    + 'which address was looked up, and when. Nothing is sent until a second '
    + 'person approves.';
}

export async function loadKeyDirectory() {
  if (!state.caseId) return;
  const token = caseToken();
  try {
    const d = await api(cpath('/comms/pgp/key-directory'));
    if (caseChanged(token)) return;
    const usable = d.enabled && !d.case_problem;
    show($('comms-pgpkey-src-wkd-label'), usable);
    const off = $('comms-pgpkey-wkd-off');
    off.textContent = usable ? '' : (d.case_problem || d.problem || '');
    show(off, !usable && !!off.textContent);
    if (!usable && $('comms-pgpkey-src-wkd').checked) {
      $('comms-pgpkey-src-paste').checked = true;
      setPgpKeySource();
    }
    $('comms-pgpkey-wkd-dirs').textContent = usable
      ? 'Directories on the route: ' + (d.directories || []).map(
        (x) => x.domain).join(', ') + '.' : '';
    paintWkdExposure();
  } catch (err) {
    if (caseChanged(token)) return;
    show($('comms-pgpkey-src-wkd-label'), false);
  }
}

export async function loadKeyLookups() {
  if (!state.caseId) return;
  const token = caseToken();
  listPending('comms-pgpkey-lookups', 'comms-pgpkey-lookups-empty');
  try {
    const body = await api(cpath('/comms/pgp/key-lookups'));
    if (caseChanged(token)) return;
    renderList('comms-pgpkey-lookups', 'comms-pgpkey-lookups-empty',
      body.lookups || [], renderKeyLookup);
  } catch (err) {
    if (caseChanged(token)) return;
    renderList('comms-pgpkey-lookups', 'comms-pgpkey-lookups-empty', [],
      () => el('div'));
    showLoadFailure('comms-pgpkey-lookups-empty', 'The key lookups', err,
      loadKeyLookups);
  }
}

/** One lookup: the address (attacker-chosen text, through visibleText),
 *  why, who asked and when, its state, and the URLs planned and used as
 *  code, never as links. */
function renderKeyLookup(l) {
  const card = el('div', 'card row-card compact');
  const head = el('div', 'row-head');
  const st = l.effective_state;
  head.appendChild(el('span', 'chip ' + (st === 'FOUND' ? 'ok'
    : (st === 'FAILED' || st === 'SENDING' ? 'warn' : '')),
  WKD_STATE_WORDS[st] || st));
  head.appendChild(el('span', 'row-title', visibleText(l.address)));
  head.appendChild(labelChips(l));
  card.appendChild(head);
  card.appendChild(el('p', 'hint', visibleText(l.reason)));
  card.appendChild(el('p', 'hint', 'Asked by ' + visibleText(l.requested_by)
    + ' at ' + fmtTime(l.requested_at)
    + (st === 'REQUESTED' ? '. It lapses at ' + fmtTime(l.expires_at) + '.' : '.')));
  if (l.decided_by) {
    card.appendChild(el('p', 'hint', (st === 'DECLINED' ? 'Declined by '
      : 'Approved by ') + visibleText(l.decided_by) + ' at '
      + fmtTime(l.decided_at)
      + (l.decision_note ? ': ' + visibleText(l.decision_note) : '')));
  }
  for (const url of l.planned_urls || []) {
    const line = el('p', 'hint');
    line.appendChild(el('span', 'label', url === l.url_used ? 'sent to '
      : 'planned '));
    line.appendChild(el('code', 'mono-sm', url));
    card.appendChild(line);
  }
  if (l.detail) card.appendChild(el('p', 'why', l.detail));
  if (l.can_approve || l.can_decline) {
    const actions = el('div', 'row-actions');
    if (l.can_approve) {
      const approve = el('button',
        'btn small case-write pgpkey-lookup-approve', 'Approve and send');
      approve.type = 'button';
      approve.title = wkdExposure(l.domain);
      approve.addEventListener('click', () => approveKeyLookup(l, card));
      actions.appendChild(approve);
    }
    const reason = el('input', 'input case-write pgpkey-lookup-reason');
    reason.type = 'text';
    reason.placeholder = 'Why it is declined';
    const decline = el('button',
      'btn ghost small case-write pgpkey-lookup-decline', 'Decline');
    decline.type = 'button';
    decline.addEventListener('click', () => declineKeyLookup(l, reason.value,
      card));
    actions.append(reason, decline);
    card.appendChild(actions);
    /* What approving discloses, beside the button that does it. */
    if (l.can_approve) card.appendChild(el('p', 'hint warn', wkdExposure(l.domain)));
  }
  return card;
}

export async function requestKeyLookup(e) {
  e.preventDefault();
  const msg = $('comms-pgpkey-wkd-msg');
  setMsg(msg, '');
  const token = caseToken();
  try {
    const body = await withStepUp('Asking for a key lookup',
      () => api(cpath('/comms/pgp/key-lookups'), {
        method: 'POST',
        json: {
          address: $('comms-pgpkey-wkd-address').value.trim(),
          reason: $('comms-pgpkey-wkd-reason').value.trim(),
          classification: $('comms-pgpkey-class').value || null,
        },
      }));
    if (!body || caseChanged(token)) return;
    setMsg(msg, body.notice);
    $('comms-pgpkey-wkd-address').value = '';
    $('comms-pgpkey-wkd-reason').value = '';
    loadKeyLookups();
  } catch (err) {
    if (caseChanged(token)) return;
    inlineProblem(msg, err);
  }
}

async function approveKeyLookup(l, card) {
  const token = caseToken();
  try {
    const body = await withStepUp(wkdExposure(l.domain),
      () => api(cpath('/comms/pgp/key-lookups/' + l.id + '/approve'),
        { method: 'POST' }));
    if (!body || caseChanged(token)) return;
    loadKeyLookups();
    if ((body.key_ids || []).length) loadPgpKeys();
  } catch (err) {
    if (caseChanged(token)) return;
    card.appendChild(el('p', 'msg', err instanceof ApiError
      ? (err.detail || err.title) : failureReason(err)));
  }
}

/* Declining needs comms.key.lookup.approve, which migration 0090 marks step-up, so it goes
 * through withStepUp like approving does: a plain api() call would meet a sign-in older than
 * the window with a bare "re-authentication required" and no identity prompt. */
async function declineKeyLookup(l, reason, card) {
  const token = caseToken();
  try {
    const body = await withStepUp('Declining a key lookup',
      () => api(cpath('/comms/pgp/key-lookups/' + l.id + '/decline'),
        { method: 'POST', json: { reason: reason.trim() } }));
    if (!body || caseChanged(token)) return;
    loadKeyLookups();
  } catch (err) {
    if (caseChanged(token)) return;
    card.appendChild(el('p', 'msg', err instanceof ApiError
      ? (err.detail || err.title) : failureReason(err)));
  }
}

/* Every comms result on this pane was read from, or written into, one case, so all of them
 * go on a switch. The empties return to their markup wording so a refusal read in the
 * previous case does not stand in this one. */
/* Id, markup wording, and whether it may show before the read: the
   unverified queue loads with the pane, so "Nothing awaiting
   verification." would be a claim made before asking; co-participation
   sits behind Load, so "none computed" is simply true until it is. */
const COMMS_EMPTY_TEXT = [
  ['comms-unverified-empty', 'Nothing awaiting verification.', false],
  ['comms-copart-empty', 'No co-participation computed for this case.', true],
  // The key registry, the lookups and the recorded checks.
  ['comms-pgpkey-empty', 'No vendor keys in this case yet.', false],
  ['comms-pgpkey-lookups-empty', 'No key lookups in this case.', false],
  ['comms-pgp-ledger-empty', 'Recorded checks load when you ask for them.', true],
];

/** The case a write was sent to, by the name the analyst knows it by. A
 *  write whose reply lands after a switch is reported against this rather
 *  than in the new case's pane. */
export function caseCodeNow() {
  return state.caseRec && state.caseRec.code
    ? state.caseRec.code : shortId(state.caseId);
}

export async function loadUnverified() {
  if (!state.caseId) return;
  const token = caseToken();
  listPending('comms-unverified', 'comms-unverified-empty');
  try {
    const body = await api(cpath('/comms/pgp/unverified'));
    if (caseChanged(token)) return;
    const claims = body.claims || [];
    renderList('comms-unverified', 'comms-unverified-empty', claims,
      (c) => {
        const card = el('div', 'card row-card compact');
        const head = el('div', 'row-head');
        /* The observed value is attacker text, so it goes through visibleText. */
        head.appendChild(el('span', 'row-title',
          visibleText(c.observed_value || c.durable_value || NO_VALUE)));
        head.appendChild(el('span', 'chip', c.platform_key || 'unknown'));
        /* The split the endpoint exists for: without it, "not confirmed" and "not checked"
           look identical. */
        head.appendChild(c.verification_attempted
          ? el('span', 'chip ' + (c.last_outcome === PGP_GOOD ? 'ok'
            : (PGP_WARN.has(c.last_outcome) ? 'warn' : 'bad')), c.last_outcome)
          : el('span', 'chip warn', 'never checked'));
        card.appendChild(head);
        if (c.last_verified_at) {
          card.appendChild(el('p', 'hint', 'Last checked '
            + fmtTime(c.last_verified_at)));
        }
        if (c.confirmable) {
          const go = el('button', 'btn small case-write unverified-verify',
            'Verify this claim');
          go.type = 'button';
          go.addEventListener('click', () => choosePgpBinding(c));
          card.appendChild(go);
        } else {
          card.appendChild(el('p', 'hint', 'No durable form was recorded for '
            + 'this identifier, so a signature cannot confirm it.'));
        }
        return card;
      });
    $('comms-unverified-count').textContent = claims.length
      ? countOf(claims.length, 'claim', 'claims') : '';
  } catch (err) {
    if (caseChanged(token)) return;
    if (err instanceof ApiError && err.status === 403) {
      renderList('comms-unverified', 'comms-unverified-empty', [], () => el('div'));
      listRefused('comms-unverified-empty', refusalText(
        err, 'This needs comms.read on the case.'));
      return;
    }
    /* Not "Nothing awaiting verification.": that is a statement about the claims, and this
       read produced none. */
    renderList('comms-unverified', 'comms-unverified-empty', [], () => el('div'));
    $('comms-unverified-count').textContent = '';
    showLoadFailure('comms-unverified-empty', 'The unverified claims', err,
      loadUnverified);
    fail(err);
  }
}

/* Co-participation coverage: what was left out of the network.
 *
 * coparticipation.py reports every exclusion, because a cap that silently drops data makes
 * the output look complete; this renders them so the analyst can tell a sparse network from
 * a filtered one. Rendered even when nothing was excluded: "nothing was excluded" is a fact
 * about the network, and a blank space is not.
 */
function renderCoParticipationCoverage(body) {
  const host = $('comms-copart-coverage');
  clear(host);
  const cov = body && body.coverage;
  if (!cov) return;

  const facts = el('div', 'facts');
  facts.appendChild(fact('rooms seen', cov.conversations_seen));
  facts.appendChild(fact('projected', cov.conversations_projected));
  facts.appendChild(fact('too small', cov.conversations_too_small));
  facts.appendChild(fact('oversized', cov.conversations_oversized,
    cov.conversations_oversized ? 'warn' : ''));
  facts.appendChild(fact('excluded: incidental',
    cov.participants_excluded_incidental));
  facts.appendChild(fact('excluded: unresolved',
    cov.participants_excluded_unresolved));
  /* Not-visible is a clearance fact, not a data-quality one: the network is smaller because
     of who is asking, so it is kept distinct. Said only as the case allows: the number under
     COUNT, whether under PRESENCE, and nothing at all under NONE. Under NONE and PRESENCE the
     service counts those participants with the unresolved ones, so no handle is told apart. */
  const hiddenWhy = cov.withheld;
  if (typeof cov.participants_excluded_not_visible === 'number') {
    facts.appendChild(fact('excluded: not visible to you',
      cov.participants_excluded_not_visible,
      cov.participants_excluded_not_visible ? 'warn' : ''));
  } else if (hiddenWhy && hiddenWhy.mode === 'PRESENCE') {
    facts.appendChild(fact('excluded: not visible to you',
      hiddenWhy.incomplete ? 'some' : 'none',
      hiddenWhy.incomplete ? 'warn' : ''));
  }
  host.appendChild(facts);

  for (const room of cov.oversized || []) {
    host.appendChild(el('p', 'help warn',
      'Room ' + visibleText(room.conversation_id)
      + ' on ' + visibleText(room.platform)
      + ' excluded: ' + room.participants + ' participants'
      + (typeof room.projectable_participants === 'number'
        ? ' (' + room.projectable_participants + ' projectable)' : '')
      + (room.provenance_class
        ? ' · ' + visibleText(room.provenance_class) : '')));
  }
  if (cov.note) host.appendChild(el('p', 'help', cov.note));
  if (body.reading) host.appendChild(el('p', 'help', body.reading));
}

export async function loadCoParticipation() {
  if (!state.caseId) return;
  const token = caseToken();
  try {
    const body = await api(cpath('/comms/co-participation'));
    if (caseChanged(token)) return;
    const ties = body.edges || [];
    /* An edge carries vertex keys (`node:<uuid>` or `handle:<h>`), never a label, so this map
       is how the pane names anybody. `visibleText` is mandatory: a HANDLE vertex's label is a
       string the subject chose on a forum, and a right-to-left override in it would reorder
       the two names either side of the dash, so the tie reads backwards. */
    const labels = new Map();
    for (const n of body.nodes || []) {
      labels.set(n.key, visibleText(n.label || n.key));
    }
    const name = (key) => labels.get(key) || visibleText(key);
    const weighting = (body.projection || {}).weighting;
    renderList('comms-copart', 'comms-copart-empty', ties, (t) => {
      const card = el('div', 'card row-card compact');
      const head = el('div', 'row-head');
      const w = Number(t.weight || 0);
      head.appendChild(el('span', 'score', w.toFixed(2)));
      head.appendChild(el('span', 'row-title',
        name(t.src) + ' and ' + name(t.dst)));
      /* Invariant 4: an inferred edge stays visually distinct and never
         silently becomes an asserted one. */
      head.appendChild(el('span', 'chip warn', 'inferred'));
      card.appendChild(head);
      const facts = el('div', 'facts');
      facts.appendChild(fact('shared rooms', t.shared_conversations));
      if (t.inference_method) {
        facts.appendChild(fact('method', t.inference_method));
      }
      card.appendChild(facts);
      return card;
    });
    /* Weighting is a property of the RUN, not of a tie, and the service
       says weights are not comparable across parameters — so it is stated
       once for the network rather than repeated on every row. */
    $('comms-copart-count').textContent = ties.length
      ? countOf(ties.length, 'inferred tie', 'inferred ties')
        + (weighting ? ' · ' + weighting + ' weighting' : '')
      : '';
    renderCoParticipationCoverage(body);
  } catch (err) {
    if (caseChanged(token)) return;
    if (err instanceof ApiError && (err.status === 403 || err.status === 400)) {
      renderList('comms-copart', 'comms-copart-empty', [], () => el('div'));
      /* The count and the coverage block describe the PREVIOUS successful
         load. Left standing under a refusal they attribute one case's
         network to another — and a refusal is not an empty state. */
      $('comms-copart-count').textContent = '';
      clear($('comms-copart-coverage'));
      listRefused('comms-copart-empty', refusedWords(
        err, 'Co-participation needs comms.read on the case.'));
      return;
    }
    /* Any other failure is cleared and said too, for the same reason as the refusal above. */
    renderList('comms-copart', 'comms-copart-empty', [], () => el('div'));
    $('comms-copart-count').textContent = '';
    clear($('comms-copart-coverage'));
    showLoadFailure('comms-copart-empty', 'Co-participation', err,
      loadCoParticipation);
    fail(err);
  }
}

/** Registers what this module hooks into the case switch, once every module is loaded. */
export function registerPgp() {
  onCaseSwitch(() => {
    for (const id of ['comms-pgp-out', 'comms-correlate-out', 'comms-block-out',
                      'comms-unverified', 'comms-copart',
                      'comms-copart-coverage',
                      'comms-pgpkey-list', 'comms-pgpkey-lookups',
                      'comms-pgp-ledger']) {
      clear($(id));
    }
    setMsg($('comms-pgp-msg'), '');
    setMsg($('comms-block-msg'), '');
    setMsg($('comms-bind-msg'), '');
    setMsg($('comms-pgpkey-msg'), '');
    setMsg($('comms-pgpkey-wkd-msg'), '');
    setMsg($('comms-pgpkey-note'), '');
    $('comms-unverified-count').textContent = '';
    $('comms-copart-count').textContent = '';
    $('comms-pgp-ledger-count').textContent = '';
    for (const [id, text, before] of COMMS_EMPTY_TEXT) {
      $(id).textContent = text;
      $(id).classList.remove('pending', 'refused');
      show($(id), before);
      clearLoadFailure(id);
    }
    /* What was typed or pasted belongs to the case it was typed in: a contact block submitted
       after a switch would be parsed into the other case and raise its proposals there. The
       platform pickers stay: they are a global list, not case material. */
    for (const id of ['comms-observed', 'comms-codecl', 'comms-corr-observed',
                      'comms-block-source', 'comms-block-handle',
                      'comms-block-text', 'comms-pgp-message', 'comms-pgp-key',
                      'comms-pgp-fpr', 'comms-pgp-confirms',
                      'comms-pgp-sig', 'comms-pgp-sig-file', 'comms-pgp-data',
                      'comms-pgp-data-file', 'comms-pgp-fpr-ref',
                      'comms-pgpkey-armor', 'comms-pgpkey-file',
                      'comms-pgpkey-source-ref', 'comms-pgpkey-wkd-address',
                      'comms-pgpkey-wkd-reason']) {
      $(id).value = '';
    }
    show($('comms-preview'), false);
    // The claim a check was about to confirm, the forms' choices and the registry's selects.
    clearPgpBinding();
    $('comms-pgp-kind-clear').checked = true;
    setPgpFormKind();
    $('comms-pgpkey-src-paste').checked = true;
    setPgpKeySource();
    show($('comms-pgpkey-note'), false);
    show($('comms-pgpkey-src-wkd-label'), false);
    show($('comms-pgpkey-wkd-off'), false);
    state.pgpKeys = [];
    state.pgpPublished = [];
    state.pgpBlocks = [];
    fillPgpKeySelect([]);
    fillPgpKeyBlocks([]);
  });
}
