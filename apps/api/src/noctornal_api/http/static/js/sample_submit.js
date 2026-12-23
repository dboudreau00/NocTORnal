/* The sample submission policy and form. */

import {
  $, ApiError, TLP, caseChanged, caseToken, clear, el, fmtBytes, setMsg, show, state,
} from './core.js';
import { api } from './api.js';
import { banner, failureReason, refusalText } from './failures.js';
import { caseCodeNow } from './pgp.js';
import { loadSamplePolicy, loadSamples, smpPolicy } from './samples.js';

/* ── the Lab's legal banner ──────────────────────────────────────────────
 *
 * The summary line says what the analyst cannot do now and who to contact, the notice appears
 * once, and the settings are left to Admin, Readiness. Once read, the banner folds to that line
 * for this viewer. Browser storage, because it is a per-viewer convenience: a blocked or
 * cleared store only means it opens again. */
const SMP_BANNER_KEY = 'noctornal.lab.legal-banner.folded';

export function smpBannerFolded() {
  try { return localStorage.getItem(SMP_BANNER_KEY) === '1'; }
  catch (_e) { return false; }
}

export function smpRememberBanner(folded) {
  try { localStorage.setItem(SMP_BANNER_KEY, folded ? '1' : '0'); }
  catch (_e) { /* storage blocked: it just opens again next time */ }
}

/** Who an analyst turned away here is to contact. */
export function smpContact(p) {
  return p && p.designated_person
    ? 'Contact ' + p.designated_person + ', the designated person.'
    : 'Contact whoever administers this deployment.';
}

/** What the analyst cannot do right now, in one sentence, and who to ask. */
export function smpStatusLine(p) {
  const refused = !p.policy_declared;
  const noOrigin = !p.sample_origin_configured;
  if (refused && noOrigin) {
    return 'Submissions are refused and downloads are off until an operator '
      + 'declares a prohibited-content policy and a separate download origin. ' + smpContact(p);
  }
  if (refused) {
    return 'Submissions are refused until an operator declares a '
      + 'prohibited-content policy. ' + smpContact(p);
  }
  if (noOrigin) {
    return 'Downloads are off until an operator sets up a separate download '
      + 'origin. ' + smpContact(p);
  }
  return 'Submissions are accepted under policy ' + p.policy_reference
    + ', and downloads come from a separate origin.';
}

/** The submit form as this deployment and this analyst allow it.
 *
 *  Refused ingest disables it, with the reason and a contact in the form; the compartments
 *  offered are the analyst's own; a label above their clearance cannot be chosen. The server
 *  still decides. */
export function paintSubmitGate() {
  const p = smpPolicy;
  const refused = !!p && !p.policy_declared;
  /* The whole form closes, not only the file: a case and a note that still take typing look like
     a submission under way. */
  for (const id of ['smp-submit', 'smp-file', 'smp-case', 'smp-class', 'smp-note']) {
    $(id).disabled = refused;
  }
  show($('smp-blocked'), refused);
  setMsg($('smp-refusal'), refused
    ? 'Submissions are refused until an operator declares a '
      + 'prohibited-content policy. ' + smpContact(p)
    : '');
  if (!p) return;
  const ceiling = TLP.indexOf(p.your_clearance);
  const select = $('smp-class');
  for (const o of select.options) {
    o.disabled = ceiling >= 0 && TLP.indexOf(o.value) > ceiling;
  }
  if (select.selectedOptions.length && select.selectedOptions[0].disabled) {
    select.value = p.your_clearance;
  }
  const box = $('smp-compartments');
  const kept = new Set(Array.from(box.querySelectorAll('input:checked'))
    .map((i) => i.value));
  clear(box);
  const held = p.your_compartments || [];
  if (!held.length) {
    box.appendChild(el('p', 'help', 'You are read into no compartments, so '
      + 'a sample you submit carries only its case\'s.'));
    return;
  }
  for (const comp of held) {
    const label = el('label', 'field inline check');
    const input = el('input');
    input.type = 'checkbox';
    input.value = comp;
    input.checked = kept.has(comp);
    input.disabled = refused;
    label.appendChild(input);
    label.appendChild(el('span', 'label', comp));
    box.appendChild(label);
  }
  box.appendChild(el('p', 'help', 'On top of the case\'s own, which it always '
    + 'carries. Only people read into every one of them can see it.'));
}

export async function submitSample() {
  const msg = $('smp-submit-msg');
  const file = $('smp-file').files[0];
  if (!file) {
    setMsg(msg, 'Choose a file first.');
    msg.className = 'msg bad';
    return;
  }
  const cap = smpPolicy && smpPolicy.max_sample_bytes;
  if (cap && file.size > cap) {
    setMsg(msg, 'This file is ' + fmtBytes(file.size) + '; this deployment '
      + 'accepts a sample up to ' + fmtBytes(cap) + ' and would refuse it '
      + 'before reading a byte.');
    msg.className = 'msg bad';
    return;
  }
  /* The open case unless "No case" was chosen, resolved now rather than
     read from a typed id (U14). An unfilled choice means the default. */
  const attach = $('smp-case').value !== 'none' && state.caseId
    ? state.caseId : null;
  const where = attach ? caseCodeNow() : null;
  const token = caseToken();
  const form = new FormData();
  form.append('file', file);
  if (attach) form.append('case_id', attach);
  if ($('smp-note').value.trim()) form.append('source_note', $('smp-note').value.trim());
  form.append('classification', $('smp-class').value);
  const comps = Array.from($('smp-compartments').querySelectorAll('input:checked'))
    .map((i) => i.value);
  if (comps.length) form.append('compartments', comps.join(','));
  const btn = $('smp-submit');
  btn.disabled = true;
  setMsg(msg, 'Uploading…');
  msg.className = 'msg';
  try {
    const out = await api('/samples', { method: 'POST', form });
    const landed = 'Quarantined as ' + out.sha256.slice(0, 16) + '… ('
      + (out.file_type || 'unrecognised') + ')'
      + (where ? ' on ' + where + '.'
        : ', with no case: it is listed only under "All cases I can see".');
    if (caseChanged(token)) {
      banner('Sample submitted', landed + ' You had moved to another case '
        + 'before the reply arrived.', 'warn');
      return;
    }
    setMsg(msg, landed);
    msg.className = 'msg ok';
    $('smp-file').value = '';
    await loadSamples();
  } catch (err) {
    if (caseChanged(token)) {
      banner('Submitting a sample failed', failureReason(err));
      return;
    }
    /* 451 is the legal refusal, and it must not read as an upload problem
       — that is the whole reason the status code is not a 400. */
    const legal = err instanceof ApiError && err.status === 451;
    /* A prohibited-content match is its own 451: the server's sentence, as a refusal, and no
       card is opened. */
    const matched = legal && /prohibited-content hash list/.test(err.detail || '');
    setMsg(msg, (legal ? 'Refused for legal reasons. ' : '')
      + refusalText(err, ''));
    msg.className = 'msg ' + (legal && !matched ? 'warn' : 'bad');
    /* A refusal the banner did not know about (the declaration was
       withdrawn since it loaded): read the policy again, so the form
       closes and says why rather than inviting the next upload. */
    if (legal) loadSamplePolicy();
  } finally {
    btn.disabled = false;
    paintSubmitGate();
  }
}
