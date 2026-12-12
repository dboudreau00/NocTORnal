/* Sample actions and downloads. */

import { ApiError, caseChanged, caseToken, clear, el, setMsg, visibleText } from './core.js';
import { api, problemOf } from './api.js';
import { banner, refusalText } from './failures.js';
import { fact } from './shared.js';
import { DISPOSITION_TEXT, loadSamples, openSample, sampleCaseFact, smpPolicy } from './samples.js';
import { smpCaseShut, smpRefusal, smpSend } from './sample_send.js';
import { rejectOutcome } from './screening.js';
import { smpContact } from './sample_submit.js';

/** The dangerous half. Deliberately below everything an analyst can act on
 *  without touching bytes. */
export function sampleActions(s) {
  const box = el('details', 'card sub danger');
  box.appendChild(el('summary', null, 'Handling actions'));

  const msg = el('p', 'msg');
  msg.hidden = true;

  if (s.state === 'REJECTED') {
    /* Nothing to download and nothing to reject: the card says what
       happened and, for a preserved sample, the panel above says how to
       get it back. */
    const d = DISPOSITION_TEXT[s.bytes_disposition];
    box.appendChild(el('p', 'help', 'Rejected. ' + (d ? d[2] : '')));
    box.appendChild(msg);
    return box;
  }

  /* --- download */
  const dl = el('div', 'stack');
  dl.appendChild(el('p', 'help warn',
    'This produces a password-protected archive of a LIVE sample. The '
    + 'password is "infected": an interlock against a double-click and a '
    + 'mail gateway, not confidentiality. It requires a fresh second '
    + 'factor, and the archive is fetched from the separate sample origin, '
    + 'never from the origin this page is served from.'));
  /* The origin itself, not a boolean: this page is served from the application origin and
     the bytes are not, and the server refuses a download from this origin by design, so the
     button needs somewhere to fetch from. */
  const origin = (smpPolicy && smpPolicy.sample_origin) || null;
  const dlBtn = el('button', 'btn danger',
    origin ? 'Download encrypted archive' : 'Download: off on this deployment');
  dlBtn.type = 'button';
  dlBtn.disabled = !origin;
  dlBtn.addEventListener('click', () => downloadSample(s, msg));
  dl.appendChild(dlBtn);
  /* Said on the card, in words: a disabled button's hover text reaches neither a keyboard nor
     a touch reader. The operator's version is under Admin, Readiness and on the Handling
     tab. */
  if (!origin) {
    dl.appendChild(el('p', 'help', 'Downloads are off until an operator sets up a separate '
      + 'download origin. '
      + smpContact(smpPolicy)));
  }
  box.appendChild(dl);

  /* A rejection changes the sample, which its read-only case refuses; the
     download above is a read and stays. */
  if (s.case_read_only) {
    const shut = el('div', 'stack');
    shut.appendChild(el('hr', 'rule'));
    shut.appendChild(el('h3', 'h-xs', 'Reject'));
    shut.appendChild(smpCaseShut());
    box.appendChild(shut);
    box.appendChild(msg);
    return box;
  }

  /* --- reject.
   *
   * The default preserves, the field has a label, and the button opens a confirmation that
   * names the sample and says which of preserve, destroy or record will happen. Nothing is
   * sent until that is confirmed. */
  const rej = el('div', 'stack');
  rej.appendChild(el('hr', 'rule'));
  rej.appendChild(el('h3', 'h-xs', 'Reject'));
  const [kind, consequence] = rejectOutcome(false);
  rej.appendChild(el('p', 'help warn',
    'Rejecting takes the sample out of the working queue and keeps the row, '
    + 'with your reason: an auditor asking "did anything prohibited come '
    + 'through here" needs an answer. On this deployment, '
    /* "its encrypted bytes..." reads on from the comma; a problem
       sentence names an environment variable and keeps its case. */
    + (kind ? consequence.charAt(0).toLowerCase() + consequence.slice(1)
      : consequence)
    + (kind === 'destroy'
      ? ' A legal hold on the sample or its case refuses this.' : '')));
  const reasonField = el('label', 'field');
  reasonField.appendChild(el('span', 'label', 'Why it is rejected'));
  const reason = el('input', 'input');
  reason.type = 'text';
  reason.placeholder = 'this record is what survives';
  reason.spellcheck = false;
  reasonField.appendChild(reason);
  rej.appendChild(reasonField);
  const keep = el('label', 'field inline check');
  const keepBox = el('input');
  keepBox.type = 'checkbox';
  keep.appendChild(keepBox);
  keep.appendChild(el('span', 'label',
    'Record the rejection only, and leave the bytes where they are'));
  keep.title = 'For a sample whose bytes must not move yet, or whose object '
    + 'is not in the store. Nothing is preserved or destroyed.';
  rej.appendChild(keep);
  const rejBtn = el('button', 'btn danger', 'Reject…');
  rejBtn.type = 'button';
  rej.appendChild(rejBtn);

  const confirmBox = el('div', 'confirm-box');
  confirmBox.setAttribute('role', 'group');
  confirmBox.hidden = true;
  rej.appendChild(confirmBox);

  const closeConfirm = () => {
    clear(confirmBox);
    confirmBox.hidden = true;
    reason.disabled = false;
    keepBox.disabled = false;
    rejBtn.disabled = false;
  };

  rejBtn.addEventListener('click', () => {
    if (!reason.value.trim()) {
      setMsg(msg, 'A rejection has to say why.');
      msg.className = 'msg bad';
      reason.focus();
      return;
    }
    setMsg(msg, '');
    /* Read ONCE, here, and frozen while the question is on screen: what is
       sent has to be what was confirmed, and what is reported afterwards
       comes from the server's answer, not from where the checkbox happens
       to be when the response lands. */
    const purged = !keepBox.checked;
    const why = reason.value.trim();
    const [what, sentence] = rejectOutcome(!purged);
    reason.disabled = true;
    keepBox.disabled = true;
    rejBtn.disabled = true;
    clear(confirmBox);
    const q = el('p', 'confirm-q', 'Reject this sample?');
    q.id = 'smp-confirm-q';
    q.tabIndex = -1;
    confirmBox.setAttribute('aria-labelledby', q.id);
    confirmBox.appendChild(q);
    const facts = el('div', 'facts');
    facts.appendChild(fact('file', s.original_filename
      ? visibleText(s.original_filename) : 'no filename submitted'));
    facts.appendChild(fact('SHA-256', s.sha256.slice(0, 16) + '…'));
    facts.appendChild(sampleCaseFact(s.case_id));
    confirmBox.appendChild(facts);
    confirmBox.appendChild(el('p', 'why', 'Reason: ' + why));
    confirmBox.appendChild(el('p', 'msg ' + (what === 'destroy' ? 'bad' : 'warn'),
      sentence));
    const go = el('button', 'btn danger', {
      preserve: 'Reject and preserve',
      destroy: 'Reject and destroy',
      record: 'Reject and record only',
    }[what] || 'Reject');
    go.type = 'button';
    go.disabled = what === null;
    const cancel = el('button', 'btn', 'Cancel');
    cancel.type = 'button';
    cancel.addEventListener('click', () => { closeConfirm(); rejBtn.focus(); });
    go.addEventListener('click', async () => {
      go.disabled = true;
      cancel.disabled = true;
      /* Step-up: the server refuses a rejection without a sign-in from the last 15 minutes,
         because it moves the evidence into a store it cannot leave without two people, or
         destroys it. The sign-in is asked for first when this tab knows the gate is shut,
         over the card, which stays as it is; what is sent is still exactly what was
         confirmed. */
      const token = caseToken();
      let out;
      try {
        out = await smpSend(() => api('/samples/' + encodeURIComponent(s.id)
          + '/reject', {
          method: 'POST',
          json: { reason: why, purge_bytes: purged },
        }), 'Rejecting a sample', () => caseChanged(token));
      } catch (err) {
        closeConfirm();
        setMsg(msg, smpRefusal(err, 'Rejecting needs sample.analyse.'));
        msg.className = 'msg bad';
        /* A legal hold under `destroy`, or a working copy that is not in
           the store, names its own way out (record the rejection only),
           so surface the checkbox rather than leaving the analyst to find
           it. */
        if (err instanceof ApiError
            && /legal hold|purge_bytes/i.test(err.detail || '')) {
          keep.classList.add('is-highlighted');
        }
        return;
      }
      if (!out) {
        closeConfirm();
        if (caseChanged(token)) return;
        setMsg(msg, 'Nothing was rejected. Rejecting needs a sign-in from '
          + 'the last 15 minutes; press Reject again to be asked for one.');
        msg.className = 'msg warn';
        return;
      }
      /* Reported from the SERVER's answer: the disposition it applied, not
         the one this page expected. */
      const d = DISPOSITION_TEXT[out.bytes_disposition];
      await loadSamples();
      await openSample(s.id);
      banner('Sample rejected', 'Sample ' + s.sha256.slice(0, 16) + '… was rejected. '
        + (d ? d[2] : ''), out.bytes_disposition === 'destroyed' ? null : 'warn');
    });
    const buttons = el('div', 'row-actions');
    buttons.appendChild(go);
    buttons.appendChild(cancel);
    confirmBox.appendChild(buttons);
    confirmBox.hidden = false;
    q.focus();
  });
  box.appendChild(rej);

  box.appendChild(msg);
  return box;
}

/** The one call in this file that leaves the page's origin, on purpose.
 *
 *  Every other request is fetch(API + ...) against this page's origin, which the CSP's
 *  connect-src holds. Sample bytes are the exception invariant 10 makes: they come from a
 *  separate origin or not at all, so the server names that origin in connect-src, answers
 *  this page's cross-origin request there (and only there, and only for this origin), and
 *  the URL fetched is the absolute one the ticket mint returned. Bound under its own name so
 *  "fetch() is rooted at API" stays true of every call spelled fetch(, and the one
 *  deliberate exception is greppable.
 */
export const fetchFromSampleOrigin = window.fetch.bind(window);

/** Mint a one-shot ticket on this origin, spend it at the sample origin, then hand the
 *  browser a blob.
 *
 *  Both legs are POSTs: a GET that writes live malware to disk can be fired by a prefetcher,
 *  a link scanner or a chat unfurl without a human. The mint rides the session cookie and the
 *  CSRF header like any write (a `__Host-` cookie cannot reach the sample origin), and the
 *  ticket is good for one sample, one redemption and sixty seconds. The second leg is a simple
 *  request (no header of ours, a form body), because the sample process answers a preflight
 *  with `Access-Control-Allow-Headers: authorization` alone (`app.py` `_preflight`). The
 *  ticket travels in the body, never the URL, which reaches access logs, history and Referer.
 */
export async function downloadSample(s, msg, mint = '/download-ticket') {
  /* `mint` is the one difference between a download and the retrieval of a preserved sample:
     the retrieval is minted at '/preserved/retrieval-ticket', under `sample.preserved.retrieve`
     and a live authorisation, then spent at the same sample-origin download path, the only one
     the sample process serves. */
  const retrieval = mint !== '/download-ticket';
  /* The mint refuses an unusable split itself, with the reason. This
     asks first only so the analyst gets that reason without a round trip
     -- the button next to this message is already disabled for it. */
  const origin = smpPolicy && smpPolicy.sample_origin;
  if (!origin) {
    setMsg(msg, (smpPolicy && smpPolicy.sample_origin_problem)
      || 'No separate sample origin is configured; every download is refused.');
    msg.className = 'msg bad';
    return;
  }
  setMsg(msg, 'Requesting a download ticket…');
  msg.className = 'msg';
  let minted;
  const token = caseToken();
  try {
    /* Through `smpSend`: the mint is step-up gated, and the sign-in is asked for over the card
       rather than as an instruction to sign out. */
    minted = await smpSend(async () => await api('/samples/' + encodeURIComponent(s.id)
      + mint, { method: 'POST' }),
    retrieval ? 'Retrieving a preserved sample' : 'Downloading a sample',
    () => caseChanged(token));
  } catch (err) {
    /* The server's sentence, through `refusalText`: this leg carries the refusals an analyst
       cannot guess (an expired step-up, a clearance that does not reach this sample, a
       misconfigured split). The fallback is for a failure with no `detail` at all. */
    setMsg(msg, refusalText(err, '') || 'The ticket request was refused.');
    msg.className = 'msg bad';
    return;
  }
  if (!minted) {
    setMsg(msg, 'Nothing was fetched. This needs a sign-in from the last 15 '
      + 'minutes; press the button again to be asked for one.');
    msg.className = 'msg warn';
    return;
  }
  setMsg(msg, 'Fetching the archive…');
  let res;
  try {
    /* `credentials: 'omit'`: the ticket is the entire credential and the sample origin reads no
       cookie. The URL is the server's `download_url`, never assembled from `location.origin`
       (the application origin refuses every download); the CSP `connect-src` bounds it to
       'self' and the configured sample origin. */
    res = await fetchFromSampleOrigin(minted.download_url, {
      method: 'POST',
      body: new URLSearchParams({ ticket: minted.ticket }),
      credentials: 'omit',
    });
  } catch (_e) {
    setMsg(msg, 'The request did not complete.');
    msg.className = 'msg bad';
    return;
  }
  if (!res.ok) {
    /* The sample origin's own sentence, through the same `refusalText`: a spent or expired
       ticket says so and says to ask for another. */
    const p = await problemOf(res);
    const err = new ApiError(res.status, p.title, p.detail);
    setMsg(msg, refusalText(err, '') || p.title);
    msg.className = 'msg bad';
    return;
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = el('a');
  a.href = url;
  a.download = s.sha256 + '.zip';
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  /* Revoked immediately: an object URL left alive is a live sample
     reachable from the page's own origin for as long as the tab is open. */
  setTimeout(() => URL.revokeObjectURL(url), 0);
  setMsg(msg, (retrieval ? 'Preserved sample retrieved as '
    : 'Archive saved as ') + s.sha256.slice(0, 12)
    + '….zip, password "infected". It is a live sample.'
    + (retrieval ? ' The legal hold on the preserved copy is unchanged.' : ''));
  msg.className = 'msg warn';
}
