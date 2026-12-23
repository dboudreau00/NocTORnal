/* The Comms panes: binding, correlation, contact blocks and the PGP wiring. */

import {
  $, ApiError, TLP, caseChanged, caseToken, clear, countOf, debounce, el, opts, setMsg, show,
  visibleText,
} from './core.js';
import { api, cpath, fail } from './api.js';
import { banner, failureReason } from './failures.js';
import { sectionNav } from './shared.js';
import { loadTriage } from './triage.js';
import {
  caseCodeNow, clearPgpBinding, fillPgpKeyBlocks, fillPgpKeySelect, importPgpKey, loadPgpLedger,
  pgpBlockChosen, pgpKeyChosen, requestKeyLookup, setPgpFormKind, setPgpKeySource, wkdExposure,
} from './pgp.js';

/* ── comms: channels, durable selectors, contact blocks ──────────────────
 *
 * The durable selector is the biggest source of false attribution in this domain (docs/10), so
 * the centrepiece of this pane is the normalise preview, not the form: an analyst must see that
 * a 76-hex Tox ID is indexed on its first 64 characters, or two observations correlate, or not,
 * silently. Every refusal is shown with its reason ("a Telegram @username is not durable because
 * usernames are recycled"), which the analyst can act on.
 */

let commsPlatforms = [];

export async function loadCommsPlatforms() {
  if (commsPlatforms.length) return commsPlatforms;
  sectionNav($('comms-nav'), [...$('pane-comms').querySelectorAll('h2')]);
  const body = await api('/comms/platforms');
  commsPlatforms = body.platforms || [];
  for (const id of ['comms-platform', 'comms-corr-platform']) {
    const sel = $(id);
    clear(sel);
    for (const p of commsPlatforms) {
      const opt = el('option', null, p.display_name);
      opt.value = p.key;
      sel.appendChild(opt);
    }
  }
  renderPlatformNote();
  return commsPlatforms;
}

function platformByKey(key) {
  return commsPlatforms.find((p) => p.key === key) || null;
}

/** A normaliser note as a sentence of its own: capital first letter and a closing full stop. The
 *  service writes its notes as clauses ("a Telegram @username is NOT durable ..."), which read
 *  correctly after a colon, and this pane puts them after a full stop. */
export function asSentence(note) {
  const text = String(note || '').trim();
  if (!text) return '';
  const upper = text.charAt(0).toUpperCase() + text.slice(1);
  return /[.!?]$/.test(upper) ? upper : upper + '.';
}

/** What this platform's identifier MEANS, and what sparse data means. */
function renderPlatformNote() {
  const p = platformByKey($('comms-platform').value);
  const note = $('comms-platform-note');
  const cover = $('comms-platform-coverage');
  if (!p) { show(note, false); show(cover, false); return; }
  note.textContent = p.durable_selector_type
    ? p.durable_selector_type + ': ' + p.note
    : 'No durable identifier exists. ' + p.note;
  show(note, true);
  /* Surfaced rather than buried: an actor on a platform with no coverage
     looks INACTIVE, and an analyst reads inactivity as a finding. */
  cover.textContent = p.coverage || '';
  show(cover, Boolean(p.coverage));
}

/** Ask the API what an identifier reduces to, WITHOUT storing it. */
async function previewNormalise() {
  const box = $('comms-preview');
  const observed = $('comms-observed').value.trim();
  const platform = $('comms-platform').value;
  if (!observed || !platform) { show(box, false); return; }
  try {
    const q = '?platform_key=' + encodeURIComponent(platform)
            + '&observed=' + encodeURIComponent(observed);
    const body = await api('/comms/normalise' + q);
    const durable = $('comms-preview-durable');
    if (body.durable_value) {
      durable.textContent = body.durable_value;
      durable.classList.remove('bad');
    } else {
      durable.textContent = 'nothing durable';
      durable.classList.add('bad');
    }
    $('comms-preview-note').textContent = asSentence(body.note);
    show(box, true);
  } catch (_e) {
    /* A preview that cannot reach the API is not worth a banner: the
       submit will report it properly. */
    show(box, false);
  }
}

function initCommsBind() {
  $('comms-platform').addEventListener('change', () => {
    renderPlatformNote();
    previewNormalise();
  });
  $('comms-observed').addEventListener('input', debounce(previewNormalise, 250));

  $('comms-bind-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const msg = $('comms-bind-msg');
    setMsg(msg, '');
    const token = caseToken();
    const code = caseCodeNow();
    try {
      const body = await api(cpath('/comms/bindings'), {
        method: 'POST',
        json: {
          platform_key: $('comms-platform').value,
          observed: $('comms-observed').value.trim(),
          verification: $('comms-verification').value,
          co_declaration_ref: $('comms-codecl').value.trim() || null,
        },
      });
      /* Recorded in the case the analyst has since left: say where, and
         leave this case's form alone (the switch already cleared it). */
      if (caseChanged(token)) {
        banner('Identifier recorded in ' + code,
          'You had moved to another case before the reply arrived, so it is '
          + 'not shown here.', 'warn');
        return;
      }
      setMsg(msg, body.durable_value
        ? 'Recorded, indexed as ' + body.durable_value
        : 'Recorded. ' + asSentence(body.note
          || 'No durable value, so it will not correlate.'));
      $('comms-observed').value = '';
      show($('comms-preview'), false);
    } catch (err) {
      if (caseChanged(token)) {
        banner('Recording an identifier in ' + code + ' failed',
          failureReason(err));
        return;
      }
      if (err instanceof ApiError) setMsg(msg, err.detail || err.title);
      else fail(err);
    }
  });
}

function initCommsCorrelate() {
  $('comms-correlate-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const out = $('comms-correlate-out');
    clear(out);
    const token = caseToken();
    try {
      const q = '?platform_key='
              + encodeURIComponent($('comms-corr-platform').value)
              + '&observed='
              + encodeURIComponent($('comms-corr-observed').value.trim());
      const body = await api(cpath('/comms/correlate') + q);
      /* "N binding(s) in this case" must be about the case on screen. */
      if (caseChanged(token)) return;
      const head = el('p', 'hint');
      /* The count's own noun, singular or plural. */
      const n = body.matches.length;
      head.textContent = body.durable_value
        ? 'Correlating on ' + body.durable_value + ' finds ' + n
          + (n === 1 ? ' binding' : ' bindings') + ' in this case.'
        : ('No durable value, so nothing can correlate. '
          + asSentence(body.note)).trim();
      out.appendChild(head);
      for (const m of body.matches) {
        const row = el('div', 'hit');
        row.appendChild(el('code', 'mono', m.observed));
        row.appendChild(el('span', 'pill', m.verification));
        out.appendChild(row);
      }
      if (body.durable_value && !body.matches.length) {
        out.appendChild(el('p', 'hint',
          'Nothing else in this case reduces to that value.'));
      }
    } catch (err) { fail(err); }
  });
}

/* ── contact blocks ─────────────────────────────────────────────────── */

const ROLE_PILL = {
  SELF: 'pill ok',
  THIRD_PARTY: 'pill warn',
  UNPARSED: 'pill',
};

function renderContactBlock(block) {
  const out = $('comms-block-out');
  clear(out);

  const card = el('div', 'card stack');
  /* A duplicate of a block this reader may not open comes back with no id and no reading, only
     the server's sentence. */
  if (block.already_parsed && !block.id) {
    card.appendChild(el('h3', 'h-sm', 'Already parsed'));
    card.appendChild(el('p', 'hint', block.notice || ''));
    out.appendChild(card);
    return;
  }
  const h = el('h3', 'h-sm', block.already_parsed
    ? 'Already parsed: showing the existing reading'
    : 'Parsed');
  card.appendChild(h);

  const codecl = (block.co_declaration || []).length;
  card.appendChild(el('p', 'hint',
    countOf(codecl, 'identifier', 'identifiers')
    + ' read as the publisher’s own. '
    + 'That SET is the finding: a vendor running Jabber, Tox and Session '
    + 'with a PGP key operates differently from one running a Telegram bot.'));

  for (const e of block.entries) {
    const row = el('div', 'entry-row');

    const role = el('span', ROLE_PILL[e.role] || 'pill', e.role);
    row.appendChild(role);

    const kind = e.platform_key || e.selector_type || 'unresolved';
    row.appendChild(el('span', 'pill', kind));

    row.appendChild(el('code', 'mono grow', visibleText(e.observed_value)));

    const score = el('span', 'pill', e.score.toFixed(2));
    row.appendChild(score);

    if (e.durable_value) {
      const d = el('div', 'entry-sub');
      d.appendChild(el('span', 'label', 'indexed as'));
      d.appendChild(el('code', 'mono', visibleText(e.durable_value)));
      row.appendChild(d);
    }
    /* The reason is not decoration. docs/03: a bare 0.87 will be either
       over-trusted or ignored, and the same is true of a bare role. */
    row.appendChild(el('p', 'hint', e.role_reason));
    row.appendChild(el('p', 'hint mono-sm', e.score_reason));
    if (e.stoplisted) {
      row.appendChild(el('p', 'hint warn',
        'On the service stoplist: this belongs to a known escrow, '
        + 'guarantor or admin, not to the publisher.'));
    }
    if (e.shared_service_publishers) {
      row.appendChild(el('p', 'hint warn',
        'Advertised by ' + countOf(e.shared_service_publishers,
          'other publisher', 'other publishers')
        + ': a shared SERVICE, not a shared identity.'));
    }
    if (e.proposal_id) {
      row.appendChild(el('p', 'hint',
        'Raised as a proposal for review. Nothing was written to the graph.'));
    }
    card.appendChild(row);
  }

  card.appendChild(el('p', 'hint', block.notice || ''));
  out.appendChild(card);
}

function initCommsBlocks() {
  $('comms-block-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const msg = $('comms-block-msg');
    setMsg(msg, '');
    const token = caseToken();
    const code = caseCodeNow();
    try {
      const block = await api(cpath('/comms/contact-blocks'), {
        method: 'POST',
        json: {
          raw_text: $('comms-block-text').value,
          source_ref: $('comms-block-source').value.trim(),
          publisher_handle: $('comms-block-handle').value.trim() || null,
        },
      });
      /* The parse belongs to the case it is for; rendered after a switch it would name another
         case's publisher in the new case's output. */
      if (caseChanged(token)) {
        banner('Contact block parsed in ' + code,
          'You had moved to another case before the reply arrived, so the '
          + 'reading is not shown here. Any proposals it raised are in that '
          + "case's triage queue.", 'warn');
        return;
      }
      renderContactBlock(block);
      /* A proposal it raised updates the Triage queue and its badge at once. */
      if ((block.entries || []).some((e) => e.proposal_id)) loadTriage();
    } catch (err) {
      if (caseChanged(token)) {
        banner('Parsing a contact block in ' + code + ' failed',
          failureReason(err));
        return;
      }
      if (err instanceof ApiError) setMsg(msg, err.detail || err.title);
      else fail(err);
    }
  });
}

export function initComms() {
  initCommsBind();
  initCommsCorrelate();
  initCommsBlocks();
}

/** The PGP half of the pane. */
export function initCommsPgp() {
  $('comms-pgp-binding-clear').addEventListener('click', clearPgpBinding);
  for (const id of ['comms-pgp-kind-clear', 'comms-pgp-kind-detached']) {
    $(id).addEventListener('change', setPgpFormKind);
  }
  $('comms-pgp-keysel').addEventListener('change', pgpKeyChosen);
  $('comms-pgp-block').addEventListener('change', pgpBlockChosen);
  $('comms-pgp-ledger-load').addEventListener('click', loadPgpLedger);
  for (const id of ['comms-pgpkey-src-paste', 'comms-pgpkey-src-file',
                    'comms-pgpkey-src-wkd']) {
    $(id).addEventListener('change', setPgpKeySource);
  }
  $('comms-pgpkey-form').addEventListener('submit', importPgpKey);
  $('comms-pgpkey-wkd-form').addEventListener('submit', requestKeyLookup);
  $('comms-pgpkey-wkd-address').addEventListener('input', paintWkdExposure);
  opts($('comms-pgpkey-class'), [['', 'The case\'s own classification']]
    .concat(TLP.map((t) => [t, t])), '');
  fillPgpKeySelect([]);
  fillPgpKeyBlocks([]);
  clearPgpBinding();
  setPgpFormKind();
  setPgpKeySource();
  paintWkdExposure();
}

/** The exposure sentence names the domain being typed. */
export function paintWkdExposure() {
  const typed = $('comms-pgpkey-wkd-address').value.trim();
  const at = typed.lastIndexOf('@');
  $('comms-pgpkey-wkd-exposure').textContent = wkdExposure(
    at > 0 && at < typed.length - 1 ? visibleText(typed.slice(at + 1)) : null);
}
