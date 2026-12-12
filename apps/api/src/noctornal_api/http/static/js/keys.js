/* Ingest keys. */

import {
  $, ApiError, clear, countOf, el, fmtDate, onCaseSwitch, setMsg, show, visibleText,
} from './core.js';
import { api, fail } from './api.js';
import { listPending, listRefused, refusalText, showLoadFailure } from './failures.js';
import { fact, renderList, whenText } from './shared.js';
import { rowForm, selectOption } from './ingest.js';
import { SESSION, confirmIdentity, stepUpStale } from './session.js';
import { credRow } from './firstrun.js';

/* --- ingest keys ------------------------------------------------------- */

/* Revoking a key and issuing one for a new partner are both step-up gated (ingest.manage
   requires a sign-in from the last 15 minutes, and the console asks for it before the
   request, as the recovery codes do), and the secret shows once. */

/** The Issue form's choices, from the last key listing. */
let keyForm = null;

export async function loadKeys() {
  const params = $('key-revoked').checked ? '?include_revoked=true' : '';
  listPending('key-list', 'key-empty');
  try {
    const body = await api('/ingest/keys' + params);
    renderList('key-list', 'key-empty', body.keys, keyRow);
    $('key-counts').textContent = countOf(body.count, 'key', 'keys');
    paintKeyForm(body.form || null);
  } catch (err) {
    show($('key-issue-box'), false);
    if (err instanceof ApiError && err.status === 403) {
      renderList('key-list', 'key-empty', [], keyRow);
      listRefused('key-empty', refusalText(
        err,
        'Key administration needs ingest.manage.'));
      return;
    }
    /* The previous list is not this read's answer. */
    renderList('key-list', 'key-empty', [], keyRow);
    $('key-counts').textContent = '';
    showLoadFailure('key-empty', 'The ingest keys', err, loadKeys);
    fail(err);
  }
}

function paintKeyForm(form) {
  keyForm = form;
  show($('key-issue-box'), Boolean(form));
  if (!form) return;
  const cat = $('key-category');
  const keepCat = cat.value;
  clear(cat);
  for (const c of form.categories || []) cat.appendChild(selectOption(c, c));
  cat.value = (form.categories || []).includes(keepCat) ? keepCat : 'UNKNOWN';
  const comp = $('key-compartment');
  const keepComp = comp.value;
  clear(comp);
  comp.appendChild(selectOption('', 'None'));
  for (const c of form.compartments || []) comp.appendChild(selectOption(c, c));
  comp.value = (form.compartments || []).includes(keepComp) ? keepComp : '';
  $('key-ttl').max = String(form.max_ttl_days || 365);
}

/** Run `call` behind the step-up gate. The sign-in is asked for FIRST
 *  when this tab knows the gate is shut, because a doomed request says
 *  less than the sheet does; and a 403 that IS the gate (it can shut
 *  sooner than this tab knew) asks and tries once more. Null when the
 *  analyst cancels the sign-in. */
export async function withStepUp(why, call) {
  if (stepUpStale() && !(await confirmIdentity(why))) return null;
  try {
    return await call();
  } catch (err) {
    if (err instanceof ApiError && err.status === 403
        && /re-authenticat/i.test(err.detail || '')) {
      SESSION.stepUpUntil = 0;
      if (!(await confirmIdentity(why))) return null;
      return call();
    }
    throw err;
  }
}

/** The issue form, blank for the next key. `form.reset()` alone puts the category select,
 *  whose options are built at run time and so have no default in the markup, on its first
 *  option; UNKNOWN is what paintKeyForm starts on. */
function resetKeyForm() {
  $('key-issue-form').reset();
  const cat = $('key-category');
  if (Array.from(cat.options).some((o) => o.value === 'UNKNOWN')) {
    cat.value = 'UNKNOWN';
  }
  $('key-compartment').value = '';
}

export async function issueKey(e) {
  e.preventDefault();
  const msg = $('key-issue-error');
  setMsg(msg, '');
  const name = $('key-name').value.trim();
  const category = $('key-category').value;
  const compartment = $('key-compartment').value;
  const ttl = Number($('key-ttl').value);
  const allow = $('key-allow').value.split(/[\s,]+/).map((a) => a.trim())
    .filter(Boolean);
  const needs = (keyForm && keyForm.needs_compartment) || [];
  if (name.length < 3) {
    setMsg(msg, 'Name the feed, in at least three characters.');
    return;
  }
  if (needs.includes(category) && !compartment) {
    setMsg(msg, 'A ' + category + ' feed needs a compartment you hold. '
      + 'Without one every record it sends is refused at parse.');
    return;
  }
  if (!Number.isInteger(ttl) || ttl < 1 || ttl > 365) {
    setMsg(msg, 'Expiry is between 1 and 365 days.');
    return;
  }
  const btn = $('key-issue-btn');
  btn.disabled = true;
  try {
    const out = await withStepUp('Issuing an ingest key needs a sign-in '
      + 'from the last 15 minutes.', () => api('/ingest/keys', {
      method: 'POST', json: {
        name, declared_category: category,
        forced_compartment: compartment || null,
        classification_ceiling: $('key-ceiling').value,
        environment: $('key-env').value, ttl_days: ttl, ip_allowlist: allow,
      } }));
    if (!out) { setMsg(msg, 'No key was issued: the sign-in was cancelled.'); return; }
    renderKeySecret(out, name);
    resetKeyForm();
    $('key-issue-box').open = false;
    loadKeys();
  } catch (err) {
    if (err && err.handled) return;
    setMsg(msg, 'No key was issued: '
      + (err instanceof ApiError ? (err.detail || err.title) : String(err)));
  } finally {
    btn.disabled = false;
  }
}

/** The secret, once. The Admin pane's rules for one-time credentials:
 *  shown here and nowhere else, never stored by the page, gone when the
 *  operator says it is stored, and gone with the session
 *  (`clearSessionSecrets`). */
function renderKeySecret(out, name) {
  const box = $('key-secret-out');
  clear(box);
  const card = el('div', 'card stack creds');
  card.appendChild(el('p', 'req', 'Shown once: not recoverable'));
  card.appendChild(el('p', 'help', 'The ingest key for ' + visibleText(name)
    + '. Give it to the partner over a channel you trust. A lost key is '
    + 'reissued, never looked up.'));
  card.appendChild(credRow('Ingest key', out.secret));
  card.appendChild(credRow('Key id (not secret)', out.key_id));
  card.appendChild(el('p', 'help', 'Expires ' + fmtDate(out.expires_at) + '. '
    + (out.notice || '')));
  const done = el('button', 'btn small', 'Done: it is stored');
  done.type = 'button';
  done.addEventListener('click', () => clear(box));
  card.appendChild(done);
  box.appendChild(card);
}

/** The issued secret leaves with the Keys tab, the Feeds pane and the case, as the Admin
 *  card's one-time credentials do, so a deployment-wide credential never waits on screen for
 *  whoever the analyst hands over to. `selectTab` and the Feeds subtabs call this on the way
 *  out. */
export function clearKeySecret() {
  clear($('key-secret-out'));
}

function keyRow(k) {
  const card = el('div', 'card row-card');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', k.name));
  head.appendChild(el('span', 'chip', k.environment));
  head.appendChild(el('span', 'chip tlp-' + k.classification_ceiling,
    k.classification_ceiling));
  if (k.forced_compartment) {
    head.appendChild(el('span', 'chip compartment', k.forced_compartment));
  }
  if (k.revoked_at) head.appendChild(el('span', 'chip bad', 'revoked'));
  else if (k.expired) head.appendChild(el('span', 'chip bad', 'expired'));
  card.appendChild(head);

  const facts = el('div', 'facts');
  facts.appendChild(fact('key id', k.key_id));
  facts.appendChild(fact('category', k.declared_category));
  facts.appendChild(fact('batches', k.batch_count));
  facts.appendChild(fact('expires', whenText(k.expires_at),
    k.expired ? 'bad' : ''));
  /* The column that matters. docs/12: a key unused for thirty days is
     either a dead integration or somebody else's. */
  const stale = k.stale_days === null || k.stale_days === undefined;
  facts.appendChild(fact('last used', stale ? 'never' : k.stale_days + 'd ago',
    (stale || k.stale_days > 30) ? 'warn' : ''));
  card.appendChild(facts);

  if (k.revoked_reason) card.appendChild(el('p', 'why', k.revoked_reason));
  else if (stale || k.stale_days > 30) {
    card.appendChild(el('p', 'why',
      'Unused for over thirty days. Revoke it if nobody can say whose it is.'));
  }

  if (!k.revoked_at) {
    const actions = el('div', 'row-actions');
    const revoke = el('button', 'btn small', 'Revoke…');
    revoke.type = 'button';
    revoke.title = 'Refuse every submission on this key from now on. Needs a '
      + 'reason and a sign-in from the last 15 minutes.';
    revoke.addEventListener('click', () => rowForm(card, {
      kind: 'revoke', submit: 'Revoke',
      fields: [{ label: 'Why it is revoked', grow: true,
                 placeholder: 'partner offboarded, key seen in a paste' }],
      check: ([why]) => (why.trim().length < 5
        ? 'A revocation has to say why, in at least five characters.' : null),
      submitFn: async ([why]) => {
        if (!window.confirm('Revoke the key for ' + k.name + ' (key id '
            + k.key_id + ')?\n\nEvery submission on it is refused from now '
            + 'on. A revoked key is not restored: the partner needs a new '
            + 'one.')) {
          throw new Error('Not revoked.');
        }
        const out = await withStepUp('Revoking an ingest key needs a sign-in '
          + 'from the last 15 minutes.', () => api('/ingest/keys/' + k.id
          + '/revoke', { method: 'POST', json: { reason: why.trim() } }));
        if (!out) throw new Error('Not revoked: the sign-in was cancelled.');
        loadKeys();
      },
    }));
    actions.appendChild(revoke);
    card.appendChild(actions);
  }
  return card;
}

/** Registers what this module hooks into the case switch, once every module is loaded. */
export function registerKeys() {
  onCaseSwitch(clearKeySecret);
}
