/* Administration of embedding spaces. */

import {
  $, ApiError, NO_VALUE, agree, clear, countOf, el, fmtTime, setMsg, show, visibleText,
} from './core.js';
import { api } from './api.js';
import { closeClause, listRefused, refusalText } from './failures.js';
import { grouped, loadEmbeddingStatus, similarCoverageLine } from './search.js';
import { fact } from './shared.js';
import { withStepUp } from './keys.js';

/* ── Administration, Embeddings ──────────────────────────────────────────
 *
 * Each index, where the model is, and the documents not in an index, for an account holding
 * embedding.manage. The figures come only to an account that also reads collected
 * documents, at its own labels; the server sends none otherwise, and the pane says so. Every
 * action names what it will do before it is done, a rebuild of similar meaning the most
 * plainly, because it sends every eligible text to the model endpoint again. Times are UTC,
 * as everywhere here.
 */
const EMB_ADM = { data: null, next: null };

const EMB_STEP_UP_WHY = 'The similarity indexes need a sign-in from the last 15 '
  + 'minutes. Nothing on screen changes.';

const EMB_ROLE_NAME = { WORDING: 'Similar wording', MEANING: 'Similar meaning' };

const EMB_STATE_NAME = { ACTIVE: 'active', BUILDING: 'being built',
                         RETIRED: 'retired' };

const EMB_GAP_STATUS = { FAILED: 'failed', WITHHELD: 'withheld',
                         EXCLUDED: 'excluded', EMPTY: 'nothing to compare' };

export function initEmbeddingsAdmin() {
  $('emb-gaps-space').addEventListener('change', () => loadEmbeddingGaps(false));
  $('emb-gaps-status').addEventListener('change', () => loadEmbeddingGaps(false));
  $('emb-gaps-more').addEventListener('click', () => loadEmbeddingGaps(true));
}

function embSay(text, kind) {
  const m = $('emb-msg');
  m.className = 'msg' + (kind ? ' ' + kind : '');
  setMsg(m, text);
  setMsg($('emb-say'), text);
}

export async function loadEmbeddingsAdmin() {
  const refused = $('emb-refused');
  show(refused, false);
  let body = null;
  try {
    body = await withStepUp(EMB_STEP_UP_WHY, () => api('/admin/embeddings'));
  } catch (err) {
    refused.textContent = refusalText(err, 'The similarity indexes could not be read.');
    show(refused, true);
    return;
  }
  if (!body) {
    refused.textContent = 'The similarity indexes are shown only after a sign-in '
      + 'from the last 15 minutes. Open Embeddings again and confirm it is you.';
    show(refused, true);
    return;
  }
  EMB_ADM.data = body;
  renderEmbeddingCard('WORDING', $('emb-wording-body'), body);
  renderEmbeddingCard('MEANING', $('emb-meaning-body'), body);
  const note = $('emb-coverage-note');
  note.textContent = body.coverage_note || '';
  show(note, !!body.coverage_note);
  const live = (body.spaces || []).filter((s) => s.state !== 'RETIRED');
  show($('emb-gaps-box'), !!body.coverage && live.length > 0);
  if (!body.coverage || !live.length) return;
  const sel = $('emb-gaps-space');
  const before = sel.value;
  clear(sel);
  for (const s of live) {
    const o = el('option', null, EMB_ROLE_NAME[s.role] + ', slot ' + s.slot + ', '
      + EMB_STATE_NAME[s.state]);
    o.value = s.id;
    sel.appendChild(o);
  }
  if (live.some((s) => s.id === before)) sel.value = before;
  loadEmbeddingGaps(false);
}

function renderEmbeddingCard(role, box, body) {
  clear(box);
  const spaces = (body.spaces || []).filter((s) => s.role === role
    && (s.state !== 'RETIRED' || !s.rows_cleared_at));
  if (role === 'WORDING') {
    box.appendChild(el('p', 'help', body.wording_setting === 'off'
      ? 'Off by configuration (NOCTORNAL_EMBED_WORDING).'
      : 'Runs on this host. Nothing it compares leaves it.'));
  } else {
    renderEndpointFacts(box, body.endpoint);
  }
  if (!spaces.length) box.appendChild(el('p', 'empty', noIndexText(role, body)));
  for (const s of spaces) box.appendChild(embeddingSpaceRow(s, body));
  const label = el('label', 'field');
  label.appendChild(el('span', 'label', 'Reason, for the audit trail'));
  const reason = el('input');
  reason.type = 'text';
  reason.autocomplete = 'off';
  reason.minLength = 5;
  label.appendChild(reason);
  box.appendChild(label);
  const actions = el('div', 'emb-actions');
  const act = (text, run) => {
    const b = el('button', 'btn small', text);
    b.type = 'button';
    b.addEventListener('click', () => run(b));
    actions.appendChild(b);
  };
  act('Rebuild…', (b) => embRebuild(role, b, reason));
  const building = spaces.find((s) => s.state === 'BUILDING');
  if (building) act('Activate the new index…', (b) => embActivate(building, b, reason));
  for (const s of spaces.filter((x) => x.state !== 'RETIRED')) {
    const which = EMB_STATE_NAME[s.state] + ' index';
    act('Recheck the ' + which + '…', (b) => embRecheck(s, b, reason));
    act('Retire the ' + which + '…', (b) => embRetire(s, b, reason));
  }
  act('Run a pass now', (b) => embPass(role, b));
  box.appendChild(actions);
}

/** Why a role has no index. Only a role's first index is started by the
 *  embedding pass; after a retire only Rebuild starts one,
 *  so "the pass builds the first one" would be untrue. */
function noIndexText(role, body) {
  const retired = (body.spaces || []).some((s) => s.role === role
    && s.state === 'RETIRED');
  if (retired) {
    return 'No index. The last one was retired, and nothing replaces it until '
      + 'someone presses Rebuild.';
  }
  return 'No index yet. The embedding pass builds the first one.';
}

/** What a retire will do, before it does it. Retiring the active index with
 *  no new one being built leaves the role with none: the pass never starts
 *  a replacement by itself, because a new similar meaning index sends every
 *  eligible text to the model endpoint again. */
function retireQuestion(space, spaces) {
  let text = 'Retire the ' + EMB_STATE_NAME[space.state] + ' index? It stops '
    + 'answering at once and is never used again; its rows are cleared by the '
    + 'next passes.';
  const building = (spaces || []).some((s) => s.role === space.role
    && s.state === 'BUILDING' && s.id !== space.id);
  if (space.state === 'ACTIVE' && !building) {
    text += ' Nothing replaces it until someone presses Rebuild.';
  }
  return text;
}

function renderEndpointFacts(box, ep) {
  if (!ep || !ep.configured) {
    box.appendChild(el('p', 'help', 'No model endpoint is configured, so no case '
      + 'text is sent anywhere to be embedded.'));
    return;
  }
  for (const p of ep.problems || []) box.appendChild(el('p', 'msg bad', p));
  if (!ep.endpoint) return;
  const facts = el('div', 'facts');
  facts.appendChild(fact('endpoint', visibleText(ep.endpoint)));
  facts.appendChild(fact('where', ep.locality || NO_VALUE));
  facts.appendChild(fact('ceiling', 'TLP:' + ep.ceiling));
  facts.appendChild(fact('authority', ep.authority ? visibleText(ep.authority)
    : 'not declared'));
  facts.appendChild(fact('message authority', ep.message_authority
    ? visibleText(ep.message_authority) : 'not declared'));
  if (ep.local_host) {
    facts.appendChild(fact('declared as this host', visibleText(ep.local_host)));
  }
  box.appendChild(facts);
  if (ep.route_status) box.appendChild(el('p', 'help', closeClause(ep.route_status)));
}

function embeddingSpaceRow(s, body) {
  const row = el('div', 'emb-space');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', 'Slot ' + s.slot));
  head.appendChild(el('span', 'chip small', EMB_STATE_NAME[s.state]));
  row.appendChild(head);
  const facts = el('div', 'facts');
  facts.appendChild(fact('model', visibleText(s.model)));
  facts.appendChild(s.state === 'ACTIVE'
    ? fact('active since', fmtTime(s.activated_at))
    : fact('registered', fmtTime(s.created_at)));
  if (s.retired_at) facts.appendChild(fact('retired', fmtTime(s.retired_at)));
  if (s.registered_endpoint) {
    facts.appendChild(fact('registered at', visibleText(s.registered_endpoint)));
  }
  if (s.unicode_version) facts.appendChild(fact('Unicode', s.unicode_version));
  row.appendChild(facts);
  if (s.model_mismatch_at) {
    row.appendChild(el('p', 'msg bad', 'The model behind the endpoint changed on '
      + fmtTime(s.model_mismatch_at) + '. Nothing new is added to this index; '
      + 'rebuild it to compare new text.'));
  }
  if (s.state === 'RETIRED') {
    row.appendChild(el('p', 'help', 'Its rows are cleared by the next passes, which '
      + 'frees its slot.'));
  }
  const cov = body.coverage ? body.coverage[s.id] : null;
  const line = similarCoverageLine(cov, { one: 'collected document',
                                   many: 'collected documents' });
  if (line) row.appendChild(line);
  return row;
}

/** The reason every action records, or null (said on screen). */
function embReason(input) {
  const text = input.value.trim();
  if (text.length < 5) {
    embSay('Give a reason of at least 5 characters first: it goes into the audit '
      + 'trail.', 'bad');
    input.focus();
    return null;
  }
  return text;
}

/** What a rebuild will do, before it does it. A similar meaning rebuild
 *  says what it sends and where: outside this host nothing above
 *  TLP:AMBER ever goes, whatever the ceiling says (invariant 8). */
function rebuildQuestion(role) {
  if (role === 'WORDING') {
    return 'Rebuild the similar wording index? Every item is embedded again on '
      + 'this host, in a new index, and queries keep using the current one until '
      + 'the new one is complete. Nothing leaves this host.';
  }
  const ep = EMB_ADM.data ? EMB_ADM.data.endpoint : null;
  let level = ep && ep.ceiling ? ep.ceiling : 'its ceiling';
  if (ep && ep.destination === 'model_remote'
      && (level === 'AMBER_STRICT' || level === 'RED')) level = 'AMBER';
  return 'Rebuild the similar meaning index? Rebuilding sends the text of every '
    + 'eligible item at or below TLP:' + level + ' to '
    + (ep && ep.endpoint ? ep.endpoint : 'the model endpoint')
    + ' again. Each batch is audited before it is sent.';
}

async function embAct(button, call, done) {
  button.disabled = true;
  try {
    const body = await withStepUp(EMB_STEP_UP_WHY, call);
    if (!body) {
      embSay('Not done. It needs a sign-in from the last 15 minutes: press it again '
        + 'and confirm it is you.', 'warn');
      return null;
    }
    embSay(done(body), 'ok');
    await loadEmbeddingStatus(true);
    await loadEmbeddingsAdmin();
    return body;
  } catch (err) {
    embSay('Not done. ' + closeClause(refusalText(err, '')), 'bad');
    return null;
  } finally {
    button.disabled = false;
  }
}

async function embRebuild(role, button, input) {
  const reason = embReason(input);
  if (!reason || !window.confirm(rebuildQuestion(role))) return;
  await embAct(button, () => api('/admin/embeddings/spaces', {
    method: 'POST', json: { role: role, reason: reason } }),
  (s) => (s.state === 'ACTIVE' ? 'The index is registered and active.'
    : 'The new index is registered. The embedding pass fills it, and it becomes '
      + 'active by itself once every item is in it.'));
}

async function embActivate(space, button, input) {
  const reason = embReason(input);
  if (!reason || !window.confirm('Activate the new index? The index it replaces is '
      + 'retired, and its rows are cleared by the next passes.')) return;
  const call = (accept) => () => api('/admin/embeddings/spaces/'
    + encodeURIComponent(space.id) + '/activate', { method: 'POST',
    json: { reason: reason, accept_missing: accept } });
  const done = () => 'The new index is active; the one it replaced is retired.';
  let partial = null;
  button.disabled = true;
  try {
    const body = await withStepUp(EMB_STEP_UP_WHY, call(false));
    if (body) {
      embSay(done(), 'ok');
      await loadEmbeddingStatus(true);
      await loadEmbeddingsAdmin();
    } else {
      embSay('Not done. It needs a sign-in from the last 15 minutes: press it '
        + 'again and confirm it is you.', 'warn');
    }
  } catch (err) {
    if (err instanceof ApiError && err.status === 409
        && /partial index/i.test(err.detail || '')) {
      partial = err.detail;
    } else {
      embSay('Not done. ' + closeClause(refusalText(err, '')), 'bad');
    }
  } finally {
    button.disabled = false;
  }
  if (partial && window.confirm(partial + ' Activate it with what it holds now?')) {
    await embAct(button, call(true), done);
  }
}

async function embRetire(space, button, input) {
  const reason = embReason(input);
  const spaces = EMB_ADM.data ? EMB_ADM.data.spaces : [];
  if (!reason || !window.confirm(retireQuestion(space, spaces))) return;
  await embAct(button, () => api('/admin/embeddings/spaces/'
    + encodeURIComponent(space.id) + '/retire', { method: 'POST',
    json: { reason: reason } }), () => 'The index is retired.');
}

async function embRecheck(space, button, input) {
  const reason = embReason(input);
  const question = space.role === 'MEANING'
    ? 'Recheck this index? Items that failed or were withheld are judged again on '
      + 'the next pass, and the model endpoint is sent the public canary to see '
      + 'whether its model changed.'
    : 'Recheck this index? Items that failed are tried again on the next pass.';
  if (!reason || !window.confirm(question)) return;
  await embAct(button, () => api('/admin/embeddings/spaces/'
    + encodeURIComponent(space.id) + '/recheck', { method: 'POST',
    json: { reason: reason } }), () => 'Done. The next pass judges them again.');
}

async function embPass(role, button) {
  await embAct(button, () => api('/admin/embeddings/pass', { method: 'POST',
    json: { role: role, limit: 500 } }), (r) => {
    if (r.refused) {
      return 'The pass sent nothing: ' + closeClause(r.refused_text || r.refused);
    }
    return 'The pass ran.' + (r.any_failed ? ' Some items failed; the embed-pass log '
      + 'says why.' : '') + (r.deferred ? ' It stopped at its time limit, and the '
      + 'next pass goes on from there.' : '');
  });
}

async function loadEmbeddingGaps(more) {
  const spaceId = $('emb-gaps-space').value;
  if (!spaceId) return;
  const q = new URLSearchParams({ space_id: spaceId, limit: '50' });
  const status = $('emb-gaps-status').value;
  if (status) q.set('status', status);
  if (more && EMB_ADM.next) {
    q.set('after_at', EMB_ADM.next.after_at);
    q.set('after_id', EMB_ADM.next.after_id);
  }
  let body;
  try {
    body = await withStepUp(EMB_STEP_UP_WHY,
      () => api('/admin/embeddings/gaps?' + q.toString()));
  } catch (err) {
    listRefused('emb-gaps-empty', refusalText(err, 'The list could not be read.'));
    return;
  }
  if (!body) return;
  const list = $('emb-gaps');
  if (!more) clear(list);
  for (const g of body.gaps || []) list.appendChild(embGapRow(g));
  EMB_ADM.next = body.next;
  show($('emb-gaps-more'), !!body.next);
  const empty = $('emb-gaps-empty');
  const coverage = EMB_ADM.data && EMB_ADM.data.coverage
    ? EMB_ADM.data.coverage[spaceId] : null;
  empty.textContent = embGapsEmptyText(status, coverage);
  show(empty, !list.children.length);
}

const EMB_GAP_NONE = {
  FAILED: 'No document you can read has failed in this index.',
  WITHHELD: 'No document you can read is withheld from this index.',
  EXCLUDED: 'No document you can read is excluded from this index.',
  EMPTY: 'No document you can read is in this index with nothing to compare.',
};

/** What an empty gap list means, and no more. The list holds failed,
 *  withheld, excluded and empty documents only: a document the pass has not
 *  reached yet has no row and is never in it, and a status filter narrows
 *  it further, so an empty list never means every readable document is in the index.
 *  `cov` is the index's coverage at the reader's labels, or null. */
function embGapsEmptyText(status, cov) {
  const pending = cov && cov.pending ? cov.pending : 0;
  let text;
  if (status) {
    text = EMB_GAP_NONE[status] || 'No document you can read is listed for this '
      + 'index.';
  } else if (!pending && cov) {
    return 'Every document you can read is in this index.';
  } else {
    text = 'No document you can read has failed or is withheld, excluded or empty '
      + 'in this index.';
  }
  if (pending) {
    text += ' ' + grouped(pending) + ' ' + agree(pending, 'document still waits',
      'documents still wait') + ' for the embedding pass, and waiting documents '
      + 'are not listed here.';
  } else if (!cov) {
    text += ' Documents still waiting for the embedding pass are not listed here.';
  }
  return text;
}

function embGapRow(g) {
  const row = el('div', 'emb-gap');
  row.appendChild(el('span', 'mono small', g.document_id));
  row.appendChild(el('span', 'chip small', EMB_GAP_STATUS[g.status] || g.status));
  row.appendChild(el('span', null, closeClause(g.reason_text || '')));
  if (g.status === 'FAILED') {
    row.appendChild(el('span', 'muted small', countOf(g.attempts, 'attempt',
      'attempts') + ', tried again ' + fmtTime(g.next_attempt_at)));
  } else if (g.status === 'WITHHELD') {
    row.appendChild(el('span', 'muted small', 'judged again '
      + fmtTime(g.next_attempt_at)));
  }
  return row;
}
