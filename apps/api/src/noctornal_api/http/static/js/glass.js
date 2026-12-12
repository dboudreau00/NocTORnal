/* Break-glass. */

import {
  $, ApiError, TLP, caseChanged, caseToken, clear, el, fmtTime, onCaseSwitch, opts, pad2, setMsg,
  shortId, show, state, visibleText,
} from './core.js';
import { api, fail, inlineProblem } from './api.js';
import { listPending, listRefused, refusalText, showLoadFailure } from './failures.js';
import { reloadAll } from './projection.js';
import { loadEvidence } from './evidence.js';
import { refreshSearchForGlass } from './search.js';
import { fact, renderList } from './shared.js';
import { confirmPurge, purgePreview, syncDestroyGo, syncPurgeButton } from './retention.js';
import { adminView } from './admin.js';
import { SESSION } from './session.js';

/* --- break-glass -------------------------------------------------------
 *
 * A grant with no classification is read by no access decision. So the form names all three
 * (case, level, hours), will not send a grant that would raise nothing, says what the grant
 * will do before it is invoked, and shows the server's own sentence afterwards. A header
 * chip says so on every screen while any grant is live.
 *
 * The review queue names the person, says whether the grant is live, expired or ended early,
 * and confirms a verdict before recording it: the server refuses to revisit a review, so a
 * mis-click would be permanent.
 */
const GLASS_HOURS = [1, 2, 3, 4, 6, 8];   // InvokeBody caps at 8

/* What a grant's use count covers, word for word the server's `_COUNTED`
   (governance.py), so the invoke pane, the analyst's own card and the
   officer's card cannot describe three different counts. test_ui_governance_invariants
   holds the two to each other. */
const GLASS_COUNTED = 'It counts each exhibit, capture or message you open '
  + 'above your own clearance and each change you make to an entity above '
  + 'it. Nothing else it widens is counted (the graph, the inspector, lists '
  + 'and search), except on a case classified above your own clearance, '
  + 'where every request on that case is.';

const GLASS_MIN_WHY = 40;                 // InvokeBody.justification

let glassMine = null;                     // the last GET /break-glass/mine

let glassTimer = null;

function tlpRank(name) { return TLP.indexOf(name); }

/** A clock time alone, in UTC and labelled: "15:18 UTC". For a deadline
 *  within the day (a grant's end, a session's end), where the date would
 *  be noise. The console shows one zone and names it (fmtTime above). */
export function fmtClock(iso) {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? String(iso)
    : pad2(d.getUTCHours()) + ':' + pad2(d.getUTCMinutes()) + ' UTC';
}

function grantRaises(g, clearance) {
  const level = g.granted_classification;
  return !!(level && clearance && tlpRank(level) > tlpRank(clearance));
}

/** Whether a live grant is in force on the open case: a global grant is
 *  everywhere, a case grant only on its own case. */
function grantAppliesHere(g) {
  return g.scope !== 'case' || (!!state.caseId && g.case_id === state.caseId);
}

/** One live grant in a sentence: what it raises, where, and until when. */
function describeGrant(g, clearance) {
  const where = g.scope === 'case'
    ? (g.case_code ? 'on ' + g.case_code + ' only' : 'on one case only')
    : 'on every case you are assigned to';
  const what = grantRaises(g, clearance)
    ? 'Clearance raised from ' + clearance + ' to ' + g.granted_classification
      + ' ' + where
    : 'A grant ' + where + ' that raises nothing';
  return what + ', until ' + fmtTime(g.expires_at) + '. A security officer will review it once it has ended.';
}

/** The header chip. Every live grant, whatever case is open, but it names
 *  a level only where that level is in force.
 *
 *  On a case it names the level only for a grant that applies to that case, and otherwise
 *  says where the grant is. With no case open it names the level and where it applies. */
/* Which live grant, if any, raises the open case: its id, or ''. When that changes, the
 * lists on screen were read under the other ceiling and are read again. The chip is
 * re-rendered after every invoke and on its own expiry timer, so this is where both edges
 * are seen. `null` means nothing is known yet (sign-in, or a case just opened, which loads
 * fresh anyway), so the first render never triggers a reload. */
let glassHereKey = null;

function noteGlassChange(grants, clearance) {
  const here = state.caseId
    ? grants.filter((x) => grantRaises(x, clearance)).find(grantAppliesHere)
    : null;
  const key = here ? String(here.id) : '';
  const changed = glassHereKey !== null && key !== glassHereKey;
  glassHereKey = key;
  if (changed && state.caseId) {
    reloadAll();
    loadEvidence();
    refreshSearchForGlass();
  }
}

/* How the chip sees a grant end. A single timer set by this computer's clock misses a grant
 * the server still lists (clock skew), a failed refresh and an officer's "End it now". It
 * does not poll on a plain timer either: every answered request slides the idle window (the
 * session region: "The client never polls"), so a check every minute would keep an
 * unattended console signed in for as long as the grant lasts. Instead:
 *  - a grant the server still lists after this clock says it ended, and a
 *    refresh that failed, are asked about again on a short backoff that
 *    stops (GLASS_RETRY_MS), which covers ordinary clock skew;
 *  - while any grant is listed, the analyst's own next click or key asks
 *    again, at most once per GLASS_RECHECK_MS. That is how a revoke, or an
 *    end the backoff missed, is seen, and it slides nothing the person at
 *    the keyboard was not already sliding;
 *  - sessionRenewed asks again after an in-place sign-in. */
const GLASS_RETRY_MS = [5000, 15000, 30000, 60000];

const GLASS_RECHECK_MS = 60000;

let glassRetries = 0;

let glassAskedAt = 0;

let glassListed = false;

function armGlassRetry() {
  if (glassTimer) { clearTimeout(glassTimer); glassTimer = null; }
  if (glassRetries >= GLASS_RETRY_MS.length) return;
  glassTimer = setTimeout(refreshGlassChip, GLASS_RETRY_MS[glassRetries]);
  glassRetries += 1;
}

export function recheckGlassOnActivity() {
  if (!glassListed || SESSION.lapsed) return;
  if (Date.now() - glassAskedAt < GLASS_RECHECK_MS) return;
  refreshGlassChip();
}

function renderGlassChip(body) {
  const chip = $('hdr-glass');
  if (glassTimer) { clearTimeout(glassTimer); glassTimer = null; }
  const grants = (body && body.grants) || [];
  noteGlassChange(grants, body && body.clearance);
  glassAskedAt = Date.now();
  glassListed = grants.length > 0;
  if (!grants.length) {
    glassRetries = 0;
    clear(chip);
    chip.title = '';
    chip.classList.remove('elsewhere');
    show(chip, false);
    return;
  }
  const clearance = body.clearance;
  const raising = grants.filter((x) => grantRaises(x, clearance));
  /* The grant the access gate uses here: the highest live level that
     applies, which is also how /mine orders them. */
  const here = state.caseId ? raising.find(grantAppliesHere) : raising[0];
  const where = (g) => (g.scope === 'case' ? (g.case_code || 'one case')
    : 'all cases');
  clear(chip);
  let lead;
  let rest = null;
  let until = null;
  if (here) {
    lead = 'BREAK-GLASS ' + here.granted_classification
      + (state.caseId ? '' : ' on ' + where(here));
    until = here.expires_at;
  } else if (raising.length) {
    /* Live, but not on this case: said, and not as a level. Where it IS
       live goes in the title: a second case code in the bar squeezed the
       open case's own code to "OP-NIGHTJAR-…" at 1366px, and the open
       case is the one that must stay legible. */
    lead = 'BREAK-GLASS';
    rest = ': not this case';
  } else {
    lead = 'BREAK-GLASS (raises nothing)';
    until = grants[0].expires_at;
  }
  chip.appendChild(document.createTextNode(lead));
  /* The parts that give way on a small laptop with a case open (app.css). */
  if (rest) chip.appendChild(el('span', 'hdr-glass-where', rest));
  if (until) chip.appendChild(el('span', 'hdr-glass-until', ' until ' + fmtClock(until)));
  if (grants.length > 1) {
    chip.appendChild(document.createTextNode(' +' + (grants.length - 1)));
  }
  /* Quieter when nothing it says is in force on the screen in front of
     the analyst: still visible, never the danger red. */
  chip.classList.toggle('elsewhere', !here && raising.length > 0);
  const lines = grants.map((x) => describeGrant(x, clearance));
  if (!here && raising.length && state.caseId) {
    lines.unshift('Not in force on this case: here you read at '
      + (clearance || 'your own clearance') + '.');
  }
  chip.title = lines.join('\n');
  show(chip, true);
  /* Asked again just after the soonest expiry, so the chip goes dark when
     the grant does rather than on the next navigation. A wait at or below
     zero (or NaN) means the server still lists a grant this clock says has
     ended: asked again on the backoff rather than never. */
  const soonest = Math.min(...grants.map((x) => new Date(x.expires_at).getTime()));
  const wait = soonest - Date.now() + 1000;
  if (wait > 0) {
    glassRetries = 0;
    glassTimer = setTimeout(refreshGlassChip, Math.min(wait, 2147483647));
  } else {
    armGlassRetry();
  }
}

export async function refreshGlassChip() {
  if ($('view-app').hidden) return;     // signed out since the timer was set
  glassAskedAt = Date.now();
  try {
    renderGlassChip(await api('/break-glass/mine'));
  } catch (err) {
    /* Left as it is rather than hidden: going dark is the one wrong answer for a grant that
       may still be live. Asked again on the backoff, except when the session itself ended:
       that failure is handled, and sessionRenewed asks once the analyst has signed in again. */
    if (!(err && err.handled)) armGlassRetry();
  }
}

function renderGlassMine(body) {
  const mine = $('glass-mine');
  clear(mine);
  if (!body) {
    /* "No grant" is a 200 with live:false, so only a real failure lands here, and swallowing
       it would hide the one warning this card exists for. */
    show(mine, true);
    mine.appendChild(el('p', 'help warn',
      'Could not check whether you are operating under break-glass. Refresh '
      + 'to ask again.'));
    return;
  }
  const g = body.live ? body.grant : null;
  show(mine, !!g);
  if (!g) return;
  const full = (body.grants || []).find((x) => x.id === g.id) || g;
  mine.appendChild(el('h2', 'h-sm', 'You are operating under break-glass'));
  mine.appendChild(el('p', null, describeGrant(full, body.clearance)));
  const n = g.action_count || 0;
  mine.appendChild(el('p', 'help warn',
    n ? 'So far it has made ' + n + ' access' + (n === 1 ? '' : 'es')
      + ' possible that your own clearance would not have.'
      : 'So far nothing you opened has needed it.'));
}

/** Scope, level and duration, built from the open case and the caller's
 *  own clearance. A level the analyst already holds is listed but cannot
 *  be picked, because a grant to it would raise nothing. */
function fillGlassForm() {
  const code = state.caseRec ? state.caseRec.code : null;
  const scope = $('glass-scope');
  const keepScope = scope.value || 'case';
  opts(scope, (code ? [['case', 'This case only: ' + code]] : [])
    .concat([['deployment', 'Every case I am assigned to']]),
  code ? keepScope : 'deployment');
  const hours = $('glass-hours');
  if (!hours.options.length) {
    opts(hours, GLASS_HOURS.map((h) =>
      [String(h), h + ' hour' + (h === 1 ? '' : 's')]), '2');
  }
  const level = $('glass-level');
  const keep = level.value;
  const clearance = glassMine ? glassMine.clearance : null;
  const floor = Math.max(0, tlpRank(state.caseRec
    ? state.caseRec.classification : 'CLEAR'));
  clear(level);
  const head = el('option', null, 'Choose the level you need');
  head.value = '';
  level.appendChild(head);
  let usable = 0;
  for (const name of TLP.slice(floor)) {
    const held = !!clearance && tlpRank(name) <= tlpRank(clearance);
    const o = el('option', null, name + (held ? ' (you already hold this)' : ''));
    o.value = name;
    o.disabled = held;
    if (!held) usable += 1;
    if (name === keep && !held) o.selected = true;
    level.appendChild(o);
  }
  if (!usable) head.textContent = 'Nothing to raise: you hold ' + clearance;
  updateGlassEffect();
}

/** What the grant will do, said before it is invoked, and whether the
 *  form is complete enough to send. */
function updateGlassEffect() {
  const whyLen = $('glass-why').value.trim().length;
  $('glass-count').textContent = whyLen >= GLASS_MIN_WHY
    ? whyLen + ' characters'
    : whyLen + ' of ' + GLASS_MIN_WHY + ' characters';
  const level = $('glass-level').value;
  const scope = $('glass-scope').value;
  const hours = parseInt($('glass-hours').value, 10) || 2;
  const clearance = glassMine ? glassMine.clearance : null;
  const code = state.caseRec ? state.caseRec.code : '';
  const usable = [...$('glass-level').options].some((o) => o.value && !o.disabled);
  let text;
  if (!usable) {
    text = 'Your clearance is already ' + clearance + ', so a grant would raise nothing.';
  } else if (!level) {
    text = 'Choose the level the emergency needs.';
  } else {
    const until = new Date(Date.now() + hours * 3600000);
    text = 'Raises your clearance' + (clearance ? ' from ' + clearance : '')
      + ' to ' + level + ' '
      + (scope === 'case' && code ? 'on ' + code + ' only'
        : 'on every case you are assigned to')
      + ', for ' + hours + ' hour' + (hours === 1 ? '' : 's') + ' (until about '
      + fmtClock(until) + '). Every security officer is alerted at once, even '
      + 'in quiet hours, and one of them must review it afterwards. It adds no '
      + 'permission and no compartment.';
  }
  $('glass-effect').textContent = text;
  $('glass-effect').title = GLASS_COUNTED;
  $('glass-invoke').disabled = !(usable && level && whyLen >= GLASS_MIN_WHY);
}

export async function loadBreakGlass() {
  const token = caseToken();
  let body = null;
  try {
    body = await api('/break-glass/mine' + (state.caseId
      ? '?case_id=' + encodeURIComponent(state.caseId) : ''));
  } catch (_err) {
    /* Being signed in is all /mine needs. A failure leaves the form
       without the clearance it would name, and it says so by omission. */
  }
  if (caseChanged(token)) return;
  glassMine = body;
  renderGlassMine(body);
  if (body) renderGlassChip(body);
  fillGlassForm();
  await loadGlassQueue(token);
}

/** The officer's queue. Global rather than case-scoped, which is why the
 *  deployment view can show it with no case open. */
export async function loadGlassQueue(token) {
  if (token === undefined) token = caseToken();
  listPending('glass-queue', 'glass-empty');
  try {
    const q = await api('/break-glass/unreviewed');
    if (caseChanged(token)) return;
    renderList('glass-queue', 'glass-empty', q.grants || [], glassRow);
    $('glass-counts').textContent = (q.count || 0) + ' awaiting review';
  } catch (err) {
    if (caseChanged(token)) return;
    if (err instanceof ApiError && err.status === 403) {
      renderList('glass-queue', 'glass-empty', [], glassRow);
      $('glass-counts').textContent = '';
      listRefused('glass-empty', refusalText(
        err,
        ''));
      return;
    }
    /* "Nothing awaiting review." must not stand for a queue nobody could read. */
    renderList('glass-queue', 'glass-empty', [], glassRow);
    $('glass-counts').textContent = '';
    showLoadFailure('glass-empty', 'The break-glass review queue', err,
      () => loadGlassQueue());
    fail(err);
  }
}

/** Reload whatever break-glass view is on screen after a review action. */
export function reloadGlass() {
  if (adminView) loadGlassQueue(); else loadBreakGlass();
}

function glassRow(g) {
  const card = el('div', 'card row-card');
  const head = el('div', 'row-head');
  const name = g.user_display_name
    ? visibleText(g.user_display_name)
      + (g.user_email ? ' (' + visibleText(g.user_email) + ')' : '')
    : 'account ' + shortId(g.user_id);
  head.appendChild(el('span', 'row-title', name));
  /* Live, expired and ended early are three different things to judge.
     The card labelled every end time "expired", live grants included. */
  const status = g.revoked_at ? 'ENDED EARLY' : (g.is_live ? 'LIVE' : 'EXPIRED');
  head.appendChild(el('span', 'chip' + (g.is_live ? ' bad' : ''), status));
  /* "raised to RED" only when it did: a grant naming a level the invoker already held raises
     nothing. `raised` compares with their clearance at invoke; it is null on a grant made
     before that was recorded, and then the card says only which level was named. */
  const level = g.granted_classification;
  let raise;
  if (!level) raise = 'raised nothing';
  else if (g.raised === true) raise = 'raised ' + g.base_clearance + ' to ' + level;
  else if (g.raised === false) {
    raise = 'named ' + level + ', raised nothing (held ' + g.base_clearance + ')';
  } else raise = 'named ' + level;
  head.appendChild(el('span',
    'chip' + (level && g.raised !== false ? ' tlp-' + level : ''), raise));
  card.appendChild(head);
  const facts = el('div', 'facts');
  facts.appendChild(fact('started', fmtTime(g.started_at)));
  facts.appendChild(fact(g.revoked_at ? 'ended' : (g.is_live ? 'ends' : 'expired'),
    fmtTime(g.revoked_at || g.expires_at)));
  facts.appendChild(fact('scope', g.scope === 'case'
    ? (g.case_code || 'one case') : 'every case they work'));
  const n = g.action_count || 0;
  facts.appendChild(fact('used',
    n ? n + ' access' + (n === 1 ? '' : 'es') : 'none recorded', n ? 'warn' : 'muted'));
  card.appendChild(facts);
  if (g.justification) card.appendChild(el('p', 'why', g.justification));
  if (!n) {
    /* Not "never used". The count covers what GLASS_COUNTED says; the grant also widens the
       graph, the inspector, lists and search, and those reads are not counted, so the card
       must never tell the officer that nothing above the analyst's clearance was seen. */
    card.appendChild(el('p', 'help',
      'No access was recorded through it. The count covers each exhibit, '
      + 'capture or message opened above their clearance and each change to '
      + 'an entity above it. The graph, the inspector, lists and search read '
      + 'under the grant are not counted (unless the case is classified '
      + 'above their clearance), so this does not show that nothing above '
      + 'their clearance was seen.'));
  }
  /* Disabled here as the server refuses it there: reviewing your own
     emergency is not a review. Said, rather than left as a 409. */
  if (g.user_id === state.userId) {
    card.appendChild(el('p', 'help warn',
      'This is your own grant. Somebody else has to review it: reviewing '
      + 'your own emergency is not a review.'));
    return card;
  }
  const actions = el('div', 'row-actions');
  const msg = el('p', 'msg');
  msg.hidden = true;
  /* A live grant cannot be reviewed: the server refuses the verdict, because a review judges
     everything done under the grant and while it is live that is still growing. So the card
     offers the one thing that can be done. */
  if (g.is_live) {
    card.appendChild(el('p', 'help',
      'Still live, so it cannot be reviewed yet. End it now, or review it '
      + 'once it has expired: it stays in this list until it is reviewed.'));
    const end = el('button', 'btn small danger', 'End it now');
    end.type = 'button';
    end.title = 'Revoke the grant at once. The review is still owed afterwards.';
    end.addEventListener('click', async () => {
      if (!window.confirm('End the grant ' + name + ' is operating under, '
          + 'now?\n\nTheir raised clearance stops at once. The review is '
          + 'still owed afterwards: ending a grant is not reviewing it.')) return;
      end.disabled = true;
      try {
        await api('/break-glass/' + g.id + '/revoke', { method: 'POST' });
        reloadGlass();
      } catch (err) {
        end.disabled = false;
        inlineProblem(msg, err);
      }
    });
    actions.appendChild(end);
    card.appendChild(actions);
    card.appendChild(msg);
    return card;
  }
  const note = el('textarea', 'glass-note');
  note.rows = 2;
  /* Required: a permanent verdict about a named colleague, written with no reasoning, cannot
     be defended later. The server takes the note; only the console asks for it. */
  note.placeholder = 'Why: the reasoning behind your verdict (required)';
  note.setAttribute('aria-label', 'Review note for ' + name);
  card.appendChild(note);

  const buttons = [];
  for (const [outcome, label, cls] of [
    ['JUSTIFIED', 'Justified', 'btn small'],
    ['INCONCLUSIVE', 'Inconclusive', 'btn small'],
    ['UNJUSTIFIED', 'Not justified', 'btn small danger'],
  ]) {
    const b = el('button', cls, label);
    b.type = 'button';
    b.addEventListener('click', async () => {
      const why = note.value.trim();
      if (why.length < 10) {
        setMsg(msg, 'Write the reasoning first, in at least 10 characters: '
          + 'the verdict is permanent and the note is what defends it.');
        note.focus();
        return;
      }
      /* A review is final at the server: no un-review, no revisit. So the
         verdict is confirmed, naming whose grant it closes and what was
         done under it. */
      if (!window.confirm('Record "' + label + '" for the break-glass '
          + name + ' invoked at ' + fmtTime(g.started_at) + ' ('
          + (n ? n + ' access' + (n === 1 ? '' : 'es') + ' under it'
            : 'no access recorded under it') + ')?\n\n'
          + 'A review is final. It cannot be revisited or undone, and a '
          + 'later disagreement becomes its own record.')) return;
      for (const x of buttons) x.disabled = true;
      try {
        await api('/break-glass/' + g.id + '/review',
          { method: 'POST', json: { outcome, note: why } });
        reloadGlass();
      } catch (err) {
        for (const x of buttons) x.disabled = false;
        inlineProblem(msg, err);
      }
    });
    buttons.push(b);
    actions.appendChild(b);
  }
  card.appendChild(actions);
  card.appendChild(msg);
  return card;
}

export async function invokeBreakGlass() {
  const msg = $('glass-msg');
  const out = $('glass-result');
  setMsg(msg, '');
  clear(out);
  const justification = $('glass-why').value.trim();
  const classification = $('glass-level').value;
  const hours = parseInt($('glass-hours').value, 10);
  const scope = $('glass-scope').value;
  /* Never sent without a level: a grant naming none raises nothing and still pages every
     officer. */
  if (!classification) {
    setMsg(msg, 'Choose a level. A grant that names none raises nothing, so '
      + 'the console does not send one.');
    return;
  }
  if (justification.length < GLASS_MIN_WHY) {
    setMsg(msg, 'Say what the emergency is in at least ' + GLASS_MIN_WHY
      + ' characters: this is the text a security officer reviews.');
    return;
  }
  const payload = { justification, classification, duration_hours: hours };
  if (scope === 'case' && state.caseId) payload.case_id = state.caseId;
  const btn = $('glass-invoke');
  btn.disabled = true;
  const token = caseToken();
  let g;
  try {
    g = await api('/break-glass', { method: 'POST', json: payload });
  } catch (err) {
    if (!caseChanged(token)) {
      if (err instanceof ApiError && err.status === 403) {
        setMsg(msg, refusalText(err, 'Break-glass needs break_glass.invoke '
          + 'and a fresh second factor.'));
      } else {
        inlineProblem(msg, err);
      }
      updateGlassEffect();
    }
    return;
  }
  /* The chip first, whatever case is open by now: the grant exists. */
  refreshGlassChip();
  if (caseChanged(token)) return;
  $('glass-why').value = '';
  /* The server's own sentence, verbatim. It is computed from the grant and
     the analyst's own clearance, so it is the one that can say "raises
     nothing", and the console never calls that "Granted". */
  out.appendChild(el('p', g.raises ? 'danger-text glass-granted' : 'help warn',
    g.raises ? 'Emergency access is live.' : 'Recorded, and it raises nothing.'));
  out.appendChild(el('p', 'help', g.notice || ''));
  loadBreakGlass();
}

/** The Lifecycle controls that are not a plain click-to-load. */
export function wireGovernanceControls() {
  $('ret-dry').addEventListener('change', syncPurgeButton);
  $('ret-authority').addEventListener('input', () => {
    if (purgePreview
        && purgePreview.authority !== $('ret-authority').value.trim()) {
      show($('ret-destroy-box'), false);
    }
  });
  $('ret-destroy-code').addEventListener('input', syncDestroyGo);
  $('ret-destroy-cancel').addEventListener('click', () => {
    show($('ret-destroy-box'), false);
    $('ret-purge').focus();
  });
  $('ret-destroy-go').addEventListener('click', confirmPurge);
  for (const id of ['glass-scope', 'glass-level', 'glass-hours']) {
    $(id).addEventListener('change', updateGlassEffect);
  }
  $('glass-why').addEventListener('input', updateGlassEffect);
}

/** Registers what this module hooks into the case switch, once every module is loaded. */
export function registerGlass() {
  onCaseSwitch(() => { glassHereKey = null; });

  onCaseSwitch(() => {
    glassMine = null;
    clear($('glass-mine'));
    show($('glass-mine'), false);
    setMsg($('glass-msg'), '');
    clear($('glass-result'));
    /* The justification describes case A's emergency. It must not be one
       click from being invoked against case B. */
    $('glass-why').value = '';
    $('glass-box').open = false;
    clear($('glass-scope'));
    clear($('glass-level'));
    $('glass-invoke').disabled = true;
    /* Deferred until the switch has set the new case. The chip covers every
       case, so it is refreshed on the list as well as in a case. */
    setTimeout(refreshGlassChip, 0);
  });
}
