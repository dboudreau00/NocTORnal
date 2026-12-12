/* Sharing a case. */

import {
  $, ApiError, caseChanged, caseToken, clear, el, fmtTime, onCaseSwitch, opts, setMsg, shortId,
  show, state, visibleText,
} from './core.js';
import { api } from './api.js';
import { refusalText } from './failures.js';
import { fact } from './shared.js';

/* --- Share: who is on this case ----------------------------------------
 *
 * The panel shows the roster by name, with whether each assignment
 * actually opens the case and why not; adds a colleague by work email,
 * which the server resolves to their account id one address at a time
 * (the stored grant is by id, so it follows the person, not the
 * mailbox); names what a regrade replaced; and removes.
 */
export const CASE_ROLES = ['ANALYST', 'REVIEWER', 'CONTRIBUTOR', 'READ_ONLY', 'LIAISON'];

let shareReturn = null;

/** The name a person reads for a role on this panel: the server's
 *  `*_name` beside each key, so CASE_OWNER reads as Lead investigator for
 *  every case worker and not only for an administrator, whose
 *  `/admin/roles` is the only other source. The key stands in when no name came back. */
function shareRoleName(name, key) {
  return visibleText(name || key || '');
}

export function shareOutcome(body, code) {
  const who = visibleText(body.display_name || 'They');
  const n = (body.grants || []).length;
  const confers = ' The role confers ' + n + ' permission' + (n === 1 ? '' : 's')
    + ' on this case.';
  const ends = body.expires_at ? ' Access ends ' + fmtTime(body.expires_at) + '.' : '';
  const now = shareRoleName(body.role_name, body.role_key);
  if (!body.replaced_role) {
    return who + ' is now ' + now + ' on ' + code + '.' + ends + confers;
  }
  if (body.replaced_role === body.role_key) {
    return who + ' was already ' + now + ' on ' + code
      + ', so the grade is unchanged.' + ends;
  }
  /* Invariant 12: a demotion must not read like an addition. */
  return who + ' was ' + shareRoleName(body.replaced_role_name, body.replaced_role)
    + ' on ' + code + ' and is now ' + now + '.' + ends + confers;
}

export function shareRefusal(err) {
  if (err instanceof ApiError && err.status === 403) {
    return refusalText(err, 'Sharing a case needs case.grant on it '
      + 'and a fresh second factor.');
  }
  if (err instanceof ApiError) return err.detail || err.title;
  return 'The request did not complete. Nothing is known to have changed.';
}

export function openShare() {
  /* `state.caseId` is null on the case LIST, and these buttons live in the
     appbar, which the list does not hide. */
  if (!state.caseId) return;
  shareReturn = document.activeElement;
  $('share-title').textContent = 'Who is on '
    + (state.caseRec ? state.caseRec.code : 'this case');
  const role = $('share-role');
  if (!role.options.length) opts(role, CASE_ROLES.map((r) => [r, r]), 'ANALYST');
  setMsg($('share-msg'), '');
  /* Add and Remove wait for the roster to say whether this caller can use
     them; until then focus sits on Close, inside the dialog. */
  shareCanGrant(false, true);
  show($('share-scrim'), true);
  $('share-close').focus();
  loadShareRoster();
}

/** Offer Add and Remove only to a caller whose case role carries
 *  case.grant (the roster's `you_can_grant`). The server still decides; this only stops the
 *  console offering what it knows will be refused. `pending` hides both without
 *  the read-only line while the roster is in flight. */
function shareCanGrant(can, pending) {
  show($('share-add-box'), can);
  show($('share-add'), can);
  show($('share-readonly'), !can && !pending);
}

export function closeShare() {
  if ($('share-scrim').hidden) return;
  show($('share-scrim'), false);
  const back = shareReturn;
  shareReturn = null;
  if (back && typeof back.focus === 'function' && document.contains(back)) {
    back.focus();
  }
}

async function loadShareRoster() {
  const token = caseToken();
  const box = $('share-roster');
  const note = $('share-roster-msg');
  setMsg(note, '');
  clear(box);
  let body;
  try {
    body = await api('/cases/' + state.caseId + '/users');
  } catch (err) {
    if (caseChanged(token)) return;
    setMsg(note, err instanceof ApiError && err.status === 403
      ? refusalText(err, 'The roster needs case.read on this case.')
      : 'The roster could not be read. It is not known to be empty.');
    /* Not known either way, so the form is offered and the server
       answers. */
    shareCanGrant(true);
    return;
  }
  if (caseChanged(token)) return;
  const can = body.you_can_grant !== false;
  shareCanGrant(can);
  if (can && document.activeElement === $('share-close')) $('share-email').focus();
  const users = body.users || [];
  for (const u of users) box.appendChild(shareRow(u, can));
  if (!users.length) setMsg(note, 'Nobody is assigned to this case.');
}

function shareRow(u, canGrant) {
  const row = el('div', 'card row-card compact share-row');
  const head = el('div', 'row-head');
  const name = visibleText(u.display_name || ('account ' + shortId(u.user_id)));
  head.appendChild(el('span', 'row-title', name));
  const role = shareRoleName(u.role_name, u.role_key);
  const chip = el('span', 'chip', role);
  chip.title = u.role_key;      // the key the docs and the register speak
  head.appendChild(chip);
  if (u.is_owner) head.appendChild(el('span', 'chip flag', 'owner'));
  head.appendChild(el('span', 'chip ' + (u.effective ? 'ok' : 'bad'),
    u.effective ? 'can open the case' : 'cannot open the case'));
  row.appendChild(head);
  const facts = el('div', 'facts');
  facts.appendChild(fact('added', fmtTime(u.granted_at)));
  if (u.granted_by_name) facts.appendChild(fact('by', u.granted_by_name));
  facts.appendChild(fact(u.expired ? 'ended' : 'ends',
    u.expires_at ? fmtTime(u.expires_at) : 'no end date', u.expired ? 'bad' : ''));
  /* Sent only to a caller who can manage the roster, and only while this
     colleague opens the case through a break-glass grant rather than
     their own clearance: at that instant they drop back to "cannot open",
     and a clearance change, not a re-share, is what fixes it. */
  if (u.emergency_access_until) {
    facts.appendChild(fact('emergency access ends',
      fmtTime(u.emergency_access_until), 'warn'));
  }
  row.appendChild(facts);
  if (!u.effective && (u.reasons || []).length) {
    row.appendChild(el('p', 'help warn', 'Why not: ' + u.reasons.join('; ') + '.'));
  }
  if (!u.is_owner && canGrant) {
    const actions = el('div', 'row-actions');
    const rm = el('button', 'btn ghost small danger-text', 'Remove from case');
    rm.type = 'button';
    rm.addEventListener('click', async () => {
      const code = state.caseRec ? state.caseRec.code : 'this case';
      if (!window.confirm('Take ' + name + ' off ' + code + '?\n\nTheir '
          + role + ' access ends at once. The grant and its removal '
          + 'both stay in the audit trail, and they can be added again.')) return;
      rm.disabled = true;
      const token = caseToken();
      try {
        const out = await api('/cases/' + state.caseId + '/users/'
          + encodeURIComponent(u.user_id), { method: 'DELETE' });
        if (caseChanged(token)) return;
        setMsg($('share-msg'), visibleText(out.display_name || name)
          + ' is no longer on ' + code + ' (was '
          + shareRoleName(out.revoked_role_name, out.revoked_role) + ').');
        loadShareRoster();
      } catch (err) {
        rm.disabled = false;
        if (!caseChanged(token)) setMsg($('share-msg'), shareRefusal(err));
      }
    });
    actions.appendChild(rm);
    row.appendChild(actions);
  }
  return row;
}

export async function submitShare(e) {
  e.preventDefault();
  const msg = $('share-msg');
  setMsg(msg, '');
  if (!state.caseId) return;
  const email = $('share-email').value.trim();
  if (email.indexOf('@') < 1) {
    setMsg(msg, 'Enter the colleague\'s work email address.');
    return;
  }
  const payload = { email, role_key: $('share-role').value };
  const ends = $('share-expires').value;
  if (ends) {
    /* Labelled UTC and read as UTC, as every other time typed into this console is
       (`observedAtUtc`, Acquired at): a datetime-local carries no zone, and `new Date(value)`
       would read it in the browser's. toISOString keeps the offset the server insists on. */
    const at = new Date(ends + 'Z');
    if (Number.isNaN(at.getTime())) {
      setMsg(msg, 'That end time is not a date the browser can read.');
      return;
    }
    payload.expires_at = at.toISOString();
  }
  const code = state.caseRec ? state.caseRec.code : 'this case';
  const btn = $('share-add');
  btn.disabled = true;
  const token = caseToken();
  try {
    const body = await api('/cases/' + state.caseId + '/users',
      { method: 'POST', json: payload });
    if (caseChanged(token)) return;
    setMsg(msg, shareOutcome(body, code));
    $('share-email').value = '';
    $('share-expires').value = '';
    loadShareRoster();
  } catch (err) {
    if (!caseChanged(token)) setMsg(msg, shareRefusal(err));
  } finally {
    btn.disabled = false;
    /* Back to the address box: disabling the button in flight dropped
       focus to <body>, outside the dialog. */
    if (!$('share-scrim').hidden) $('share-email').focus();
  }
}

/** Registers what this module hooks into the case switch, once every module is loaded. */
export function registerShare() {
  onCaseSwitch(() => {
    closeShare();
    shareCanGrant(false, true);   // the next case's roster decides afresh
    clear($('share-roster'));
    setMsg($('share-roster-msg'), '');
    setMsg($('share-msg'), '');
    $('share-email').value = '';
    $('share-expires').value = '';
  });
}
