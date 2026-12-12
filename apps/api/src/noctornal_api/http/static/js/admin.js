/* Administration: role names, analyst accounts, step-up, compartments and the Admin shell. */

import {
  $, ApiError, TLP, agree, caseChanged, caseToken, clear, copyable, countOf, el, fmtTime,
  onCaseSwitch, opts, setMsg, show, splitLead, state, visibleText,
} from './core.js';
import { api, fail } from './api.js';
import { closeClause, listPending, listRefused, refusalText, showLoadFailure } from './failures.js';
import { selectTab } from './cases.js';
import { fact, initSubtabs, renderList } from './shared.js';
import { withStepUp } from './keys.js';
import { loadIntegrations } from './integrations.js';
import { loadProviders } from './providers.js';
import { adminAnyAllowed, adminFirstSub, applyAdminGates, loadReadiness } from './readiness.js';
import { loadGlassQueue } from './glass.js';
import { GRANTABLE_ROLES } from './collected.js';
import { loadDualControl, paintDualBadge } from './dual.js';
import { initEmbeddingsAdmin, loadEmbeddingsAdmin } from './embeddings_admin.js';
import {
  initDualControl, returnDualBody, showAuthorityReview, showDualReview,
} from './dual_review.js';
import { initEgress, loadEgress } from './egress.js';
import { CASE_ROLES, shareOutcome, shareRefusal } from './share.js';
import { showYaraReview } from './yara_review.js';
import { showPreservedReview } from './preserved_review.js';
import { showScreeningReview } from './screening.js';
import { showMinimisationGaps } from './oversight.js';
import { SESSION, confirmIdentity, stepUpStale } from './session.js';
import { renderOneTimeCreds } from './firstrun.js';

/* --- Admin: role names --------------------------------------------------
 *
 * A role is shown to a person by its name (CASE_OWNER is Lead investigator, migration 0062)
 * on the account card, the grant picker, the revoke buttons and the create form; the key is
 * unchanged, so nothing that checks a permission moves. The names and descriptions come from
 * `GET /admin/roles`, which reads `iam.role`, and are not written down here: a copy in the
 * console is the one that goes stale. The key stays in each option's value and in a tooltip,
 * because the readiness register and the docs speak keys. If the names cannot be read, the
 * keys stand in rather than blanks.
 */
const roleNames = new Map();

const roleDescs = new Map();

async function loadRoleNames() {
  try {
    const body = await api('/admin/roles');
    roleNames.clear();
    roleDescs.clear();
    for (const r of body.roles || []) {
      roleNames.set(r.key, r.display_name);
      roleDescs.set(r.key, r.description || '');
    }
  } catch (_) {
    /* A refusal here is the same refusal /admin/users reports in full
       beside it; the keys are an honest fallback for a label. */
  }
  labelRoleChecks();
}

/** The name a person reads for a role key, or the key when no name is known. */
function roleLabel(key) {
  return roleNames.get(key) || key;
}

/** "Lead investigator (CASE_OWNER)", the console's name-then-key form for a
 *  picker (the ontology pickers read the same way). */
function roleOptionText(key) {
  const name = roleNames.get(key);
  return name ? name + ' (' + key + ')' : key;
}

/** Name and describe the create form's role checkboxes in place. The
 *  checkbox VALUE is the key, pinned in the markup, so relabelling can
 *  never change what is submitted. */
function labelRoleChecks() {
  const box = $('adm-roles');
  if (!box) return;
  for (const input of box.querySelectorAll('input[type="checkbox"]')) {
    const label = input.closest('label');
    label.querySelector('.adm-role-name').textContent = roleOptionText(input.value);
    label.querySelector('.adm-role-desc').textContent =
      visibleText(splitLead(roleDescs.get(input.value) || '', 0).lead);
    label.title = input.value;
  }
  summariseCreate();
}

/* --- Admin: analyst accounts -------------------------------------------
 *
 * Behind `user.manage` (SYS_ADMIN, step-up): the server refuses, this pane
 * only explains. Two rules carried from the rest of the console: a 403 is
 * not an empty state, and credentials render exactly once.
 *
 *  - a refusal or a success is said on the card that was acted on;
 *  - deactivating, revoking an administrator or officer role, resetting a password and any
 *    change to your own account ask first, by name; the removals are styled as the danger
 *    they are, apart from Grant; and the last administrator's and the last officer's
 *    removals are disabled with the reason, as Deactivate is for yourself;
 *  - the clearance and grant pickers are labelled and paired with their verbs, and the grant
 *    picker starts on "Choose a role";
 *  - read-ins are shown and set on the card;
 *  - an account in use through a minted session is never said to have never signed in;
 *  - one-time credentials render in the card they belong to, named, scrolled to and
 *    focused, with a way to clear them.
 */
export const ADM = {
  users: [],          // the last listing, for the last-holder rules
  usersRead: false,   // whether `users` is an answer, not an unread []
  usersStepUp: false, // the accounts wait on a sign-in from the last 15 minutes
  comps: null,        // the registry, or null when it could not be read
  notes: new Map(),   // user id -> { text, kind }: what the last action said
  blocking: [],       // failing blocking checks, from /admin/access or the register
  caveats: [],        // blocking checks that pass with a caveat, from the same
  userSub: null,      // the section the administrator last chose
  auto: false,        // a section chosen by the console, not by a click
};

async function loadAdminUsers() {
  listPending('adm-list', 'adm-empty');
  /* The registry on the Compartments subpane is read here too, so its empty line waits for
     that read as well. */
  listPending('adm-comp-list', 'adm-comp-empty');
  /* The registry is read beside the step-up gate, not behind it: GET /compartments is not a
     step-up route, and a cancelled sign-in must not leave the Compartments subpane saying the
     registry could not be read. It never throws, and it is awaited before any card is drawn,
     so a card still has the registry to draw its read-ins with. */
  const registry = loadAdminCompartments();
  let got = null;
  let failure = null;
  try {
    /* The role names are user.manage, so they wait behind the gate with the accounts; a
       lapsed step-up asks for the sign-in here. */
    got = await admStepUp(() => Promise.all([api('/admin/users'), loadRoleNames()]));
  } catch (err) {
    failure = err;
  }
  await registry;
  let refused = null;
  ADM.usersRead = false;
  ADM.usersStepUp = false;
  if (got) {
    const [body] = got;
    state.adminYou = body.you;
    ADM.users = body.users || [];
    ADM.usersRead = true;
    parkAdminCreds();
    renderList('adm-list', 'adm-empty', ADM.users, adminUserRow);
    placeAdminCreds();
    $('adm-counts').textContent = body.count
      ? countOf(body.count, 'account', 'accounts') + ', '
        + ADM.users.filter((u) => u.is_active).length + ' active'
      : '';
  } else if (!failure || admStepUpRefused(failure)) {
    /* A sign-in cancelled (null), or asked for again and refused again. */
    ADM.usersStepUp = true;
    refused = admStepUpWords('The accounts are', 'Refresh');
  } else if (failure instanceof ApiError && failure.status === 403) {
    /* A missing permission, said as the role that holds it. The step-up
       is not mentioned: that refusal is the branch above. */
    refused = refusalText(failure, 'Managing accounts needs user.manage.');
  } else {
    ADM.users = [];
    parkAdminCreds();
    renderList('adm-list', 'adm-empty', [], adminUserRow);
    $('adm-counts').textContent = '';
    /* Beside the line with a Retry, not in it. */
    showLoadFailure('adm-empty', 'The accounts', failure, loadAdminUsers);
  }
  if (refused !== null) {
    ADM.users = [];
    parkAdminCreds();
    renderList('adm-list', 'adm-empty', [], adminUserRow);
    $('adm-counts').textContent = '';
    listRefused('adm-empty', refused);
  }
  renderCompartmentRegistry();
}

/* --- Admin: the step-up gate ----------------------------------------------
 *
 * Every route on this pane is user.manage, and user.manage is step-up. Rename and Retire ask
 * for the sign-in in place (`compartmentStepUp`); the reads, the account actions, Create and
 * Register do the same through `withStepUp`: the sign-in is asked for first when this tab
 * knows the gate is shut, and once more if the server says so. Only for an account that
 * holds user.manage (`canAdmin`): anyone else is refused on the permission, which no sign-in
 * changes.
 */
const ADM_STEP_UP_WHY = 'Administration needs a sign-in from the last 15 '
  + 'minutes. Nothing on screen changes.';

export function admStepUp(call) {
  return canAdmin ? withStepUp(ADM_STEP_UP_WHY, call) : call();
}

/** The server's refusal of a stale step-up, rather than of a permission. */
export function admStepUpRefused(err) {
  return err instanceof ApiError && err.status === 403
    && /re-authenticat/i.test(err.detail || '');
}

/** What is not shown until the sign-in: said without the role, which the
 *  account holds, and without "sign out", which throws the page away. */
export function admStepUpWords(what, press) {
  return what + ' shown only after a sign-in from the last 15 minutes. Press '
    + press + ' and confirm it is you; nothing else on screen changes.';
}

/** Run one account action and say what came of it on that account's card.
 *
 *  `done(body)` is the sentence for a success; the server's own notice is
 *  used where it sent one. A refusal is the server's rule, stated: "last
 *  SYS_ADMIN", "own account", "stranded owner". `affectsRegister` is for
 *  the changes the readiness register counts (roles and activation): the
 *  badges are re-asked at once, and the register itself re-runs whenever
 *  its section is opened. */
async function adminAct(path, options, btn, u, done, affectsRegister) {
  if (btn) btn.disabled = true;
  const label = btn ? btn.textContent : '';
  let said;
  let kind = 'bad';
  try {
    /* Behind the step-up gate. Never null on success (a 204 would be), so null is the sign-in
       the gate asked for and the administrator cancelled. */
    const body = await admStepUp(() => api(path, options).then((b) => b || {}));
    if (body) {
      const text = done(body);
      ADM.notes.set(u.id, { text: text, kind: 'ok' });
      await loadAdminUsers();
      admAfterRedraw(u, label, text);
      if (affectsRegister) refreshAdminBlocking();
      return body;
    }
    said = admStepUpAgain(label);
    kind = 'warn';
  } catch (err) {
    if (btn) btn.disabled = false;
    if (err && err.handled) return null;
    if (!(err instanceof ApiError)) { fail(err); return null; }
    said = admStepUpRefused(err) ? admStepUpAgain(label)
      : closeClause(refusalText(err, '')) || (err.status + ' ' + err.title);
  }
  /* A refusal, or a sign-in cancelled, lands on the card of the button:
     that card is not redrawn, so its note is a live region already on the
     page and is announced. */
  if (btn) btn.disabled = false;
  ADM.notes.set(u.id, { text: 'Not done. ' + said, kind: kind });
  const card = btn ? btn.closest('.adm-card') : null;
  const note = card ? card.querySelector('.adm-note') : null;
  if (note) {
    note.className = 'msg adm-note ' + kind;
    setMsg(note, 'Not done. ' + said);
  }
  return null;
}

/** The sentence for an action the step-up stopped: never "sign out", which throws the page
 *  away. */
export function admStepUpAgain(label) {
  return 'It needs a sign-in from the last 15 minutes: press '
    + (label || 'it') + ' again and confirm it is you.';
}

/** After a success the list is drawn again, so the button that was pressed
 *  is gone and the focus with it, to <body>, and the new card's note
 *  arrives already written, which a screen reader does not announce. The focus goes back
 *  into the account's new card, to the button of the same name, or to its note when that
 *  button is gone (a Revoke, an Unlock); the outcome is said through `#adm-say`,
 *  a status region that stays on the page. A focus the administrator has
 *  put somewhere else meanwhile is left where it is. */
function admAfterRedraw(u, label, said) {
  const active = document.activeElement;
  const lost = !active || active === document.body || !document.contains(active);
  let card = null;
  for (const c of $('adm-list').children) {
    if (c.dataset && c.dataset.user === u.id) { card = c; break; }
  }
  if (lost && card) {
    const same = [...card.querySelectorAll('button')]
      .find((b) => !b.disabled && b.textContent === label);
    if (same) {
      /* Save read-ins sits in a <details> the redraw builds closed, and a button in a closed
         <details> cannot take the focus, so the fold it was pressed in is opened again. */
      const fold = same.closest('details');
      if (fold) fold.open = true;
      same.focus();
    }
    /* And whatever else keeps a button from the focus falls back to the
       note, rather than to <body>. */
    const note = card.querySelector('.adm-note');
    if (document.activeElement !== same && note) { note.tabIndex = -1; note.focus(); }
  }
  admSay(said);
}

let _admSayTimer = null;

/** Said, not shown: `#adm-say` is visually hidden. Emptied first and
 *  written a moment later, as `sayGraph` does, so the same sentence twice
 *  in a row (two grants) is announced twice. */
function admSay(text) {
  const node = $('adm-say');
  if (!node) return;
  if (_admSayTimer) clearTimeout(_admSayTimer);
  node.textContent = '';
  _admSayTimer = setTimeout(() => {
    _admSayTimer = null;
    node.textContent = text || '';
  }, 40);
}

/** True when `u` is the only active account holding `role`: removing it
 *  would leave none, which the server refuses for SYS_ADMIN and
 *  SECURITY_OFFICER (iam_admin._LOAD_BEARING). */
function lastActiveHolder(u, role) {
  if (!u.is_active || !(u.roles || []).includes(role)) return false;
  return !ADM.users.some((o) => o.id !== u.id && o.is_active
    && (o.roles || []).includes(role));
}

const ADM_LOAD_BEARING = ['SYS_ADMIN', 'SECURITY_OFFICER'];

function admButton(label, cls, title) {
  const b = el('button', 'btn ghost small' + (cls ? ' ' + cls : ''), label);
  b.type = 'button';
  if (title) b.title = title;
  return b;
}

function adminUserRow(u) {
  const you = u.id === state.adminYou;
  const who = visibleText(u.display_name) + ' (' + visibleText(u.email) + ')';
  const card = el('div', 'card row-card adm-card');
  card.dataset.user = u.id;
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', who));
  head.appendChild(el('span', 'chip tlp-' + u.tlp_clearance, u.tlp_clearance));
  if (!u.is_active) head.appendChild(el('span', 'chip bad', 'DEACTIVATED'));
  if (u.locked_until) {
    const chip = el('span', 'chip warn', 'LOCKED');
    chip.title = 'Locked until ' + fmtTime(u.locked_until) + ' after '
               + countOf(u.failed_logins, 'failed sign-in', 'failed sign-ins') + '.';
    head.appendChild(chip);
  }
  if (!u.totp_enrolled) head.appendChild(el('span', 'chip warn', 'no TOTP'));
  if (u.must_change_password) {
    const chip = el('span', 'chip warn', 'new password pending');
    chip.title = 'An administrator issued a one-time password. It opens no '
      + 'session: the account chooses its own at its next sign-in.';
    head.appendChild(chip);
  }
  if (you) head.appendChild(el('span', 'chip flag', 'you'));
  card.appendChild(head);

  const facts = el('div', 'facts');
  facts.appendChild(fact('roles',
    (u.roles || []).map(roleLabel).join(', ') || 'none'));
  facts.appendChild(readInsFact(u));
  /* last_login_at is written by a password sign-in and nothing else, so a
     person working all day through a minted session read "never" and
     looked dormant (last-login-never-misleads). Said as what it is, with
     the latest session activity beside it. */
  facts.appendChild(fact('last password sign-in', u.last_login_at
    ? fmtTime(u.last_login_at) : 'none recorded'));
  facts.appendChild(fact('last active', u.last_active_at
    ? fmtTime(u.last_active_at) : 'no session recorded'));
  facts.appendChild(fact('created', fmtTime(u.created_at)));
  card.appendChild(facts);
  /* The account id, copyable. Share takes an email; the id is here for the API and for
     support. */
  const idLine = el('p', 'help adm-id');
  idLine.appendChild(el('span', 'fact-k', 'account id'));
  idLine.appendChild(copyable(el('code', 'mono', u.id), u.id, 'account id'));
  card.appendChild(idLine);

  const note = el('p', 'msg adm-note');
  note.setAttribute('role', 'status');
  note.hidden = true;
  const said = ADM.notes.get(u.id);
  if (said) {
    note.className = 'msg adm-note ' + said.kind;
    setMsg(note, said.text);
  }
  card.appendChild(note);

  if (u.is_active) {
    const access = el('div', 'row-actions adm-row');
    access.appendChild(clearancePair(u, you));
    const grant = grantPair(u, you);
    if (grant) access.appendChild(grant);
    card.appendChild(access);
    card.appendChild(adminReadInsBox(u, you));
  }

  const creds = el('div', 'row-actions adm-row');
  if (u.is_active) {
    creds.appendChild(resetPasswordButton(u, you, who));
    creds.appendChild(reenrolButton(u, who));
  }
  if (u.locked_until) {
    const b = admButton('Unlock');
    b.addEventListener('click', () => adminAct(
      '/admin/users/' + u.id + '/unlock', { method: 'POST' }, b, u,
      () => 'Unlocked. The failed sign-in count is back to zero.'));
    creds.appendChild(b);
  }
  if (!u.is_active) {
    const b = admButton('Reactivate');
    b.addEventListener('click', () => adminAct(
      '/admin/users/' + u.id + '/reactivate', { method: 'POST' }, b, u,
      () => 'Reactivated. They can sign in again.', true));
    creds.appendChild(b);
  }
  if (creds.firstChild) card.appendChild(creds);

  const danger = removalRow(u, you, who);
  if (danger.firstChild) card.appendChild(danger);
  if (u.is_active) card.appendChild(adminAssignBox(u));
  return card;
}

/** The read-ins as chips, the label in each chip's tooltip. */
function readInsFact(u) {
  const wrap = el('span', 'fact');
  wrap.appendChild(el('span', 'fact-k', 'read into'));
  const held = u.compartments || [];
  if (!held.length) {
    wrap.appendChild(el('span', 'fact-v', 'no compartments'));
    return wrap;
  }
  const chips = el('span', 'chips');
  for (const key of held) {
    const chip = el('span', 'chip compartment', key);
    const known = (ADM.comps || []).find((x) => x.key === key);
    if (known) chip.title = visibleText(known.label);
    chips.appendChild(chip);
  }
  wrap.appendChild(chips);
  return wrap;
}

/** "Clearance [select] Set clearance": the verb beside the box it applies
 *  to, the box as wide as its values, labelled for sight and for a screen
 *  reader. Nothing fires until the button is pressed. */
function clearancePair(u, you) {
  const pair = el('span', 'adm-pair');
  const lab = el('label', 'adm-pair-label');
  lab.appendChild(el('span', 'label', 'Clearance'));
  const clr = el('select', 'select');
  clr.setAttribute('aria-label', 'New clearance for ' + visibleText(u.display_name));
  for (const c of TLP) {
    const o = el('option', null, c); o.value = c;
    if (c === u.tlp_clearance) o.selected = true;
    clr.appendChild(o);
  }
  lab.appendChild(clr);
  const set = admButton('Set clearance', null,
    'Their ceiling everywhere. Lowering below a case they lead or deputise '
    + 'is refused: transfer or close those cases first.');
  set.addEventListener('click', () => {
    if (clr.value === u.tlp_clearance) {
      noteOn(set, 'The clearance is already ' + u.tlp_clearance + '.', 'warn');
      return;
    }
    if (you && !window.confirm('Change YOUR OWN clearance from '
        + u.tlp_clearance + ' to ' + clr.value + '?\n\nIt is your ceiling on '
        + 'every case, from your next request.')) return;
    adminAct('/admin/users/' + u.id + '/clearance',
      { method: 'POST', json: { clearance: clr.value } }, set, u,
      () => 'Clearance set to ' + clr.value + '.');
  });
  pair.append(lab, set);
  return pair;
}

/** "Role to grant [Choose a role] Grant role". The picker opens on a placeholder, so it never
 *  shows a role the user does not hold as if it were a value of the card. */
function grantPair(u, you) {
  const missing = GRANTABLE_ROLES.filter((r) => !(u.roles || []).includes(r));
  if (!missing.length) return null;
  const pair = el('span', 'adm-pair');
  const lab = el('label', 'adm-pair-label');
  lab.appendChild(el('span', 'label', 'Role to grant'));
  const sel = el('select', 'select');
  sel.required = true;
  sel.setAttribute('aria-label', 'Role to grant to ' + visibleText(u.display_name));
  const none = el('option', null, 'Choose a role…');
  none.value = ''; none.disabled = true; none.selected = true;
  sel.appendChild(none);
  for (const r of missing) {
    const o = el('option', null, roleOptionText(r));
    o.value = r;
    o.title = r;
    sel.appendChild(o);
  }
  lab.appendChild(sel);
  const g = admButton('Grant role');
  g.addEventListener('click', () => {
    const role = sel.value;
    if (!role) { noteOn(g, 'Choose a role to grant first.', 'warn'); return; }
    if (you && role === 'SECURITY_OFFICER' && !window.confirm(
        'Make YOURSELF a Security Officer?\n\nNobody reviews their own '
        + 'break-glass, so while you are the only officer, break-glass is '
        + 'refused to you. The readiness register is satisfied by one '
        + 'officer; the control needs a second person. Grant it to someone '
        + 'else as well.')) return;
    if (you && role !== 'SECURITY_OFFICER' && !window.confirm(
        'Grant ' + roleOptionText(role) + ' to YOUR OWN account?')) return;
    adminAct('/admin/users/' + u.id + '/roles',
      { method: 'POST', json: { role } }, g, u,
      () => 'Granted ' + roleOptionText(role) + '.',
      ADM_LOAD_BEARING.includes(role));
  });
  pair.append(lab, g);
  return pair;
}

/** Revoke and Deactivate: a separate row, in the danger style, so a slip
 *  aimed at Grant does not land on them. */
function removalRow(u, you, who) {
  const row = el('div', 'row-actions adm-row adm-danger');
  for (const r of u.roles || []) {
    const b = admButton('Revoke ' + roleLabel(r), 'danger',
      'Revoke the ' + r + ' role from this account.');
    const last = ADM_LOAD_BEARING.includes(r) && lastActiveHolder(u, r);
    if (last) {
      b.disabled = true;
      b.title = 'The only active ' + r + ' cannot lose it: '
        + (r === 'SYS_ADMIN'
          ? 'with none, accounts can only be repaired from the server.'
          : 'break-glass refuses every request while nobody can review it.')
        + ' Grant it to someone else first.';
    }
    b.addEventListener('click', () => {
      if (ADM_LOAD_BEARING.includes(r) && !window.confirm(
          'Revoke ' + roleOptionText(r) + ' from ' + (you ? 'YOUR OWN account' : who)
          + '?\n\n' + (r === 'SYS_ADMIN'
            ? 'They lose account administration and this pane at once.'
            : 'They stop reviewing break-glass and reading the audit trail at once.')
          + (you ? ' You cannot undo this yourself.' : ''))) return;
      if (you && !ADM_LOAD_BEARING.includes(r) && !window.confirm(
          'Revoke ' + roleOptionText(r) + ' from YOUR OWN account?')) return;
      adminAct('/admin/users/' + u.id + '/roles/' + encodeURIComponent(r),
        { method: 'DELETE' }, b, u, () => 'Revoked ' + roleOptionText(r) + '.',
        ADM_LOAD_BEARING.includes(r));
    });
    row.appendChild(b);
  }
  if (u.is_active) {
    const d = admButton('Deactivate', 'danger',
      'Signs them out everywhere. The account and its history remain, and '
      + 'every past action stays attributed.');
    if (you) {
      /* The server refuses this anyway; disabling it here keeps the
         refusal from reading like a fault. */
      d.disabled = true;
      d.title = 'You cannot deactivate your own account.';
    } else {
      const last = ADM_LOAD_BEARING.find((r) => lastActiveHolder(u, r));
      if (last) {
        d.disabled = true;
        d.title = 'The only active ' + last + ' cannot be deactivated. '
          + 'Grant the role to someone else first.';
      }
    }
    d.addEventListener('click', () => {
      if (!window.confirm('Sign ' + who + ' out everywhere and deactivate '
          + 'the account?\n\nEvery session they have ends now, and anything '
          + 'they have not saved is lost. The account and its history remain, '
          + 'and it can be reactivated.')) return;
      adminAct('/admin/users/' + u.id + '/deactivate', { method: 'POST' }, d, u,
        (body) => 'Deactivated. ' + (body.notice || ''), true);
    });
    row.appendChild(d);
  }
  return row;
}

/** Reset password: a one-time password,
 *  shown once in this card, which opens no session: the account chooses
 *  its own at its next sign-in. Not for yourself, which Account does. */
function resetPasswordButton(u, you, who) {
  const b = admButton('Reset password', null,
    'Issues a one-time password and signs them out everywhere. It opens no '
    + 'session: at their next sign-in they choose their own.');
  if (you) {
    b.disabled = true;
    b.title = 'Change your own password from Account (your name, top right), '
      + 'which asks for the current one.';
    return b;
  }
  b.addEventListener('click', async () => {
    if (!window.confirm('Issue a one-time password for ' + who + '?\n\n'
        + 'Their current password stops working now and every session they '
        + 'have is signed out. The new one is shown once, here, and they '
        + 'must replace it with their own when they next sign in. Their '
        + 'authenticator is unchanged.')) return;
    const creds = await adminAct('/admin/users/' + u.id + '/password',
      { method: 'POST' }, b, u,
      () => 'One-time password issued below. Hand it over in person or by '
        + 'another channel you trust; nothing sends it for you.');
    if (creds) showAdminCreds(creds, 'One-time password for ' + who);
  });
  return b;
}

function reenrolButton(u, who) {
  const b = admButton('Re-enrol TOTP', null,
    'Issues a NEW secret; the old authenticator stops working immediately. '
    + 'For the analyst whose phone is gone.');
  b.addEventListener('click', async () => {
    if (!window.confirm('Issue a new TOTP secret for ' + who + '?\n\n'
        + 'Their current authenticator stops working the moment this is '
        + 'done, every session they have is signed out, and the new secret '
        + 'is shown once.')) return;
    const creds = await adminAct('/admin/users/' + u.id + '/totp',
      { method: 'POST' }, b, u,
      () => 'New authenticator secret issued below. Their old authenticator '
        + 'no longer works.');
    if (creds) showAdminCreds(creds, 'New authenticator for ' + who);
  });
  return b;
}

/** A line on the card of the button, for a check the console makes before
 *  anything is sent. */
function noteOn(btn, text, kind) {
  const card = btn.closest('.adm-card');
  const note = card ? card.querySelector('.adm-note') : null;
  if (!note) return;
  note.className = 'msg adm-note ' + (kind || '');
  setMsg(note, text);
}

/* --- Admin: one-time credentials, in the card they belong to -----------
 *
 * There is one box, `#adm-creds`, so the session teardown that empties it
 * (`clearSessionSecrets`) works; it is moved into the card of the account it names
 * (`dataset.for`), and parked at its home above the list while no card can hold it, which
 * is also where it shows if the list failed to load. It is named, scrolled into view and
 * focused, it has its own "clear them" control, and it is emptied on leaving the pane
 * (`selectTab`), on a case switch and with the session, so a live secret never stays on
 * screen.
 */
function showAdminCreds(creds, heading) {
  const box = $('adm-creds');
  renderOneTimeCreds($('adm-creds'), creds);
  box.dataset.for = creds.user_id || '';
  const card = box.firstElementChild;
  const head = el('h3', 'adm-creds-head', heading);
  head.tabIndex = -1;
  card.insertBefore(head, card.firstChild);
  const tools = el('div', 'setup-actions');
  const done = el('button', 'btn small', 'I have handed these over: clear them');
  done.type = 'button';
  done.addEventListener('click', () => {
    const home = done.closest('.adm-card');
    clearAdminCreds();
    const back = home ? home.querySelector('button:not([disabled])') : null;
    if (back) back.focus();
  });
  tools.appendChild(done);
  card.appendChild(tools);
  show(box, true);
  placeAdminCreds();
  if (typeof box.scrollIntoView === 'function') box.scrollIntoView({ block: 'nearest' });
  head.focus();
}

/** Put the credentials box in the card of the account it names, or home. */
function placeAdminCreds() {
  const box = $('adm-creds');
  const id = box.dataset.for;
  let card = null;
  if (id && box.firstChild) {
    for (const c of $('adm-list').children) {
      if (c.dataset && c.dataset.user === id) { card = c; break; }
    }
  }
  if (card) card.appendChild(box);
  else if (box.parentNode !== $('adm-creds-home')) $('adm-creds-home').appendChild(box);
}

/** Home, before the list is redrawn, so the box is never inside a card
 *  that is about to be thrown away. */
function parkAdminCreds() {
  const box = $('adm-creds');
  if (box.parentNode !== $('adm-creds-home')) $('adm-creds-home').appendChild(box);
}

export function clearAdminCreds() {
  const box = $('adm-creds');
  clear(box);
  delete box.dataset.for;
  parkAdminCreds();
}

/* --- Admin: compartments ------------------------------------------------
 *
 * The registry is `GET /compartments` (the whole of it, `scope: "all"`, for an account
 * holding user.manage), a key is registered with `POST /compartments`, and a user's complete
 * set of read-ins is written with `PUT /compartments/users/{id}`: a set, not a delta, so a
 * stale card cannot add or drop a read-in it did not show. The server's refusals (an
 * unregistered key, a compartment a case they lead still needs) land on the card like every
 * other refusal.
 */
async function loadAdminCompartments() {
  try {
    const body = await api('/compartments');
    /* Held-only means this caller cannot administer the registry, and
       the accounts read beside this one says so in full. */
    ADM.comps = body.scope === 'all' ? (body.compartments || []) : null;
  } catch (_err) {
    ADM.comps = null;
  }
  renderCreateCompartments();
}

function compartmentChecks(held) {
  const list = el('div', 'adm-comp-list');
  for (const x of ADM.comps || []) {
    const lab = el('label', 'check');
    const input = el('input');
    input.type = 'checkbox';
    input.value = x.key;
    input.checked = (held || []).includes(x.key);
    lab.append(input, el('span', 'mono', x.key), el('span', 'help', visibleText(x.label)));
    list.appendChild(lab);
  }
  return list;
}

function adminReadInsBox(u, you) {
  const det = el('details', 'adm-assign adm-readins');
  det.appendChild(el('summary', null, 'Change read-ins'));
  if (ADM.comps === null) {
    det.appendChild(el('p', 'help', 'The compartment registry could not be '
      + 'read, so read-ins cannot be changed here right now. Refresh to try '
      + 'again.'));
    return det;
  }
  if (!ADM.comps.length) {
    det.appendChild(el('p', 'help', 'No compartments are registered. '
      + 'Register one under Compartments, then read people into it here.'));
    return det;
  }
  const list = compartmentChecks(u.compartments);
  const save = admButton('Save read-ins');
  save.addEventListener('click', () => {
    const keys = [...list.querySelectorAll('input:checked')].map((i) => i.value);
    if (you && !window.confirm('Change YOUR OWN read-ins to: '
        + (keys.join(', ') || 'none') + '?')) return;
    adminAct('/compartments/users/' + u.id,
      { method: 'PUT', json: { compartments: keys } }, save, u,
      () => (keys.length ? 'Read into ' + keys.join(', ') + '.'
        : 'Read into no compartments now.'));
  });
  const actions = el('div', 'row-actions');
  actions.appendChild(save);
  det.append(list, actions);
  return det;
}

function renderCreateCompartments() {
  const box = $('adm-create-comp-list');
  const keep = new Set([...box.querySelectorAll('input:checked')].map((i) => i.value));
  clear(box);
  const has = Array.isArray(ADM.comps) && ADM.comps.length > 0;
  show($('adm-create-comps'), has);
  if (has) {
    const list = compartmentChecks([...keep]);
    for (const input of list.querySelectorAll('input')) {
      input.addEventListener('change', summariseCreate);
    }
    box.appendChild(list);
  }
  summariseCreate();
}

function renderCompartmentRegistry() {
  const rows = Array.isArray(ADM.comps) ? ADM.comps : [];
  renderList('adm-comp-list', 'adm-comp-empty', rows, compartmentRow);
  if (ADM.comps === null) {
    $('adm-comp-empty').textContent = 'The compartment registry could not be '
      + 'read. It is not known to be empty.';
  } else if (ADM.usersStepUp && rows.length) {
    /* The registry answered and the accounts wait on the sign-in, so this subpane says so
       itself: the Accounts section that also says it is hidden while this one is open. */
    listRefused('adm-comp-empty', 'Who is read into each is shown only after '
      + 'a sign-in from the last 15 minutes. Open Accounts, press Refresh and '
      + 'confirm it is you; nothing else on screen changes.');
  } else {
    $('adm-comp-empty').textContent = 'No compartments are registered.';
  }
}

function compartmentRow(x) {
  const card = el('div', 'card row-card compact');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title mono', x.key));
  head.appendChild(el('span', 'muted small', visibleText(x.label)));
  card.appendChild(head);
  const holders = ADM.users.filter((u) => (u.compartments || []).includes(x.key));
  const facts = el('div', 'facts');
  /* Only a listing that was read can say "nobody": an unread one is an empty array too, and
     with the registry read beside the step-up gate every key would claim no holder while the
     accounts wait on the sign-in. */
  facts.appendChild(fact('read in', !ADM.usersRead ? 'not known: the accounts were not read'
    : holders.length
      ? countOf(holders.length, 'account', 'accounts') + ': '
        + holders.slice(0, 5).map((u) => visibleText(u.display_name)).join(', ')
        + (holders.length > 5 ? ', and more' : '')
      : 'nobody'));
  if (x.created_at) facts.appendChild(fact('registered', fmtTime(x.created_at)));
  card.appendChild(facts);
  return card;
}

async function registerCompartment(event) {
  event.preventDefault();
  const msg = $('adm-comp-msg');
  const key = $('adm-comp-key').value.trim();
  const label = $('adm-comp-label').value.trim();
  msg.className = 'msg bad';
  if (!/^[A-Z0-9_-]{2,32}$/.test(key)) {
    setMsg(msg, 'A key is 2 to 32 characters of A to Z, 0 to 9, underscore '
      + 'and hyphen, in upper case: the lock compares it exactly.');
    return;
  }
  if (!label) { setMsg(msg, 'Give the compartment a label people can read.'); return; }
  const btn = $('adm-comp-btn');
  btn.disabled = true;
  try {
    /* Step-up gated: null is the sign-in it asked for, cancelled. */
    const out = await admStepUp(
      () => api('/compartments', { method: 'POST', json: { key, label } })
        .then((b) => b || {}));
    if (!out) {
      msg.className = 'msg warn';
      setMsg(msg, 'Not registered. ' + admStepUpAgain('Register'));
      return;
    }
    msg.className = 'msg ok';
    setMsg(msg, 'Registered ' + key + '. Read people into it from their card '
      + 'under Accounts.');
    $('adm-comp-key').value = '';
    $('adm-comp-label').value = '';
    /* And the Rename or retire list below, which only its own loader fills: the key just
       registered is the one most likely to be a typo. A rename or retire reloads the same. */
    await Promise.all([loadAdminUsers(), loadCompartmentKeys()]);
  } catch (err) {
    if (admStepUpRefused(err)) setMsg(msg, 'Not registered. ' + admStepUpAgain('Register'));
    else if (err instanceof ApiError) setMsg(msg, closeClause(err.detail || err.title));
    else fail(err);
  } finally {
    btn.disabled = false;
  }
}

/* --- Admin: create ------------------------------------------------------ */

function chosenCreateRoles() {
  return [...$('adm-roles').querySelectorAll('input:checked')].map((i) => i.value);
}

function chosenCreateCompartments() {
  return [...$('adm-create-comp-list').querySelectorAll('input:checked')]
    .map((i) => i.value);
}

/** What Create will make, said before it is pressed
 *  (create-roles-multiselect). */
function summariseCreate() {
  const out = $('adm-create-summary');
  if (!out) return;
  const roles = chosenCreateRoles();
  const comps = chosenCreateCompartments();
  out.textContent = roles.length
    ? 'Will be created with: ' + roles.map(roleLabel).join(', ')
      + (comps.length ? '; read into ' + comps.join(', ') : '') + '.'
    : 'Choose at least one role: an account with none can see nothing.';
}

function resetCreateForm() {
  $('adm-email').value = '';
  $('adm-name').value = '';
  $('adm-clearance').value = 'AMBER';
  for (const i of $('adm-roles').querySelectorAll('input')) {
    i.checked = i.value === 'ANALYST';
  }
  for (const i of $('adm-create-comp-list').querySelectorAll('input')) {
    i.checked = false;
  }
  summariseCreate();
}

/** "Add to a case" from the account card, so creating an analyst and putting them on a case
 *  is one loop in one place. Offers the cases this administrator can open; the server still
 *  requires case.grant on the one picked. */
function adminAssignBox(u) {
  const det = el('details', 'adm-assign');
  det.appendChild(el('summary', null, 'Add to a case'));
  const cases = state.cases || [];
  if (!cases.length) {
    det.appendChild(el('p', 'help',
      'You are on no case yourself, so there is none to offer here. A case '
      + 'owner can add them from the case\'s Share panel, by work email.'));
    return det;
  }
  const row = el('div', 'row-actions');
  const caseSel = el('select', 'select');
  caseSel.setAttribute('aria-label', 'Case');
  opts(caseSel, cases.map((c) => [c.id, c.code]), cases[0].id);
  const roleSel = el('select', 'select');
  roleSel.setAttribute('aria-label', 'Case role');
  opts(roleSel, CASE_ROLES.map((r) => [r, r]), 'ANALYST');
  const go = el('button', 'btn ghost small', 'Add');
  go.type = 'button';
  const msg = el('p', 'msg');
  msg.hidden = true;
  go.addEventListener('click', async () => {
    go.disabled = true;
    const c = cases.find((x) => x.id === caseSel.value);
    try {
      const body = await api('/cases/' + caseSel.value + '/users', {
        method: 'POST', json: { user_id: u.id, role_key: roleSel.value },
      });
      setMsg(msg, shareOutcome(body, c ? c.code : 'the case'));
    } catch (err) {
      setMsg(msg, shareRefusal(err));
    } finally {
      go.disabled = false;
    }
  });
  row.append(caseSel, roleSel, go);
  det.append(row, msg);
  return det;
}

/* --- Admin: sections and the count of what is blocking -----------------
 *
 * The pane opens on Readiness while any blocking check fails; otherwise on whichever section
 * the administrator last chose, Accounts at first. The count of failing blocking checks is
 * on the rail tab, on the Readiness section and beside the Administration button on the
 * case list, from `GET /admin/access` (four cheap probes) and, when the register itself has
 * run, from its own rows. With nothing failing, a blocking check that passes with a caveat
 * marks Readiness alone, in amber.
 */
export let selectAdminSub = null;

export function enterAdminPane() {
  const sub = ADM.blocking.length ? 'readiness'
    : (ADM.userSub || adminFirstSub());   // the first section it may open
  ADM.auto = true;
  try { selectAdminSub(sub); } finally { ADM.auto = false; }
}

export function paintAdminBlocking(names, caveats) {
  ADM.blocking = Array.isArray(names) ? names : [];
  ADM.caveats = Array.isArray(caveats) ? caveats : [];
  const n = ADM.blocking.length;
  const words = countOf(n, 'blocking check', 'blocking checks') + ' failing';
  const title = n ? words + ': ' + ADM.blocking.join(', ')
    + '. Administration, Readiness says what each refuses and how to settle it.'
    : '';
  for (const id of ['admin-badge', 'adm-sub-badge']) {
    const badge = $(id);
    badge.textContent = n > 99 ? '99+' : String(n);
    badge.title = title;
    show(badge, n > 0);
  }
  /* With nothing failing, Readiness is still marked, in amber, while a blocking check passes
     with a caveat: the register folds its passing rows away and the pane opens on Accounts,
     so a lone officer would otherwise never be told that break-glass is refused to them.
     Only here, never on the rail or the case list: those say what is refusing work, and a
     single-operator install that chose to be one is not refusing anything. */
  const k = ADM.caveats.length;
  if (!n && k) {
    const sub = $('adm-sub-badge');
    sub.textContent = String(k);
    sub.title = countOf(k, 'passing check carries', 'passing checks carry')
      + ' a caveat: ' + ADM.caveats.join(', ') + '. Readiness says what '
      + agree(k, 'it is', 'they are') + '.';
    show(sub, true);
  }
  $('adm-sub-badge').classList.toggle('warn', !n && k > 0);
  const flag = $('adm-blocking-flag');
  flag.textContent = n ? words : '';
  flag.title = title;
  show(flag, n > 0 && canAdmin && !state.caseId && !adminView);
}

/** The badges again, cheaply, after a change the register counts. */
async function refreshAdminBlocking() {
  await loadAdminAccess();
  paintAdminBlocking(canAdmin ? ADM.blocking : [], canAdmin ? ADM.caveats : []);
}

export function initAdmin() {
  $('btn-admin').addEventListener('click', showAdmin);
  $('adm-refresh').addEventListener('click', loadAdminUsers);
  $('btn-readiness').addEventListener('click', loadReadiness);
  selectAdminSub = initSubtabs('pane-admin', (name) => {
    if (!ADM.auto) ADM.userSub = name;
    if (name === 'readiness') loadReadiness();
    if (name === 'accounts' || name === 'compartments') loadAdminUsers();
    /* Rename and retire (sec-compartment-retirement) live on this
       subpane too, so their list loads with it. */
    if (name === 'compartments') loadCompartmentKeys();
    if (name === 'dual') loadDualControl();   // two-person controls
    if (name === 'egress') loadEgress();
    if (name === 'embeddings') loadEmbeddingsAdmin();
    if (name === 'integrations') loadIntegrations();
    if (name === 'providers') loadProviders();
  });
  initDualControl();
  initEgress();
  initEmbeddingsAdmin();
  $('adm-comp-form').addEventListener('submit', registerCompartment);
  $('adm-roles').addEventListener('change', summariseCreate);
  $('adm-create').addEventListener('submit', async (e) => {
    e.preventDefault();
    setMsg($('adm-create-error'), '');
    const roles = chosenCreateRoles();
    if (!roles.length) {
      setMsg($('adm-create-error'), 'Choose at least one role: an account '
        + 'with none can see nothing and fix nothing.');
      return;
    }
    $('adm-create-btn').disabled = true;
    const name = $('adm-name').value.trim();
    try {
      /* Step-up gated: null is the sign-in it asked for, cancelled, and the form keeps what
         was typed. */
      const creds = await admStepUp(() => api('/admin/users', {
        method: 'POST',
        json: { email: $('adm-email').value.trim(), display_name: name,
                clearance: $('adm-clearance').value, roles: roles,
                compartments: chosenCreateCompartments() },
      }));
      if (!creds) {
        setMsg($('adm-create-error'), 'Not created. ' + admStepUpAgain('Create'));
        return;
      }
      /* The password opens no session: it is the administrator's as much as theirs, so they
         replace it at their first sign-in. Said here, where it is handed over. */
      ADM.notes.set(creds.user_id, { text: 'Created. Their credentials are '
        + 'below, shown once. At their first sign-in they choose their own '
        + 'password.', kind: 'ok' });
      resetCreateForm();
      $('adm-create-box').open = false;
      await loadAdminUsers();
      showAdminCreds(creds, 'New account for ' + visibleText(name)
        + ' (' + visibleText(creds.email) + ')');
    } catch (err) {
      if (admStepUpRefused(err)) {
        setMsg($('adm-create-error'), 'Not created. ' + admStepUpAgain('Create'));
      } else if (err instanceof ApiError) {
        setMsg($('adm-create-error'), err.detail || err.title);
      } else { fail(err); }
    } finally {
      $('adm-create-btn').disabled = false;
    }
  });
  summariseCreate();
}

/* --- Administration without a case ------------------------------------
 *
 * The accounts panel and the readiness register are deployment-wide, and migration 0021
 * gives SYS_ADMIN user.manage and no case.read on purpose, so administration is reachable
 * with no case open. The pane is not duplicated: `showAdmin` moves #pane-admin into
 * #view-admin and the case-switch reset moves it home, so the in-case tab, its ids and its
 * loaders are the same ones.
 */
export let canAdmin = false;       // user.manage: accounts and readiness

export let canReview = false;      // break_glass.review: the officer's queue

let canDualManage = false;  // dual_control.manage: proposes a change

export let canCountersign = false; // dual_control.countersign: signs one

// sample.yara.activate: the YARA rule sets awaiting activation.
let canYaraReview = false;

export let canConfirmAuthority = false;  // collection.authority.confirm: confirms an authority

export let canEgressManage = false; // egress.manage: changes where anything leaves

let canEgressRead = false;   // egress.log.read: reads the connection log

let canEmbeddings = false;  // embedding.manage: the similarity indexes

// sample.screening.review: the prohibited-content screening record.
let canScreenReview = false;

let canScreenManage = false;

// comms.minimise.oversee: the cases whose conversations nobody assigned can minimise.
let canOverseeMinimisation = false;

export let adminView = false;

let adminHome = null;

let reviewHome = null;

/** The deployment view's name, by what the account may do there. An
 *  officer-only account's view holds the break-glass review queue and the
 *  preserved-sample authorisations, so it is not named for one of them. */
export function adminViewName() {
  // An officer who may countersign two-person changes is one too, and so is one who
  // confirms collection authorities.
  return (canReview || canCountersign || canConfirmAuthority) && !canAdmin
    ? 'Oversight' : 'Administration';
}

/** The entry button's tooltip, for the same two kinds of account. */
function adminViewTitle() {
  // An account whose only way in is a data-needs section is told what is there, not
  // "Accounts".
  if (!canAdmin && !canReview && !canCountersign && !canConfirmAuthority
      && adminAnyAllowed()) {
    return 'Outbound integrations and lookup providers. They cover the whole '
      + 'deployment, so no case is needed.';
  }
  /* The officer's view also holds the screening record; the screening verbs are the Security
     Officer's, who reviews break-glass. */
  return (canReview || canCountersign || canConfirmAuthority) && !canAdmin
    ? 'The break-glass review queue, the preserved-sample authorisations, '
      + 'the collection authorities that wait for a second person, '
      + 'the two-person changes waiting for a countersignature, the '
      + 'prohibited-content screening record and the cases with conversations '
      + 'nobody on their team can minimise. They cover the whole '
      + 'deployment, so no case is needed.'
    : 'Accounts and the readiness register. They cover the whole '
      + 'deployment, so no case is needed.';
}

export async function loadAdminAccess() {
  let access = {};
  try {
    access = await api('/admin/access');
  } catch (_err) {
    access = {};
  }
  canAdmin = !!access.user_manage;
  /* The officer's queue is global, and SECURITY_OFFICER is assigned to no
     case by design: reachable only through a case's Lifecycle pane, it
     was unreachable for exactly the account whose job it is. */
  canReview = !!access.break_glass_review;
  canYaraReview = !!access.sample_yara_activate;
  canScreenReview = !!access.sample_screening_review;
  canScreenManage = !!access.sample_screening_manage;
  canOverseeMinimisation = !!access.comms_minimise_oversee;
  /* The failing blocking checks, for an administrator: the badges on the way in, and the
     section the pane opens on. */
  ADM.blocking = canAdmin && Array.isArray(access.blocking_failures)
    ? access.blocking_failures : [];
  /* And the ones that pass with a caveat, from the same run
     (security-officer-false-green): they mark Readiness in amber. */
  ADM.caveats = canAdmin && Array.isArray(access.readiness_caveats)
    ? access.readiness_caveats : [];
  /* The two-person policy, and how many changes wait for this account's countersignature
     (the subtab's badge). */
  canDualManage = !!access.dual_control_manage;
  canCountersign = !!access.dual_control_countersign;
  ADM.dualAwaiting = Number(access.dual_control_awaiting) || 0;
  paintDualBadge();
  // The officer who confirms collection authorities.
  canConfirmAuthority = !!access.collection_authority_confirm;
  // The Egress section, for whoever may change or read where anything leaves this
  // deployment.
  canEgressManage = !!access.egress_manage;
  canEgressRead = !!access.egress_log_read;
  show($('adm-sub-egress'), canEgressManage || canEgressRead);
  // Administration, Embeddings, for an account holding embedding.manage. Not a gate: every
  // route runs its own.
  canEmbeddings = !!access.embedding_manage;
  const embTab = document.querySelector(
    '#pane-admin .subtab[data-subtab="embeddings"]');
  if (embTab) show(embTab, canEmbeddings);
  ADM.access = access;   // the data-needs flags
  applyAdminGates();
}

/** The way in, and the count of what is blocking on it. Asked on every switch, inside a case
 *  too, because the rail's Admin tab carries the count. */
async function refreshAdminEntry() {
  const btn = $('btn-admin');
  const token = caseToken();
  await loadAdminAccess();
  if (caseChanged(token)) return;
  paintAdminBlocking(ADM.blocking, ADM.caveats);
  if (state.caseId || adminView) { show(btn, false); return; }
  btn.textContent = adminViewName();
  btn.title = adminViewTitle();
  show(btn, (canAdmin || canReview || canCountersign || canConfirmAuthority
             || adminAnyAllowed())
    && !state.caseId && !adminView);
  // An officer who may activate rule sets has a way in too.
  if (canYaraReview && !state.caseId && !adminView) show(btn, true);
  // So does an officer who reviews screening matches.
  if (canScreenReview && !state.caseId && !adminView) show(btn, true);
  // And one who oversees minimisation.
  if (canOverseeMinimisation && !state.caseId && !adminView) show(btn, true);
}

export async function showAdmin() {
  if (state.caseId) { selectTab('admin'); return; }
  /* Asked again rather than trusted from the last list render: a
     `#tab=admin` deep link arrives before that read has answered. */
  const token = caseToken();
  await loadAdminAccess();
  if (state.caseId || caseChanged(token)) return;
  const pane = $('pane-admin');
  const review = $('glass-review');
  if (!adminHome) adminHome = { parent: pane.parentNode, next: pane.nextSibling };
  if (!reviewHome) reviewHome = { parent: review.parentNode, next: review.nextSibling };
  adminView = true;
  /* An account holding neither verb still gets the accounts pane, which
     explains its own refusal: the honest answer to a hand-typed link. */
  const accounts = canAdmin || adminAnyAllowed()   // data-needs
    || !(canReview || canCountersign || canConfirmAuthority);
  if (accounts) {
    $('view-admin').appendChild(pane);
    show(pane, true);
  }
  if (canReview) {
    $('view-admin').appendChild(review);
    loadGlassQueue();
  }
  /* The officer's preserved samples, built and loaded by the Lab code; hidden for an account
     that is not one. */
  showPreservedReview(canReview);
  /* The collection authorities waiting for a second person, after the preserved samples. */
  showAuthorityReview(canConfirmAuthority);
  /* The two-person changes waiting, for an officer who may countersign and administers
     nothing; an administrator reads them under Administration, Two-person controls. */
  showDualReview(canCountersign && !canAdmin);
  // Prohibited-content screening, after the two-person changes and before the YARA section.
  showScreeningReview(canScreenReview);
  // The YARA rule sets awaiting activation, also the Lab's.
  showYaraReview(canYaraReview);
  // The cases whose conversations nobody assigned can minimise, last.
  showMinimisationGaps(canOverseeMinimisation);
  show($('view-cases'), false);
  show($('view-admin'), true);
  show($('btn-admin'), false);
  show($('adm-blocking-flag'), false);   // the pane itself says it now
  show($('btn-cases'), true);
  /* No case is open, so none of the case chrome applies. */
  for (const id of ['hdr-tlp', 'hdr-asof', 'btn-case-edit', 'btn-case-share',
                    'btn-case-status', 'btn-case-hold', 'hdr-hold']) {
    show($(id), false);
  }
  $('hdr-case').textContent = adminViewName();
  if (accounts) {
    paintAdminBlocking(ADM.blocking, ADM.caveats);
    enterAdminPane();
    pane.focus();
  }
}

export function leaveAdmin() {
  if (!adminView) return;
  adminView = false;
  const pane = $('pane-admin');
  if (adminHome && pane.parentNode !== adminHome.parent) {
    adminHome.parent.insertBefore(pane, adminHome.next);
  }
  show(pane, false);
  const review = $('glass-review');
  if (reviewHome && review.parentNode !== reviewHome.parent) {
    reviewHome.parent.insertBefore(review, reviewHome.next);
  }
  returnDualBody();
  show($('view-admin'), false);
}

/* --- Admin: renaming and retiring a compartment ------------------------
 *
 * The database refuses to drop or rename a registered key while any row carries it
 * (migration 0059). `POST /compartments/{key}/rename` moves a key everywhere it is used in
 * one step and changes nobody's access; `POST /compartments/{key}/retire` drops a key nothing
 * carries and otherwise says what still carries it. Both are user.manage and step-up, so the
 * sign-in is asked for first when this tab knows it has lapsed, as recovery codes do, rather
 * than spending a request (and a token of the merge limit) on a refusal.
 *
 * `compartmentLifecycleControls` is the whole of it for one key, so it can
 * sit on any card that shows a registered compartment; the list under
 * Compartments on this pane is one such card per key.
 */
async function loadCompartmentKeys() {
  const empty = 'adm-cmp-life-empty';
  /* Its line ships hidden and says "Loading…" until the read answers. */
  listPending('adm-cmp-life', 'adm-cmp-life-empty');
  try {
    const body = await api('/compartments');
    if (body.scope !== 'all') {
      renderList('adm-cmp-life', empty, [], compartmentKeyRow);
      $(empty).textContent = 'Renaming and retiring compartments needs '
        + 'user.manage (SYS_ADMIN).';
      return;
    }
    renderList('adm-cmp-life', empty, body.compartments || [], compartmentKeyRow);
    $(empty).textContent = 'No compartments are registered.';
  } catch (err) {
    renderList('adm-cmp-life', empty, [], compartmentKeyRow);
    $(empty).textContent = refusalText(err, 'The compartment registry could '
      + 'not be read. It is not known to be empty.');
  }
}

function compartmentKeyRow(x) {
  const card = el('div', 'card row-card');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title mono', x.key));
  head.appendChild(el('span', 'muted small', visibleText(x.label)));
  card.appendChild(head);
  if (x.created_at) {
    const facts = el('div', 'facts');
    facts.appendChild(fact('registered', fmtTime(x.created_at)));
    card.appendChild(facts);
  }
  /* A rename rewrites the key on every account read into it, so the account cards on this
     pane are redrawn with the list. Everything else that shows a key (the chips on ingest,
     sample and deception rows) is fetched afresh whenever its pane or subtab is opened
     (selectTab), so it cannot outlive the rename. */
  card.appendChild(compartmentLifecycleControls(x, (said) => {
    const msg = $('adm-cmp-life-msg');
    msg.className = 'msg ok';
    setMsg(msg, said);
    return Promise.all([loadCompartmentKeys(), loadAdminUsers()]);
  }));
  return card;
}

/** A step-up action: the sign-in first when this tab knows it has lapsed,
 *  and once more if the server says so anyway (a clock, or an older
 *  server that does not report the window). Resolves to the action's
 *  answer, or null when the analyst cancels the sign-in. */
async function compartmentStepUp(why, run) {
  if (stepUpStale() && !(await confirmIdentity(why))) return null;
  try {
    return await run();
  } catch (err) {
    if (err instanceof ApiError && err.status === 403
        && /re-authenticat/i.test(err.detail || '')) {
      SESSION.stepUpUntil = 0;
      if (!(await confirmIdentity(why))) return null;
      return run();
    }
    throw err;
  }
}

/** Rename and Retire for one registered key `x` ({key, label}). A refusal
 *  lands on this card, beside the key it is about; `done(sentence)` is
 *  called with the server's own summary after a change. */
function compartmentLifecycleControls(x, done) {
  const det = el('details', 'adm-assign adm-rename');
  det.appendChild(el('summary', null, 'Rename or retire'));
  det.appendChild(el('p', 'help',
    'Renaming moves the key everywhere it is used, in one step: every case, '
    + 'record and read-in filed under it. Who can open what does not change. '
    + 'Writes to compartmented records wait while it runs, so do it in a '
    + 'quiet moment.'));
  const msg = el('p', 'msg');
  msg.hidden = true;
  msg.setAttribute('role', 'status');
  const refuse = (err) => {
    msg.className = 'msg bad';
    if (err instanceof ApiError) setMsg(msg, closeClause(err.detail || err.title));
    else fail(err);
  };

  const form = el('div', 'row-form');
  const keyField = el('label', 'field');
  const keyIn = el('input', 'mono');
  keyIn.type = 'text';
  keyIn.maxLength = 32;
  keyIn.spellcheck = false;
  keyIn.autocomplete = 'off';
  keyField.append(el('span', 'label', 'New key'), keyIn);
  const labelField = el('label', 'field grow');
  const labelIn = el('input');
  labelIn.type = 'text';
  labelIn.autocomplete = 'off';
  labelIn.placeholder = visibleText(x.label);
  labelField.append(el('span', 'label', 'Label (kept if left empty)'), labelIn);
  const rename = el('button', 'btn ghost small', 'Rename');
  rename.type = 'button';
  form.append(keyField, labelField, rename);

  rename.addEventListener('click', async () => {
    const next = keyIn.value.trim();
    if (!/^[A-Z0-9_-]{2,32}$/.test(next)) {
      msg.className = 'msg bad';
      setMsg(msg, 'A key is 2 to 32 characters of A to Z, 0 to 9, underscore '
        + 'and hyphen, in upper case: the lock compares it exactly.');
      keyIn.focus();
      return;
    }
    if (!window.confirm('Rename ' + x.key + ' to ' + next + ' everywhere it '
        + 'is used?\n\nEvery case, record and read-in filed under ' + x.key
        + ' moves to ' + next + ' in one step, and who can open what does '
        + 'not change. It is recorded in the audit log.')) return;
    rename.disabled = true;
    try {
      const out = await compartmentStepUp(
        'Renaming a compartment needs a sign-in from the last 15 minutes.',
        () => api('/compartments/' + encodeURIComponent(x.key) + '/rename', {
          method: 'POST',
          json: { new_key: next, label: labelIn.value.trim() || null },
        }));
      if (out) await done(out.summary);
    } catch (err) {
      refuse(err);
    } finally {
      rename.disabled = false;
    }
  });

  const actions = el('div', 'row-actions');
  const retire = el('button', 'btn small danger', 'Retire');
  retire.type = 'button';
  retire.title = 'Removes the key from the registry. Refused while anything '
    + 'still carries it, and the refusal says what.';
  retire.addEventListener('click', async () => {
    if (!window.confirm('Retire ' + x.key + '?\n\nIt is removed from the '
        + 'registry and can no longer be used. This is refused while any '
        + 'account, case or record still carries it.')) return;
    retire.disabled = true;
    try {
      const out = await compartmentStepUp(
        'Retiring a compartment needs a sign-in from the last 15 minutes.',
        () => api('/compartments/' + encodeURIComponent(x.key) + '/retire',
          { method: 'POST' }));
      if (out) await done('Retired ' + out.key + '.');
    } catch (err) {
      refuse(err);
    } finally {
      retire.disabled = false;
    }
  });
  actions.appendChild(retire);
  det.append(form, actions, msg);
  return det;
}

export function initCompartmentKeys() {
  $('adm-cmp-life-refresh').addEventListener('click', loadCompartmentKeys);
}

/** Registers what this module hooks into the case switch, once every module is loaded. */
export function registerAdmin() {
  /* Nothing an administrator was shown about one account survives a switch:
     not its one-time credentials, and not the notes on its card. */
  onCaseSwitch(() => {
    clearAdminCreds();
    ADM.notes.clear();
    $('adm-say').textContent = '';
  });

  onCaseSwitch(() => {
    leaveAdmin();
    /* After the switch has set (or cleared) the case: the entry is offered
       on the list only, where the rail is not. */
    setTimeout(refreshAdminEntry, 0);
  });
}
