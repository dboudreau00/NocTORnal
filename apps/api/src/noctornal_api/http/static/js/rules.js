/* Similar samples, hash search and rulesets. */

import {
  $, agree, clear, copyable, countOf, el, fmtTime, opts, setMsg, show, visibleText,
} from './core.js';
import { api } from './api.js';
import { listPending, refusalText } from './failures.js';
import { fact } from './shared.js';
import { withStepUp } from './keys.js';
import { openSample, personFact, sampleLabelChips, stateChip } from './samples.js';

/* ── similar samples ─────────────────────────────────────────────────── */

const SIMILAR_METHODS = [
  ['all', 'Every measure'],
  ['imphash', 'Same imphash'],
  ['rich_header', 'Same Rich header'],
  ['ssdeep', 'ssdeep score'],
  ['tlsh', 'TLSH distance'],
  ['yara', 'Shared YARA rules'],
];

function similarMatchChip(m) {
  if (m.by === 'imphash') {
    const chip = el('span', 'chip' + (m.common ? '' : ' ok'),
      'same imphash' + (m.common ? ' (common)' : ''));
    if (m.common) chip.title = 'Every .NET binary of this kind shares it.';
    return chip;
  }
  if (m.by === 'rich_header') return el('span', 'chip ok', 'same Rich header');
  if (m.by === 'ssdeep') return el('span', 'chip', 'ssdeep ' + m.score);
  if (m.by === 'tlsh') return el('span', 'chip', 'TLSH distance ' + m.distance);
  if (m.by === 'yara') {
    return el('span', 'chip', countOf(m.shared, 'shared YARA rule',
      'shared YARA rules'));
  }
  return el('span', 'chip', String(m.by));
}

function similarRow(entry) {
  const s = entry.sample || {};
  const card = el('div', 'row-card inner similar-row');
  const head = el('div', 'row-head');
  const title = el('span', 'row-title mono', String(s.sha256 || '').slice(0, 16) + '…');
  title.title = s.sha256 || '';
  head.appendChild(copyable(title, s.sha256, 'the full SHA-256'));
  if (s.state) head.appendChild(stateChip(s.state));
  head.appendChild(sampleLabelChips(s));
  card.appendChild(head);
  const chips = el('div', 'chips');
  for (const m of entry.matched || []) chips.appendChild(similarMatchChip(m));
  card.appendChild(chips);
  const open = el('button', 'btn small', 'Open');
  open.type = 'button';
  open.setAttribute('aria-label', 'Open sample ' + String(s.sha256 || '').slice(0, 16));
  open.addEventListener('click', () => openSample(s.id, open));
  card.appendChild(open);
  return card;
}

/* The list a similarity answer draws, with what it could not say. */
function similarResults(target, body) {
  clear(target);
  const rows = body.results || [];
  if (!rows.length) {
    target.appendChild(el('p', 'muted', 'No sample you can see is similar by '
      + 'these measures.'));
  }
  for (const entry of rows) target.appendChild(similarRow(entry));
  if (body.candidates_capped) {
    target.appendChild(el('p', 'help', 'More candidates matched than were '
      + 'compared, so the closest may be missing: narrow the search.'));
  }
  if (body.partial) {
    target.appendChild(el('p', 'help', 'Scoring stopped at its time limit, '
      + 'so this list may be incomplete.'));
  }
  for (const u of body.unavailable || []) {
    target.appendChild(el('p', 'muted small', u.reason + '.'));
  }
}

export function similarPanel(s) {
  const box = el('details', 'card sub similar-panel');
  box.appendChild(el('summary', null, 'Similar samples'));
  const form = el('div', 'row similar-form');
  const method = el('select', 'select');
  method.setAttribute('aria-label', 'Similar by');
  opts(method, SIMILAR_METHODS, 'all');
  const minScore = el('input', 'input narrow-num');
  minScore.type = 'number';
  minScore.min = '1';
  minScore.max = '100';
  minScore.value = '50';
  minScore.setAttribute('aria-label', 'ssdeep minimum score');
  const maxDist = el('input', 'input narrow-num');
  maxDist.type = 'number';
  maxDist.min = '0';
  maxDist.max = '300';
  maxDist.value = '100';
  maxDist.setAttribute('aria-label', 'TLSH maximum distance');
  const rejected = el('input');
  rejected.type = 'checkbox';
  const rejLabel = el('label', 'field inline check');
  rejLabel.appendChild(rejected);
  rejLabel.appendChild(el('span', 'label', 'Include rejected samples'));
  const go = el('button', 'btn', 'Find similar');
  go.type = 'button';
  const pair = (label, input) => {
    const f = el('label', 'field inline');
    f.appendChild(el('span', 'label', label));
    f.appendChild(input);
    return f;
  };
  form.appendChild(pair('By', method));
  form.appendChild(pair('ssdeep at least', minScore));
  form.appendChild(pair('TLSH at most', maxDist));
  form.appendChild(rejLabel);
  form.appendChild(go);
  box.appendChild(form);
  const out = el('div', 'rows similar-results');
  box.appendChild(out);
  go.addEventListener('click', async () => {
    const q = new URLSearchParams({ by: method.value,
      ssdeep_min: minScore.value || '50', tlsh_max: maxDist.value || '100',
      include_rejected: rejected.checked ? 'true' : 'false' });
    go.disabled = true;
    clear(out);
    out.appendChild(el('p', 'muted', 'Looking…'));
    try {
      const body = await api('/samples/' + encodeURIComponent(s.id)
        + '/similar?' + q.toString());
      similarResults(out, body);
    } catch (err) {
      clear(out);
      out.appendChild(el('p', 'msg bad', refusalText(err,
        'Similarity needs sample.read.')));
    } finally {
      go.disabled = false;
    }
  });
  return box;
}

/* The queue's search by hash. The value is POSTed in the body, never put
   in the URL, and the server neither logs nor keeps it. */
export function wireHashSearch() {
  const form = $('smp-hash-search');
  if (!form) return;
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const out = $('smp-hash-results');
    const value = $('smp-hash-value').value.trim();
    if (!value) return;
    clear(out);
    out.appendChild(el('p', 'muted', 'Looking…'));
    show(out, true);
    try {
      const body = await api('/samples/similar', { method: 'POST',
        json: { by: $('smp-hash-by').value, value } });
      similarResults(out, body);
    } catch (err) {
      clear(out);
      out.appendChild(el('p', 'msg bad', refusalText(err,
        'Searching by hash needs sample.read.')));
    }
  });
}

/* ── the Lab's Rules subtab ────────────────────────────────────────── */

let rulesGen = 0;

export async function loadRules() {
  const gen = ++rulesGen;
  const list = $('rul-list');
  const empty = $('rul-empty');
  listPending('rul-list', 'rul-empty');
  let body;
  try {
    body = await api('/samples/yara/rulesets');
  } catch (err) {
    if (gen !== rulesGen) return;
    clear(list);
    empty.textContent = refusalText(err, 'The rule sets need sample.read.');
    show(empty, true);
    return;
  }
  if (gen !== rulesGen) return;
  const engine = body.engine || {};
  $('rul-engine').textContent = engine.installed
    ? 'Engine: yara-x ' + engine.version + ' on ' + engine.platform
      + '. Rule sets compile after upload, in a limited child process.'
    : 'YARA is not installed in this deployment: install ' + engine.extra
      + '. Rule sets can be stored, and wait to compile until it is.';
  const you = body.you_may || {};
  const forms = $('rul-forms');
  clear(forms);
  if (you.manage) forms.appendChild(rulesetCreateForm());
  const rows = body.rulesets || [];
  clear(list);
  for (const rs of rows) list.appendChild(rulesetCard(rs, you));
  $('rul-counts').textContent = rows.length
    ? countOf(rows.length, 'rule set', 'rule sets') + ' you can see' : '';
  empty.textContent = 'No rule set you can see.';
  show(empty, !rows.length);
}

function rulesetCreateForm() {
  const box = el('details', 'card sub ruleset-form');
  box.appendChild(el('summary', null, 'New rule set'));
  const form = el('div', 'stack');
  const field = (label, input, help) => {
    const f = el('label', 'field');
    f.appendChild(el('span', 'label', label));
    f.appendChild(input);
    if (help) f.appendChild(el('span', 'help', help));
    form.appendChild(f);
    return input;
  };
  const key = el('input', 'input');
  key.type = 'text';
  key.spellcheck = false;
  key.placeholder = 'lower-case letters, digits and hyphens';
  field('Key', key, 'Never changes once created.');
  const name = el('input', 'input');
  name.type = 'text';
  field('Name', name);
  const desc = el('input', 'input');
  desc.type = 'text';
  field('Description', desc);
  const cls = el('select', 'select');
  opts(cls, [['CLEAR', 'CLEAR'], ['GREEN', 'GREEN'], ['AMBER', 'AMBER'],
    ['AMBER_STRICT', 'AMBER_STRICT'], ['RED', 'RED']], 'AMBER');
  field('Classification', cls, 'A rule set says what the lab hunts, so it is '
    + 'labelled, and a label is only ever raised. Its findings are shown '
    + 'only to people who may see it.');
  const comps = el('input', 'input');
  comps.type = 'text';
  comps.spellcheck = false;
  comps.placeholder = 'compartment keys, separated by commas';
  field('Compartments', comps);
  const msg = el('p', 'msg');
  msg.hidden = true;
  const save = el('button', 'btn primary', 'Create the rule set');
  save.type = 'button';
  save.addEventListener('click', async () => {
    save.disabled = true;
    try {
      const out = await withStepUp('Creating a rule set needs a sign-in from '
        + 'the last 15 minutes.', () => api('/samples/yara/rulesets', {
        method: 'POST',
        json: { key: key.value.trim(), display_name: name.value.trim(),
          description: desc.value.trim() || null, classification: cls.value,
          compartments: comps.value.split(',').map((x) => x.trim())
            .filter(Boolean) } }));
      if (out === null) { save.disabled = false; return; }
    } catch (err) {
      setMsg(msg, refusalText(err, 'Creating a rule set needs the malware '
        + 'analyst role.'));
      msg.className = 'msg bad';
      save.disabled = false;
      return;
    }
    loadRules();
  });
  form.appendChild(msg);
  form.appendChild(save);
  box.appendChild(form);
  return box;
}

function rulesetCard(rs, you) {
  const card = el('div', 'card row-card ruleset-card');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', rs.display_name));
  head.appendChild(el('code', 'mono muted small', rs.key));
  head.appendChild(el('span', 'chip tlp-' + rs.classification, rs.classification));
  for (const c of rs.compartments || []) {
    head.appendChild(el('span', 'chip compartment', c));
  }
  if (rs.open) {
    head.appendChild(el('span', 'chip ok', 'v' + rs.open.version
      + ' active since ' + fmtTime(rs.open.activated_at)));
  } else {
    head.appendChild(el('span', 'chip', 'not active'));
  }
  card.appendChild(head);
  if (rs.description) card.appendChild(el('p', 'why', visibleText(rs.description)));
  const facts = el('div', 'facts');
  facts.appendChild(fact('created', fmtTime(rs.created_at)));
  if (rs.created_via === 'yara_db.py') {
    facts.appendChild(fact('created by', 'scripts/yara_db.py (an import)'));
  } else {
    facts.appendChild(personFact('created by', rs.created_by_name,
      rs.created_by_email));
  }
  card.appendChild(facts);
  const versions = rs.versions || [];
  if (!versions.length) card.appendChild(el('p', 'muted', 'No version uploaded yet.'));
  for (const v of versions) card.appendChild(rulesetVersionRow(rs, v, you));
  if (you.manage) card.appendChild(rulesetUploadForm(rs));
  return card;
}

export const BUILD_WORDS = {
  COMPILED: ['compiled', 'chip ok'],
  PARTIAL: ['compiled in part', 'chip warn'],
  FAILED: ['did not compile', 'chip bad'],
  compiling: ['compiling', 'chip'],
  compile_failed: ['compiling failed', 'chip bad'],
  // This host's build did not verify; the listing never rebuilds from a read, the next
  // activation or scan does.
  rebuild_needed: ['needs rebuilding', 'chip warn'],
  engine_absent: ['no engine', 'chip'],
};

function rulesetVersionRow(rs, v, you) {
  const row = el('div', 'row-card inner ruleset-version');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', 'Version ' + v.version));
  const lic = el('span', 'chip' + (v.licence_review_required ? ' warn' : ''),
    visibleText(v.licence) + (v.licence_review_required ? ' (review)' : ''));
  lic.title = v.licence_review_required
    ? 'The source asks for its licence to be reviewed: the activator must '
      + 'write down the clearance.'
    : 'The licence as the source states it.';
  head.appendChild(lic);
  const build = v.build || {};
  const words = BUILD_WORDS[build.status] || [String(build.status || ''), 'chip'];
  head.appendChild(el('span', words[1], words[0]));
  if (v.needs_adoption) head.appendChild(el('span', 'chip warn', 'awaits adoption'));
  if (rs.open && rs.open.version_id === v.id) head.appendChild(el('span', 'chip ok', 'active'));
  row.appendChild(head);
  const facts = el('div', 'facts');
  if (v.imported) {
    facts.appendChild(fact('imported by', 'scripts/yara_db.py'
      + (v.provenance && v.provenance.host_user ? ' as ' + v.provenance.host_user : '')));
    if (v.adopted_at) {
      facts.appendChild(personFact('adopted by', v.adopted_by_name,
        v.adopted_by_email));
    }
  } else {
    facts.appendChild(personFact('uploaded by', v.uploaded_by_name,
      v.uploaded_by_email));
  }
  facts.appendChild(fact('uploaded', fmtTime(v.uploaded_at)));
  facts.appendChild(fact('files', countOf(v.file_count, 'rule file', 'rule files')));
  if (typeof build.rule_count === 'number') {
    facts.appendChild(fact('rules', String(build.rule_count)));
  }
  row.appendChild(facts);
  const prov = v.provenance || {};
  if (prov.source_name || prov.source_url || prov.source_commit) {
    row.appendChild(el('p', 'muted small', 'From ' + visibleText(
      [prov.source_name, prov.source_url, prov.source_commit
        ? 'commit ' + String(prov.source_commit).slice(0, 12) : null]
        .filter(Boolean).join(', '))));
  }
  const failed = ((build.report && build.report.files) || [])
    .filter((f) => f.status === 'failed');
  if (failed.length) {
    const d = el('details', 'compile-report');
    d.appendChild(el('summary', null, countOf(failed.length, 'file',
      'files') + ' did not compile'));
    const ul = el('ul', 'rules');
    for (const f of failed) {
      const e = (f.errors || [])[0] || {};
      ul.appendChild(el('li', null, visibleText(f.path) + (e.line ? ', line '
        + e.line + (e.column ? ' column ' + e.column : '') : '') + ': '
        + visibleText(e.title || 'does not compile')));
    }
    d.appendChild(ul);
    row.appendChild(d);
  }
  const ignored = (v.files || []).filter((f) => f.status === 'ignored');
  if (ignored.length) {
    row.appendChild(el('p', 'muted small', countOf(ignored.length, 'file',
      'files') + ' in the upload ' + agree(ignored.length, 'is not a rule',
      'are not rules') + ': '
      + ignored.slice(0, 5).map((f) => visibleText(f.path)).join(', ')
      + (ignored.length > 5 ? ', and ' + (ignored.length - 5) + ' more' : '')));
  }
  const msg = el('p', 'msg');
  msg.hidden = true;
  const actions = el('div', 'row audit-actions');
  if (you.manage && v.needs_adoption) {
    const adopt = el('button', 'btn', 'Adopt this version');
    adopt.type = 'button';
    adopt.title = 'Vouch for an imported version, so a Security Officer '
      + 'other than you can activate it.';
    adopt.addEventListener('click', () => rulesetAction(adopt, msg,
      '/samples/yara/versions/' + encodeURIComponent(v.id) + '/adopt', {},
      'Adopting a version needs a sign-in from the last 15 minutes.'));
    actions.appendChild(adopt);
  }
  if (you.manage && rs.open && rs.open.version_id === v.id) {
    const hunt = el('button', 'btn', 'Queue a rescan');
    hunt.type = 'button';
    hunt.title = 'Scan every sample you can see with this version. Each read '
      + 'is recorded in the sample\'s access ledger in your name.';
    hunt.addEventListener('click', async () => {
      hunt.disabled = true;
      let r;
      try {
        r = await withStepUp('Queueing a rescan needs a sign-in from the last '
          + '15 minutes.', () => api('/samples/yara/versions/'
          + encodeURIComponent(v.id) + '/retrohunt', { method: 'POST' }));
      } catch (err) {
        setMsg(msg, refusalText(err, 'A rescan needs the malware analyst role.'));
        msg.className = 'msg bad';
        hunt.disabled = false;
        return;
      }
      hunt.disabled = false;
      if (!r) return;
      const skipped = r.skipped || {};
      const left = (skipped.rejected || 0) + (skipped.case_read_only || 0)
        + (skipped.too_large || 0);
      setMsg(msg, countOf(r.queued + r.merged, 'sample', 'samples')
        + ' queued for a scan' + (left ? '; ' + left + ' left out (rejected, '
        + 'closed or too large)' : '') + '.');
      msg.className = 'msg ok';
    });
    actions.appendChild(hunt);
  }
  if (you.view_source && (v.files || []).some((f) => f.status === 'accepted')) {
    const view = el('details', 'rule-source');
    view.appendChild(el('summary', null, 'View source'));
    const pre = el('pre', 'rule-text');
    for (const f of v.files || []) {
      if (f.status !== 'accepted') continue;
      const b = el('button', 'btn small subtle', visibleText(f.path));
      b.type = 'button';
      b.addEventListener('click', async () => {
        try {
          const out = await api('/samples/yara/versions/' + encodeURIComponent(v.id)
            + '/files/' + f.index);
          /* Text only: rule source carries attacker byte patterns, so it is
             never markup. */
          pre.textContent = (out.text || '') + (out.truncated
            ? '\n\n(cut at 1 MiB)' : '');
        } catch (err) {
          pre.textContent = refusalText(err, 'Rule source needs the malware '
            + 'analyst role.');
        }
      });
      view.appendChild(b);
    }
    view.appendChild(pre);
    row.appendChild(view);
  }
  if (actions.childNodes.length) row.appendChild(actions);
  row.appendChild(msg);
  return row;
}

async function rulesetAction(btn, msg, path, json, why) {
  btn.disabled = true;
  let out;
  try {
    out = await withStepUp(why, () => api(path, { method: 'POST', json }));
  } catch (err) {
    setMsg(msg, refusalText(err, ''));
    msg.className = 'msg bad';
    btn.disabled = false;
    return null;
  }
  btn.disabled = false;
  if (out !== null) loadRules();
  return out;
}

function rulesetUploadForm(rs) {
  const box = el('details', 'ruleset-upload');
  box.appendChild(el('summary', null, 'Upload a version'));
  const form = el('div', 'stack');
  const field = (label, input, help) => {
    const f = el('label', 'field');
    f.appendChild(el('span', 'label', label));
    f.appendChild(input);
    if (help) f.appendChild(el('span', 'help', help));
    form.appendChild(f);
    return input;
  };
  const file = el('input');
  file.type = 'file';
  file.accept = '.yar,.yara,.zip';
  field('Rules', file, 'One .yar or .yara file, or a .zip of them. Anything '
    + 'else in a zip is listed and not stored as a rule.');
  const licence = el('input', 'input');
  licence.type = 'text';
  field('Licence', licence, 'As the source states it. Required.');
  const review = el('input');
  review.type = 'checkbox';
  const rl = el('label', 'field inline check');
  rl.appendChild(review);
  rl.appendChild(el('span', 'label', 'The licence needs review before use'));
  form.appendChild(rl);
  const src = el('input', 'input');
  src.type = 'text';
  field('Source name', src);
  const url = el('input', 'input');
  url.type = 'text';
  field('Source address', url);
  const commit = el('input', 'input');
  commit.type = 'text';
  field('Source commit', commit);
  const msg = el('p', 'msg');
  msg.hidden = true;
  const save = el('button', 'btn primary', 'Upload the version');
  save.type = 'button';
  save.addEventListener('click', async () => {
    if (!file.files.length || !licence.value.trim()) {
      setMsg(msg, 'Choose the rules and say their licence.');
      msg.className = 'msg bad';
      return;
    }
    const data = new FormData();
    data.append('file', file.files[0]);
    data.append('licence', licence.value.trim());
    data.append('licence_review_required', review.checked ? 'true' : 'false');
    if (src.value.trim()) data.append('source_name', src.value.trim());
    if (url.value.trim()) data.append('source_url', url.value.trim());
    if (commit.value.trim()) data.append('source_commit', commit.value.trim());
    save.disabled = true;
    try {
      const out = await withStepUp('Uploading a version needs a sign-in from '
        + 'the last 15 minutes.', () => api('/samples/yara/rulesets/'
        + encodeURIComponent(rs.id) + '/versions', { method: 'POST', form: data }));
      if (out === null) { save.disabled = false; return; }
    } catch (err) {
      setMsg(msg, refusalText(err, 'Uploading needs the malware analyst role.'));
      msg.className = 'msg bad';
      save.disabled = false;
      return;
    }
    loadRules();
  });
  form.appendChild(msg);
  form.appendChild(save);
  box.appendChild(form);
  return box;
}
