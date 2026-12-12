/* Sample triage, fuzzy hashes, archives, static findings and YARA results. */

import {
  copyText, countOf, el, fmtBytes, fmtTime, setMsg, shortHash, visibleText,
} from './core.js';
import { api } from './api.js';
import { reduceMotion } from './sociogram.js';
import { fact } from './shared.js';
import {
  GAP_STATUS_WORDS, SAMPLE_STATE_WORDS, gapStatus, gapStep, humanBytes, openSample,
} from './samples.js';
import { extractedSelector, findingText } from './sample_detail.js';
import { smpRefusal } from './sample_send.js';

/* ── static triage, similar samples and YARA ────────────────────────────
 *
 * Static triage runs after submission, in bounded child
 * processes, and records what it computed as a machine finding: the fuzzy
 * hashes on the Identity card, the run and its findings in the Static
 * triage panel, and each YARA rule set the reader may see with what it
 * matched. Nothing here writes the graph: a hash becomes a case entity
 * only when an analyst proposes it and one of the case's analysts accepts
 * it. Every time is UTC through fmtTime; every count agrees.
 */

/* The row's chip for where static triage stands. */
export function triageRowChip(s) {
  const run = s.static_triage || {};
  if (run.status === 'queued' || run.status === 'running') {
    const chip = el('span', 'chip', 'triage ' + run.status);
    chip.title = 'Static triage is ' + run.status + ' for this sample.';
    return chip;
  }
  if (run.status === 'failed' || run.status === 'abandoned') {
    const chip = el('span', 'chip bad', 'triage failed');
    chip.title = run.failure || 'The last static triage run did not finish.';
    return chip;
  }
  return null;
}

/* The fuzzy hashes on the Identity card. TLSH is stored without its T1
   prefix (the ontology's canonical form) and shown and copied with it,
   which is how other tools print it; the search takes both. */
export function fuzzyHashLines(s) {
  const out = [];
  const line = (label, shown, extra) => {
    const row = el('div', 'hash-line');
    row.appendChild(el('span', 'fact-k', label));
    row.appendChild(el('code', 'mono selectable', shown));
    if (extra) row.appendChild(extra);
    const copy = el('button', 'btn tiny', 'Copy');
    copy.type = 'button';
    copy.setAttribute('aria-label', 'Copy the ' + label);
    copy.addEventListener('click', () => copyText(shown, copy));
    row.appendChild(copy);
    return row;
  };
  if (s.imphash) {
    let chip = null;
    if (s.imphash_common && s.imphash_common.common) {
      chip = el('span', 'chip warn', 'common');
      chip.title = (s.imphash_common.why || 'An import hash many binaries '
        + 'share') + '. A match on it says nothing about who wrote this sample.';
    }
    out.push(line('imphash', s.imphash, chip));
  }
  if (s.rich_header_hash) out.push(line('Rich header', s.rich_header_hash));
  if (s.ssdeep) out.push(line('ssdeep', s.ssdeep));
  if (s.tlsh) out.push(line('TLSH', 'T1' + s.tlsh));
  return out;
}

const TRIAGE_STATUS_WORDS = {
  never: 'Not run yet',
  queued: 'Queued',
  running: 'Running',
  done: 'Done',
  failed: 'Failed',
  skipped: 'Skipped',
  abandoned: 'Stopped before it finished',
};

/* The limits a run's child processes ran under, in a sentence. */
function triageLimitsText(limits) {
  if (!limits) return '';
  const secs = countOf(limits.timeout_s, 'second', 'seconds');
  if (limits.kind === 'rlimit') {
    return 'Ran in limited child processes: no file writes, '
      + fmtBytes(limits.memory_bytes) + ' memory, ' + secs + ' each.';
  }
  if (limits.kind === 'no_writes_cpu_wall') {
    return 'Ran in limited child processes: no file writes, CPU and '
      + 'wall-clock limits of ' + secs + ' each; memory is not limited on '
      + 'this platform.';
  }
  return 'Ran in child processes limited by the wall clock only ('
    + secs + ' each): this platform cannot limit their memory or writes.';
}

/* Who caused the last run and when, in words. */
function triageRunLine(run) {
  const p = el('p', 'triage-run');
  const tone = { done: ' ok', failed: ' bad', abandoned: ' bad' }[run.status] || '';
  p.appendChild(el('span', 'chip' + tone,
    TRIAGE_STATUS_WORDS[run.status] || run.status || 'Not run yet'));
  if (run.status === 'never') return p;
  let who = 'automated';
  if (run.trigger_kind === 'requested') {
    who = 'requested by ' + (run.requested_by_name || run.requested_by_email
      || 'an account that no longer exists');
    const more = (run.requesters || 1) - 1;
    if (more > 0) who += ' and ' + countOf(more, 'other person', 'other people');
  }
  const when = run.finished_at || run.started_at || run.queued_at;
  p.appendChild(document.createTextNode(' ' + who + ', ' + fmtTime(when)));
  return p;
}

export function sampleTriagePanel(s, data, you) {
  const box = el('div', 'card sub triage-panel');
  box.appendChild(el('h3', 'h-xs', 'Static triage'));
  const run = s.static_triage || { status: 'never' };
  box.appendChild(triageRunLine(run));
  if (run.failure) box.appendChild(el('p', 'why bad', run.failure));
  if (run.limits) box.appendChild(el('p', 'help', triageLimitsText(run.limits)));

  const stat = (data.analyses || []).find((a) => a.origin === 'machine'
    && a.kind === 'STATIC');
  if (stat) {
    box.appendChild(staticFinding(s, stat, you));
  } else {
    box.appendChild(el('p', 'muted', 'No static triage finding is recorded '
      + 'for this sample yet.'));
  }

  const msg = el('p', 'msg');
  msg.hidden = true;
  if (you.static_triage && s.state !== 'REJECTED' && !s.case_read_only) {
    const go = el('button', 'btn', 'Run static triage now');
    go.type = 'button';
    go.title = 'Decrypts the sample in memory and runs the parsers in limited '
      + 'child processes. The read is recorded in the access ledger in your '
      + 'name.';
    go.disabled = run.status === 'running';
    go.addEventListener('click', async () => {
      go.disabled = true;
      let r;
      try {
        r = await api('/samples/' + encodeURIComponent(s.id) + '/static-triage',
          { method: 'POST' });
      } catch (err) {
        setMsg(msg, smpRefusal(err, 'Running static triage needs the malware '
          + 'analyst role.'));
        msg.className = 'msg bad';
        go.disabled = false;
        return;
      }
      setMsg(msg, r && r.will_run === 'now' ? 'Queued; it runs now.'
        : 'Queued for the next static triage pass.');
      msg.className = 'msg ok';
    });
    const row = el('div', 'row audit-actions');
    row.appendChild(go);
    box.appendChild(row);
  }
  box.appendChild(msg);
  box.appendChild(yaraSection(s, data, you));
  return box;
}

/* A sample's place in an archive tree: the archive
   it was cut from (or that it came from one the reader cannot see), the
   members cut from it, each opening as a sample of its own, and every
   entry the expansion refused with its reason, from the machine ARCHIVE
   finding. Every name here is a member's own, so each reaches the page
   through textContent and nothing else. Returns null for a sample that is
   neither a member nor an archive. */
export function archivePanel(s, data) {
  const tree = data.archive || {};
  const finding = (data.analyses || []).find((a) => a.origin === 'machine'
    && a.kind === 'ARCHIVE');
  const gap = (s.triage_gaps || []).find((g) => gapStep(g) === 'archive_expansion');
  const isArchive = !!finding || (tree.members || []).length > 0
    || (gap && gapStatus(gap) !== 'not_applicable');
  if (!s.parent_sample_id && !isArchive) return null;
  const box = el('div', 'card sub archive-panel');
  box.appendChild(el('h3', 'h-xs', 'Archive'));
  if (s.parent_sample_id) {
    const parent = tree.parent || {};
    const line = el('p', 'help');
    if (parent.hidden || !parent.id) {
      line.textContent = 'Cut from an archive sample you cannot see, at path '
        + (s.archive_path || 'unknown') + '.';
      box.appendChild(line);
    } else {
      line.textContent = 'Cut from archive sample ' + shortHash(parent.sha256)
        + ' at path ' + (s.archive_path || 'unknown') + '.';
      box.appendChild(line);
      const open = el('button', 'btn tiny', 'Open the archive');
      open.type = 'button';
      open.addEventListener('click', () => openSample(parent.id));
      box.appendChild(open);
    }
  }
  if (!isArchive) return box;
  const f = (finding && finding.findings) || {};
  if (gap && gapStatus(gap) !== 'not_applicable') {
    const status = el('p', 'why ' + (gapStatus(gap) === 'pending' ? 'muted' : 'bad'));
    status.textContent = 'Expansion ' + (GAP_STATUS_WORDS[gapStatus(gap)]
      || gapStatus(gap)) + ': ' + (gap.reason || 'no reason was recorded');
    box.appendChild(status);
  } else if (finding) {
    const counts = f.counts || {};
    box.appendChild(el('p', 'help', 'Expanded '
      + (fmtTime(finding.created_at)) + ': '
      + countOf(counts.stored || 0, 'member stored', 'members stored')
      + ', ' + countOf((f.refused || []).length, 'entry refused', 'entries refused')
      + (f.stopped ? '. ' + f.stopped : '.')));
  }
  const members = tree.members || [];
  if (members.length) {
    const ul = el('ul', 'rules archive-members');
    for (const m of members) {
      const li = el('li');
      const open = el('button', 'btn tiny', m.archive_path || 'unnamed member');
      open.type = 'button';
      open.title = 'Open this member as a sample of its own.';
      open.addEventListener('click', () => openSample(m.id));
      li.appendChild(open);
      li.appendChild(document.createTextNode(' ' + humanBytes(m.byte_size)
        + ', ' + (m.file_type || 'unrecognised') + ', '
        + (SAMPLE_STATE_WORDS[m.state] || String(m.state || '').toLowerCase())
        + (m.screening_outcome === 'MATCH' ? ', screening matched' : '')));
      ul.appendChild(li);
    }
    box.appendChild(ul);
  } else if (finding && !(f.refusal)) {
    /* Nothing you may see: a member above your labels is not counted
       here, as a tie above a reader is not (decision 149). */
    box.appendChild(el('p', 'muted', 'No member you can see was stored.'));
  }
  const refused = f.refused || [];
  if (refused.length) {
    box.appendChild(el('p', 'fact-k', 'Refused'));
    const ul = el('ul', 'rules archive-refused');
    for (const r of refused) {
      const li = el('li');
      li.appendChild(el('code', 'mono', r.path || 'unnamed entry'));
      li.appendChild(document.createTextNode(': ' + (r.reason
        || 'no reason was recorded')));
      ul.appendChild(li);
    }
    box.appendChild(ul);
  }
  return box;
}

/* The machine STATIC finding: the hashes, the PE facts, and each extracted
   selector with the existing Propose control (machines propose only when
   an analyst clicks). */
function staticFinding(s, a, you) {
  const f = a.findings || {};
  const row = el('div', 'row-card inner');
  const facts = el('div', 'facts');
  facts.appendChild(fact('produced by', a.produced_by || 'NocTORnal (automated)'));
  facts.appendChild(fact('recorded', fmtTime(a.created_at)));
  if (a.tool_version) facts.appendChild(fact('with', a.tool_version));
  const pe = f.pe || null;
  if (pe) {
    facts.appendChild(fact('image', pe.is_dotnet ? '.NET'
      : (pe.is_dll ? 'DLL' : 'executable')));
    if (pe.machine !== null && pe.machine !== undefined) {
      facts.appendChild(fact('machine', '0x' + Number(pe.machine).toString(16)));
    }
  }
  row.appendChild(facts);
  if (f.imphash_common) {
    row.appendChild(el('p', 'help warn', 'The imphash is common: '
      + f.imphash_common + '. A match on it says nothing about who wrote '
      + 'this sample.'));
  }
  const sels = a.extracted_selectors || [];
  if (sels.length) {
    const list = el('div', 'selector-list');
    list.appendChild(el('span', 'fact-k', 'selectors computed'));
    sels.forEach((x, i) => list.appendChild(extractedSelector(s, a, x, i, you)));
    row.appendChild(list);
  }
  return row;
}

const YARA_ERROR_WORDS = {
  rules_not_compiled: 'the rule set had no usable build for this engine yet',
  timeout: 'it timed out',
  crashed: 'the scanning process stopped',
  output_too_large: 'its output passed the cap',
  engine_error: 'the engine refused this input',
  rules_rejected: 'the build could not be loaded and is being rebuilt',
};

/* The metadata key a rule most often names a family under. */
function yaraFamily(rules) {
  for (const r of rules || []) {
    const m = r.metadata || {};
    for (const k of ['family', 'malware_family', 'malware', 'mal_family']) {
      if (typeof m[k] === 'string' && m[k].trim()) return m[k].trim();
    }
  }
  return '';
}

/* Each rule set the reader may see that scanned this sample, its latest
   scan first. A set above the reader's labels is not here at all: not a
   row, not a count, not a coverage line. */
function yaraSection(s, data, you) {
  const box = el('div', 'yara-section');
  box.appendChild(el('h4', 'h-xs', 'YARA'));
  const engine = data.yara_engine || {};
  if (!engine.installed) {
    box.appendChild(el('p', 'muted', 'YARA is not installed in this '
      + 'deployment.'));
    return box;
  }
  const rows = (data.analyses || []).filter((a) => a.origin === 'machine'
    && a.kind === 'YARA');
  if (!rows.length) {
    box.appendChild(el('p', 'muted', 'No rule set you can see has scanned '
      + 'this sample.'));
    return box;
  }
  const bySet = new Map();
  for (const a of rows) {
    const key = (a.ruleset && a.ruleset.key) || 'unknown';
    if (!bySet.has(key)) bySet.set(key, []);
    bySet.get(key).push(a);
  }
  for (const list of bySet.values()) {
    box.appendChild(yaraScanRow(s, list[0], you));
    if (list.length > 1) {
      const older = el('details', 'yara-earlier');
      older.appendChild(el('summary', null, 'Earlier scans'));
      for (const a of list.slice(1)) older.appendChild(yaraScanRow(s, a, you));
      box.appendChild(older);
    }
  }
  return box;
}

function yaraScanRow(s, a, you) {
  const f = a.findings || {};
  const rs = a.ruleset || f.ruleset || {};
  const card = el('div', 'row-card inner yara-scan');
  const head = el('div', 'row-head');
  head.appendChild(el('span', 'row-title', (rs.display_name || rs.key || 'A rule set')
    + ' v' + (rs.version || '?')));
  const n = Number(f.matched) || 0;
  head.appendChild(el('span', 'chip' + (f.error ? ' bad' : (n ? ' warn' : '')),
    f.error ? 'did not finish' : countOf(n, 'rule matched', 'rules matched')));
  card.appendChild(head);
  const facts = el('div', 'facts');
  facts.appendChild(fact('scanned', fmtTime(a.created_at)));
  facts.appendChild(fact('engine', (a.tool || 'yara-x')
    + (a.tool_version ? ' ' + a.tool_version : '')));
  card.appendChild(facts);
  if (f.error) {
    card.appendChild(el('p', 'why bad', 'The scan did not finish: '
      + (YARA_ERROR_WORDS[f.error] || 'it stopped') + '.'));
  }
  for (const r of f.rules || []) {
    const line = el('div', 'yara-rule');
    const name = el('span', 'chip yara-hit', visibleText(r.identifier));
    name.title = 'In ' + visibleText(r.namespace);
    line.appendChild(name);
    for (const t of r.tags || []) line.appendChild(el('span', 'chip', visibleText(t)));
    const meta = Object.entries(r.metadata || {});
    if (meta.length) {
      const dl = el('dl', 'kv');
      for (const [k, v] of meta) {
        dl.appendChild(el('dt', null, visibleText(k)));
        dl.appendChild(el('dd', null, findingText(v)));
      }
      line.appendChild(dl);
    }
    const pats = (r.patterns || []).map((p) => visibleText(p.identifier) + ': '
      + countOf(p.hits, 'hit', 'hits'));
    if (pats.length) line.appendChild(el('p', 'muted small', pats.join(', ')));
    card.appendChild(line);
  }
  if (f.truncated) {
    card.appendChild(el('p', 'help', 'More rules matched than are listed '
      + 'here.'));
  }
  if (you.analyse && !s.case_read_only && s.state !== 'REJECTED'
      && (f.rules || []).length && a.yara_ruleset_version_id) {
    const use = el('button', 'btn small', 'Use as family assessment');
    use.type = 'button';
    use.title = 'Fills the Record an analysis form with this finding. The '
      + 'confidence is yours to choose, and the recorded analysis is read '
      + 'through this rule set\'s labels as well as the sample\'s.';
    use.addEventListener('click', () => {
      const form = document.querySelector('#smp-detail-body .analysis-form');
      if (!form || typeof form.prefill !== 'function') return;
      form.prefill({ tool: a.tool || 'yara-x', tool_version: a.tool_version,
        family: yaraFamily(f.rules), version_id: a.yara_ruleset_version_id });
      form.scrollIntoView({ block: 'nearest',
        behavior: reduceMotion ? 'auto' : 'smooth' });
    });
    card.appendChild(use);
  }
  return card;
}
