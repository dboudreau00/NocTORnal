/* Opening a sample: custody, analyses and findings. */

import { NO_VALUE, copyable, el, fmtTime, opts, setMsg, state, visibleText } from './core.js';
import { api } from './api.js';
import { banner } from './failures.js';
import { fact } from './shared.js';
import { loadSamples, openSample, personFact, smpPerson } from './samples.js';
import { sampleCaseCode, smpCaseShut, smpRefusal } from './sample_send.js';

/* The access ledger's rows in words. `lab.sample_access.action` is a
   closed set of seven, and VIEWED_META covers a submission, a look and a
   failed integrity check alike, so the label comes from the action AND
   `detail.event`. The failed check is styled as the alarm it is. */
const ARCHIVE_WORDS = { ZIP_INFECTED: 'password-protected ZIP' };

function custodyLine(c) {
  const d = c.detail || {};
  const archiveWords = ARCHIVE_WORDS[c.archive_format] || c.archive_format
    || 'archive';
  const short = (h) => (h ? String(h).slice(0, 12) + '…' : 'nothing');
  switch (c.action) {
    case 'VIEWED_META':
      if (d.event === 'submitted') return ['Submitted into quarantine', null];
      if (d.event === 'viewed') return ['Opened this record', null];
      // What screening and the sandbox worker recorded.
      if (d.event === 'preserved_after_screening') {
        return ['Moved into the preservation store under a legal hold after '
          + 'a screening match', 'notable'];
      }
      if (d.event === 'screening_bytes_not_found') {
        return ['Looked for the bytes to preserve them and found none; '
          + 'looking again on the next pass', 'notable'];
      }
      if (d.event === 'screening_bytes_absent') {
        return ['The bytes were found in neither store on two looks; the '
          + 'data key is kept and the Security Officer reviews it', 'alarm'];
      }
      if (d.event === 'sandbox_submission_confirmed') {
        return ['The sandbox confirmed it holds the archive'
          + (d.external_ref ? ' as task ' + d.external_ref : ''), 'notable'];
      }
      if (d.event === 'sandbox_submission_not_sent') {
        return ['Nothing reached the sandbox: the send did not start', null];
      }
      if (d.event === 'sandbox_submission_refused_by_target') {
        return ['The sandbox refused the archive it was sent', 'notable'];
      }
      if (d.event === 'sandbox_submission_unconfirmed') {
        return ['Sent, and the sandbox\'s answer was lost: it may hold a task '
          + 'for this sample. Not resent', 'alarm'];
      }
      if (d.event === 'integrity_check_failed') {
        return ['Integrity check FAILED: recorded ' + short(d.recorded_sha256)
          + ', computed ' + short(d.computed_sha256)
          + (d.store === 'preservation' ? ' (preservation store)' : '')
          + '. Nothing was served.', 'alarm'];
      }
      return ['Read the metadata' + (d.event ? ' (' + d.event + ')' : ''), null];
    case 'DOWNLOADED':
      if (d.source === 'preservation_store') {
        return ['Retrieved from the preservation store as a ' + archiveWords
          + ', under an authorisation', 'notable'];
      }
      return ['Downloaded as a ' + archiveWords
        + (d.via === 'ticket' ? ', on a one-shot ticket' : ''), 'notable'];
    case 'REJECTED': {
      // A screening match isolates; it names no reason here.
      if (d.by === 'screening') {
        return ['Withdrawn by prohibited-content screening', 'alarm'];
      }
      const what = {
        preserved: 'bytes preserved under a legal hold',
        destroyed: 'bytes and data key destroyed',
        kept: 'bytes left where they were',
      }[d.disposition || (d.bytes_purged ? 'destroyed' : 'kept')];
      return ['Rejected (' + what + ')' + (d.reason ? ': ' + d.reason : ''),
        'notable'];
    }
    case 'ASSIGNED':
      return ['Assigned to ' + (c.analyst_name || c.analyst_email
        || 'an account that no longer exists'), null];
    case 'ANALYSED':
      return ['Recorded an analysis' + (d.kind
        ? ' (' + analysisKindWords(d.kind).toLowerCase() + ')' : ''), null];
    case 'DETONATED':
      // A request to the configured sandbox names its route.
      if (d.mode === 'submit') {
        return ['Asked for a send to ' + (d.target || 'the sandbox')
          + (d.network_route ? ', network route ' + d.network_route : ''),
        'notable'];
      }
      return ['Requested a detonation' + (d.target ? ' on ' + d.target : '')
        + (d.exposure_level ? ', exposure ' + d.exposure_level.toLowerCase() : ''),
      'notable'];
    case 'SHARED':
      // The record of a copy leaving, written before it could.
      if (d.event === 'sandbox_submission') {
        return ['Sent to ' + (d.target || 'the sandbox') + ' as a '
          + archiveWords + (d.confirmed ? '' : ', not yet confirmed'), 'notable'];
      }
      return ['Shared', 'notable'];
    // The product read the bytes for machine analysis.
    case 'SCANNED':
      return ['Read in memory by static triage, SHA-256 verified; nothing '
        + 'was written to disk or served', null];
    // A restore from a backup into a new preservation store: the file opened to this sample and the
    // copy was held when it was written.
    case 'RESTORED':
      return ['Restored from a backup into the preservation store, after its ciphertext '
        + 'opened to this sample, under a legal hold', 'notable'];
    default:
      return [String(c.action || 'Unknown event'), null];
  }
}

export function custodyPanel(rows) {
  const cust = el('div', 'card sub');
  cust.appendChild(el('h3', 'h-xs', 'Access ledger'));
  /* Says what is recorded: opening a sample writes a row once per person per five minutes. */
  cust.appendChild(el('p', 'help',
    'Append-only, and it outlives the sample. It includes each time the product read the '
      + 'bytes for automated analysis.'));
  if (!(rows || []).length) {
    cust.appendChild(el('p', 'muted', 'No entries.'));
    return cust;
  }
  const list = el('div', 'timeline');
  for (const c of rows) {
    const [text, tone] = custodyLine(c);
    const item = el('div', 'timeline-item' + (tone ? ' is-' + tone : ''));
    item.appendChild(el('span', 'timeline-dot'));
    const t = el('div', 'timeline-body');
    t.appendChild(el('span', 'custody-when muted small',
      fmtTime(c.at || c.occurred_at)));
    /* A row the product wrote on nobody's request names nobody, and says so; a person's row
       still names the person. */
    if (c.actor_kind === 'SYSTEM') {
      t.appendChild(el('span', 'person is-automated', 'NocTORnal (automated)'));
    } else {
      t.appendChild(smpPerson(c.actor_name, c.actor_email));
    }
    t.appendChild(el('span', 'custody-what', text));
    item.appendChild(t);
    list.appendChild(item);
  }
  cust.appendChild(list);
  return cust;
}

/** The two people lists the card's pickers offer, or null when they
 *  could not be read (the pickers then say so rather than offering an
 *  empty list that reads as "nobody"). */
export async function smpPeople(sampleId) {
  try {
    return await api('/samples/' + encodeURIComponent(sampleId) + '/people');
  } catch (_e) {
    return null;
  }
}

/** A person as a picker option: name, then email, so two people with one
 *  display name can be told apart. */
export function personOption(p) {
  return [p.id, (p.name || p.email) + (p.name && p.email ? ' (' + p.email + ')' : '')];
}

/* The words for an analysis kind, as the record form and the card say it. */
const ANALYSIS_KINDS = [
  ['STATIC', 'Static analysis'],
  ['MANUAL_RE', 'Manual reverse engineering'],
  ['YARA', 'YARA scan'],
  ['SANDBOX', 'Sandbox run'],
  ['VENDOR', 'Vendor report'],
];

function analysisKindWords(kind) {
  const hit = ANALYSIS_KINDS.find((k) => k[0] === kind);
  return hit ? hit[1] : String(kind || 'Analysis');
}

/* ── the lab's own work ──────────────────────────────────────────────────
 *
 * Moving a sample along the queue, and recording what the analysis found, so findings stay
 * in the system where every claim traces to evidence; the extracted C2 domains, addresses
 * and wallets are the selectors that tie a sample to actors. Assign offers a list of the
 * people who can take it (a picker, never a uuid box). Record an analysis takes kind, tool,
 * version, narrative, YARA hits, a family with its required confidence, key and value
 * findings, and selectors, each with a type. */
export function sampleWorkPanel(s, you, people) {
  const box = el('div', 'card sub');
  box.appendChild(el('h3', 'h-xs', 'Lab work'));
  if (!you.analyse) {
    box.appendChild(el('p', 'help',
      'Assigning and analysing are the malware analyst\'s work.'));
    return box;
  }
  if (s.state === 'REJECTED') {
    box.appendChild(el('p', 'help', 'Rejected: nothing more is recorded '
      + 'against it.'));
    return box;
  }
  if (s.case_read_only) {
    box.appendChild(smpCaseShut());
    return box;
  }
  const msg = el('p', 'msg');
  msg.hidden = true;

  /* --- assign */
  if (s.state === 'QUARANTINED' || s.state === 'TRIAGED') {
    const row = el('div', 'row audit-actions');
    const pick = el('select', 'select');
    pick.setAttribute('aria-label', 'Assign to');
    const list = (people && people.assignees) || [];
    if (!people) {
      opts(pick, [['', 'The list of analysts could not be read']], '');
      pick.disabled = true;
    } else if (!list.length) {
      opts(pick, [['', 'Nobody holding the malware analyst role can see it']], '');
      pick.disabled = true;
    } else {
      opts(pick, [['', 'Assign to…']].concat(list.map(personOption)),
        list.some((p) => p.id === state.userId) ? state.userId : '');
    }
    const field = el('label', 'field');
    field.appendChild(el('span', 'label', 'Assign to'));
    field.appendChild(pick);
    row.appendChild(field);
    const go = el('button', 'btn', 'Assign');
    go.type = 'button';
    go.disabled = pick.disabled;
    go.addEventListener('click', async () => {
      if (!pick.value) {
        setMsg(msg, 'Choose who takes it.');
        msg.className = 'msg bad';
        pick.focus();
        return;
      }
      const who = list.find((p) => p.id === pick.value);
      go.disabled = true;
      try {
        await api('/samples/' + encodeURIComponent(s.id) + '/assign', {
          method: 'POST', json: { analyst_id: pick.value },
        });
      } catch (err) {
        setMsg(msg, smpRefusal(err, 'Assigning needs the malware analyst '
          + 'role.'));
        msg.className = 'msg bad';
        go.disabled = false;
        return;
      }
      await loadSamples();
      await openSample(s.id);
      banner('Sample assigned', 'Sample ' + s.sha256.slice(0, 16) + '… is now '
        + 'with ' + (who ? (who.name || who.email) : 'the analyst you chose')
        + '.', null);
    });
    row.appendChild(go);
    box.appendChild(row);
  } else if (s.state === 'ASSIGNED' || s.state === 'IN_ANALYSIS') {
    box.appendChild(el('p', 'help', 'Recording an analysis moves an assigned '
      + 'sample into analysis.'));
  }

  /* --- record an analysis */
  box.appendChild(analysisForm(s, people, msg));
  box.appendChild(msg);
  return box;
}

/** One selector line in the record form: type, value, and why. */
function selectorLine(types) {
  const line = el('div', 'row selector-line');
  const type = el('select', 'select');
  type.setAttribute('aria-label', 'Selector type');
  opts(type, [['', 'Type…']].concat(types.map((t) => [t.key, t.display_name
    + ' (' + t.key + ')'])), '');
  const value = el('input', 'input');
  value.type = 'text';
  value.spellcheck = false;
  value.placeholder = 'the value, as extracted';
  value.setAttribute('aria-label', 'Selector value');
  const why = el('input', 'input');
  why.type = 'text';
  why.placeholder = 'where in the sample it was found (optional)';
  why.setAttribute('aria-label', 'Where it was found');
  const drop = el('button', 'btn small subtle', 'Remove');
  drop.type = 'button';
  drop.addEventListener('click', () => line.remove());
  line.appendChild(type);
  line.appendChild(value);
  line.appendChild(why);
  line.appendChild(drop);
  return line;
}

/** "key: value" lines into an object, or a sentence saying which line is
 *  not one. Values stay strings: the form cannot know a type, and a
 *  number that became a string is still readable where a guessed type
 *  would not be. */
function parseFindingLines(text) {
  const out = {};
  const lines = String(text || '').split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i].trim();
    if (!line) continue;
    const at = line.indexOf(':');
    if (at <= 0) return { error: 'Finding line ' + (i + 1) + ' is not "key: value".' };
    out[line.slice(0, at).trim()] = line.slice(at + 1).trim();
  }
  return { findings: out };
}

function analysisForm(s, people, msg) {
  const box = el('details', 'analysis-form');
  box.appendChild(el('summary', null, 'Record an analysis'));
  // "Use as family assessment" fills this form (analysisPrefill).
  box.dataset.derivedFrom = '';
  const form = el('div', 'stack');
  const labelled = (label, input, help) => {
    const f = el('label', 'field');
    f.appendChild(el('span', 'label', label));
    f.appendChild(input);
    if (help) f.appendChild(el('span', 'help', help));
    form.appendChild(f);
    return input;
  };
  const kind = el('select', 'select');
  opts(kind, ANALYSIS_KINDS, 'STATIC');
  labelled('Kind', kind);
  const tool = el('input', 'input');
  tool.type = 'text';
  tool.placeholder = 'for example Ghidra, capa, a YARA rule set';
  labelled('Tool', tool);
  const version = el('input', 'input');
  version.type = 'text';
  labelled('Tool version', version);
  const narrative = el('textarea', 'input');
  narrative.rows = 3;
  narrative.placeholder = 'what the sample does, in words a case analyst can use';
  labelled('Narrative', narrative);
  const yara = el('input', 'input');
  yara.type = 'text';
  yara.spellcheck = false;
  yara.placeholder = 'rule names, separated by commas';
  labelled('YARA hits', yara);
  const family = el('input', 'input');
  family.type = 'text';
  family.placeholder = 'the malware family, if you assess one';
  labelled('Family', family);
  const confidence = el('select', 'select');
  opts(confidence, [['', 'Choose…'], ['LOW', 'Low'], ['MODERATE', 'Moderate'],
    ['HIGH', 'High']], '');
  labelled('Confidence in the family', confidence,
    'Required with a family: an attribution without a confidence is a fact '
    + 'wearing an assessment\'s clothes.');
  const findings = el('textarea', 'input mono');
  findings.rows = 3;
  findings.spellcheck = false;
  findings.placeholder = 'one per line, key: value (for example packer: UPX)';
  labelled('Findings', findings);

  const selBox = el('fieldset', 'field');
  selBox.appendChild(el('legend', 'label', 'Selectors extracted'));
  selBox.appendChild(el('p', 'help', 'C2 domains, addresses, wallets, '
    + 'mutexes: each can be proposed to the sample\'s case once recorded.'));
  const types = (people && people.selector_types) || [];
  const lines = el('div', 'stack');
  selBox.appendChild(lines);
  const add = el('button', 'btn small', 'Add a selector');
  add.type = 'button';
  add.disabled = !types.length;
  if (!types.length) add.title = 'The selector types could not be read.';
  add.addEventListener('click', () => {
    const line = selectorLine(types);
    lines.appendChild(line);
    line.querySelector('select').focus();
  });
  selBox.appendChild(add);
  form.appendChild(selBox);

  const save = el('button', 'btn primary', 'Record the analysis');
  save.type = 'button';
  save.addEventListener('click', async () => {
    const fam = family.value.trim();
    if (fam && !confidence.value) {
      setMsg(msg, 'A family needs a confidence.');
      msg.className = 'msg bad';
      confidence.focus();
      return;
    }
    const parsed = parseFindingLines(findings.value);
    if (parsed.error) {
      setMsg(msg, parsed.error);
      msg.className = 'msg bad';
      findings.focus();
      return;
    }
    const selectors = [];
    for (const line of lines.querySelectorAll('.selector-line')) {
      const [t, v, w] = line.querySelectorAll('select, input');
      if (!t.value && !v.value.trim()) continue;
      if (!t.value || !v.value.trim()) {
        setMsg(msg, 'Each selector needs a type and a value.');
        msg.className = 'msg bad';
        (t.value ? v : t).focus();
        return;
      }
      const entry = { selector_type: t.value, value: v.value.trim() };
      if (w.value.trim()) entry.why = w.value.trim();
      selectors.push(entry);
    }
    save.disabled = true;
    try {
      await api('/samples/' + encodeURIComponent(s.id) + '/analysis', {
        method: 'POST',
        json: {
          kind: kind.value,
          tool: tool.value.trim() || null,
          tool_version: version.value.trim() || null,
          narrative: narrative.value.trim() || null,
          yara_hits: yara.value.split(',').map((x) => x.trim()).filter(Boolean),
          family_assessment: fam || null,
          confidence: confidence.value || null,
          findings: parsed.findings,
          extracted_selectors: selectors,
          // The rule set version the assessment came from.
          derived_from_version_id: box.dataset.derivedFrom || null,
        },
      });
    } catch (err) {
      setMsg(msg, smpRefusal(err, 'Recording an analysis needs the malware '
        + 'analyst role.'));
      msg.className = 'msg bad';
      save.disabled = false;
      return;
    }
    await loadSamples();
    await openSample(s.id);
    banner('Analysis recorded', 'Recorded against sample '
      + s.sha256.slice(0, 16) + '…, in your name.', null);
  });
  form.appendChild(save);
  box.appendChild(form);
  /* What "Use as family assessment" fills in: kind YARA, the engine, the family the rule's
     metadata names, the version it came from, and the confidence left empty, because it is
     the analyst's judgement and the form refuses a family without one. */
  box.prefill = (p) => {
    kind.value = 'YARA';
    tool.value = p.tool || '';
    version.value = p.tool_version || '';
    family.value = p.family || '';
    confidence.value = '';
    box.dataset.derivedFrom = p.version_id || '';
    box.open = true;
    family.focus();
  };
  return box;
}

/** A findings value as text: strings as written, anything else as JSON,
 *  and every one through visibleText, because a finding can quote the
 *  sample's own strings. */
export function findingText(v) {
  if (v === null || v === undefined) return NO_VALUE;
  return visibleText(typeof v === 'string' ? v : JSON.stringify(v));
}

/** One recorded analysis: who, when, with what, what it found, and the
 *  selectors it extracted, each copyable and each proposable to the
 *  sample's case (machines and the lab propose; the case's analysts
 *  dispose, in Triage). */
export function analysisRow(s, a, you) {
  const row = el('div', 'row-card inner');
  const h = el('div', 'row-head');
  h.appendChild(el('span', 'row-title', analysisKindWords(a.kind)));
  if (a.family_assessment) {
    const fam = el('span', 'chip family', visibleText(a.family_assessment));
    /* A family attribution without a confidence is refused by a CHECK
       constraint, so this pair always renders together. */
    fam.title = 'An assessment, not a fact. ' + (a.confidence || '');
    h.appendChild(fam);
    h.appendChild(el('span', 'chip conf-' + (a.confidence || 'LOW'),
      (a.confidence || 'LOW').toLowerCase() + ' confidence'));
  }
  // An assessment taken from a rule set's finding says which.
  if (a.ruleset) {
    const from = el('span', 'chip', 'from ' + a.ruleset.key + ' v'
      + a.ruleset.version);
    from.title = 'Taken from a YARA scan by this rule set version, and read '
      + 'through its labels as well as the sample\'s.';
    h.appendChild(from);
  }
  row.appendChild(h);
  const f = el('div', 'facts');
  /* A machine row names what produced it and no person. */
  if (a.origin === 'machine') {
    f.appendChild(fact('produced by', a.produced_by || 'NocTORnal (automated)'));
  } else {
    f.appendChild(personFact('recorded by', a.analyst_name, a.analyst_email));
  }
  f.appendChild(fact('recorded', fmtTime(a.recorded_at || a.created_at)));
  if (a.tool) f.appendChild(fact('tool', a.tool + (a.tool_version
    ? ' ' + a.tool_version : '')));
  row.appendChild(f);
  if (a.narrative) row.appendChild(el('p', 'why', visibleText(a.narrative)));
  // A sandbox row says which CAPE task and network route.
  if (a.origin === 'machine' && a.kind === 'SANDBOX' && a.findings) {
    row.appendChild(el('p', 'help', 'CAPE task ' + findingText(a.findings.task_id)
      + ', network route ' + findingText(a.findings.network_route)));
  }
  if ((a.yara_hits || []).length) {
    const hits = el('div', 'chips');
    hits.appendChild(el('span', 'fact-k', 'YARA'));
    for (const y of a.yara_hits) hits.appendChild(el('span', 'chip', visibleText(y)));
    row.appendChild(hits);
  }
  const findings = a.findings && typeof a.findings === 'object'
    ? Object.entries(a.findings) : [];
  if (findings.length) {
    const dl = el('dl', 'kv');
    for (const [k, v] of findings) {
      dl.appendChild(el('dt', null, visibleText(k)));
      dl.appendChild(el('dd', 'mono', findingText(v)));
    }
    row.appendChild(dl);
  }
  const sels = a.extracted_selectors || [];
  if (sels.length) {
    const list = el('div', 'selector-list');
    list.appendChild(el('span', 'fact-k', 'selectors extracted'));
    sels.forEach((x, i) => list.appendChild(extractedSelector(s, a, x, i, you)));
    row.appendChild(list);
  }
  return row;
}

export function extractedSelector(s, a, x, index, you) {
  const line = el('div', 'selector-row');
  const typed = x && typeof x === 'object';
  const type = typed ? (x.selector_type || x.type || '') : '';
  const value = typed ? String(x.value || '') : String(x || '');
  line.appendChild(el('span', 'chip', type || 'untyped'));
  const v = el('code', 'mono selectable', visibleText(value));
  line.appendChild(copyable(v, value, 'the ' + (type || 'value').toLowerCase()));
  if (typed && x.why) line.appendChild(el('span', 'muted small', visibleText(x.why)));
  /* Not on a read-only case's sample, which refuses the proposal (c21). */
  if (you.analyse && s.case_id && !s.case_read_only && type && value) {
    const out = el('span', 'muted small');
    const go = el('button', 'btn small', 'Propose to the case');
    go.type = 'button';
    go.title = 'Put it in the case\'s triage queue as a suggestion. Nothing '
      + 'reaches the graph until one of the case\'s analysts accepts it.';
    go.addEventListener('click', async () => {
      go.disabled = true;
      let r;
      try {
        r = await api('/samples/' + encodeURIComponent(s.id) + '/analyses/'
          + encodeURIComponent(a.id) + '/propose', {
          method: 'POST', json: { index },
        });
      } catch (err) {
        out.textContent = smpRefusal(err, 'Proposing needs the malware '
          + 'analyst role.');
        go.disabled = false;
        return;
      }
      /* One answer whatever became of it: a lab analyst holds no case access, and "already an
         entity" or "already proposed (rejected)" would tell them what the case holds, value
         by value. The case is named only when this viewer can open it anyway. */
      if (!r || !r.sent) {
        out.textContent = 'The server did not say it was sent.';
        go.disabled = false;
        return;
      }
      out.textContent = 'Sent to ' + (sampleCaseCode(s.case_id)
        || 'the sample\'s case') + ' for review. A value the case already '
        + 'holds, or was offered before, is not queued twice.';
    });
    line.appendChild(go);
    line.appendChild(out);
  }
  return line;
}
