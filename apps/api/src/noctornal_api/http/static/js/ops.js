/* Operations panes wiring. */

import { $ } from './core.js';
import { initCommsPgp } from './comms.js';
import { initSubtabs } from './shared.js';
import { loadIngestQueue, rescoreAll } from './ingest.js';
import { loadDeadLetters } from './deadletters.js';
import {
  addSource, createPersona, loadSources, openReadinessFromFeeds, paintPersonaIdentity,
  paintSourceKinds, paintSourceLabels,
} from './sources.js';
import { paintAuthoritySources, recordAuthority } from './authorities.js';
import { addTelegramChat } from './telegram.js';
import { clearKeySecret, issueKey, loadKeys } from './keys.js';
import { loadCaseLookups } from './lookups.js';
import { loadAssumptions } from './readiness.js';
import { loadRetention, loadTombstones, purgeDefaults, runPurge } from './retention.js';
import {
  invokeBreakGlass, loadBreakGlass, recheckGlassOnActivity, reloadGlass, wireGovernanceControls,
} from './glass.js';
import {
  achDecisionKeys, addHypothesis, clearStance, closeAchDecision, closeStanceChooser, loadAch,
  loadAchEvidenceOfSelection, saveStance, scorePickedAssertion, stanceChooserKeys,
  submitAchDecision, updateAchScoreControls,
} from './ach.js';
import { loadCoParticipation, loadUnverified, verifyPgp } from './pgp.js';
import {
  buildReport, releaseReport, saveClearedReport, withdrawReport, withdrawReportVerdict,
} from './report.js';
import {
  dcpDetailClose, loadCaptures, loadDeceptionCalls, loadDeceptionEmails, wireDeceptionForms,
} from './deception.js';
import {
  addWatch, loadCollectedDocuments, loadWatchHits, loadWatches, paintWatchRef, paintWatchSources,
} from './collected.js';
import { fillSampleCase, loadSamples, setSmpAllCases, smpCloseDetail } from './samples.js';
import { loadRules, wireHashSearch } from './rules.js';
import { submitSample } from './sample_submit.js';

export let selectFeedsSub = null;

export let selectGovSub = null;

export let selectSamplesSub = null;

export let selectDeceptionSub = null;

export function initOpsPanes() {
  selectFeedsSub = initSubtabs('pane-feeds', (name) => {
    if (name === 'queue') loadIngestQueue();
    if (name === 'dead') loadDeadLetters();
    if (name === 'sources') loadSources();
    /* Watch hits load on entry: they are case-scoped and cheap. Documents are not loaded on
       entry: that list is global rather than case-scoped and can be long, so it sits behind
       its own Load, the way co-participation and the report do. */
    if (name === 'collected') { loadWatchHits(); loadWatches(); }
    if (name === 'keys') loadKeys();
    /* The issued key's secret leaves with the Keys tab (r2 u25). */
    else clearKeySecret();
  });
  $('col-hits-refresh').addEventListener('click', loadWatchHits);
  $('col-hits-unack').addEventListener('change', loadWatchHits);
  // The watches, and the form that adds one.
  $('col-watch-refresh').addEventListener('click', loadWatches);
  $('col-watch-form').addEventListener('submit', addWatch);
  $('col-watch-kind').addEventListener('change', paintWatchSources);
  $('col-watch-source').addEventListener('change', paintWatchRef);
  $('col-doc-refresh').addEventListener('click', loadCollectedDocuments);
  $('col-doc-triage').addEventListener('change', loadCollectedDocuments);
  /* The delivery ledger lives in Administration, Integrations, where it is fetched on
     selection: it needs integration.manage, which most accounts do not hold. */
  initSubtabs('pane-ach', (name) => {
    if (name === 'assumptions') loadAssumptions();
  });
  selectGovSub = initSubtabs('pane-governance', (name) => {
    if (name === 'retention') { purgeDefaults(); loadRetention(); }
    if (name === 'tombstones') loadTombstones();
    if (name === 'glass') loadBreakGlass();
    if (name === 'lookups') loadCaseLookups();
  });
  selectSamplesSub = initSubtabs('pane-samples', (name) => {
    if (name === 'queue') loadSamples();
    if (name === 'submit') fillSampleCase();
    // The rule sets, loaded when the subtab is opened.
    if (name === 'rules') loadRules();
  });
  selectDeceptionSub = initSubtabs('pane-deception', (name) => {
    if (name === 'captures') loadCaptures();
    if (name === 'emails') loadDeceptionEmails();
    if (name === 'calls') loadDeceptionCalls();
  });
  wireDeceptionForms();
  $('dcp-cap-refresh').addEventListener('click', loadCaptures);
  $('dcp-eml-refresh').addEventListener('click', loadDeceptionEmails);
  $('dcp-divergent').addEventListener('change', loadDeceptionEmails);
  $('dcp-call-refresh').addEventListener('click', loadDeceptionCalls);
  /* Focus goes back to the row's Open button: the card is gone, and focus
     left on nothing falls to <body> and the top of the page. */
  $('dcp-cap-close').addEventListener('click', () => dcpDetailClose('cap', true));
  $('dcp-eml-close').addEventListener('click', () => dcpDetailClose('eml', true));
  $('smp-refresh').addEventListener('click', loadSamples);
  $('smp-state').addEventListener('change', loadSamples);
  $('smp-all-cases').addEventListener('change', (e) => {
    setSmpAllCases(e.target.checked);
    loadSamples();
  });
  $('smp-submit').addEventListener('click', submitSample);
  $('smp-see-rules').addEventListener('click', () => {
    const rules = $('pane-samples').querySelector('.subtab[data-subtab="handling"]');
    rules.click();
    rules.focus();
  });
  // The queue's search by hash, and the Rules subtab's refresh.
  wireHashSearch();
  $('rul-refresh').addEventListener('click', loadRules);
  /* Focus goes back to the Open button of the row the card was under. */
  $('smp-close').addEventListener('click', () => smpCloseDetail(true));

  $('ing-refresh').addEventListener('click', loadIngestQueue);
  $('ing-category').addEventListener('change', loadIngestQueue);
  $('ing-triage').addEventListener('change', loadIngestQueue);
  $('ing-dupes').addEventListener('change', loadIngestQueue);
  $('ing-rescore-all').addEventListener('click', rescoreAll);
  $('ing-clear-filter').addEventListener('click', () => {
    $('ing-category').value = '';
    $('ing-triage').value = '';
    loadIngestQueue();
  });
  $('dl-refresh').addEventListener('click', loadDeadLetters);
  $('dl-all').addEventListener('change', loadDeadLetters);
  $('dl-feed').addEventListener('change', loadDeadLetters);
  $('src-refresh').addEventListener('click', loadSources);
  $('src-run-readiness').addEventListener('click', openReadinessFromFeeds);
  // The Sources forms.
  $('src-add-form').addEventListener('submit', addSource);
  $('src-add-parser').addEventListener('change', paintSourceKinds);
  $('src-add-kind').addEventListener('change', paintSourceLabels);
  $('src-persona-form').addEventListener('submit', createPersona);
  $('sp-platform').addEventListener('change', paintPersonaIdentity);
  $('src-tg-form').addEventListener('submit', addTelegramChat);
  $('src-auth-form').addEventListener('submit', recordAuthority);
  $('sa-persona').addEventListener('change', paintAuthoritySources);
  $('sa-scope-public').addEventListener('change', paintAuthoritySources);
  $('sa-scope-member').addEventListener('change', paintAuthoritySources);
  $('key-refresh').addEventListener('click', loadKeys);
  $('key-revoked').addEventListener('change', loadKeys);
  $('key-issue-form').addEventListener('submit', issueKey);
  $('ret-refresh').addEventListener('click', loadRetention);
  $('ret-window').addEventListener('change', loadRetention);
  $('ret-purge').addEventListener('click', runPurge);
  $('tomb-refresh').addEventListener('click', loadTombstones);
  $('glass-refresh').addEventListener('click', reloadGlass);
  $('glass-invoke').addEventListener('click', invokeBreakGlass);
  /* The header chip is asked again on the analyst's own activity while a grant is listed,
     never on a bare timer. Capture phase, so a handler that stops propagation cannot hide the
     press. */
  document.addEventListener('pointerdown', recheckGlassOnActivity, true);
  document.addEventListener('keydown', recheckGlassOnActivity, true);
  wireGovernanceControls();

  $('ach-refresh').addEventListener('click', loadAch);
  $('ach-rejected').addEventListener('change', loadAch);
  $('ach-add').addEventListener('click', addHypothesis);
  /* Scoring: the matrix cells open the chooser themselves; these wire the first-row scorer
     and the chooser's own controls. */
  $('ach-evidence-load').addEventListener('click', loadAchEvidenceOfSelection);
  $('ach-evidence-pick').addEventListener('change', updateAchScoreControls);
  $('ach-evidence-hyp').addEventListener('change', updateAchScoreControls);
  $('ach-evidence-add').addEventListener('click', scorePickedAssertion);
  $('ach-stance-form').addEventListener('submit', saveStance);
  $('ach-stance-form').addEventListener('keydown', stanceChooserKeys);
  $('ach-stance-cancel').addEventListener('click', closeStanceChooser);
  $('ach-stance-clear').addEventListener('click', clearStance);
  $('ach-stance-scrim').addEventListener('click', (e) => {
    if (e.target === e.currentTarget) closeStanceChooser();
  });
  /* The decision sheet: hypothesis status and wording, and every assumption review but a
     plain confirm. */
  $('ach-decide-form').addEventListener('submit', submitAchDecision);
  $('ach-decide-form').addEventListener('keydown', achDecisionKeys);
  $('ach-decide-cancel').addEventListener('click', closeAchDecision);
  $('ach-decide-scrim').addEventListener('click', (e) => {
    if (e.target === e.currentTarget) closeAchDecision();
  });

  $('comms-pgp-form').addEventListener('submit', verifyPgp);
  $('comms-unverified-refresh').addEventListener('click', loadUnverified);
  initCommsPgp();
  $('comms-copart-refresh').addEventListener('click', loadCoParticipation);

  $('rep-build').addEventListener('click', buildReport);
  $('rep-download').addEventListener('click', saveClearedReport);
  $('rep-release').addEventListener('click', releaseReport);
  /* Changing the target invalidates what is on screen: a redaction statement for AMBER next
     to a control set to GREEN is the shape of a mistake somebody makes once. The hypotheses
     box is the same kind of choice: it decides whether ACH statements, which often name
     suspects, are in the file. */
  $('rep-tlp').addEventListener('change', withdrawReport);
  $('rep-hypotheses').addEventListener('change', withdrawReport);
  /* The verdict was about THIS destination, ceiling and note; a changed
     one is a question nobody has asked the gate yet. The note is audited
     with the decision, so it counts too. Both withdrawals also void a
     request still in flight (the generation counters above). */
  $('rep-destination').addEventListener('change', withdrawReportVerdict);
  $('rep-ceiling').addEventListener('change', withdrawReportVerdict);
  $('rep-note').addEventListener('input', withdrawReportVerdict);
}
