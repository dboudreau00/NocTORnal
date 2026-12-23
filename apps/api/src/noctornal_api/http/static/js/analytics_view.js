/* Rendering the analysis tables, charts and cards, and showing results on the sociogram. */

import {
  $, ApiError, METRIC_LABEL, NO_VALUE, SIZE_METRICS, agree, caseChanged, caseToken, clear,
  countOf, edgeTypeName, el, fmtDate, fmtTime, hueClass, moreDetails, num, opts, ordinal, show,
  splitLead, state, typeName, visibleText,
} from './core.js';
import { api, cpath } from './api.js';
import { listRefused, refusedWords, showLoadFailure } from './failures.js';
import { selectTab } from './cases.js';
import { renderFocusFlag, renderProjectionBar, setSizeMetric, viewWords } from './projection.js';
import { PAINT, pairKey, reduceMotion, setRendered } from './sociogram.js';
import { selectNode } from './inspector.js';
import {
  AN_ONE_MODE, absentClass, ageText, loadConcor, loadKeyPlayer, loadRege, metricNum,
} from './analytics.js';
import { renderList } from './shared.js';

/* --- rendering ------------------------------------------------------------ */

/** A list in prose: "11, 8, 6 and 5". */
function andList(items) {
  const xs = items.map(String);
  if (xs.length < 2) return xs.join('');
  return xs.slice(0, -1).join(', ') + ' and ' + xs[xs.length - 1];
}

/** A community as the pane numbers it: its place by size, largest first,
 *  counted from 1. Leiden's own ids are an artefact of the run. */
export function communityNo(id) {
  if (id === null || id === undefined) return null;
  const map = state.analyticsCommunityNo;
  return map && map.has(id) ? map.get(id) : Number(id) + 1;
}

function communitySize(id) {
  const c = (state.analytics && state.analytics.cohesion) || {};
  const hit = (c.community_sizes || []).find((s) => s.community === id);
  return hit ? hit.size : null;
}

/** Trust decay in words. */
function decayWords(a) {
  const d = a.decay || {};
  if (!d.half_life_months) return 'off';
  return d.half_life_months + ' month half-life'
    + (d.undated_edges
      ? ', ' + countOf(d.undated_edges, 'tie has', 'ties have')
        + ' no dates recorded and ' + agree(d.undated_edges, 'was', 'were')
        + ' not decayed'
      : '')
    /* A pair whose ties decayed to nothing is out of betweenness, closeness and the brokers, but
       still a tie to the cohesion measures and the removal set. */
    + (d.faded_dyads
      ? ', ' + countOf(d.faded_dyads, 'connected pair', 'connected pairs')
        + ' decayed to nothing and ' + agree(d.faded_dyads, 'is', 'are')
        + ' left out of betweenness, closeness and the broker ranking'
      : '');
}

/** What the numbers rest on, in one sentence: reviewed or not, evidenced
 *  or not.
 *
 *  A disputed tie is not settled. Tie review can only accept, dispute or reopen a tie, and a
 *  disputed one stays in the graph on its claims, so it still drives betweenness and the
 *  removal set. The server counts disputed ties (and works them out for a stored run), so a
 *  missing count is read as none. Every clause agrees in number with its own count. */
function reviewCoverageText(rc) {
  const reviewed = rc.ties - rc.proposed;
  const disputed = rc.disputed || 0;
  const exhibit = ', and ' + rc.evidenced + ' of ' + rc.ties + ' '
    + agree(rc.evidenced, 'rests', 'rest') + ' on an exhibit.';
  let text;
  if (rc.proposed) {
    text = rc.proposed + ' of ' + countOf(rc.ties, 'tie', 'ties')
      + ' behind these numbers ' + agree(rc.proposed, 'is an unreviewed proposal',
        'are unreviewed proposals') + exhibit;
  } else if (disputed) {
    text = 'No tie behind these numbers is an unreviewed proposal' + exhibit;
  } else {
    // "All 1 tie" agreed but did not read; one tie is "the one tie".
    text = agree(rc.ties, 'The one tie', 'All ' + countOf(rc.ties, 'tie', 'ties'))
      + ' behind these numbers ' + agree(reviewed, 'has', 'have')
      + ' been reviewed' + exhibit;
  }
  if (disputed) {
    text += ' ' + disputed + ' of ' + countOf(rc.ties, 'tie', 'ties') + ' '
      + agree(disputed, 'is', 'are') + ' disputed in review and still '
      + agree(disputed, 'counts', 'count') + ' here.';
  }
  if (rc.proposed || disputed) {
    const toReview = agree(rc.proposed, 'that tie is reviewed',
      'those ties are reviewed');
    text += ' Treat the brokers and the removal set named here as leads until '
      + (rc.proposed && disputed
        ? toReview + ' and ' + agree(disputed, 'the dispute', 'the disputes')
          + ' settled.'
        : (rc.proposed ? toReview + '.'
          : agree(disputed, 'that dispute is settled.',
            'those disputes are settled.')));
  }
  if (rc.rejected) {
    text += ' ' + countOf(rc.rejected, 'tie was', 'ties were')
      + ' rejected in review and still ' + agree(rc.rejected, 'counts', 'count')
      + ' here.';
  }
  return text;
}

/** The left-out counts of one bucket in words, the non-zero ones only:
 *  "2 unreviewed proposals and 1 superseded tie". */
function leftOutParts(counts, one, many) {
  const c = counts || {};
  const n = (key) => Number(c[key]) || 0;
  const out = [];
  if (n('proposed')) out.push(countOf(n('proposed'), 'unreviewed proposal', 'unreviewed proposals'));
  if (n('disputed')) out.push(countOf(n('disputed'), 'disputed ' + one, 'disputed ' + many));
  if (n('rejected')) out.push(countOf(n('rejected'), 'rejected ' + one, 'rejected ' + many));
  if (n('superseded')) {
    out.push(countOf(n('superseded'), 'superseded ' + one, 'superseded ' + many));
  }
  if (n('other')) {
    out.push(countOf(n('other'), one + ' in another review state',
      many + ' in another review state'));
  }
  return out;
}

/** What the accepted-ties scope left out, in words.
 *  "Accepted", not "reviewed": a disputed tie has been reviewed and is
 *  still left out, and the coverage line counts it as reviewed. Reads
 *  `left_out.ties`, and `left_out.affiliations` when venues were
 *  projected, the one shape the server emits. */
function reviewScopeText(rs) {
  const left = (rs && rs.left_out) || {};
  const ties = leftOutParts(left.ties, 'tie', 'ties');
  let text = ties.length
    ? 'Computed over accepted ties only. Left out: ' + andList(ties) + '. These '
      + 'numbers describe what reviewers have accepted, not everything the case holds.'
    : 'Computed over accepted ties only. Every tie in this view is accepted, so '
      + 'nothing was left out.';
  const aff = leftOutParts(left.affiliations, 'affiliation', 'affiliations');
  if (aff.length) text += ' Affiliations left out before projecting: ' + andList(aff) + '.';
  return text;
}

/** The families a run projected, in the pane's words: "forums and wallets". */
function oneModeFamilies(om) {
  return ((om && om.families) || []).map(
    (f) => (AN_ONE_MODE.find(([key]) => key === f) || [f, f])[1]);
}

function derivedTotal(om) {
  const dt = (om && om.derived_ties) || {};
  return (Number(dt.forum) || 0) + (Number(dt.wallet_control) || 0)
    + (Number(dt.wallet_flow) || 0);
}

/** What projecting venues did, as a note. Says that the derived ties are derived and that
 *  they count although stored inferred ties may be left out, so the projection line and this
 *  note never read as contradicting each other. */
function oneModeText(om, includeInferred) {
  const dt = om.derived_ties || {};
  const parts = [];
  if (dt.forum) parts.push(countOf(dt.forum, 'tie from shared forums', 'ties from shared forums'));
  if (dt.wallet_control) {
    parts.push(countOf(dt.wallet_control, 'tie from shared wallets',
      'ties from shared wallets'));
  }
  if (dt.wallet_flow) {
    parts.push(countOf(dt.wallet_flow, 'tie from money moving between wallets',
      'ties from money moving between wallets'));
  }
  return 'Projected to entities: ' + andList(oneModeFamilies(om)) + '. Derived here: '
    + (parts.length ? andList(parts) : 'none') + '. These ties are derived, not '
    + 'observed, and count here ' + (includeInferred
      ? 'as inferred ties do. '
      : 'although stored inferred ties are left out. ')
    + (om.size_note || '');
}

/** Every exclusion the one-mode projection counted, one line each, so
 *  nothing it left out is silent. Names come from the payload's `label`
 *  keys, which safeLabelsDeep has already de-fanged. */
function oneModeFlags(om) {
  const out = [];
  const warn = (n, text) => { if (Number(n) > 0) out.push(['warn', text]); };
  const n = (key) => Number(om[key]) || 0;
  const over = om.oversized || [];
  if (over.length) {
    const shown = over.slice(0, 5).map((v) => v.label + ' (' + v.size
      + (v.size_basis === 'recorded' ? ' recorded' : '') + ')');
    const rest = (Number(om.oversized_total) || over.length) - shown.length;
    out.push(['warn', 'Left out as larger than ' + countOf(om.max_venue_size, 'entity',
      'entities') + ': ' + shown.join(', ')
      + (rest > 0 ? ', and ' + countOf(rest, 'more', 'more') : '') + '.']);
  }
  warn(n('pairs_same_identity'), countOf(n('pairs_same_identity'), 'pair', 'pairs')
    + ' sharing a venue ' + agree(n('pairs_same_identity'), 'was', 'were')
    + ' not tied, because the two are recorded as one identity.');
  warn(n('pairs_identity_disputed'), countOf(n('pairs_identity_disputed'), 'pair',
    'pairs') + ' linked only by a disputed or rejected identity claim '
    + agree(n('pairs_identity_disputed'), 'keeps its', 'keep their') + ' derived tie.');
  warn(n('pairs_not_contemporaneous'), countOf(n('pairs_not_contemporaneous'), 'pair',
    'pairs') + ' sharing a venue at different times '
    + agree(n('pairs_not_contemporaneous'), 'was', 'were') + ' not tied.');
  warn(n('pairs_below_min_shared'), countOf(n('pairs_below_min_shared'), 'pair', 'pairs')
    + ' sharing fewer venues than the minimum '
    + agree(n('pairs_below_min_shared'), 'was', 'were') + ' left untied.');
  warn(n('flow_legs_not_contemporaneous'), countOf(n('flow_legs_not_contemporaneous'),
    'payment leg', 'payment legs') + ' fell outside the time the wallets were '
    + 'controlled, and ' + agree(n('flow_legs_not_contemporaneous'), 'pays', 'pay')
    + ' nobody.');
  warn(n('transactions_unattributed'), countOf(n('transactions_unattributed'),
    'transaction', 'transactions') + ' with no recorded controller on either side '
    + agree(n('transactions_unattributed'), 'draws', 'draw') + ' no tie.');
  warn(n('transactions_partly_unattributed'), countOf(
    n('transactions_partly_unattributed'), 'transaction', 'transactions') + ' '
    + agree(n('transactions_partly_unattributed'), 'has', 'have') + ' legs with no '
    + 'recorded controller; that share of the money is not handed to anyone else.');
  warn(n('self_transfers'), countOf(n('self_transfers'), 'transfer', 'transfers')
    + ' between wallets of one entity or one identity '
    + agree(n('self_transfers'), 'was', 'were') + ' not counted as a tie.');
  warn(n('flow_already_paid'), countOf(n('flow_already_paid'), 'money flow',
    'money flows') + ' between entities already joined by a recorded payment '
    + agree(n('flow_already_paid'), 'was', 'were') + ' not added again.');
  warn(n('flow_legs_through_oversized_wallets'), countOf(
    n('flow_legs_through_oversized_wallets'), 'payment leg', 'payment legs')
    + ' through a wallet with more controllers than the limit '
    + agree(n('flow_legs_through_oversized_wallets'), 'draws', 'draw') + ' no tie.');
  warn(n('paid_legs_unattributed'), countOf(n('paid_legs_unattributed'), 'payment',
    'payments') + ' to or from a wallet with no recorded controller '
    + agree(n('paid_legs_unattributed'), 'draws', 'draw') + ' no tie.');
  /* Only types that counted: a zero never becomes "0 controls ties". */
  const dropped = Object.entries(om.edges_dropped_with_venues || {})
    .filter(([, count]) => Number(count) > 0);
  if (dropped.length) {
    out.push(['warn', 'Ties to the projected venues left the view with them: '
      + andList(dropped.map(([type, count]) => countOf(count,
        edgeTypeName(type).toLowerCase() + ' tie', edgeTypeName(type).toLowerCase()
          + ' ties'))) + '.']);
  }
  const none = Object.entries(om.venues_without_ties || {})
    .filter(([, count]) => Number(count) > 0);
  if (none.length) {
    const total = none.reduce((s, [, count]) => s + Number(count), 0);
    out.push(['note', countOf(total, 'projected venue', 'projected venues') + ' ('
      + andList(none.map(([type]) => typeName(type))) + ') '
      + agree(total, 'draws', 'draw') + ' no tie: one member, every pair excluded, '
      + 'or no payment with a recorded controller.']);
  }
  const floor = Number((om.members_not_drawing || {}).confidence) || 0;
  if (floor) {
    out.push(['note', countOf(floor, 'membership', 'memberships') + ' below the '
      + 'confidence floor ' + agree(floor, 'counts', 'count') + ' toward venue sizes '
      + 'but ' + agree(floor, 'draws', 'draw') + ' no tie.']);
  }
  return out;
}

export function renderAnalytics() {
  const a = state.analytics;
  if (!a) return;
  show($('an-empty'), false);
  show($('an-results'), true);
  /* The trend canvas is sized on tab entry, when a case with no run has #an-results hidden
     and the box has no width; unsized, the chart draws into the default 300x150 bitmap
     stretched to the CSS box. So it is sized here, once the box has a width; drawHistory also
     sizes itself. */
  resizeHistory();

  state.analyticsCommunityNo = new Map(
    ((a.cohesion || {}).community_sizes || []).map((s, i) => [s.community, i + 1]));

  const p = a.projection || {};
  const rc = a.review_coverage;
  /* The as-of instant goes through fmtTime, as every console time does, the counts agree with
     their nouns, and the view is in the readout's words (viewWords). Dyads are "connected
     pairs", and the ties behind them are counted too, since parallel ties collapse into one
     pair. */
  /* The projection options are part of the view, so the line says them. Derived ties are
     counted although stored inferred ties may be left out, and it says so rather than leaving
     "inferred left out" beside numbers that rest on derived ties. */
  const om = a.one_mode;
  $('an-projection').textContent = viewWords(p)
    + (p.review_scope === 'accepted' ? ' | accepted ties only' : '')
    + (om ? ' | ' + andList(oneModeFamilies(om)) + ' projected to entities: '
      + countOf(derivedTotal(om), 'derived tie', 'derived ties') + ' included'
      + (p.include_inferred ? '' : ', although stored inferred ties are left out')
      : '')
    + ' | ' + countOf(a.node_count, 'entity', 'entities') + ', '
    + countOf(a.dyad_count, 'connected pair', 'connected pairs') + ' from '
    + countOf(a.edge_count, 'tie', 'ties') +
    /* "reviewed" counts a disputed tie, since someone looked at it, so the dispute is named
       beside it rather than read as settled. */
    (rc ? ' | reviewed ' + (rc.ties - rc.proposed) + ' of ' + rc.ties
          + (rc.disputed ? ', disputed ' + rc.disputed : '')
          + ', on an exhibit ' + rc.evidenced + ' of ' + rc.ties : '') +
    ' | decay: ' + decayWords(a);

  renderAnalyticsFlags(a);
  renderAnalyticsLeads(a);
  renderAnalyticsTable(a);
  renderKeyPlayer();
  renderCohesion(a);
  renderConcor();
  renderRege();
  renderBalance(a);
  syncAnalysisSizeOptions();
  /* The trend's filter is this run's projection, so a trend already open
     is re-read against it. */
  if (state.analyticsHistory) renderMetricHistory();
}

/** Every caveat the API returned, rendered as a visible warning. Dropping
 *  one would let a number read as more certain than it is. */
export function renderAnalyticsFlags(a) {
  const box = $('an-flags');
  clear(box);
  /* A set shown on the graph from this run says so when it goes stale. */
  if (state.focus && state.focus.kind === 'set') renderFocusFlag();
  const flags = [];
  const cur = state.analyticsCurrency;
  if (cur && cur.current === false) {
    flags.push(['warn', 'The graph has changed since this run (checked '
      + fmtTime(cur.checkedAt) + '). These numbers describe it as it was.']);
  } else if (cur && cur.current === null && cur.note) {
    flags.push(['note', 'Whether the graph has changed since this run is not '
      + 'known: ' + cur.note]);
  }
  if (a.truncated) flags.push(['warn', a.truncation_note]);
  if (a.is_approximate) flags.push(['warn', a.approximation_note]);
  if (a.mode_warning) flags.push(['warn', a.mode_warning]);
  if (a.eigenvector_meaningful === false) flags.push(['note', a.eigenvector_note]);
  const rc = a.review_coverage;
  if (rc && rc.ties) {
    /* A disputed tie is a recorded doubt, so it warns as an unreviewed one does. With nothing
       outstanding the run's own line has already said both counts. */
    if (rc.proposed || rc.disputed || rc.rejected) flags.push(['warn', reviewCoverageText(rc)]);
  } else if (!rc) {
    flags.push(['note', 'Stored before review and evidence coverage were recorded. '
      + 'Run the analysis again to see it.']);
  }
  /* The scope is always said, and what it left out. */
  if (a.review_scope && a.review_scope.scope === 'accepted') {
    flags.push(['note', reviewScopeText(a.review_scope)]);
  }
  /* What was projected, then every exclusion, warned. */
  if (a.one_mode) {
    flags.push(['note', oneModeText(a.one_mode,
      !!(a.projection && a.projection.include_inferred))]);
    for (const flag of oneModeFlags(a.one_mode)) flags.push(flag);
  }
  if (a.decay && a.decay.half_life_months && (a.decay.undated_edges || a.decay.faded_dyads)) {
    flags.push(['note', 'Trust decay: ' + decayWords(a) + '.']);
  }
  for (const [kind, text] of flags) {
    const row = el('p', 'an-flag an-flag-' + kind, text);
    box.appendChild(row);
  }
}

/** docs/03 wants the interface to teach the broker pattern rather than print a number: high
 *  betweenness with low degree is the classic broker signature.
 *
 *  The server's rule is relative; this says, in each actor's own numbers, why they qualified,
 *  keeps the two leads apart, says "5 of 9" when a list is cut, and says so when nobody
 *  qualifies. */
function renderAnalyticsLeads(a) {
  const box = $('an-leads');
  clear(box);
  const rule = a.broker_rule || {};
  const tied = rule.connected_count || a.node_count;
  const among = countOf(tied, 'entity with ties', 'entities with ties');
  const median = rule.median_degree;
  const groups = [
    ['few_ties', 'Few ties, high brokerage', (n) => 'degree ' + n.degree
      + (median === null || median === undefined ? '' : ' (median ' + num(median) + ')')
      + ', ' + ordinal(n.betweenness_rank) + ' for brokerage of ' + among],
    ['structural_hole', 'Spans a structural hole', (n) =>
      ordinal(n.constraint_rank) + ' least constrained and '
      + ordinal(n.betweenness_rank) + ' for brokerage, of ' + among],
  ];
  const card = el('div', 'card an-leads-card');
  card.appendChild(el('h4', 'h4', 'Brokers worth a look'));
  let any = false;
  for (const [kind, title, why] of groups) {
    const list = (a.nodes || []).filter((n) => n.broker_kind === kind);
    if (!list.length) continue;
    any = true;
    const group = el('div', 'an-lead-group');
    group.appendChild(el('p', 'an-lead-kind', title));
    const all = !!(state.analyticsLeadsAll && state.analyticsLeadsAll[kind]);
    const shown = all ? list : list.slice(0, 5);
    for (const n of shown) {
      const item = el('div', 'an-lead');
      const head = el('p', 'an-lead-head');
      head.appendChild(actorButton(n));
      head.appendChild(document.createTextNode(': ' + why(n)));
      item.appendChild(head);
      group.appendChild(item);
    }
    if (list.length > shown.length) {
      const more = el('p', 'muted small an-lead-more',
        'Showing ' + shown.length + ' of ' + list.length + '. ');
      const btn = el('button', 'btn ghost small', 'Show all ' + list.length);
      btn.type = 'button';
      btn.addEventListener('click', () => {
        state.analyticsLeadsAll = { ...(state.analyticsLeadsAll || {}), [kind]: true };
        renderAnalyticsLeads(state.analytics);
      });
      more.appendChild(btn);
      group.appendChild(more);
    }
    card.appendChild(group);
  }
  if (!any) {
    card.appendChild(el('p', 'muted small', 'Nobody here stands out as a broker.'));
  }
  card.appendChild(moreDetails('How these are chosen', el('p', 'muted small an-lead-rule',
    'Among the ' + among + ': few ties means three or '
    + 'fewer, or fewer than the median entity'
    + (median === null || median === undefined ? '' : ' (' + num(median) + ')')
    + ', with brokerage in the top fifth; a structural hole means the least '
    + 'constrained quarter and the top quarter for brokerage.')));
  box.appendChild(card);
}

/** An actor's name as a real control: "Show null_auk on graph".
 *
 *  The row is inert and the name is the button, so the drill-down has a role and a tab stop
 *  and a click on a row never moves a mouse user to another pane unannounced. */
function actorButton(n) {
  const b = el('button', 'an-entity', n.label);
  b.type = 'button';
  b.title = 'Show ' + n.label + ' on graph';
  b.setAttribute('aria-label', b.title);
  b.addEventListener('click', () => {
    selectTab('graph');
    selectNode(n.id);
  });
  return b;
}

/* --- the actor table: sortable, and filterable by community ---------------
 *
 * Each heading is a button carrying aria-sort, and a cluster filter sits above the table, so
 * "who is least constrained" or "who else is in community 2" is not a scan of every row. */
const AN_SORTS = {
  label: { first: 'ascending', get: (n) => String(n.label || '').toLowerCase() },
  degree: { first: 'descending', get: (n) => n.degree },
  vouches: { first: 'descending', get: (n) => n.positive_in_degree },
  betweenness: { first: 'descending', get: (n) => n.betweenness },
  /* Least constrained first: the broker end, the way the rank runs. */
  constraint: { first: 'ascending', get: (n) => n.constraint },
  effective_size: { first: 'descending', get: (n) => n.effective_size },
  community: { first: 'ascending', get: (n) => communityNo(n.community) },
};

function currentSort() {
  return state.analyticsSort || { key: 'betweenness', dir: 'descending' };
}

/** The rows in the chosen order. An undefined value sorts last in either
 *  direction: "not defined" is not the smallest number. Ties keep the
 *  server's order, which is betweenness. */
function sortedActors(nodes) {
  const s = currentSort();
  const spec = AN_SORTS[s.key] || AN_SORTS.betweenness;
  const sign = s.dir === 'ascending' ? 1 : -1;
  return nodes.map((n, i) => ({ n, i })).sort((x, y) => {
    const u = spec.get(x.n), v = spec.get(y.n);
    const un = u === null || u === undefined, vn = v === null || v === undefined;
    if (un || vn) return un === vn ? x.i - y.i : (un ? 1 : -1);
    if (u < v) return -sign;
    if (u > v) return sign;
    return x.i - y.i;
  }).map((x) => x.n);
}

export function sortAnalysisBy(key) {
  const s = currentSort();
  const spec = AN_SORTS[key];
  if (!spec) return;
  const dir = s.key === key
    ? (s.dir === 'ascending' ? 'descending' : 'ascending')
    : spec.first;
  state.analyticsSort = { key, dir };
  if (state.analytics) renderAnalyticsTable(state.analytics);
}

function renderSortHeaders() {
  const s = currentSort();
  for (const th of document.querySelectorAll('#an-table th[data-sort]')) {
    th.setAttribute('aria-sort',
      th.dataset.sort === s.key ? s.dir : 'none');
  }
}

/** The cluster filter's choices, from this run's community sizes. */
function renderCommunityFilter(a) {
  const sel = $('an-community');
  const sizes = ((a.cohesion || {}).community_sizes || []);
  const pairs = [['', 'All clusters (' + countOf(a.node_count, 'entity', 'entities') + ')']];
  for (const s of sizes) {
    pairs.push([String(s.community), 'Cluster ' + communityNo(s.community)
      + ' (' + countOf(s.size, 'entity', 'entities') + ')']);
  }
  if (!pairs.some(([v]) => v === state.analyticsCommunity)) state.analyticsCommunity = '';
  opts(sel, pairs, state.analyticsCommunity || '');
  $('an-community-show').disabled = !state.analyticsCommunity;
}

export function renderAnalyticsTable(a) {
  const body = $('an-body');
  renderCommunityFilter(a);
  renderSortHeaders();
  const filter = state.analyticsCommunity;
  const rows = sortedActors((a.nodes || []).filter(
    (n) => !filter || String(n.community) === filter));
  const built = document.createDocumentFragment();
  /* The bar beside a betweenness is that value against the largest in the run, never against the
     rows a cluster filter leaves. */
  const most = Math.max(0, ...(a.nodes || []).map((n) => Number(n.betweenness) || 0));
  for (const n of rows) {
    const tr = el('tr');
    tr.dataset.id = n.id;
    if (n.id === state.analyticsHistoryNode) tr.classList.add('charted');
    const name = el('td', hueClass(n.node_type));
    name.appendChild(el('i', 'swatch'));
    name.appendChild(actorButton(n));
    if (n.is_cut_vertex) {
      name.appendChild(document.createTextNode(' '));
      const chip = el('span', 'chip small', 'cut');
      chip.title = 'Articulation point: removing this entity disconnects the '
                 + 'network. A single point of failure in the structure.';
      name.appendChild(chip);
    }
    tr.appendChild(name);
    tr.appendChild(el('td', null, String(n.degree)));
    /* docs/03: vouches RECEIVED (accumulated reputation) and vouches GIVEN
       (reputation staked) mean opposite things, so they never collapse into
       one number. Accusations are shown alongside only when there are any. */
    const vouch = el('td', null,
      n.positive_in_degree + ' / ' + n.positive_out_degree);
    vouch.title = 'Vouches received ' + n.positive_in_degree + ', given '
      + n.positive_out_degree;
    if (n.negative_in_degree || n.negative_out_degree) {
      vouch.appendChild(el('span', 'muted small', '  accused '
        + n.negative_in_degree + ' / ' + n.negative_out_degree));
      vouch.title += '. Accusations received ' + n.negative_in_degree + ', made '
        + n.negative_out_degree;
    }
    tr.appendChild(vouch);
    tr.appendChild(rankCell(n.betweenness, n.betweenness_rank,
                            n.betweenness_percentile, a.node_count, most));
    tr.appendChild(rankCell(n.constraint, n.constraint_rank,
                            n.constraint_percentile, a.node_count));
    tr.appendChild(el('td', absentClass(n.effective_size),
      metricNum(n.effective_size, 2)));
    const cno = communityNo(n.community);
    const community = el('td', absentClass(n.community),
      n.community === null || n.community === undefined
        ? 'none' : String(cno));
    if (cno !== null) {
      const size = communitySize(n.community);
      community.title = 'Cluster ' + cno
        + (size === null ? '' : ': ' + countOf(size, 'entity', 'entities'));
    }
    tr.appendChild(community);
    /* Its own control rather than a second meaning for the name: the name
       means "show me this actor in the graph", and one gesture that does
       two things is one an analyst learns to distrust. */
    const trend = el('td');
    const trendBtn = el('button', 'btn ghost small', 'Trend');
    trendBtn.type = 'button';
    trendBtn.setAttribute('aria-label', 'Trend of ' + n.label);
    trendBtn.setAttribute('aria-pressed',
      n.id === state.analyticsHistoryNode ? 'true' : 'false');
    trendBtn.addEventListener('click', () => {
      loadMetricHistory(n.id, n.label);
      markChartedRow(n.id);
      revealTrend();
    });
    trend.appendChild(trendBtn);
    tr.appendChild(trend);
    built.appendChild(tr);
  }
  body.replaceChildren(built);
}

/** Raw value with its rank and percentile, because "3rd of 214" is the
 *  part an analyst can actually act on (docs/03). `most`, when given, draws the value as a bar
 *  against it. */
function rankCell(value, rank, percentile, total, most) {
  const td = el('td', 'an-rank');
  if (value === null || value === undefined) {
    td.appendChild(el('span', 'muted', 'not defined'));
    td.title = 'Undefined for this entity (an isolate has no structural '
             + 'position to measure).';
    return td;
  }
  if (most) {
    const bar = el('meter', 'an-bar');
    bar.max = most;
    bar.value = value;
    bar.setAttribute('aria-hidden', 'true');
    td.appendChild(bar);
  }
  td.appendChild(el('span', 'num', metricNum(value, 3)));
  const known = percentile !== null && percentile !== undefined;
  td.appendChild(el('span', 'muted small',
    '  #' + rank + (known ? ' p' + num(percentile, 0) : '')));
  td.title = ordinal(rank) + ' of ' + total
    + (known ? ', percentile ' + num(percentile, 0) : '');
  return td;
}

/* ── metric history ────────────────────────────────────────────────────
 *
 * Rules this pane keeps:
 *
 *  1. It never joins the suite in a `Promise.all`: both need `analytics.run`, but a failure
 *     here must not blank a table that already rendered.
 *  2. A 403 is not an empty state: "no history" and "you may not see the history" are
 *     different facts.
 *  3. A gap is not a zero, and this cannot show one. `analytics_runs` skips the row when a
 *     metric is undefined for a node (the constraint of an isolate) and `node_metric.value`
 *     is NOT NULL, so an undefined run is absent, which this endpoint cannot tell from "no
 *     run happened". The line spans it and the help text says so. The `pen` break below
 *     still guards a null, but it is a guard, not the mechanism.
 *  4. The series arrives newest first; a left-to-right time axis reverses it, or every trend
 *     on screen inverts.
 *  5. The x axis is the world time a run measured (its as-of, or its start on the live
 *     graph), not when somebody clicked Run.
 *  6. Only runs under the projection on screen are joined into the line: runs under other
 *     parameters are different measurements, and a line between them draws a "promotion"
 *     that is a change of parameters.
 */
const histCanvas = $('an-hist-chart');

const histCtx = histCanvas.getContext('2d');

export async function loadMetricHistory(nodeId, label) {
  if (!state.caseId || !nodeId) return;
  /* One actor's trend at a time, and only in the case it was asked in: a reply for the case
     left behind, or for an actor picked before the latest, would chart the wrong person. */
  const token = caseToken();
  const gen = state.analyticsHistoryGen = (state.analyticsHistoryGen || 0) + 1;
  const stale = () => caseChanged(token) || gen !== state.analyticsHistoryGen;
  state.analyticsHistoryNode = nodeId;
  state.analyticsHistoryLabel = label || '';
  $('an-hist-box').classList.add('on');
  $('an-hist-back').textContent = 'Return to ' + visibleText(state.analyticsHistoryLabel);
  resizeHistory();
  const metric = $('an-hist-metric').value;
  state.analyticsHistoryMetric = metric;
  $('an-hist-who').textContent = 'loading ' + metric.replace(/_/g, ' ')
    + ' for ' + visibleText(state.analyticsHistoryLabel) + '…';
  try {
    const q = new URLSearchParams({ metric: metric, limit: '50' });
    const body = await api(
      cpath('/analytics/history/' + encodeURIComponent(nodeId))
      + '?' + q.toString());
    if (stale()) return;
    state.analyticsHistory = body;
    renderMetricHistory();
  } catch (err) {
    if (stale()) return;
    /* Own try/catch, own surface. `#an-results`, `#an-status` and the
       actors table are deliberately untouched. */
    state.analyticsHistory = null;
    renderList('an-hist-body', 'an-hist-empty', [], histRow);
    drawHistory();
    $('an-hist-who').textContent = '';
    if (err instanceof ApiError
        && (err.status === 403 || err.status === 404 || err.status === 400)) {
      listRefused('an-hist-empty', refusedWords(
        err, 'Metric history needs analytics.run on this case.'));
      return;
    }
    showLoadFailure('an-hist-empty', 'The trend', err);
  }
}

/** The chart renders below the whole table, so its heading is brought into view and focused
 *  (a keyboard user lands on it), and the charted row is marked so the chart can be traced
 *  back to it. */
function revealTrend() {
  const head = $('an-hist-head');
  head.scrollIntoView({ block: 'start', behavior: reduceMotion ? 'auto' : 'smooth' });
  head.focus({ preventScroll: true });
}

/** From the chart back to the row it was opened from. */
export function returnToChartedRow() {
  const btn = $('an-body').querySelector('tr.charted button[aria-pressed]');
  if (!btn) return;
  btn.scrollIntoView({ block: 'nearest' });
  btn.focus({ preventScroll: true });
}

function markChartedRow(nodeId) {
  for (const tr of $('an-body').querySelectorAll('tr')) {
    const on = tr.dataset.id === nodeId;
    tr.classList.toggle('charted', on);
    const btn = tr.querySelector('button[aria-pressed]');
    if (btn) btn.setAttribute('aria-pressed', on ? 'true' : 'false');
  }
}

/** The projection a history point was measured under, as a key: preset,
 *  confidence floor, inferred in or out, decay. The as-of time is left
 *  out on purpose, because it is the axis. */
function trendKey(preset, params) {
  const p = params || {};
  /* The review scope and the venue projection (every one of its parameters, min_shared
     included) measure something else too, so runs under them never join another projection's
     line. */
  const om = p.one_mode;
  return [preset || p.preset || '', p.min_confidence || '',
          String(!!p.include_inferred), String(p.decay_half_life_months || ''),
          p.review_scope || 'all',
          om ? [(om.families || []).join(','), om.weighting, om.max_venue_size,
                om.min_shared].join(';') : ''].join('|');
}

/** The key of the run on screen, which the trend joins into a line. */
function shownTrendKey() {
  const a = state.analytics;
  if (!a) return null;
  const p = a.projection || {};
  return trendKey(p.preset, { min_confidence: p.min_confidence,
    include_inferred: p.include_inferred,
    decay_half_life_months: (a.params || {}).decay_half_life_months,
    review_scope: p.review_scope, one_mode: p.one_mode });
}

/** The world time a point measured: its as-of, or when the run started
 *  when it measured the live graph. */
function worldTime(p) {
  return (p.params && p.params.as_of) || p.as_of || p.at;
}

/** The series as the pane shows it: every point marked as under the
 *  projection on screen or not, and, unless "Include other projections"
 *  is ticked, only the former. */
function trendSeries() {
  const body = state.analyticsHistory;
  const raw = (body && body.series) || [];
  const key = shownTrendKey();
  const all = !!$('an-hist-all').checked;
  const marked = raw.map((p) => ({ ...p,
    same: key === null || trendKey(p.preset, p.params) === key }));
  return { rows: all ? marked : marked.filter((p) => p.same),
           hidden: marked.filter((p) => !p.same).length, all };
}

export function renderMetricHistory() {
  const s = trendSeries();
  const series = s.rows;
  renderList('an-hist-body', 'an-hist-empty', series, histRow);
  if (!series.length) {
    /* A legitimate 200 with nothing in it, which is its OWN fact and not
       the refusal above: the actor is visible, the metric is valid, and no
       completed run at this clearance has recorded it. */
    $('an-hist-empty').textContent = s.hidden && !s.all
      ? 'No completed run under this projection has recorded this metric '
        + 'for this entity. ' + countOf(s.hidden, 'run', 'runs') + ' under other '
        + 'projections ' + agree(s.hidden, 'is', 'are') + ' hidden: tick '
        + '"Include other projections" to see ' + agree(s.hidden, 'it', 'them') + '.'
      : 'No completed run has recorded this metric for this entity at your '
        + 'visibility. A trend needs at least two runs.';
  }
  const who = visibleText(state.analyticsHistoryLabel);
  $('an-hist-who').textContent = series.length
    ? who + ' · ' + countOf(series.length, 'run', 'runs')
      + (s.hidden && !s.all
        ? ' (' + s.hidden + ' under other projections hidden)' : '')
    : who;
  drawHistory();
}

export function histRow(p) {
  const tr = el('tr');
  if (p.same === false) tr.classList.add('other-projection');
  tr.appendChild(el('td', null, fmtTime(p.at)));
  /* The world time the run measured, not when it ran. A run with no as_of measured the live
     graph, so its own start is the world time it describes. */
  const asOf = (p.params && p.params.as_of) || p.at;
  tr.appendChild(el('td', absentClass(asOf), fmtTime(asOf)));
  const val = el('td', absentClass(p.value), metricNum(p.value, 4));
  if (p.is_approximate) {
    const chip = el('span', 'chip small warn', 'approx');
    chip.title = 'Computed with sampling (betweenness pivots), so this '
               + 'value is an estimate and small movements between two '
               + 'approximate runs may be sampling noise rather than change.';
    val.appendChild(document.createTextNode(' '));
    val.appendChild(chip);
  }
  tr.appendChild(val);
  tr.appendChild(el('td', absentClass(p.rank),
    p.rank === null || p.rank === undefined
      ? 'unranked' : ordinal(p.rank) + ' of ' + (p.node_count || '?')));
  tr.appendChild(el('td', absentClass(p.percentile),
    p.percentile === null || p.percentile === undefined
      ? 'unranked' : 'p' + num(p.percentile, 0)));
  /* The projection is per point and not per chart on purpose: weights are not comparable
     across parameters, so two points from different projections are two measurements and the
     row says so: the preset, the confidence floor, inferred ties in or out, and decay. */
  const params = p.params || {};
  const preset = el('td', absentClass(p.preset), p.preset || NO_VALUE);
  const bits = [];
  if (params.min_confidence) bits.push(params.min_confidence + ' and above');
  if (params.include_inferred === true || params.include_inferred === false) {
    bits.push('inferred ' + (params.include_inferred ? 'in' : 'out'));
  }
  if (params.decay_half_life_months) {
    bits.push('decay ' + params.decay_half_life_months + ' months');
  }
  /* Said only when set, so a default row carries neither. */
  if (params.review_scope === 'accepted') bits.push('accepted ties only');
  if (params.one_mode) bits.push('projected: ' + andList(oneModeFamilies(params.one_mode)));
  if (bits.length) preset.appendChild(el('span', 'muted small', '  ' + bits.join(', ')));
  tr.appendChild(preset);
  return tr;
}

/** The canvas bitmap made to match its box, at the device pixel ratio.
 *  Returns false while the box has no size (a hidden pane).
 *
 *  Every draw sizes first, and a ResizeObserver redraws whenever the box changes: a bitmap
 *  sized while the pane was hidden stays at the default 300 pixels and crops the newest runs. */
function syncHistoryBitmap() {
  const dpr = window.devicePixelRatio || 1;
  const w = histCanvas.clientWidth, h = histCanvas.clientHeight;
  if (!w || !h) return false;
  const bw = Math.round(w * dpr), bh = Math.round(h * dpr);
  if (histCanvas.width !== bw) histCanvas.width = bw;
  if (histCanvas.height !== bh) histCanvas.height = bh;
  histCtx.setTransform(dpr, 0, 0, dpr, 0, 0);
  return true;
}

export function resizeHistory() {
  const w = histCanvas.clientWidth, h = histCanvas.clientHeight;
  if (!w || !h) return;
  drawHistory();
}

/* Held in a const: an observer nothing references can be collected. */
const histObserver = typeof ResizeObserver === 'function'
  ? new ResizeObserver(() => { drawHistory(); }) : null;

/** The trend, drawn rather than styled — same reason as the density strip:
 *  the CSP leaves no inline style to place a point with. */
export function drawHistory() {
  if (!syncHistoryBitmap()) return;
  const w = histCanvas.clientWidth, h = histCanvas.clientHeight;
  histCtx.clearRect(0, 0, w, h);
  histCtx.fillStyle = PAINT.surface2;
  histCtx.fillRect(0, 0, w, h);

  /* A label band above the plot and a date band below it. */
  const pad = { l: 8, r: 8, t: 16, b: 16 };
  const baseline = () => {
    histCtx.strokeStyle = PAINT.grid;
    histCtx.lineWidth = 1;
    histCtx.beginPath();
    histCtx.moveTo(0, h - pad.b + 0.5);
    histCtx.lineTo(w, h - pad.b + 0.5);
    histCtx.stroke();
  };

  const raw = state.analyticsHistory ? trendSeries().rows : [];
  if (raw.length < 1) { baseline(); return; }

  /* Oldest on the LEFT. The API orders newest first by run; the stable
     sort then orders by the world time each run measured, keeping run
     order among runs of the same moment. */
  const pts = raw.slice().reverse()
    .map((p) => ({ p, t: Date.parse(worldTime(p)) }))
    .filter((q) => Number.isFinite(q.t))
    .sort((a, b) => a.t - b.t);

  const iw = Math.max(1, w - pad.l - pad.r);
  const ih = Math.max(1, h - pad.t - pad.b);

  const ok = (q) => typeof q.p.value === 'number' && Number.isFinite(q.p.value);
  const defined = pts.filter(ok);
  if (!defined.length) { baseline(); return; }
  const vals = defined.map((q) => q.p.value);
  const vLow = Math.min.apply(null, vals);
  const vHigh = Math.max.apply(null, vals);
  /* The drawing range is padded, so a flat series draws as a flat line down the middle, but
     only measured values are printed: a padded bound can be an impossible value. */
  const flat = vHigh - vLow < 1e-12;
  const span = flat ? Math.max(Math.abs(vHigh) * 0.1, 0.5) : (vHigh - vLow) * 0.08;
  const vMin = vLow - span, vMax = vHigh + span;
  const tMin = pts[0].t, tMax = pts[pts.length - 1].t;

  const x = (q, i) => {
    if (tMax > tMin) return pad.l + ((q.t - tMin) / (tMax - tMin)) * iw;
    return pad.l + (pts.length === 1 ? iw / 2 : (i / (pts.length - 1)) * iw);
  };
  const y = (v) => pad.t + ih - ((v - vMin) / (vMax - vMin)) * ih;

  baseline();

  /* The line joins only the runs under the projection on screen. `pen`
     breaks it if a value is ever unrenderable; see the note above for why
     that is a guard and not gap handling. */
  histCtx.strokeStyle = PAINT.accent;
  histCtx.lineWidth = 2;
  histCtx.beginPath();
  let pen = false;
  pts.forEach((q, i) => {
    /* A run under another projection is not on this line, so it neither
       joins nor breaks it. */
    if (q.p.same === false) return;
    if (!ok(q)) { pen = false; return; }
    const px = x(q, i), py = y(q.p.value);
    if (pen) histCtx.lineTo(px, py); else histCtx.moveTo(px, py);
    pen = true;
  });
  histCtx.stroke();

  /* Points. An approximate run is marked, because two approximate values
     can differ by sampling alone and that must not read as movement. A
     run under another projection is a hollow ring, never on the line. */
  pts.forEach((q, i) => {
    if (!ok(q)) return;
    const px = x(q, i), py = y(q.p.value);
    histCtx.beginPath();
    histCtx.arc(px, py, q.p.is_approximate ? 3.5 : 2.5, 0, Math.PI * 2);
    if (q.p.same === false) {
      histCtx.strokeStyle = PAINT.dim;
      histCtx.lineWidth = 1.5;
      histCtx.stroke();
    } else {
      histCtx.fillStyle = q.p.is_approximate ? PAINT.alert : PAINT.accent;
      histCtx.fill();
    }
  });

  /* Only measured values, and the dates the runs measured. A crowded axis
     is unreadable at this height, and the table below carries every exact
     value anyway. */
  histCtx.fillStyle = PAINT.dim;
  histCtx.font = PAINT.monoFont || '10px monospace';
  histCtx.textBaseline = 'alphabetic';
  histCtx.textAlign = 'left';
  /* Both ends in one label on the left: the top right corner is where a rising series has its
     newest and highest point, so a label there reads as that point's value. */
  histCtx.fillText(flat
    ? num(vHigh, 3) + (defined.length > 1 ? ' in every run shown' : '')
    : 'highest ' + num(vHigh, 3) + ' · lowest ' + num(vLow, 3), pad.l, pad.t - 4);
  const first = fmtDate(tMin), last = fmtDate(tMax);
  if (first === last) {
    histCtx.textAlign = 'center';
    histCtx.fillText(first, pad.l + iw / 2, h - 3);
  } else {
    histCtx.textAlign = 'left';
    histCtx.fillText(first, pad.l, h - 3);
    histCtx.textAlign = 'right';
    histCtx.fillText(last, w - pad.r, h - 3);
  }
}

/* --- key player, cohesion, balance --------------------------------------- */

/** A button that shows a set of actors on the sociogram. The spec may be
 *  a function, read at the click, when it depends on the graph on screen
 *  then rather than when the card was drawn. */
function graphButton(text, spec) {
  const b = el('button', 'btn ghost small an-graph-btn', text);
  b.type = 'button';
  b.addEventListener('click', () => {
    showSetOnGraph(typeof spec === 'function' ? spec() : spec);
  });
  return b;
}

function pctOf(f) { return Math.round(Number(f) * 100) + '%'; }

/** "falls into 4 pieces of 12, 9, 4 and 2 actors"; a long tail of
 *  fragments is summarised by its largest five. */
function piecesText(pieces) {
  if (!pieces.length) return 'is empty';
  if (pieces.length === 1) {
    return 'stays in one piece of ' + countOf(pieces[0], 'entity', 'entities');
  }
  const shown = pieces.length > 6 ? pieces.slice(0, 5) : pieces;
  return 'falls into ' + countOf(pieces.length, 'piece', 'pieces')
    + (pieces.length > 6 ? ', the five largest of ' : ' of ')
    + andList(shown) + ' entities';
}

export function renderKeyPlayer() {
  const box = $('an-kpp');
  clear(box);
  /* A removal set shown on the graph says so when its run goes stale. */
  if (state.focus && state.focus.kind === 'set') renderFocusFlag();
  const k = state.analyticsKpp;
  const size = Number($('an-kpp-n').value);
  /* A missing result says so: a blank section under "who holds this network together" reads
     as "nobody does". */
  if (!k || k.missing) {
    const card = el('div', 'card');
    card.appendChild(el('p', 'muted small', 'Not computed for this view yet.'));
    const btn = el('button', 'btn small', 'Find the ' + size + '-entity removal set');
    btn.type = 'button';
    btn.addEventListener('click', () => { loadKeyPlayer(false); });
    card.appendChild(btn);
    box.appendChild(card);
    return;
  }
  if (k.pending) {
    box.appendChild(el('p', 'muted small', k.reading
      ? 'Looking for a stored ' + k.n + '-entity removal set...'
      : 'Finding the ' + k.n + '-entity removal set...'));
    return;
  }
  if (k.error) {
    box.appendChild(el('p', 'muted small', k.error));
    return;
  }
  const r = k.key_player;
  const card = el('div', 'card');
  if (k.current === false) {
    card.appendChild(el('p', 'an-flag an-flag-warn', 'The graph has changed '
      + 'since this key-player run. Run the analysis again to recompute it.'));
  }
  if (k.computed_at) {
    card.appendChild(el('p', 'muted small', 'From the key-player run of '
      + fmtTime(k.computed_at) + ' (' + ageText(k.computed_at) + ').'));
  }
  /* The share of pairs cut off is the reading; F is the same number as a fraction, defined in
     the tooltip. The card that names a set has just given that share, so it says "that share";
     the card that names nobody has not, so it says which share. */
  const method = () => {
    const line = el('p', 'muted small', 'Fragmentation (F) goes from ' + num(r.fragmentation_before, 3)
      + ' to ' + num(r.fragmentation_after, 3) + '.');
    line.title = 'F is the share of pairs of entities unable to reach each other, as a fraction: 0 means everyone '
      + 'can reach everyone, 1 means nobody can reach anybody. The set comes from a fast search that is usually, '
      + 'but not always, the best there is.';
    return line;
  };
  /* A set that cuts nobody off is not a result, and this is the pane that names people for
     removal, so a network that holds together without the set gets a sentence, not names. */
  if (!(r.fragmentation_after > r.fragmentation_before + 1e-9)) {
    card.appendChild(el('p', null,
      'Removing the best set of ' + countOf(r.n_remove, 'entity', 'entities')
      + ' this search found would cut nobody off: what is left '
      + piecesText(r.fragments_after || []) + '. There is no removal set '
      + 'worth naming at this size; a larger one may find one.'));
    card.appendChild(method());
    box.appendChild(card);
    return;
  }
  card.appendChild(el('p', null,
    'Removing ' + (Number(r.n_remove) === 1 ? 'this entity'
      : 'these ' + r.n_remove + ' entities') + ' would leave '
    + pctOf(r.fragmentation_after) + ' of pairs of entities unable to reach each '
    + 'other, against ' + pctOf(r.fragmentation_before) + ' now. What is left '
    + piecesText(r.fragments_after || []) + '.'));
  const set = el('p');
  set.appendChild(el('strong', null, 'Removal set: '));
  set.appendChild(document.createTextNode(
    r.removal_set.map((x) => x.label).join(', ')));
  card.appendChild(set);
  const ids = new Set(r.removal_set.map((x) => x.node_id));
  const actions = el('p', 'an-graph-actions');
  actions.appendChild(graphButton('Show the network without them', {
    label: 'the network without the removal set',
    hide: ids, fromKpp: true,
    note: 'The projection with the ' + countOf(ids.size, 'entity', 'entities')
      + ' of the key-player removal set taken out, so the pieces it would '
      + 'leave are visible. Nothing has been removed from the case.',
  }));
  actions.appendChild(graphButton('Show them on graph', {
    label: 'the removal set', lit: ids, pairs: new Set(), fromKpp: true,
    note: 'The key-player removal set, emphasised on the whole projection.',
  }));
  card.appendChild(actions);

  /* The whole point of KPP-Neg, per docs/03: the optimal set is usually
     NOT the top-n most central actors, because two brokers often span the
     same gap and removing both is redundant. Showing the comparison is
     what makes that surprise legible instead of asking for trust. */
  const cmp = el('p', 'muted small');
  cmp.textContent = 'The ' + r.n_remove + ' most central by betweenness ('
    + r.top_betweenness_set.map((x) => x.label).join(', ') + ') would cut off '
    + 'only ' + pctOf(r.top_betweenness_fragmentation) + ' of pairs.'
    + (r.beats_top_betweenness ? '' : ' On this graph the two coincide.');
  card.appendChild(cmp);
  /* A pair whose ties decayed to nothing is left out of that betweenness ranking, as it is out of
     the suite's, and still counted as a tie by the removal set. A run stored before the result
     carried this has no count, and is read as none. */
  const faded = k.decay && k.decay.half_life_months ? Number(k.decay.faded_dyads) || 0 : 0;
  if (faded) {
    card.appendChild(el('p', 'muted small',
      countOf(faded, 'connected pair', 'connected pairs') + ' decayed to nothing and '
      + agree(faded, 'is', 'are') + ' left out of that betweenness ranking, while the removal '
      + 'set still counts ' + agree(faded, 'it', 'them') + ' as ' + agree(faded, 'a tie', 'ties')
      + '.'));
  }
  card.appendChild(method());
  box.appendChild(card);
}

/** Modularity in words. 0.3 is the usual threshold for community structure
 *  worth the name (Newman); above 0.5 the clusters barely touch. */
function modularityReading(q) {
  const v = Number(q);
  if (q === null || q === undefined || !Number.isFinite(v)) return null;
  if (v < 0.3) return 'weakly separated';
  if (v < 0.5) return 'moderately separated';
  return 'strongly separated';
}

/** The cohesion sentence says in words how big each cluster is and how strong the split is;
 *  the method and the modularity are in its tooltip, and each cluster can be shown on the
 *  graph. */
function renderCohesion(a) {
  const box = $('an-cohesion');
  clear(box);
  const c = a.cohesion || {};
  const card = el('div', 'card');
  /* Every count here is known, so every noun agrees with it, "size" with its list too. */
  const sizes = c.component_sizes || [];
  const clusters = (c.community_sizes || []).map((s) => s.size);
  const reading = c.community_count > 1 ? modularityReading(c.modularity) : null;
  const components = c.components === 1 && sizes.length === 1
    ? '1 connected component of ' + countOf(sizes[0], 'entity', 'entities')
    : countOf(c.components, 'connected component', 'connected components')
      + ' of ' + agree(sizes.length, 'size', 'sizes') + ' ' + andList(sizes);
  const head = el('p', null,
    countOf(c.community_count, 'cluster', 'clusters')
    + (clusters.length > 1
      ? ' (' + agree(clusters.length, 'size', 'sizes') + ' ' + andList(clusters) + ')'
      : '')
    + (reading ? ', ' + reading + ',' : '')
    + ' across ' + components + '.');
  head.title = 'Clusters found with the Leiden method. Modularity '
    + metricNum(c.modularity, 3) + ': below 0.3 the clusters are weakly '
    + 'separated, from 0.3 to 0.5 moderately, above 0.5 strongly.';
  card.appendChild(head);
  if ((c.community_sizes || []).length > 1) {
    const row = el('p', 'an-graph-actions');
    for (const s of c.community_sizes) {
      const members = new Set((a.nodes || [])
        .filter((n) => n.community === s.community).map((n) => n.id));
      const no = communityNo(s.community);
      const b = graphButton('Cluster ' + no + ' (' + s.size + ')', () => ({
        label: 'cluster ' + no, lit: members, pairs: pairsWithin(members),
        note: 'Cluster ' + no + ' of the last analysis run ('
          + countOf(s.size, 'entity', 'entities') + '), emphasised on the whole '
          + 'projection with the ties inside it.',
      }));
      b.setAttribute('aria-label', 'Show cluster ' + no + ', '
        + countOf(s.size, 'entity', 'entities') + ', on graph');
      row.appendChild(b);
    }
    card.appendChild(row);
  }
  const cuts = c.cut_vertices || [];
  const bridges = c.bridges || [];
  if (cuts.length) {
    const p = el('p', null, 'Cut vertices: ' + cuts.map((v) => v.label).join(', ') + ' ');
    p.appendChild(graphButton('Show on graph', {
      label: 'cut vertices', lit: new Set(cuts.map((v) => v.node_id)), pairs: new Set(),
      note: 'Entities whose removal alone disconnects the network.',
    }));
    card.appendChild(p);
    card.appendChild(el('p', 'muted small', 'Removing any one of these disconnects the network.'));
  }
  if (bridges.length) {
    const p = el('p', null, 'Bridges: ' + bridges.map(
      (b) => b.source_label + ' and ' + b.target_label).join('; ') + ' ');
    p.appendChild(graphButton('Show on graph', {
      label: 'bridges',
      lit: new Set(bridges.flatMap((b) => [b.source, b.target])),
      pairs: new Set(bridges.map((b) => pairKey(b.source, b.target))),
      note: 'Ties whose removal alone disconnects the network.',
    }));
    card.appendChild(p);
  }
  if (!cuts.length && !bridges.length) {
    card.appendChild(el('p', 'muted small', 'No cut vertex and no bridge: '
      + 'removing any single entity or tie disconnects nothing.'));
  }
  box.appendChild(card);
}

/** How well CONCOR's positions account for the ties, in words. The cut
 *  points are rules of thumb and the tooltip says so. A null R squared means
 *  the positions predict one density for every pair. */
function concorFitText(r2) {
  if (r2 === null || r2 === undefined || !Number.isFinite(Number(r2))) {
    return 'How well the positions account for the ties cannot be measured '
      + 'here: the positions predict the same density for every pair of entities.';
  }
  const v = Number(r2);
  return 'The positions account for ' + pctOf(v) + ' of the pattern of ties, '
    + (v < 0.2 ? 'a weak fit' : (v < 0.5 ? 'a moderate fit' : 'a strong fit')) + '.';
}

/** One relation's block densities as a table. A block at or above the
 *  relation's own density is shaded by a class and marked in words, and
 *  the caption states the cut, so nothing rests on colour alone
 *  (docs/06). Three decimals, because an investigative graph is sparse: at two, a block of
 *  0.004 over a cut of 0.003 reads "0.00 tied" under "at least 0.00". */
function concorImageTable(c, rel, letters) {
  const d = (c.density || {})[rel.key] || [];
  const img = (c.image || {})[rel.key] || [];
  const alpha = (c.alpha || {})[rel.key];
  const table = el('table', 'table an-image');
  table.appendChild(el('caption', null, 'Density of ' + rel.label + ' from each '
    + 'position (rows) to each position (columns). Blocks marked tied are at least '
    + metricNum(alpha, 3) + ', the density of ' + rel.label + ' among these entities.'));
  const head = el('tr');
  head.appendChild(el('th', null, 'From / to'));
  for (const x of letters) head.appendChild(el('th', null, x));
  const thead = el('thead');
  thead.appendChild(head);
  table.appendChild(thead);
  const body = el('tbody');
  d.forEach((row, i) => {
    const tr = el('tr');
    const th = el('th', null, letters[i]);
    th.setAttribute('scope', 'row');
    tr.appendChild(th);
    row.forEach((v, j) => {
      const td = el('td', absentClass(v), metricNum(v, 3));
      if ((img[i] || [])[j] === 1) {
        td.classList.add('on-' + rel.key);
        td.appendChild(el('span', 'an-image-mark', ' tied'));
      }
      tr.appendChild(td);
    });
    body.appendChild(tr);
  });
  table.appendChild(body);
  const wrap = el('div', 'scroll-x');
  wrap.appendChild(table);
  return wrap;
}

/** The Roles card: CONCOR positions, the fit that says
 *  how far to trust them, the density image per relation, and the pairs
 *  that are alike but not tied. Every count agrees with its noun, and every
 *  reading is worded as a possibility: these are leads about people. */
export function renderConcor() {
  const box = $('an-concor');
  clear(box);
  /* A position shown on the graph says so when its run goes stale. */
  if (state.focus && state.focus.kind === 'set') renderFocusFlag();
  const r = state.analyticsConcor;
  if (!r || r.missing) {
    const card = el('div', 'card');
    card.appendChild(el('p', 'muted small', 'Not computed for this view yet.'));
    const btn = el('button', 'btn small', 'Find positions');
    btn.type = 'button';
    btn.addEventListener('click', () => { loadConcor(false); });
    card.appendChild(btn);
    box.appendChild(card);
    return;
  }
  if (r.pending) {
    box.appendChild(el('p', 'muted small', r.reading
      ? 'Looking for stored positions...' : 'Finding positions...'));
    return;
  }
  if (r.error) {
    box.appendChild(el('p', 'muted small', r.error));
    return;
  }
  const c = r.concor || {};
  const positions = c.positions || [];
  const letters = positions.map((p) => p.position);
  const card = el('div', 'card');
  if (r.current === false) {
    card.appendChild(el('p', 'an-flag an-flag-warn', 'The graph has changed since '
      + 'this role run. Run the analysis again to recompute it.'));
  }
  if (r.truncated && r.truncation_note) {
    card.appendChild(el('p', 'an-flag an-flag-warn', r.truncation_note));
  }
  if (r.computed_at) {
    card.appendChild(el('p', 'muted small', 'From the role run of '
      + fmtTime(r.computed_at) + ' (' + ageText(r.computed_at) + ').'));
  }
  const r2 = (c.r_squared || {}).overall;
  const placed = (r.nodes || []).length;
  const head = el('p', null, 'CONCOR placed ' + countOf(placed, 'entity with ties',
    'entities with ties') + ' in ' + countOf(positions.length, 'position', 'positions')
    + '. ' + concorFitText(r2));
  if (r2 !== null && r2 !== undefined) {
    head.title = 'R squared between the ties and the densities of the positions. '
      + 'The cut points, 0.2 and 0.5, are rules of thumb, not tests.';
  }
  card.appendChild(head);
  if (r2 !== null && r2 !== undefined && Number(r2) < 0.2) {
    card.appendChild(el('p', 'an-flag an-flag-warn', 'A weak fit means CONCOR, which '
      + 'always splits in two, has divided entities that do not really differ. Read '
      + 'the positions as a sorting, not a finding.'));
  }
  if (c.all_converged === false) {
    card.appendChild(el('p', 'an-flag an-flag-note', 'Some splits did not settle within '
      + countOf(c.max_iterations, 'round', 'rounds') + ' and were made on the '
      + 'correlations as they stood.'));
  }
  if (c.derived_ties_counted_whole) {
    card.appendChild(el('p', 'an-flag an-flag-note', 'With venues projected, a derived '
      + 'tie counts here as a whole tie, however many entities shared the venue, '
      + 'because role analysis compares who is tied to whom, not how strongly.'));
  }
  const all = state.analyticsConcorAll || {};
  for (const pos of positions) {
    const item = el('div', 'an-lead');
    const line = el('p', 'an-lead-head');
    line.appendChild(document.createTextNode('Position ' + pos.position + ' ('
      + pos.size + '): '));
    const members = pos.members || [];
    const shown = all[pos.position] ? members : members.slice(0, 8);
    shown.forEach((m, i) => {
      if (i) line.appendChild(document.createTextNode(', '));
      line.appendChild(actorButton(m));
    });
    if (members.length > shown.length) {
      line.appendChild(document.createTextNode(', and '
        + countOf(members.length - shown.length, 'more', 'more') + ' '));
      const more = el('button', 'btn ghost small', 'Show all ' + members.length);
      more.type = 'button';
      more.addEventListener('click', () => {
        state.analyticsConcorAll = { ...(state.analyticsConcorAll || {}),
                                     [pos.position]: true };
        renderConcor();
      });
      line.appendChild(more);
    }
    item.appendChild(line);
    const lit = new Set(members.map((m) => m.id));
    const actions = el('p', 'an-graph-actions');
    const b = graphButton('Show on graph', () => ({
      label: 'position ' + pos.position, lit, pairs: pairsWithin(lit), fromConcor: true,
      note: 'Position ' + pos.position + ' of the last role analysis: entities with the '
        + 'same pattern of ties to the same others. They need not be tied to each other.',
    }));
    b.setAttribute('aria-label', 'Show position ' + pos.position + ', '
      + countOf(pos.size, 'entity', 'entities') + ', on graph');
    actions.appendChild(b);
    item.appendChild(actions);
    if ((c.unsplit || []).some((u) => u.block === pos.block && u.reason === 'alike')) {
      item.appendChild(el('p', 'muted small', 'Position ' + pos.position + ' was not '
        + 'split further: its members’ ties are alike.'));
    }
    card.appendChild(item);
  }
  for (const rel of c.relations || []) {
    if ((c.density || {})[rel.key]) card.appendChild(concorImageTable(c, rel, letters));
  }
  const pairs = c.equivalent_pairs || [];
  if (pairs.length) {
    card.appendChild(el('h4', 'h4', 'Alike but not tied'));
    card.appendChild(el('p', 'muted small', 'Same ties to the same others, and none '
      + 'to each other. They may fill the same role, one may be the other’s '
      + 'replacement, or one person may be behind both; the pattern does not say which.'));
    for (const pr of pairs) {
      const row = el('p', 'an-lead-head');
      row.appendChild(actorButton(pr.a));
      row.appendChild(document.createTextNode(' and '));
      row.appendChild(actorButton(pr.b));
      row.appendChild(document.createTextNode(': profiles correlate at '
        + num(pr.correlation, 2) + ', ' + (pr.same_position ? 'same position'
          : 'different positions') + '. '));
      row.appendChild(graphButton('Show both on graph', {
        label: 'two entities alike but not tied', lit: new Set([pr.a.id, pr.b.id]),
        pairs: new Set(), fromConcor: true,
        note: 'Two entities with the same pattern of ties to the same others and no '
          + 'tie to each other.',
      }));
      card.appendChild(row);
    }
    if (c.equivalent_pairs_truncated) {
      card.appendChild(el('p', 'muted small', 'More pairs qualify than are listed here.'));
    }
  }
  const noTies = Number((c.no_ties || {}).count) || 0;
  if (noTies) {
    card.appendChild(el('p', 'muted small', countOf(noTies, 'entity', 'entities')
      + ' with no tie in this view ' + agree(noTies, 'has', 'have') + ' no position.'));
  }
  const only = c.profile_only || {};
  if (Number(only.count)) {
    card.appendChild(el('p', 'muted small', countOf(Number(only.count),
      'vertex that is not an entity', 'vertices that are not entities') + ' ('
      + andList((only.types || []).map(typeName)) + ') '
      + agree(Number(only.count), 'shapes', 'shape') + ' who is alike but '
      + agree(Number(only.count), 'holds', 'hold') + ' no position.'));
  }
  const about = el('div');
  if (c.reading) {
    const said = splitLead(c.reading, 0);
    card.appendChild(el('p', 'muted small', said.lead));
    if (said.rest) about.appendChild(el('p', 'muted small', said.rest));
  }
  if (c.method) about.appendChild(el('p', 'muted small', c.method));
  if (about.children.length) card.appendChild(moreDetails('How the positions were found', about));
  box.appendChild(card);
}

/** Where REGE's roles were cut, in words: the lowest
 *  similarity at which members were joined, and how alike the closest two
 *  roles left apart are. 1 means alike in every tie. */
function regeCutText(cut) {
  const held = cut ? cut.held_at : null;
  const next = cut ? cut.next_merge : null;
  if (held === null || held === undefined) {
    return next === null || next === undefined ? ''
      : 'No two entities were alike enough to share a role; the closest two are '
        + metricNum(next, 2) + ' alike, where 1 is alike in every tie.';
  }
  return 'Members were joined down to a similarity of ' + metricNum(held, 2)
    + ', where 1 is alike in every tie'
    + (next === null || next === undefined ? '.'
      : '; the closest two roles left apart are ' + metricNum(next, 2) + ' alike.');
}

/** One relation's role-to-role densities as a table, CONCOR's image with a
 *  second mark: a block is regular when every member of the row role sends
 *  such a tie into the column role and every member of the column role
 *  receives one, the pattern regular equivalence looks for. Both marks are
 *  words, and the caption states both cuts, so nothing rests on colour. */
function regeImageTable(g, rel, numbers) {
  const d = (g.density || {})[rel.key] || [];
  const img = (g.image || {})[rel.key] || [];
  const reg = (g.regular || {})[rel.key] || [];
  const alpha = (g.alpha || {})[rel.key];
  const table = el('table', 'table an-image');
  table.appendChild(el('caption', null, 'Density of ' + rel.label + ' from each role '
    + '(rows) to each role (columns). Blocks marked tied are at least '
    + metricNum(alpha, 3) + ', the density of ' + rel.label + ' among these entities; '
    + 'blocks marked regular have such a tie from every member of the row role and to '
    + 'every member of the column role.'));
  const head = el('tr');
  head.appendChild(el('th', null, 'From / to'));
  for (const x of numbers) head.appendChild(el('th', null, 'Role ' + x));
  const thead = el('thead');
  thead.appendChild(head);
  table.appendChild(thead);
  const body = el('tbody');
  d.forEach((row, i) => {
    const tr = el('tr');
    const th = el('th', null, 'Role ' + numbers[i]);
    th.setAttribute('scope', 'row');
    tr.appendChild(th);
    row.forEach((v, j) => {
      const td = el('td', absentClass(v), metricNum(v, 3));
      if ((img[i] || [])[j] === 1) {
        td.classList.add('on-' + rel.key);
        td.appendChild(el('span', 'an-image-mark', ' tied'));
      }
      if ((reg[i] || [])[j] === 1) td.appendChild(el('span', 'an-image-mark', ' regular'));
      tr.appendChild(td);
    });
    body.appendChild(tr);
  });
  table.appendChild(body);
  const wrap = el('div', 'scroll-x');
  wrap.appendChild(table);
  return wrap;
}

/** The regular-role card (REGE): roles of entities with the same kinds of ties to the same
 *  kinds of others, where the cut fell, each role's members and how alike they are, the
 *  role-to-role image per relation, and every limit the server states. A role is worded as a
 *  hypothesis throughout: a lead about how entities sit in this view, never a statement about
 *  who they are. */
export function renderRege() {
  const box = $('an-rege');
  clear(box);
  /* A role shown on the graph says so when its run goes stale. */
  if (state.focus && state.focus.kind === 'set') renderFocusFlag();
  const r = state.analyticsRege;
  if (!r || r.missing) {
    const card = el('div', 'card');
    card.appendChild(el('p', 'muted small', 'Not computed for this view yet.'));
    const btn = el('button', 'btn small', 'Find regular roles');
    btn.type = 'button';
    btn.addEventListener('click', () => { loadRege(false); });
    card.appendChild(btn);
    box.appendChild(card);
    return;
  }
  if (r.pending) {
    box.appendChild(el('p', 'muted small', r.reading
      ? 'Looking for stored regular roles...' : 'Finding regular roles...'));
    return;
  }
  if (r.error) {
    box.appendChild(el('p', 'muted small', r.error));
    return;
  }
  const g = r.rege || {};
  const roles = g.roles || [];
  const numbers = roles.map((x) => x.role);
  const card = el('div', 'card');
  if (r.current === false) {
    card.appendChild(el('p', 'an-flag an-flag-warn', 'The graph has changed since '
      + 'this regular-role run. Run the analysis again to recompute it.'));
  }
  if (r.truncated && r.truncation_note) {
    card.appendChild(el('p', 'an-flag an-flag-warn', r.truncation_note));
  }
  if (r.computed_at) {
    card.appendChild(el('p', 'muted small', 'From the regular-role run of '
      + fmtTime(r.computed_at) + ' (' + ageText(r.computed_at) + ').'));
  }
  const placed = (r.nodes || []).length;
  const found = Number(g.roles_found) || roles.length;
  const asked = Number(g.roles_asked) || found;
  card.appendChild(el('p', null, 'REGE placed ' + countOf(placed, 'entity with ties',
    'entities with ties') + ' in ' + countOf(found, 'role', 'roles')
    + (g.cut && g.cut.fewer_than_asked ? ', of the ' + asked + ' asked for' : '')
    + '. ' + regeCutText(g.cut)));
  if (found === 1 && placed > 1) {
    card.appendChild(el('p', 'an-flag an-flag-warn', 'Every entity with a tie is in one '
      + 'role. On ties of one kind with no direction, regular equivalence finds nearly '
      + 'every entity alike: read the direction and valence of the ties before reading '
      + 'this as a finding.'));
  } else if (g.cut && g.cut.fewer_than_asked) {
    card.appendChild(el('p', 'an-flag an-flag-note', 'Fewer roles than asked: entities '
      + 'alike at the level of the cut are never split to make up the number.'));
  }
  if (g.converged === false) {
    card.appendChild(el('p', 'an-flag an-flag-note', 'REGE stopped after '
      + countOf(g.rounds, 'round', 'rounds') + ' while similarities were still moving: '
      + 'more rounds look further out and can separate more entities.'));
  }
  if (g.weighting === 'weight') {
    card.appendChild(el('p', 'an-flag an-flag-note', 'Ties count by weight here, so a '
      + 'weak tie only partly matches a strong one. Counted as present or absent, the '
      + 'roles can differ.'));
    const weightless = Number(g.weightless_ties) || 0;
    if (weightless) {
      card.appendChild(el('p', 'muted small', countOf(weightless, 'tie carries',
        'ties carry') + ' no positive weight and ' + agree(weightless, 'counts', 'count')
        + ' as absent.'));
    }
  }
  if (g.derived_ties) {
    card.appendChild(el('p', 'an-flag an-flag-note', g.weighting === 'weight'
      ? 'With venues projected, a derived tie counts here at its venue weighting.'
      : 'With venues projected, a derived tie counts here as a whole tie, however many '
        + 'entities shared the venue.'));
  }
  if (r.review_scope && r.review_scope.scope === 'accepted') {
    card.appendChild(el('p', 'an-flag an-flag-note', reviewScopeText(r.review_scope)));
  } else if (Number(g.unaccepted_ties)) {
    const n = Number(g.unaccepted_ties);
    card.appendChild(el('p', 'an-flag an-flag-note', countOf(n, 'tie', 'ties')
      + ' in this view ' + agree(n, 'is', 'are') + ' not accepted by a reviewer and '
      + agree(n, 'shapes', 'shape') + ' these roles like any other. Choose accepted ties '
      + 'only to see roles that rest on reviewed ties alone.'));
  }
  const all = state.analyticsRegeAll || {};
  for (const role of roles) {
    const item = el('div', 'an-lead');
    const line = el('p', 'an-lead-head');
    line.appendChild(document.createTextNode('Role ' + role.role + ' (' + role.size
      + '): '));
    const members = role.members || [];
    const shown = all[role.role] ? members : members.slice(0, 8);
    shown.forEach((m, i) => {
      if (i) line.appendChild(document.createTextNode(', '));
      line.appendChild(actorButton(m));
    });
    if (members.length > shown.length) {
      line.appendChild(document.createTextNode(', and '
        + countOf(members.length - shown.length, 'more', 'more') + ' '));
      const more = el('button', 'btn ghost small', 'Show all ' + members.length);
      more.type = 'button';
      more.addEventListener('click', () => {
        state.analyticsRegeAll = { ...(state.analyticsRegeAll || {}), [role.role]: true };
        renderRege();
      });
      line.appendChild(more);
    }
    item.appendChild(line);
    const lit = new Set(members.map((m) => m.id));
    const actions = el('p', 'an-graph-actions');
    const b = graphButton('Show on graph', () => ({
      label: 'regular role ' + role.role, lit, pairs: pairsWithin(lit), fromRege: true,
      note: 'Role ' + role.role + ' of the last regular-role run: entities with the same '
        + 'kinds of ties to the same kinds of others, a hypothesis about how they sit in '
        + 'this view. They need not share a single contact.',
    }));
    b.setAttribute('aria-label', 'Show regular role ' + role.role + ', '
      + countOf(role.size, 'entity', 'entities') + ', on graph');
    actions.appendChild(b);
    item.appendChild(actions);
    item.appendChild(el('p', 'muted small', role.size > 1
      ? 'Members are on average ' + metricNum(role.cohesion, 2) + ' alike; the least '
        + 'alike two, ' + metricNum(role.least_alike, 2) + '.'
      : 'A role of one: no other entity was alike enough to join it.'));
    card.appendChild(item);
  }
  for (const rel of g.relations || []) {
    if ((g.density || {})[rel.key]) card.appendChild(regeImageTable(g, rel, numbers));
  }
  const noTies = Number((g.no_ties || {}).count) || 0;
  if (noTies) {
    card.appendChild(el('p', 'muted small', countOf(noTies, 'entity', 'entities')
      + ' with no tie in this view ' + agree(noTies, 'has', 'have') + ' no role.'));
  }
  const only = g.profile_only || {};
  if (Number(only.count)) {
    card.appendChild(el('p', 'muted small', countOf(Number(only.count),
      'vertex that is not an entity', 'vertices that are not entities') + ' ('
      + andList((only.types || []).map(typeName)) + ') '
      + agree(Number(only.count), 'shapes', 'shape') + ' who is alike but '
      + agree(Number(only.count), 'holds', 'hold') + ' no role.'));
  }
  const about = el('div');
  if (g.reading) {
    const said = splitLead(g.reading, 0);
    card.appendChild(el('p', 'muted small', said.lead));
    if (said.rest) about.appendChild(el('p', 'muted small', said.rest));
  }
  for (const t of g.limits || []) about.appendChild(el('p', 'muted small', t));
  if (g.method) about.appendChild(el('p', 'muted small', g.method));
  if (about.children.length) card.appendChild(moreDetails('What these roles can and cannot say', about));
  box.appendChild(card);
}

/** Every tie of the projection on screen with both ends in `ids`. */
export function pairsWithin(ids) {
  const out = new Set();
  for (const e of state.gedges || []) {
    if (ids.has(e.src_node_id) && ids.has(e.dst_node_id)) {
      out.add(pairKey(e.src_node_id, e.dst_node_id));
    }
  }
  return out;
}

function renderBalance(a) {
  const box = $('an-balance');
  clear(box);
  const b = a.balance || {};
  const card = el('div', 'card');
  if (b.unavailable) {
    card.appendChild(el('p', 'muted small', b.unavailable));
    box.appendChild(card);
    return;
  }
  if (!b.signed_triads) {
    card.appendChild(el('p', 'muted small',
      'No triad in this projection has a signed tie on all three sides, so '
      + 'there is nothing to balance. ' + (b.skipped_unsigned_triads
        ? countOf(b.skipped_unsigned_triads, 'triad was', 'triads were')
          + ' skipped because at least one tie carries no valence.'
        : 'That is thin data, not a balanced network.')));
  } else {
    card.appendChild(el('p', null,
      b.balanced + ' of ' + b.signed_triads + ' signed triads are balanced ('
      + num((b.balance_ratio || 0) * 100, 0) + '%).'));
    for (const t of (b.unbalanced_triads || []).slice(0, 10)) {
      const item = el('div', 'an-lead');
      item.appendChild(el('p', 'an-lead-head',
        t.nodes.map((n) => n.label).join(' · ')));
      item.appendChild(el('p', 'muted small', String(t.reading).split(':')[0]));
      card.appendChild(item);
    }
    if (b.unbalanced_truncated) {
      card.appendChild(el('p', 'muted small',
        'More unbalanced triads exist than are listed here.'));
    }
  }
  if ((b.contested_dyads || []).length) {
    card.appendChild(el('p', null, 'Contested pairs: ' + b.contested_dyads.map(
      (d) => d.source_label + ' and ' + d.target_label).join('; ')));
    card.appendChild(el('p', 'muted small', 'These pairs carry both a positive and a negative tie.'));
  }
  box.appendChild(card);
}

/* --- results on the sociogram -------------------------------------------
 *
 *  - After a run the Node size control offers the run's betweenness, low
 *    constraint and effective size, captioned with the run they came from.
 *    They leave the control when the run leaves the pane.
 *  - "Show on graph" puts a cluster, the cut vertices, the bridges or the
 *    removal set on the sociogram as a focus the analyst can see and leave
 *    (the FOCUS flag, Escape), by the same emphasis a shortest path uses:
 *    the set lit, the rest dimmed. Hue stays node TYPE and opacity stays
 *    confidence, so a cluster is never a colour.
 *  - The removal set is previewed by taking it OUT of the view, so the
 *    fragments it would leave are what is on screen.
 */
const AN_SIZE_METRICS = [
  ['an_betweenness', 'Betweenness (brokerage)'],
  ['an_looseness', 'Low constraint (spans structural holes)'],
  ['an_effective_size', 'Effective size (non-redundant contacts)'],
];

export const AN_SIZE_KEYS = new Set(AN_SIZE_METRICS.map(([k]) => k));

/** The Node size choices: the projection's own four, and the analysis
 *  run's three while a run is on this pane. */
export function syncAnalysisSizeOptions() {
  const sel = $('sel-metric');
  const a = state.analytics;
  for (const key of AN_SIZE_KEYS) METRIC_LABEL.delete(key);
  const pairs = SIZE_METRICS.slice();
  state.analyticsById = new Map();
  if (a) {
    const when = a.computed_at || state.analyticsAt;
    for (const [key, label] of AN_SIZE_METRICS) {
      const full = label + ', from the analysis run of '
        + (when ? fmtTime(when) : 'this session');
      METRIC_LABEL.set(key, full);
      pairs.push([key, full]);
    }
    for (const n of a.nodes || []) state.analyticsById.set(n.id, n);
  }
  opts(sel, pairs, state.sizeMetric);
  if (!METRIC_LABEL.has(state.sizeMetric)) {
    setSizeMetric('degree');
  } else if (AN_SIZE_KEYS.has(state.sizeMetric)) {
    setSizeMetric(state.sizeMetric);
  }
}

/** Node size from the analysis run, on the same scale as the local
 *  metrics: the raw value, area in proportion from zero (sizeScale). An entity the run did
 *  not include draws at the smallest size, and the run's caption says which run it was. */
export function analysisSizeRaw(n) {
  const row = state.analyticsById && state.analyticsById.get(n.id);
  if (!row) return 0;
  if (state.sizeMetric === 'an_betweenness') {
    return Math.max(0, Number(row.betweenness) || 0);
  }
  if (state.sizeMetric === 'an_effective_size') {
    return Math.max(0, Number(row.effective_size) || 0);
  }
  /* Least constrained largest, from the percentile that runs that way. */
  const pct = Number(row.constraint_percentile);
  return row.constraint === null || !Number.isFinite(pct) ? 0 : pct / 100;
}

/** Put a set of actors on the sociogram as a focus. The run it came from
 *  is kept with it, so the flag can say when that run has left the pane
 *  or the graph has moved past it (setFocusSource). */
export function showSetOnGraph(spec) {
  /* A regular role is a run of its own, as a CONCOR position is. */
  const from = spec.fromKpp ? state.analyticsKpp
    : (spec.fromConcor ? state.analyticsConcor
      : (spec.fromRege ? state.analyticsRege : state.analytics));
  /* A set grouped over projected venues is drawn on a graph that still shows the forums and
     wallets as recorded, so the flag says why the ties that grouped them are not on screen. */
  const om = from && from.one_mode;
  const venues = om ? ' The ties that grouped them run through '
    + oneModeFamilies(om).join(' or ') + ', which the graph draws as recorded.' : '';
  state.focus = { kind: 'set', label: spec.label, note: (spec.note || '') + venues,
                  hide: spec.hide || null, keep: spec.keep || null,
                  lit: spec.lit || null, pairs: spec.pairs || null,
                  fromKpp: !!spec.fromKpp, fromConcor: !!spec.fromConcor,
                  fromRege: !!spec.fromRege,
                  runId: (from && from.run_id) || null };
  state.pathIds = null;
  state.pathAnchor = null;
  state.needFit = true;
  selectTab('graph');
  applySetFocus();
  renderProjectionBar();
}

/** Where the set on the graph came from, in words, for the FOCUS flag.
 *
 *  The pane may have cleared that run (the as-of moved) or marked it stale (a tie was
 *  retired). The set is still the analyst's to look at; the flag says what it rests on. */
export function setFocusSource(f) {
  /* The key player and the Roles card are runs of their own, each with its own verdict. */
  const run = f.fromKpp ? state.analyticsKpp
    : (f.fromConcor ? state.analyticsConcor
      : (f.fromRege ? state.analyticsRege : state.analytics));
  if (!run || !f.runId || run.run_id !== f.runId) {
    return 'from an analysis run no longer on the Analysis pane';
  }
  const current = f.fromKpp || f.fromConcor || f.fromRege
    ? run.current
    : (state.analyticsCurrency && state.analyticsCurrency.current);
  if (current === false) return 'from an analysis run the graph has changed since';
  return 'from the Analysis pane';
}

/** Render the projection through a set focus: what is kept, less what is
 *  hidden, with the ties between what remains. */
export function applySetFocus(options) {
  const f = state.focus;
  const nodes = state.gnodes.filter((n) => (!f.keep || f.keep.has(n.id))
    && (!f.hide || !f.hide.has(n.id)));
  const ids = new Set(nodes.map((n) => n.id));
  const edges = state.gedges.filter(
    (e) => ids.has(e.src_node_id) && ids.has(e.dst_node_id));
  setRendered(nodes, edges, options);
}

/** The inspector's line for the selected actor from the analysis run on
 *  the Analysis pane, and the way there. */
export function renderInspectorAnalysis(nodeId) {
  const box = $('insp-an-brief');
  if (!box) return;
  clear(box);
  const a = state.analytics;
  const row = a && (a.nodes || []).find((n) => n.id === nodeId);
  let text;
  if (!a) {
    text = 'No analysis run is on the Analysis pane for this projection.';
  } else if (!row) {
    text = 'Not in the analysis run on the Analysis pane.';
  } else {
    const no = communityNo(row.community);
    text = 'In the analysis run: ' + ordinal(row.betweenness_rank)
      + ' for brokerage and ' + (row.constraint === null || row.constraint === undefined
        ? 'constraint not defined'
        : ordinal(row.constraint_rank) + ' least constrained')
      + ' of ' + a.node_count + (no === null ? '' : ', cluster ' + no) + '.';
    if (state.analyticsCurrency && state.analyticsCurrency.current === false) {
      text += ' The graph has changed since that run.';
    }
  }
  /* The Roles card's position, when it placed this entity. */
  const roles = state.analyticsConcor;
  const placed = roles && !roles.error && (roles.nodes || []).find((n) => n.id === nodeId);
  if (placed) text += ' Position ' + placed.position + ' in the role analysis.';
  /* And its regular role, when that run placed it. */
  const regular = state.analyticsRege;
  const cast = regular && !regular.error
    && (regular.nodes || []).find((n) => n.id === nodeId);
  if (cast) text += ' Role ' + cast.role + ' by regular equivalence.';
  box.appendChild(document.createTextNode(text + ' '));
  const b = el('button', 'btn ghost small', 'Open the Analysis pane');
  b.type = 'button';
  b.addEventListener('click', () => selectTab('analytics'));
  box.appendChild(b);
}

/** Registers what this module hooks into the case switch, once every module is loaded. */
export function registerAnalyticsView() {
  if (histObserver) histObserver.observe(histCanvas);
}
