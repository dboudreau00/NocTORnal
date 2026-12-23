/* The entity list. */

import {
  $, TLP, caseChanged, caseToken, countOf, debounce, el, fmtWhen, hueClass, labelClass,
  onCaseSwitch, opts, show, state, tlpChip, typeName,
} from './core.js';
import { api, cpath } from './api.js';
import { EDGE_PAGE, ENTITY_PAGE } from './projection.js';
import { selectNode } from './inspector.js';
import { caseReadOnly, selectTab } from './cases.js';

/* ── entities ─────────────────────────────────────────────────────────── */

export function buildEntityFilter() {
  const present = Array.from(new Set(state.nodes.map((n) => n.node_type))).sort();
  const keep = $('ent-filter').value;
  opts($('ent-filter'),
    [['', 'All types']].concat(present.map((k) => [k, typeName(k) + ' (' + k + ')'])),
    keep);
}

/* ux06-entry:entity-list-no-find: the entity list has a label filter (every word, as the
   palette and the Link pickers match), sortable columns, and a count that says when the page is
   not the whole case. */

/** The list's own state: the column sorted on and its direction (null
 *  keeps the server's newest-first order), and the case's entity and tie
 *  totals when a page may not hold all of them. */
const entityList = { sort: null, dir: 1, total: null, edgeTotal: null };

/** Rows that match the type filter and every word of the label filter. */
function entityRows(nodes, type, find) {
  const terms = String(find || '').trim().toLowerCase().split(/\s+/)
    .filter(Boolean);
  return nodes.filter((n) => (!type || n.node_type === type)
    && terms.every((t) => String(n.label).toLowerCase().includes(t)));
}

/** A copy of `rows` in the chosen column's order. Missing dates sort last
 *  either way, and numerals compare as numbers ("vendor2" before
 *  "vendor10"). Pure, for test_inspector_entry_ui.py. */
function sortEntityRows(rows, sort, dir) {
  const out = rows.slice();
  if (!sort) return out;
  const text = (n) => (sort === 'type' ? typeName(n.node_type)
    : (sort === 'classification' ? String(TLP.indexOf(n.classification))
      : String(n.label)));
  out.sort((a, b) => {
    if (sort === 'first_seen') {
      const x = a.first_seen ? Date.parse(a.first_seen) : NaN;
      const y = b.first_seen ? Date.parse(b.first_seen) : NaN;
      if (Number.isNaN(x) || Number.isNaN(y)) {
        return Number(Number.isNaN(x)) - Number(Number.isNaN(y));
      }
      return (x - y) * dir;
    }
    return text(a).localeCompare(text(b), undefined,
      { numeric: true, sensitivity: 'base' }) * dir;
  });
  return out;
}

/** The count line, pure. `page` is how many entities the case page held; at the page limit the
 *  server's `total` is said rather than pretending the page is the case. Ties likewise: `edges`
 *  is the tie page's length, `edgeTotal` the server's count or null when the page was not full. */
function entityCountWords(shown, page, total, edges, edgeTotal) {
  const listed = total !== null && total > page
    ? shown + ' listed from the newest ' + page + ' of '
      + countOf(total, 'entity', 'entities')
      + ' (older ones are not listed here: open them from search or the canvas)'
    : shown + ' of ' + countOf(page, 'entity', 'entities');
  const ties = edgeTotal !== null && edgeTotal !== undefined && edgeTotal > edges
    ? countOf(edgeTotal, 'relationship', 'relationships')
      + ' in the case (only the newest ' + edges + ' are loaded)'
    : countOf(edges, 'relationship', 'relationships') + ' in the case';
  return listed + ' · ' + ties;
}

/** Ask for the case's totals when either page came back full. */
export async function refreshEntityTotal() {
  entityList.total = null;
  entityList.edgeTotal = null;
  if (state.nodes.length < ENTITY_PAGE && state.edges.length < EDGE_PAGE) return;
  const token = caseToken();
  try {
    const out = await api(cpath('/graph/nodes/count'));
    if (caseChanged(token)) return;
    entityList.total = out.total;
    entityList.edgeTotal = out.edges;
    renderEntities();
  } catch (_err) {
    /* The list still says the page is full; a failed count is not worth a
       banner over a list that works. */
  }
}

export function wireEntityList() {
  $('ent-find').addEventListener('input', debounce(renderEntities, 120));
  $('ent-clear').addEventListener('click', () => {
    $('ent-find').value = '';
    $('ent-filter').value = '';
    renderEntities();
    $('ent-find').focus();
  });
  $('ent-add').addEventListener('click', () => {
    selectTab('add-node');
    $('node-label').focus();
  });
  for (const th of document.querySelectorAll('#pane-entities th[data-sort]')) {
    const btn = th.querySelector('button');
    if (!btn) continue;
    btn.addEventListener('click', () => {
      const key = th.dataset.sort;
      if (entityList.sort === key) entityList.dir = -entityList.dir;
      else { entityList.sort = key; entityList.dir = 1; }
      for (const other of document.querySelectorAll('#pane-entities th[data-sort]')) {
        other.setAttribute('aria-sort', other === th
          ? (entityList.dir > 0 ? 'ascending' : 'descending') : 'none');
      }
      renderEntities();
    });
  }
}

export function renderEntities() {
  const filter = $('ent-filter').value;
  const rows = sortEntityRows(
    entityRows(state.nodes, filter, $('ent-find').value),
    entityList.sort, entityList.dir);
  const body = $('ent-body');
  const built = document.createDocumentFragment();
  for (const n of rows) {
    const tr = el('tr');
    tr.tabIndex = 0;
    tr.setAttribute('role', 'button');
    tr.setAttribute('aria-label', 'Inspect ' + n.label);
    if (state.selection && state.selection.kind === 'node'
        && state.selection.id === n.id) tr.classList.add('selected');
    const tdType = el('td');
    const wrap = el('span', 'dot-cell ' + hueClass(n.node_type));
    wrap.appendChild(el('i', 'swatch'));
    wrap.appendChild(el('span', null, typeName(n.node_type)));
    tdType.appendChild(wrap);
    tr.appendChild(tdType);
    tr.appendChild(el('td', labelClass(n.node_type), n.label));
    const tdClass = el('td');
    tdClass.appendChild(tlpChip(n.classification));
    tr.appendChild(tdClass);
    /* An absent date reads as absent: the words stay, in the quiet style every other missing
       value takes, not as the brightest text in the table. */
    const tdSeen = el('td', n.first_seen ? 'num' : 'num absent',
      fmtWhen(n.first_seen));
    /* Derived by the server from the earliest observed time among the entity's live claims. */
    tdSeen.title = n.first_seen
      ? 'The earliest observed time among its live claims'
      : 'No live claim records when it was observed';
    tr.appendChild(tdSeen);
    tr.addEventListener('click', () => selectNode(n.id));
    tr.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); selectNode(n.id); }
    });
    built.appendChild(tr);
  }
  body.replaceChildren(built);
  show($('ent-empty'), rows.length === 0);
  /* A zero the filters made offers to drop them; a case with nothing in it offers the first
     entity. */
  show($('ent-clear'), rows.length === 0 && state.nodes.length > 0);
  show($('ent-add'), state.nodes.length === 0 && !!state.caseRec && !caseReadOnly());
  /* Case totals, not projection totals: this list is the case file, and the
     projection's own counts live next to the canvas where they belong. */
  /* The social split counts the ties loaded, so it is said only when
     they are the whole case. */
  const tiesWhole = !(entityList.edgeTotal > state.edges.length);
  $('ent-count').textContent = entityCountWords(rows.length, state.nodes.length,
    entityList.total, state.edges.length, entityList.edgeTotal)
    + (tiesWhole ? socialSplit(state.edges) : '');
}

/** ", 446 social ties and 46 identity or other links": what the default view, All social ties,
 *  draws and leaves out, so the ties not drawn do not read as lost. Empty until the ontology says
 *  which types are social. */
function socialSplit(edges) {
  const types = state.ontology && state.ontology.edge_types;
  if (!types || !edges.length) return '';
  const social = new Set(types.filter((t) => t.is_social_tie).map((t) => t.key));
  const ties = edges.filter((e) => social.has(e.edge_type)).length;
  const other = edges.length - ties;
  if (!other) return '';
  return ' (' + countOf(ties, 'social tie', 'social ties') + ' and '
    + countOf(other, 'other link', 'other links') + ')';
}

/** Registers what this module hooks into the case switch, once every module is loaded. */
export function registerEntities() {
  onCaseSwitch(() => {
    entityList.total = null;
    entityList.edgeTotal = null;
    $('ent-find').value = '';
  });
}
