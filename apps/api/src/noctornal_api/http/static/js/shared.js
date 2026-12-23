/* Sub-tabs, permission wording and the shared list renderer. */

import { $, NO_VALUE, agree, clear, el, show, visibleText } from './core.js';
import { clearLoadFailure, showEmptyState } from './failures.js';

/* ── FEEDS and LIFECYCLE ─────────────────────────────────────────────────
 *
 * Two panes over four routers. Everything they show is a queue somebody has to work, and a
 * queue nobody can rank stops being read (docs/12: "volume is the enemy"). So each list
 * leads with the thing that decides whether to look:
 *
 *   ingest queue   → the triage score, and WHY it scored that
 *   dead letters   → the error class, because a run of identical ones is a
 *                    partner changing their schema
 *   sources        → consecutive failures, because a parser that stopped
 *                    matching fails silently
 *   retention      → days remaining, signed, so overdue reads as overdue
 *   break-glass    → how long the grant has been waiting for review
 *
 * Nothing here renders a payload, a fragment or a credential as HTML: everything is
 * `textContent` through `el()`, because attacker-controlled bytes must not be interpreted
 * (invariant 10).
 */

/** A subtab group: `.subtabs > .subtab[data-subtab]` over `.subpane`s. */
export function initSubtabs(paneId, onSelect) {
  const pane = $(paneId);
  const tabs = Array.from(pane.querySelectorAll('.subtab'));
  const select = (name) => {
    for (const t of tabs) {
      const on = t.dataset.subtab === name;
      t.setAttribute('aria-selected', on ? 'true' : 'false');
      t.tabIndex = on ? 0 : -1;
      show($(t.getAttribute('aria-controls')), on);
    }
    if (onSelect) onSelect(name);
  };
  tabs.forEach((t) => {
    t.addEventListener('click', () => select(t.dataset.subtab));
    t.addEventListener('keydown', (e) => {
      let next = null;
      // A hidden subtab (an Admin section the account may not open) is
      // skipped, so the arrow keys never reach it.
      const live = tabs.filter((x) => !x.hidden);
      const at = live.indexOf(t);
      if (e.key === 'ArrowRight') next = live[(at + 1) % live.length];
      else if (e.key === 'ArrowLeft') next = live[(at - 1 + live.length) % live.length];
      if (next) { e.preventDefault(); next.focus(); select(next.dataset.subtab); }
    });
  });
  return select;
}

/** The sections of a long pane as a row of buttons: each named by its heading (the words before
 *  any "i" or chip in it), in the order they are given. A press brings the heading to the top and
 *  gives it the focus, so the keyboard goes on from there. The address is left alone, because its
 *  fragment says which case this is. Headings out of sight are left out. */
export function sectionNav(nav, heads) {
  const seen = heads.filter((h) => h && !h.closest('[hidden]'));
  clear(nav);
  for (const h of seen) {
    const first = h.firstChild;
    const b = el('button', null, (h.dataset.nav || (first ? first.textContent : '')).trim());
    b.type = 'button';
    h.classList.add('nav-target');
    b.addEventListener('click', () => {
      h.tabIndex = -1;
      h.scrollIntoView({ block: 'start' });
      h.focus({ preventScroll: true });
    });
    nav.appendChild(b);
  }
  show(nav, seen.length > 1);
}

/** Signed days from now. Negative reads as overdue, which is the point. */
export function daysFromNow(iso) {
  if (!iso) return null;
  return Math.round((new Date(iso) - Date.now()) / 86400000);
}

/** A deadline as days from now. A missing one is a deadline nobody set,
 *  so it says that rather than printing a dash. */
export function whenText(iso) {
  if (!iso) return 'not set';
  const d = daysFromNow(iso);
  if (d === null) return 'not set';
  if (d < 0) return Math.abs(d) + 'd overdue';
  if (d === 0) return 'today';
  return 'in ' + d + 'd';
}

/** A labelled key/value pair on a row. */
export function fact(label, value, cls) {
  const wrap = el('span', 'fact' + (cls ? ' ' + cls : ''));
  wrap.appendChild(el('span', 'fact-k', label));
  wrap.appendChild(el('span', 'fact-v', value === null || value === undefined
    ? NO_VALUE : String(value)));
  return wrap;
}

/** "compartment X" or "compartments X, Y": the keys a capture or a
 *  document is stored under, agreed with their number. */
export function compartmentWords(keys) {
  const list = (keys || []).map((k) => visibleText(k));
  return agree(list.length, 'compartment', 'compartments') + ' '
    + list.join(', ');
}

export function labelChips(row) {
  const chips = el('span', 'chips');
  if (row.classification) {
    chips.appendChild(
      el('span', 'chip tlp-' + row.classification, row.classification));
  }
  for (const c of row.compartments || []) {
    chips.appendChild(el('span', 'chip compartment', c));
  }
  return chips;
}

/** Render a list, or show its empty state. Returns whether anything drew. */
export function renderList(listId, emptyId, rows, build) {
  const box = $(listId);
  /* A render is an answer, so any "could not be loaded" notice from an earlier failed read
     goes. */
  clearLoadFailure(emptyId);
  /* Built off the page and put in with one replacement, so a list of hundreds of rows is laid
     out once rather than once per row. */
  const built = document.createDocumentFragment();
  for (const row of rows) built.appendChild(build(row));
  box.replaceChildren(built);
  /* And the line's own words come back, whatever a refusal or a pending read wrote there. A
     caller with a more precise empty sentence writes it after this call. */
  showEmptyState(emptyId, rows.length === 0);
  return rows.length > 0;
}
