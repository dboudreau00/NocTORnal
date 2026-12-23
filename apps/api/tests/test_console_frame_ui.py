"""The console's frame: the rail's groups, the two header menus, the inspector's place, and one rank of heading a pane.

- the rail names all sixteen destinations in the order the work goes, and the two creation panes are docked under
  them, so they are in reach on a short window.
- what is done to a case is in the Case menu and the account is under the reader's name; what must never be lost
  (the marking, the state, a hold, a break-glass grant) stays on the bar itself.
- the inspector stands open on Graph and Entities. Elsewhere the pane has the whole width and names what is
  selected; the selection is kept.
- a pane has one title, no heading is set in capitals, and nothing is set under 11 px.
- red as words is `--danger-ink`, which holds 4.5:1 on every ground.
- a failing blocker is on the Readiness screen once, under a readable name, with how it is settled.
- a sheet that is read keeps its title and Close in view.

Pure: markup and styles are read, functions are lifted out of the console and RUN under node. No database, no browser.
"""
from __future__ import annotations

import re

from console_source import STATIC, console_source
from test_sociogram_chrome_and_register import _const, _fn, _run

HTML = (STATIC / "index.html").read_text(encoding="utf-8")
CSS = re.sub(r"/\*.*?\*/", "", (STATIC / "app.css").read_text(encoding="utf-8"), flags=re.S)
THEME = re.sub(r"/\*.*?\*/", "", (STATIC / "theme.css").read_text(encoding="utf-8"), flags=re.S)


def _slice(start: str, end: str) -> str:
    at = HTML.index(start)
    return HTML[at:HTML.index(end, at)]


# --- the rail ---------------------------------------------------------------------------------------------------

def test_the_rail_is_five_groups_with_the_creation_panes_docked():
    rail = _slice('<nav class="rail"', "</nav>")
    listed, docked = rail.split('class="rail-dock"')
    groups = [re.findall(r'data-tab="([a-z-]+)"', part) for part in listed.split('class="rail-sep"')]
    assert groups == [["graph", "entities", "evidence", "search"], ["triage", "inbox", "feeds"],
                      ["analytics", "ach", "report"], ["comms", "samples", "deception"], ["governance", "admin"]]
    assert re.findall(r'data-tab="([a-z-]+)"', docked) == ["add-node", "add-edge"]
    assert re.search(r"\.rail-list\s*\{[^}]*overflow-y:\s*auto", CSS), "a short window cuts panes off the rail"
    assert re.search(r"\.rail-dock\s*\{[^}]*flex:\s*none", CSS), "the creation panes scroll away with the list"


def test_every_pane_has_one_title():
    panes = re.findall(r'<section id="pane-([a-z-]+)"(.*?)(?=<section id="pane-|</main>)', HTML, re.S)
    assert len(panes) == 17, [name for name, _ in panes]
    for name, body in panes:
        titles = re.findall(r'<h1 class="h-page">([^<]+)</h1>', body)
        if name == "graph":
            assert titles == [], "the canvas has no title over it"
        else:
            assert len(titles) == 1, (name, titles)


# --- the header -------------------------------------------------------------------------------------------------

def test_the_case_menu_holds_the_case_actions_and_the_bar_keeps_the_marks():
    bar = _slice('<header class="appbar">', "</header>")
    case_menu = _slice('<div id="case-menu"', "</div>")
    user_menu = _slice('<div id="user-menu"', "</div>")
    assert re.findall(r'<button id="([a-z-]+)"', case_menu) == [
        "btn-case-edit", "btn-case-share", "btn-case-status", "btn-case-hold", "btn-cases"]
    assert re.findall(r'<button id="([a-z-]+)"', user_menu) == ["btn-account", "btn-logout"]
    for mark in ("hdr-case", "hdr-tlp", "hdr-state", "hdr-hold", "hdr-glass", "hdr-asof", "btn-palette", "btn-inbox",
                 "btn-help", "hdr-codes-flag"):
        assert f'id="{mark}"' in bar, mark
        assert f'id="{mark}"' not in case_menu + user_menu, f"{mark} is behind a menu"
    for button, menu in (("btn-case-menu", "case-menu"), ("btn-user", "user-menu")):
        tag = re.search(rf'<button id="{button}"[^>]*>', bar).group(0)
        assert 'aria-expanded="false"' in tag and f'aria-controls="{menu}"' in tag, tag
    assert re.search(r"\.appbar\s*\{[^}]*flex-wrap:\s*wrap", CSS), "a full bar scrolls sideways again"


_MENU = r"""
const log = [];
class Element {
  constructor(id, attrs) { this.id = id; this.attrs = attrs || {}; this.hidden = false; this.on = {}; }
  getAttribute(k) { return this.attrs[k]; }
  setAttribute(k, v) { this.attrs[k] = v; }
  addEventListener(kind, fn) { (this.on[kind] = this.on[kind] || []).push(fn); }
  fire(kind, e) { for (const fn of this.on[kind] || []) fn(e || { target: this }); }
  closest(sel) { return sel === 'button' || sel.includes(this.within || 'x') ? this : null; }
  focus() { document.activeElement = this; }
}
const nodes = { 'case-menu': new Element('case-menu'), 'user-menu': new Element('user-menu') };
nodes['case-menu'].hidden = nodes['user-menu'].hidden = true;
const caseBtn = new Element('btn-case-menu', { 'aria-controls': 'case-menu', 'aria-expanded': 'false' });
const userBtn = new Element('btn-user', { 'aria-controls': 'user-menu', 'aria-expanded': 'false' });
const document = { activeElement: null, on: {},
  querySelectorAll(sel) { return sel === '.menu-pop' ? [nodes['case-menu'], nodes['user-menu']] : [caseBtn, userBtn]; },
  addEventListener(kind, fn) { (this.on[kind] = this.on[kind] || []).push(fn); } };
const state = { graph: null };
function $(id) { return nodes[id]; }
function show(n, on) { n.hidden = !on; }
function redrawSizeKey() {}
""" + _fn("wirePanels") + r"""
wirePanels();
const see = () => [caseBtn.attrs['aria-expanded'], !nodes['case-menu'].hidden,
                   userBtn.attrs['aria-expanded'], !nodes['user-menu'].hidden];
caseBtn.fire('click'); log.push(see());
userBtn.fire('click'); log.push(see());
// An item: the menu closes and its button holds the focus before the item's own handler runs.
nodes['user-menu'].fire('click', { target: new Element('btn-account') });
log.push(see(), document.activeElement.id);
caseBtn.fire('click'); document.activeElement = null;
for (const fn of document.on.keydown) fn({ key: 'Escape' });
log.push(see(), document.activeElement.id);
caseBtn.fire('click');
for (const fn of document.on.click) fn({ target: new Element('elsewhere') });
log.push(see());
console.log(JSON.stringify(log));
"""


def test_one_menu_is_open_at_a_time_and_gives_the_focus_back():
    got = _run(_MENU)
    shut = ["false", False, "false", False]
    assert got == [["true", True, "false", False], ["false", False, "true", True],
                   shut, "btn-user", shut, "btn-case-menu", shut]


# --- the inspector ----------------------------------------------------------------------------------------------

_INSPECTOR = r"""
const flags = new Set();
const workspace = { classList: { contains: (c) => flags.has(c), toggle: (c, on) => (on ? flags.add(c) : flags.delete(c)) } };
const heads = {};
const recall = { hidden: true, textContent: '', title: '', parentNode: null };
const nodes = { 'view-workspace': workspace, 'insp-close': { hidden: true }, 'insp-recall': recall };
function $(id) {
  if (!id.startsWith('pane-')) return nodes[id];
  const head = heads[id] = heads[id] || { id: id, appendChild(n) { n.parentNode = this; } };
  return { querySelector: () => head };
}
function show(n, on) { n.hidden = !on; }
function visibleText(t) { return t; }
function labelOf() { return 'bit_forge'; }
function edgeById() { return { src_label: 'bit_forge', dst_label: 'bit_lathe' }; }
const state = { tab: 'graph', selection: null };
""" + _const("INSPECTOR_HOME") + _const("inspectorAt") + _fn("selectionName") + _fn("syncInspector") + r"""
const out = [];
const at = (tab, selection) => {
  state.tab = tab; state.selection = selection;
  syncInspector();
  out.push({ tab: tab, open: !flags.has('insp-off'), empty: flags.has('insp-none'), close: !nodes['insp-close'].hidden,
             recall: recall.hidden ? null : recall.textContent, on: recall.hidden ? null : recall.parentNode.id });
};
at('graph', null);
at('entities', { kind: 'node', id: 'n' });
at('evidence', null);
at('evidence', { kind: 'node', id: 'n' });
at('report', { kind: 'edge', id: 'e' });
inspectorAt.add('evidence');
at('evidence', { kind: 'node', id: 'n' });
at('evidence', null);
console.log(JSON.stringify(out));
"""


def test_the_inspector_stands_open_where_picking_is_the_work_and_is_named_elsewhere():
    graph, entities, bare, evidence, report, recalled, cleared = _run(_INSPECTOR)
    assert graph["open"] and graph["empty"] and graph["recall"] is None
    assert entities["open"] and not entities["close"], "Close on a pane where the inspector always stands"
    assert not bare["open"] and bare["recall"] is None, "an empty inspector takes a third of the pane"
    assert not evidence["open"] and evidence["recall"] == "Inspect · bit_forge →" and evidence["on"] == "pane-evidence"
    assert report["recall"] == "Inspect · bit_forge → bit_lathe →" and report["on"] == "pane-report"
    assert recalled["open"] and recalled["close"] and recalled["recall"] is None
    assert not cleared["open"], "the inspector stands open on nothing"


# --- type and colour --------------------------------------------------------------------------------------------

def test_no_heading_is_in_capitals_and_nothing_is_under_eleven_pixels():
    assert "uppercase" not in CSS
    sizes = [float(n) for n in re.findall(r"font(?:-size)?:[^;{}]*?([0-9.]+)px", CSS)]
    assert sizes and min(sizes) >= 11, min(sizes)


def _luminance(value: str) -> float:
    channels = [int(value[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    r, g, b = (c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in channels)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _token(name: str) -> str:
    return re.search(rf"--{name}:\s*(#[0-9A-Fa-f]{{6}})", THEME).group(1)


def test_red_words_hold_their_contrast_on_every_ground():
    ink = _luminance(_token("danger-ink"))
    for ground in ("surface-0", "surface-1", "surface-2", "surface-3"):
        ratio = (ink + 0.05) / (_luminance(_token(ground)) + 0.05)
        assert ratio >= 4.5, (ground, round(ratio, 2))
    words = [rule for rule in re.findall(r"([^{}]+)\{([^{}]*)\}", CSS)
             if re.search(r"(?<![-\w])color:\s*var\(--danger\)", rule[1])]
    assert not words, [selector.strip() for selector, _ in words]


def test_a_code_is_shown_as_words_in_a_title():
    got = _run(_const("CODE_CAPITALS") + _fn("plainName") + r"""
console.log(JSON.stringify(['CHAT_EXPORT', 'smtp_configured', 'IOC_FEED', 'app_db_role_not_owner', '', null].map(plainName)));
""")
    assert got == ["Chat export", "SMTP configured", "IOC feed", "App DB role not owner", "", ""]
    js = console_source()
    for call in ("plainName(r.category)", "plainName(d.kind)", "plainName(c.check)"):
        assert call in js, call
    for kept in ("title.title = r.category;", "title.title = d.kind;", "el('code', 'mono-sm', c.check)"):
        assert kept in js, f"{kept}: the code itself can no longer be read"


# --- section links, sheets, and the creation forms --------------------------------------------------------------

_NAV = r"""
const log = [];
class Node {
  constructor(text, hidden) { this.textContent = text; this.hidden = !!hidden; this.kids = []; this.dataset = {};
    this.classList = { add() {} }; this.firstChild = text ? { textContent: text } : null; }
  appendChild(c) { this.kids.push(c); return c; }
  addEventListener(kind, fn) { this.press = fn; }
  closest() { return this.hidden ? this : null; }
  scrollIntoView() { log.push('scroll ' + this.textContent); }
  focus() { log.push('focus ' + this.textContent); }
}
function el(tag, cls, text) { return new Node(text); }
function clear(n) { n.kids = []; }
function show(n, on) { n.hidden = !on; }
""" + _fn("sectionNav") + r"""
const nav = new Node('');
const release = new Node('Release'); release.dataset.nav = 'Send it';
const heads = [new Node('Operations'), new Node('Jira', true), null, release];
sectionNav(nav, heads);
const first = { shown: !nav.hidden, links: nav.kids.map((k) => k.textContent) };
nav.kids[0].press();
sectionNav(nav, [new Node('Only one')]);
console.log(JSON.stringify({ first, pressed: log, focusable: heads[0].tabIndex, alone: !nav.hidden }));
"""


def test_section_links_name_what_is_on_screen_and_take_the_keyboard_there():
    got = _run(_NAV)
    assert got["first"] == {"shown": True, "links": ["Operations", "Send it"]}, "a hidden section has a link"
    assert got["pressed"] == ["scroll Operations", "focus Operations"] and got["focusable"] == -1
    assert got["alone"] is False, "one section is given a list of links to itself"
    for nav in ("comms-nav", "dual-nav", "int-nav", "rep-nav"):
        assert re.search(rf'<nav id="{nav}" class="section-nav"[^>]*aria-label="[^"]+"', HTML), nav
        assert f"$('{nav}')" in console_source(), nav


def test_a_sheet_that_is_read_keeps_its_title_and_close_in_view():
    heads = re.findall(r'<div class="sheet-head">(.*?)</div>', HTML, re.S)
    closes = [re.search(r'<button id="([a-z]+)-close" type="button"', head).group(1) for head in heads]
    assert sorted(closes) == ["account", "case", "keys", "share", "tour"]
    assert all("<h2" in head for head in heads)
    for close in closes:
        assert HTML.count(f'id="{close}-close"') == 1
    assert re.search(r"\.sheet-head\s*\{[^}]*position:\s*sticky", CSS)


_FOOT = r"""
const nodes = {};
class Node { constructor() { this.value = ''; this.kids = []; this.textContent = ''; }
  appendChild(c) { this.kids.push(c); return c; } }
function $(id) { return nodes[id] = nodes[id] || new Node(); }
function el(tag, cls, text) { const n = new Node(); n.className = cls; n.textContent = text; return n; }
function clear(n) { n.kids = []; }
function visibleText(t) { return t; }
function labelClass(t) { return t === 'IDENTITY' ? 'ident' : ''; }
function chosenText(id) { return nodes[id] ? nodes[id].shown || '' : ''; }
""" + _const("GRADES") + _fn("countOf") + _fn("paintCreateFoot") + r"""
const read = (p) => ({ said: $(p + '-sum').kids.map((k) => [k.className, k.textContent]), left: $(p + '-left').textContent });
const out = {};
paintCreateFoot('node'); out.blank = read('node');
$('node-label').value = 'bit_forge'; $('node-type').value = 'IDENTITY'; $('node-type').shown = 'Persona';
$('node-class').value = 'AMBER';
GRADES.slice(1).forEach((g) => { $('node-' + g).value = 'x'; });
paintCreateFoot('node'); out.one = read('node');
$('node-' + GRADES[0]).value = 'x'; paintCreateFoot('node'); out.ready = read('node');
$('edge-src').shown = 'bit_forge (Persona)'; $('edge-dst').shown = 'Bitwright (EU) crew (Group)';
$('edge-type').shown = 'Vouches for'; $('edge-class').value = 'CLEAR';
paintCreateFoot('edge'); out.tie = read('edge');
console.log(JSON.stringify(out));
"""


def test_a_creation_form_says_what_it_will_write_and_what_is_left():
    got = _run(_FOOT)
    assert got["blank"] == {"said": [], "left": "4 grades to choose"}
    assert got["one"] == {"said": [["ident", "bit_forge"], ["muted", "Persona · AMBER"]], "left": "1 grade to choose"}
    assert got["ready"]["left"] == ""
    assert got["tie"]["said"] == [["ident", "bit_forge → Bitwright (EU) crew"], ["muted", "Vouches for · CLEAR"]]


# --- one record, said once --------------------------------------------------------------------------------------

def test_the_open_deception_record_is_not_told_twice():
    got = _run(r"""
const row = (id) => { const set = new Set(); const attrs = {};
  return { dataset: { recordId: id }, attrs, set, classList: { toggle: (c, on) => (on ? set.add(c) : set.delete(c)) },
           setAttribute(k, v) { attrs[k] = v; }, removeAttribute(k) { delete attrs[k]; } }; };
const rows = [row('a'), row('b')];
const DCP_LISTS = { cap: { list: 'dcp-cap-list' } };
const dcpOpen = { cap: { id: 'b' } };
function $() { return { querySelectorAll: () => rows }; }
""" + _fn("dcpMarkOpen") + r"""
const see = () => rows.map((r) => [...r.set, r.attrs['aria-current'] || '']);
dcpMarkOpen('cap'); const open = see();
dcpOpen.cap = null; dcpMarkOpen('cap');
console.log(JSON.stringify({ open, shut: see() }));
""")
    assert got == {"open": [[""], ["is-open", "true"]], "shut": [[""], [""]]}
    assert re.search(r"#pane-deception \.row-card\.is-open > [^{]*\{\s*display:\s*none", CSS)
