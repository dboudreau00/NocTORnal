"""Following a citation and coming back, a tie's sign at every zoom, and entering the triage queue.

- "Show in evidence" remembers where it was pressed. The way back returns the pane, the selection, both scroll
  positions, the register's own filter and the control that had the focus; it is gone once another pane is
  chosen or the case changes.
- a positive or negative tie carries its + or - at every zoom, moved along the tie where two marks would meet,
  held back (and counted) where none fits, so sign never rests on red against green.
- pressing the Triage tab puts the keyboard on the card the letters act on. Arrowing past it on the rail does not.
- a submission the deployment refuses closes the whole form, not only the file.
- an entity's label is monospace where it is an identifier and in the interface face where it is a name.

Pure: the functions are lifted out of the console and RUN under node against stubs. No database, no browser.
"""
from __future__ import annotations

import re

from console_source import STATIC, console_source
from test_sociogram_chrome_and_register import _const, _fn, _run


def _html() -> str:
    return (STATIC / "index.html").read_text(encoding="utf-8")


_JUMP = r"""
const log = [];
class Node {
  constructor(id) { this.id = id; this.hidden = true; this.textContent = ''; this.scrollTop = 0;
    this.isConnected = true; this.kids = []; this.value = ''; this.checked = false; }
  contains(n) { return n === this || this.kids.includes(n); }
  focus() { document.activeElement = this; }
  querySelector(sel) { return sel === '.rail-cap' ? { textContent: this.caption } : this.title; }
}
const nodes = {};
function $(id) { return nodes[id] || null; }
for (const id of ['inspector', 'pane-graph', 'pane-search', 'pane-evidence', 'pane-triage', 'ev-return',
  'ev-return-go', 'ev-q', 'ev-unbacked', 'insp-label', 'tab-graph', 'tab-search', 'tab-evidence', 'ev-x1']) {
  nodes[id] = new Node(id);
}
nodes['tab-search'].caption = 'Search';
nodes['ev-x1'].title = new Node('title-x1');
const document = { activeElement: null, body: new Node('body') };
const jump = new Node('jump'), hit = new Node('hit');
nodes.inspector.kids.push(jump);
const state = { tab: 'graph', caseId: 'c', selection: { kind: 'node', id: 'n1' } };
function show(n, on) { n.hidden = !on; }
function visibleText(t) { return t; }
function labelOf(id) { return 'bit_forge'; }
function edgeById() { return { src_label: 'bit_forge', dst_label: 'bit_lathe' }; }
function selectNode(id) { log.push('node ' + id); state.selection = { kind: 'node', id: id }; }
function selectEdge(id) { log.push('edge ' + id); state.selection = { kind: 'edge', id: id }; }
function markFocusedExhibit() { return true; }
function selectTab(name) { state.tab = name; if (name !== 'evidence') dropEvidenceReturn(); }
""" + _const("evView") + "let evFocus = null;\nlet evReturn = null;\n" + "\n".join(
    _fn(f) for f in ("focusExhibitTitle", "returnName", "rememberReturn", "dropEvidenceReturn",
                     "returnFromEvidence", "focusEvidence")) + r"""
const out = {};
// From the inspector, with the register filtered and both panes scrolled.
evView.q = 'phone'; evView.offset = 50;
nodes['pane-graph'].scrollTop = 7; nodes.inspector.scrollTop = 120; document.activeElement = jump;
focusEvidence('x9');
out.away = { tab: state.tab, back: nodes['ev-return-go'].textContent, shown: !nodes['ev-return'].hidden,
             only: evView.only, q: evView.q };
focusExhibitTitle('x1');
out.titleFocused = document.activeElement.id;
nodes['pane-graph'].scrollTop = 0; nodes.inspector.scrollTop = 0;
state.selection = { kind: 'node', id: 'other' };
returnFromEvidence();
out.home = { tab: state.tab, focus: document.activeElement.id, pane: nodes['pane-graph'].scrollTop,
             inspector: nodes.inspector.scrollTop, q: evView.q, offset: evView.offset, only: evView.only,
             reselected: log.slice(), shown: !nodes['ev-return'].hidden };
// From a search hit: named by its pane, and a control the pane has since redrawn falls back to the tab.
state.tab = 'search'; document.activeElement = hit;
focusEvidence('x1');
out.fromSearch = nodes['ev-return-go'].textContent;
hit.isConnected = false;
returnFromEvidence();
out.fallback = document.activeElement.id;
// From a tie, then a second jump inside the register: the first way back stands.
state.tab = 'graph'; state.selection = { kind: 'edge', id: 'e1' }; document.activeElement = jump;
focusEvidence('x1');
document.activeElement = nodes['ev-x1'];
focusEvidence('x9');
out.tie = nodes['ev-return-go'].textContent;
// Another pane chosen: the way back is gone.
selectTab('triage');
out.dropped = { shown: !nodes['ev-return'].hidden, kept: evReturn };
// The analyst already typing in the pane is not interrupted.
nodes['pane-evidence'].kids.push(nodes['ev-q']); document.activeElement = nodes['ev-q'];
focusExhibitTitle('x1');
out.typing = document.activeElement.id;
console.log(JSON.stringify(out));
"""


def test_a_citation_can_be_followed_and_come_back_from():
    got = _run(_JUMP)
    assert got["away"] == {"tab": "evidence", "back": "← Back to bit_forge", "shown": True, "only": "x9", "q": ""}
    assert got["titleFocused"] == "title-x1", "the keyboard stayed on the button that was left behind"
    home = got["home"]
    assert home["tab"] == "graph" and home["focus"] == "jump"
    assert (home["pane"], home["inspector"]) == (7, 120), "the scroll positions were lost"
    assert (home["q"], home["offset"], home["only"]) == ("phone", 50, None), "the register's filter was lost"
    assert home["reselected"] == ["node n1"] and home["shown"] is False
    assert got["fromSearch"] == "← Back to Search" and got["fallback"] == "tab-search"
    assert got["tie"] == "← Back to bit_forge → bit_lathe", "a jump inside the register replaced the way back"
    assert got["dropped"] == {"shown": False, "kept": None}
    assert got["typing"] == "ev-q"


def test_the_way_back_goes_with_the_pane_and_with_the_case():
    assert "if (name !== 'evidence') dropEvidenceReturn();" in _fn("selectTab")
    js = console_source()
    reset = js[js.index("evSeq += 1;\n  evFocus = null;"):]
    assert "dropEvidenceReturn();" in reset[:200], "a way back into the case just left"
    assert "$('ev-return-go').addEventListener('click', returnFromEvidence);" in _fn("wireEvidencePane")
    css = (STATIC / "app.css").read_text(encoding="utf-8")
    assert re.search(r"#head-evidence \{ position: sticky;", css), (
        "the jump centres the exhibit, so a way back at the top of the pane is out of view")


_SPOTS = _const("LABEL_CELL") + _const("BEAD_R_SIGN") + _const("SIGN_SLOTS") + "\n".join(
    _fn(f) for f in ("boxHash", "linkPoint", "signSpot")) + r"""
const out = {};
const line = { ax: 0, ay: 0, bx: 200, by: 0, cx: null, cy: null };
const bow = { ax: 0, ay: 0, bx: 200, by: 0, cx: 100, cy: 40 };
let taken = boxHash();
out.free = signSpot(line, taken);
out.onTheBow = signSpot(bow, taken);
taken.add(93, -7, 14, 14, null);                 // another tie's mark at the crossing
out.moved = signSpot(line, taken);
taken = boxHash();
taken.add(0, -50, 200, 100, null);               // two nodes with no gap between them
out.none = signSpot(line, taken);
console.log(JSON.stringify(out));
"""


def test_a_sign_mark_moves_along_its_tie_before_it_is_held_back():
    got = _run(_SPOTS)
    assert got["free"] == [100, 0]
    assert got["onTheBow"] == [100, 20], "the mark must sit on the curve that is drawn"
    assert got["moved"] == [84, 0], "it did not take the next place along the tie"
    assert got["none"] is None


def test_signs_are_drawn_at_every_zoom_and_the_ones_held_back_are_counted():
    draw = _fn("draw")
    assert "scale >= 1.2" not in draw, "below 120% a vouch and a dispute differed by hue alone"
    assert "signSpot(geo, taken)" in draw and "signMark = !!spot || m.must;" in draw
    note = _fn("noteView")
    assert "'signs: ' + g.signsDrawn + ' of ' + g.signsWanted" in note
    html = _html()
    assert "from 120%" not in html and "sign mark</span>" in html


_ENTER = r"""
class Node { constructor(id) { this.id = id; this.children = []; }
  focus() { document.activeElement = this; } addEventListener(t, f) { this['on' + t] = f; }
  scrollIntoView() { this.scrolled = true; } }
const nodes = {};
for (const id of ['tab-triage', 'triage-list', 'triage-sign', 'apr-heading', 'tab-graph']) nodes[id] = new Node(id);
function $(id) { return nodes[id]; }
const document = { activeElement: nodes['tab-triage'], body: new Node('body') };
const state = { tab: 'triage', triageIndex: 1 };
let dialog = false;
function anyDialogOpen() { return dialog; }
let enteringQueue = false;
""" + "\n".join(_fn(f) for f in ("enterQueue", "wireQueueEntry")) + r"""
wireQueueEntry();
const out = {};
nodes['tab-triage'].onclick();
out.waits = { at: document.activeElement.id, waiting: enteringQueue };
nodes['triage-list'].children = [new Node('card-0'), new Node('card-1')];
enterQueue();
out.entered = { at: document.activeElement.id, waiting: enteringQueue };
document.activeElement = nodes['tab-graph'];
enterQueue();
out.gone = document.activeElement.id;
document.activeElement = nodes['tab-triage']; dialog = true;
nodes['tab-triage'].onclick();
out.dialog = document.activeElement.id;
nodes['triage-sign'].onclick();
out.sign = { at: document.activeElement.id, scrolled: !!nodes['apr-heading'].scrolled };
console.log(JSON.stringify(out));
"""


def test_pressing_the_triage_tab_enters_the_queue():
    got = _run(_ENTER)
    assert got["waits"] == {"at": "tab-triage", "waiting": True}, "nothing to enter before the cards are drawn"
    assert got["entered"] == {"at": "card-1", "waiting": False}
    assert got["gone"] == "tab-graph", "it took the focus from an analyst who had moved on"
    assert got["dialog"] == "tab-triage"
    assert got["sign"] == {"at": "apr-heading", "scrolled": True}
    assert "enterQueue()" not in _fn("selectTab"), "arrowing along the rail must not leave the rail"


def test_the_badge_is_explained_where_the_queue_is():
    """The rail said 5 over a list of 4: the fifth was a request to sign, below the last card."""
    assert "paintSignJump(sign);" in _fn("renderTriageBadge")
    html = _html()
    pane = html[html.index('id="pane-triage"'):html.index('id="pane-analytics"')]
    assert pane.index('id="triage-sign"') < pane.index('id="triage-list"') < pane.index('id="apr-heading"')


def test_a_refused_submission_closes_the_whole_form():
    gate = _fn("paintSubmitGate")
    for control in ("smp-submit", "smp-file", "smp-case", "smp-class", "smp-note"):
        assert f"'{control}'" in gate[:gate.index("$(id).disabled = refused;")], control
    assert "input.disabled = refused;" in gate and "show($('smp-blocked'), refused);" in gate


def test_an_identifier_is_monospace_wherever_it_is_named():
    got = _run(_const("IDENTIFIER_TYPES") + _fn("labelClass") + r"""
console.log(JSON.stringify(['IDENTITY', 'WALLET', 'INFRA', 'GROUP', 'PERSON', undefined].map(labelClass)));
""")
    assert got == ["ident", "ident", "ident", "", "", ""]
    for name in ("renderEntities", "renderInspector", "hitButton"):
        assert "labelClass(" in _fn(name), name
    assert ".ident { font-family: var(--mono);" in (STATIC / "app.css").read_text(encoding="utf-8")


def test_dates_are_asked_for_in_the_order_they_fall_due():
    html = _html()
    assert html.index('id="case-review"') < html.index('id="case-retention"')
    assert html.index('id="case-edit-review"') < html.index('id="case-edit-retention"')


def test_the_confirmation_says_once_that_nothing_on_screen_changes():
    assert len(re.findall(r"'[^'\n]*Nothing on screen changes", console_source())) == 1
