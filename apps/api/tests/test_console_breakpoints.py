"""The console's size queries come from one scale, and the layout defects measured at 320 to 1920 px stay fixed.

The stylesheet cannot be laid out here, so these read app.css as text, as test_console_phone_width does, and
pin the facts the layout rests on. The scale is the commented table at the top of the breakpoint section of
app.css; a custom property cannot be read inside `@media`, so each value is written out in every query that
uses it, and these tests are what keeps the writing consistent.

The defects were measured in headless Chromium at 320, 375, 414, 600, 768, 1024, 1280, 1440 and 1920 px
wide and at 1366x700, on every pane, sub-tab and sheet, with touch emulated at 768 px and below.
"""
from __future__ import annotations

import re
from pathlib import Path

STATIC = (Path(__file__).resolve().parents[1]
          / "src" / "noctornal_api" / "http" / "static")

#: The scale (max-width unless noted). Changing it means changing the table in app.css too.
WIDTHS = {700, 900, 1180, 1320, 1500}
HEIGHTS = {620, 820}
SECTION = "/* ══ breakpoints and the responsive story"


def _css() -> str:
    return (STATIC / "app.css").read_text(encoding="utf-8").replace("\r\n", "\n")


def _strip(css: str) -> str:
    return re.sub(r"/\*.*?\*/", "", css, flags=re.S)


def _queries(css: str) -> list[str]:
    return [m.group(1).strip() for m in re.finditer(r"@media([^{]+)\{", _strip(css))]


def _rule(css: str, selector: str) -> str:
    match = re.search(rf"(?m)^{re.escape(selector)}\s*\{{([^}}]*)\}}", css)
    assert match, f"no rule for {selector}"
    return match.group(1)


def _block(css: str, query: str) -> str:
    """The body of the one `@media <query> {` block."""
    start = css.index("@media " + query + " {")
    return css[start:css.index("\n}\n", start)]


def test_every_size_query_uses_a_value_from_the_scale():
    queries = _queries(_css())
    assert queries, "no queries: the parser is broken"
    for query in queries:
        for feature in re.findall(r"\(([^)]+)\)", query):
            name, _, value = (part.strip() for part in feature.partition(":"))
            if name in ("min-width", "max-width"):
                assert int(value.removesuffix("px")) in WIDTHS, (query, "not on the scale")
            elif name in ("min-height", "max-height"):
                assert int(value.removesuffix("px")) in HEIGHTS, (query, "not on the scale")
            else:
                assert (name, value) in {("pointer", "coarse"),
                                         ("prefers-reduced-motion", "reduce")}, query


def test_the_scale_is_written_out_in_the_stylesheet_and_every_value_is_used():
    css = _css()
    table = css[css.index(SECTION):]
    table = table[:table.index("*/")]
    used = " ".join(_queries(css))
    for width in WIDTHS:
        assert f"{width}px" in table, f"{width}px is on the scale but not in the table"
        assert f"{width}px" in used, f"{width}px is in the table but no query uses it"
    for height in HEIGHTS:
        assert f"{height}px" in table and f"{height}px" in used, height
    assert "pointer: coarse" in table


def test_the_theme_file_holds_no_size_query():
    assert "@media" not in (STATIC / "theme.css").read_text(encoding="utf-8")


def test_no_size_query_is_written_twice_and_none_sits_above_the_breakpoint_section():
    """Two `max-width: 700px` blocks and two `max-width: 1500px` blocks were the symptom: a query
    written beside the rule it changed drifts from its siblings. Every size query is in the one
    section at the end, after every rule it overrides."""
    css = _css()
    size = [q for q in _queries(css) if re.search(r"width|height", q)]
    assert len(size) == len(set(size)), sorted(q for q in size if size.count(q) > 1)
    section = css.index(SECTION)
    for match in re.finditer(r"@media([^{]+)\{", _strip(css[:section])):
        assert not re.search(r"width|height", match.group(1)), (
            f"a size query is above the breakpoint section: {match.group(1).strip()}")
    # Nothing but queries and comments follows the section's opening.
    depth, text, preludes = 0, "", []
    for char in _strip(css[section:]):
        if char == "{":
            if depth == 0:
                preludes.append(text.strip())
                text = ""
            depth += 1
        elif char == "}":
            depth -= 1
        elif depth == 0:
            text += char
    assert preludes and all(p.startswith("@media") for p in preludes), preludes


def test_the_pane_scrolls_inside_a_phone_never_the_page():
    css = _css()
    phone = _block(css, "(max-width: 700px)")
    assert re.search(r"\.field\.inline \{ flex-wrap: wrap; \}", phone), (
        "a labelled field squeezes to a sliver beside its label at 320px (entities, search, report)")
    assert re.search(r"\.check \{ white-space: normal; \}", phone), (
        "a nowrap checkbox label draws over the button beside it at 320px")
    assert re.search(r"\.field\.inline \.label \{ white-space: normal; \}", phone)


def test_a_row_of_sub_tabs_wraps_instead_of_pushing_its_pane_sideways():
    """Administration has nine tabs and Records, Feeds and Lab five or more: at 320 to 600px the pane
    scrolled sideways under the row."""
    assert "flex-wrap: wrap" in _rule(_css(), ".subtabs")


def test_a_pane_head_wraps():
    """The entities head (type filter, label, count) left its label field 22px wide at 320px."""
    assert "flex-wrap: wrap" in _rule(_css(), ".pane-head")


def test_a_fieldset_may_be_narrower_than_its_widest_child():
    """A fieldset's default min-width is its content's: the assertion block of Add entity and Add link
    (and Jira's kinds) were 481px and 540px wide in a 268px pane."""
    assert re.search(r"(?m)^fieldset \{ min-width: 0; \}", _css())


def test_the_inline_role_picker_wraps_in_the_accounts_list():
    css = _css()
    assert "flex-wrap: wrap" in _rule(css, ".adm-pair")
    assert "max-width: min(22em, 100%)" in _rule(css, ".adm-pair select.select")


def test_the_keyboard_sheets_setting_wraps():
    """Its sentence is a nowrap `.check` label: 514px wide in a 302px sheet at 320px."""
    rule = _rule(_css(), ".keys-setting")
    assert "white-space: normal" in rule


def test_a_touch_screen_gets_44px_targets_and_a_bar_as_tall_as_its_buttons():
    touch = _block(_css(), "(pointer: coarse)")
    assert "--appbar-h: 48px" in touch
    assert re.search(r"\.btn \{[^}]*min-height: 44px", touch)
    assert re.search(r"\.btn\.small \{[^}]*min-height: 44px", touch)
    for control in ("select", ".subtab", ".th-sort", "summary", ".info-link", ".ach-cell-btn"):
        assert re.search(rf"(?m)^  [^{{]*{re.escape(control)}[^{{]*\{{ min-height: 44px; \}}", touch), control
    assert ".th-sort { min-width: 44px; }" in touch
    # A summary stays a block: as a flex box its first words became a column beside the rest of
    # the Lab pane's "Restricted on this deployment" notice.
    assert not re.search(r"summary \{[^}]*display", touch)
    assert re.search(r"input\[type=\"range\"\] \{ height: 44px; \}", touch)
    assert ".check { min-height: 44px; }" in touch
    assert ".info::after { inset: -15px; }" in touch, "the 16px info glyph has no 44px press area"
    # Declared last, so it beats the deep-zoom bar of 38px: a target you cannot hit is worse than a
    # screen you must scroll.
    css = _css()
    assert css.index("@media (pointer: coarse)") > css.index("@media (max-height: 620px)")


def test_the_dead_selectors_are_gone():
    """`.insp-more` (a folded metrics help the inspector no longer builds), `.rd-warn` (a readout
    warning the readout no longer writes) and `.legend-sep` (a legend separator the legend has not
    had since the key moved behind a button) are in neither index.html nor app.js."""
    css = _css()
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    from console_source import console_source
    js = console_source()
    for name in ("insp-more", "rd-warn", "legend-sep"):
        assert name not in css, name
        assert name not in html and name not in js, f"{name} is in use: restore its rule"


def test_one_pane_head_rule_not_three():
    """Feeds and Analysis each repeated the wrap the base rule now has."""
    css = _css()
    assert "#pane-feeds .pane-head {" not in css
    assert "#pane-analytics .pane-head {" not in css


def test_a_phone_gives_the_graph_canvas_room_for_its_own_controls():
    """At 320px the 44px touch buttons and the names note covered a 200px canvas, and Reload drew
    under the note."""
    phone = _block(_css(), "(max-width: 700px)")
    assert "grid-template-rows: auto minmax(320px, 1fr) auto auto" in phone
    assert ".field.inline > select.select { min-width: 8em; }" in phone
