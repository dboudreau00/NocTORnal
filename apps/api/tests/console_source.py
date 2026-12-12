"""The analyst console's script, read as the one text it used to be.

The console is `static/app.js` (the entry module) plus the ES modules under `static/js/`. The
static-UI tests assert facts about the console's source: what a function does, that a call is
absent, that two files name the same key. None of those facts depends on which file a function
lives in, so they read the whole console through `console_source()`.

The text is the entry's header comment, `'use strict';`, every module in the order the entry
imports them (and any module it does not name, last), then the registrations, then `boot();`.
The module syntax is taken out: the `import` lines, the `export` keyword, and the `register...`
function each module puts round the statements it hooks into the case switch. Those statements
are gathered, in the order the entry calls them, into one block after the last module, which is
where they run: once every module is loaded. What is left parses as one classic script, which is
also what lets the tests that lift a function out of the console and run it under node keep
doing so. `test_console_modules` holds the module syntax itself.
"""
from __future__ import annotations

import re
from pathlib import Path

STATIC = (Path(__file__).resolve().parents[1]
          / "src" / "noctornal_api" / "http" / "static")
ENTRY = STATIC / "app.js"
MODULES = STATIC / "js"

# `import { a, b } from './x.js';` over any number of lines, and the bare `import './x.js';`.
_IMPORT = re.compile(r"^import\b[^;]*?['\"][^'\"]+['\"];[ \t]*\n", re.M)
_EXPORT = re.compile(r"^export (?=(?:async function|function|const|let|class)\b)", re.M)
_IMPORTED = re.compile(r"""^import\b[^;]*?['"]\./js/([A-Za-z0-9_]+\.js)['"];""", re.M)
# The function a module puts round its registrations: its statements are indented one level.
_REGISTRAR = re.compile(
    r"^(?:/\*\*[^\n]*\*/\n)?export function register[A-Z]\w*\(\) \{\n(.*?)^\}\n", re.M | re.S)


def _dedent(body: str) -> str:
    return "".join(line[2:] if line.startswith("  ") else line
                   for line in body.splitlines(keepends=True))


def module_syntax_free(text: str) -> tuple[str, str]:
    """`text` with its `import` statements and `export` keywords removed, as (code, registered):
    the registrar functions are taken out of the code and their statements returned."""
    registered: list[str] = []

    def take(match: re.Match) -> str:
        registered.append(_dedent(match.group(1)))
        return ""

    code = _REGISTRAR.sub(take, text.replace("\r\n", "\n"))
    return _EXPORT.sub("", _IMPORT.sub("", code)), "".join(registered)


def console_files() -> list[Path]:
    """The entry first, then each module in the entry's import order, then any not imported."""
    entry = ENTRY.read_text(encoding="utf-8")
    ordered = [MODULES / name for name in _IMPORTED.findall(entry)]
    rest = sorted(p for p in MODULES.glob("*.js") if p not in ordered)
    return [ENTRY, *ordered, *rest]


def console_source() -> str:
    """The whole console script as one text, module syntax removed."""
    entry, *modules = console_files()
    text = entry.read_text(encoding="utf-8").replace("\r\n", "\n")
    header = _IMPORT.split(text, maxsplit=1)[0].rstrip()
    parts, registered = [header + "\n\n'use strict';\n"], []
    for path in modules:
        code, hooks = module_syntax_free(path.read_text(encoding="utf-8"))
        parts.append(code)
        registered.append(hooks)
    return "\n".join([*parts, *registered, "boot();\n"])


def module_text(*names: str) -> str:
    """The named modules, each as its code followed by what it registers, module syntax removed.
    For a test about one pane, which reads the pane's code and its case-switch reset together."""
    out = []
    for name in names:
        code, hooks = module_syntax_free((MODULES / f"{name}.js").read_text(encoding="utf-8"))
        out.append(code + hooks)
    return "\n".join(out)


#: The modules of the Lab pane (the sample list, a sample's card and every action on it), in the
#: order the entry loads them: what a test about the Lab reads with `module_text`.
LAB_MODULES = ("samples", "sample_detail", "sample_triage", "rules", "yara_review", "detonation",
               "sample_send", "preserved_review", "screening", "sample_actions", "oversight",
               "sample_submit")
