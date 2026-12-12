"""The console is ES modules served as static files: the structure that makes that true.

`static/app.js` is the entry module and `static/js/*.js` are the modules it imports. There is no
build step, so the browser resolves every import itself, which makes four things the repo's to
hold rather than a bundler's: the page loads the entry as a module, every module is reachable from
the entry, every import names something the target exports, and nothing runs at load time that
needs a module still waiting to be evaluated. The text-reading UI tests see the same code through
`console_source`; these tests hold the module syntax that function removes.

No database. The node checks skip where node is absent; the rest read files.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess

import pytest
from console_source import (
    ENTRY,
    MODULES,
    STATIC,
    console_files,
    console_source,
    module_syntax_free,
)

_IMPORT = re.compile(r"^import\b([^;]*?)['\"]([^'\"]+)['\"];", re.M)
_EXPORT = re.compile(
    r"^export (?:async function|function|const|let|class)\s+([A-Za-z_$][\w$]*)", re.M)
_NAMES = re.compile(r"\{([^}]*)\}")


def _modules() -> list:
    return sorted(MODULES.glob("*.js"))


def _node() -> str | None:
    return shutil.which("node")


def test_the_page_loads_the_console_as_one_module_script():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    scripts = re.findall(r"<script\b[^>]*>", html)
    assert scripts == ['<script type="module" src="app.js">'], scripts


def test_the_console_has_modules_and_the_entry_names_every_one():
    entry = ENTRY.read_text(encoding="utf-8")
    named = {m.group(2) for m in _IMPORT.finditer(entry)}
    assert len(_modules()) > 20, "the console was split into modules"
    assert named == {f"./js/{p.name}" for p in _modules()}, (
        "every module is imported by the entry, once, and the entry names nothing else")
    assert [p.name for p in console_files()[1:]] == [
        s.rsplit("/", 1)[1] for s in (m.group(2) for m in _IMPORT.finditer(entry))], (
        "the text readers walk the modules in the entry's order")


def test_the_entry_holds_no_logic_of_its_own():
    """Imports, the registrations of what each module hooks into the case switch, and `boot()`."""
    body = re.sub(r"/\*.*?\*/", "", ENTRY.read_text(encoding="utf-8"), flags=re.S)
    body = _IMPORT.sub("", body)
    statements = [s.strip() for s in body.split(";") if s.strip()]
    assert statements, "the entry calls boot()"
    for stmt in statements:
        assert re.fullmatch(r"register[A-Z]\w*\(\)|boot\(\)", stmt), stmt
    assert statements[-1] == "boot()", "start-up runs after every registration"


def _exports(path) -> set[str]:
    return set(_EXPORT.findall(path.read_text(encoding="utf-8")))


def test_every_import_names_a_file_and_an_export_that_exist():
    exports = {p.name: _exports(p) for p in _modules()}
    for path in console_files():
        text = path.read_text(encoding="utf-8")
        for m in _IMPORT.finditer(text):
            spec = m.group(2)
            assert re.fullmatch(r"\./(?:js/)?[a-z_]+\.js", spec), (path.name, spec)
            target = spec.rsplit("/", 1)[1]
            assert target != path.name, f"{path.name} imports itself"
            assert target in exports, f"{path.name} imports {spec}, which is not a module"
            for block in _NAMES.findall(m.group(1)):
                for name in (n.strip() for n in block.split(",")):
                    if name:
                        assert name in exports[target], (
                            f"{path.name} imports {name} from {target}, which does not export it")


def test_nothing_is_exported_that_no_other_module_imports():
    """An export is a promise to another module; one nobody imports is a declaration that is
    public for no reason, and the next reader will go looking for its caller."""
    wanted: set[tuple[str, str]] = set()
    for path in console_files():
        for m in _IMPORT.finditer(path.read_text(encoding="utf-8")):
            target = m.group(2).rsplit("/", 1)[1]
            for block in _NAMES.findall(m.group(1)):
                wanted.update((target, n.strip()) for n in block.split(",") if n.strip())
    loose = sorted(f"{p.name}:{n}" for p in _modules() for n in _exports(p)
                   if (p.name, n) not in wanted)
    assert not loose, f"exported and imported by nobody: {loose}"


def test_core_imports_nothing_so_it_is_always_first():
    """The leaf: constants, `state` and the DOM helpers. Every other module reaches into it at
    load time (a `const` built with `el()`), so it cannot wait on any of them."""
    text = (MODULES / "core.js").read_text(encoding="utf-8")
    assert not _IMPORT.search(text)


_TOP_LEVEL = re.compile(
    r"^(?:export |import |function |async function |const |let |class |/\*|\*|//|[})\]]|\s|$)")


def test_a_module_runs_nothing_at_load_but_its_declarations():
    """A top-level statement that is not a declaration runs while the graph is still being
    evaluated, before every module it calls is. What a module needs done at start-up is a
    `register...` function the entry calls once everything is loaded."""
    for path in _modules():
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            assert _TOP_LEVEL.match(line), f"{path.name}:{number}: {line}"


def test_the_module_text_reads_as_one_classic_script():
    """`console_source` is what every text reader sees: it must have no module syntax left."""
    text = console_source()
    assert not re.search(r"^(?:import|export)\b", text, re.M)
    assert "function boot(" in text and "function el(" in text
    assert module_syntax_free("export function f() {}\n") == ("function f() {}\n", "")
    assert module_syntax_free("import {\n  a,\n  b,\n} from './x.js';\nlet y;\n") == (
        "let y;\n", "")
    assert module_syntax_free("import './x.js';\nlet y;\n") == ("let y;\n", "")
    wrapped = ("let y;\n/** Registers. */\nexport function registerX() {\n  onCaseSwitch(() => {\n"
               "    y = 1;\n  });\n}\n")
    assert module_syntax_free(wrapped) == ("let y;\n", "onCaseSwitch(() => {\n  y = 1;\n});\n")
    assert text.rstrip().endswith("boot();")
    assert "'use strict';" in text


@pytest.mark.parametrize("path", [ENTRY, *_modules()], ids=lambda p: p.name)
def test_every_file_parses_as_a_module(path):
    node = _node()
    if not node:
        pytest.skip("node is not installed here; the static checks still ran")
    run = subprocess.run([node, "--input-type=module", "--check"],
                         input=path.read_text(encoding="utf-8"), capture_output=True, text=True, encoding="utf-8",
                         timeout=60, check=False)
    assert run.returncode == 0, run.stderr


#: A stand-in for everything a browser gives a script, answering every property and call with
#: itself. It is not a test of what the console does; it is the page the modules are loaded
#: into, so that linking them and running their top-level code can be checked in node.
_LOADER = r"""
const ghost = new Proxy(function () {}, {
  get(_t, key) {
    if (key === Symbol.toPrimitive) return () => '';
    if (key === 'then') return undefined;
    return ghost;
  },
  apply() { return ghost; },
  construct() { return ghost; },
  set() { return true; },
  has() { return true; },
});
for (const name of ['window', 'document', 'localStorage', 'sessionStorage', 'history',
  'location', 'getComputedStyle', 'requestAnimationFrame', 'cancelAnimationFrame', 'Element',
  'Node', 'ResizeObserver', 'MutationObserver', 'Worker']) {
  Object.defineProperty(globalThis, name, { value: ghost, configurable: true, writable: true });
}
const { pathToFileURL } = require('url');
(async () => {
  const out = { loaded: [], failed: null };
  for (const file of JSON.parse(process.argv[1])) {
    try {
      await import(pathToFileURL(file).href);
      out.loaded.push(file);
    } catch (err) {
      out.failed = { file, name: String(err && err.name), message: String(err && err.message) };
      break;
    }
  }
  console.log(JSON.stringify(out));
  process.exit(0);
})();
"""


def test_the_modules_link_and_evaluate_in_the_entrys_order():
    """Run what the browser runs before the first line of `boot()`: link the graph (a missing
    export is a SyntaxError here, as it is there) and evaluate every module, which is where a
    `const` read before its module ran would throw. The entry's own calls are not run."""
    node = _node()
    if not node:
        pytest.skip("node is not installed here; the static checks still ran")
    files = [str(p) for p in console_files()[1:]]
    run = subprocess.run([node, "-e", _LOADER, json.dumps(files)], capture_output=True,
                         text=True, encoding="utf-8", timeout=120, check=False)
    assert run.returncode == 0, run.stderr
    got = json.loads(run.stdout)
    assert got["failed"] is None, got["failed"]
    assert len(got["loaded"]) == len(files)


def test_the_modules_are_served_as_javascript_under_the_ui_policy(monkeypatch):
    """`script-src 'self'` covers a module and what it imports, and `nosniff` makes the MIME type
    binding: a module served as text/plain is refused. A database is not needed: StaticFiles."""
    from fastapi.testclient import TestClient
    monkeypatch.setenv("NOCTORNAL_TOTP_KEK", "A" * 43 + "=")
    monkeypatch.setenv("DATABASE_URL", "postgresql://u:p@192.0.2.1:5432/x")
    from noctornal_api.http.app import _UI_CSP, create_app
    client = TestClient(create_app())
    for path in ("/ui/app.js", "/ui/js/core.js", "/ui/js/session.js"):
        r = client.get(path)
        assert r.status_code == 200, (path, r.status_code)
        assert r.headers["content-type"].split(";")[0] in (
            "text/javascript", "application/javascript"), (path, r.headers["content-type"])
        assert r.headers["x-content-type-options"] == "nosniff"
        assert r.headers["Content-Security-Policy"] == _UI_CSP, path
        assert r.headers["Cache-Control"] == "no-cache", path
        assert "etag" in r.headers, "a module revalidates with a 304, not a full body"
    assert client.get("/ui/js/not_a_module.js").status_code == 404
    assert client.get("/ui/js/../../app.py").status_code == 404


def test_start_up_runs_once_and_only_from_the_entry():
    """A statement left behind in a module would run `boot()` a second time, which wires every
    control twice: each click then sends its request twice."""
    calls = [(path.name, line) for path in console_files()
             for line in path.read_text(encoding="utf-8").splitlines()
             if re.match(r"\s*boot\(\);", line)]
    assert calls == [("app.js", "boot();")], calls
    registered = [line for path in console_files()
                  for line in path.read_text(encoding="utf-8").splitlines()
                  if re.match(r"register[A-Z]\w*\(\);", line)]
    assert len(registered) == len(set(registered)), "a registration is called once"
