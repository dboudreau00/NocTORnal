"""The console's request layer and the redraws that sit on it: what keeps the console quick.

Three small things, each pinned so a later edit cannot lose it quietly.

1. Identical reads that overlap share one round trip (`js/flights.js`, used by `api()`). Nothing is
   kept once a request settles, so there is no cache that could go stale, and a write ends every
   shared read before and after it is sent, so no read begun after a write joins one begun before.
2. A list that builds many rows builds them off the page and puts them in with one replacement.
3. A filter that redraws a list on every keystroke waits for a pause in the typing.

The flights module is run under node against real promises; the rest is read as source. No
database.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess

import pytest
from console_source import MODULES, console_source, module_syntax_free

FLIGHTS = MODULES / "flights.js"


def _node() -> str | None:
    return shutil.which("node")


def _fn(name: str) -> str:
    """A top-level function's source, closed on the first `}` at column 0."""
    js = console_source()
    m = re.search(rf"^(?:async )?function {re.escape(name)}\(", js, flags=re.M)
    assert m, f"the console has no top-level function {name}"
    return js[m.start():js.index("\n}", m.start()) + 2]


# ---------------------------------------------------------------------------
# the shared request layer
# ---------------------------------------------------------------------------

def test_flights_is_a_leaf_that_exports_only_the_two_calls():
    text = FLIGHTS.read_text(encoding="utf-8")
    assert not re.search(r"^import\b", text, re.M), "no module may be needed to share a request"
    assert re.findall(r"^export (?:async )?function (\w+)", text, re.M) == [
        "shared", "dropFlights"]
    code = module_syntax_free(text)[0]
    assert "setTimeout" not in code and "Date.now" not in code, (
        "nothing is kept by the clock: a request that has settled is gone")


def test_api_shares_only_plain_reads_made_as_the_signed_in_analyst():
    api = _fn("api")
    assert "method === 'GET'" in api and "shared(" in api
    gate = _fn("sharesRead")
    assert "!o.bearer" in gate, "a forced bearer judges that bearer, not the session"
    assert "path !== '/auth/me'" in gate and "_CREDENTIAL_CHECKS.has(path)" in gate
    assert "Object.keys(o).every((key) => key === 'method')" in gate, (
        "a request with a body or its own headers is never shared")
    key = re.search(r"shared\(([^,]+),", api)
    assert key and "SESSION.userId" in key.group(1), "the account is part of what is shared"


def test_every_write_ends_the_shared_reads_before_it_is_sent_and_after_it_is_answered():
    api = _fn("api")
    write = api[api.index("dropFlights();"):]
    assert write.count("dropFlights();") == 2
    assert write.index("dropFlights();") < write.index("await send(path, o)")
    assert "finally" in write and write.rindex("dropFlights();") > write.index("finally"), (
        "a failed write ends them too")
    assert "HEAD" in api and "OPTIONS" in api, "only a read that is not GET skips the sharing"


def test_the_one_fetch_is_still_the_one_in_send():
    """Sharing sits above `send`, so the credential and CSRF handling are the code they were."""
    send = _fn("send")
    assert "await confirmCookieAccount()" in send and "_busy(+1)" in send
    assert "await _fetch(path, o, headers, body)" in send
    assert console_source().count("fetch(API + path") == 1


_HARNESS = r"""
const url = require('url').pathToFileURL(process.argv[1]).href;
(async () => {
  const { shared, dropFlights } = await import(url);
  const out = {};
  const later = (value, ms) => new Promise((resolve) => setTimeout(() => resolve(value), ms));
  let sent = 0;
  const send = (value) => () => { sent += 1; return later(value, 10); };

  // two identical reads out together: one request, two answers
  sent = 0;
  const body = { rows: [3, 1, 2] };
  const [a, b] = await Promise.all([shared('k', send(body)), shared('k', send(body))]);
  out.together = { sent, same: a === body, copied: b !== body, equal: JSON.stringify(b) === JSON.stringify(body) };

  // the one that joined may be changed without the other seeing it
  const [x, y] = await Promise.all([shared('m', send({ rows: [1, 2] })), shared('m', send({ rows: [1, 2] }))]);
  y.rows.push(9); x.rows.reverse();
  out.isolated = { x: x.rows, y: y.rows };

  // nothing is kept: after the answer the next read goes to the server
  sent = 0;
  await shared('k', send(1)); await shared('k', send(1));
  out.afterwards = sent;

  // different paths are different requests
  sent = 0;
  await Promise.all([shared('p', send(1)), shared('q', send(2))]);
  out.different = sent;

  // a write ends the shared reads: the read begun after it is a new request
  sent = 0;
  const before = shared('w', send('old'));
  dropFlights();
  const after = shared('w', send('new'));
  out.write = { sent, before: await before, after: await after };

  // a failure reaches everyone who joined, and is not remembered
  sent = 0;
  const boom = new Error('boom');
  const fail = () => { sent += 1; return later(null, 5).then(() => { throw boom; }); };
  const seen = await Promise.allSettled([shared('f', fail), shared('f', fail), shared('f', fail)]);
  out.failure = { sent, same: seen.every((s) => s.status === 'rejected' && s.reason === boom) };
  out.retry = await shared('f', send('ok'));

  // a value that is not an object is passed on as it is
  const [s1, s2] = await Promise.all([shared('s', send('text')), shared('s', send('text'))]);
  out.text = [s1, s2];
  // a null body (204) too
  const [n1, n2] = await Promise.all([shared('n', send(null)), shared('n', send(null))]);
  out.nothing = [n1, n2];
  console.log(JSON.stringify(out));
})();
"""


@pytest.fixture(scope="module")
def flown() -> dict:
    node = _node()
    if not node:
        pytest.skip("node is not installed here; the static checks still ran")
    run = subprocess.run([node, "-e", _HARNESS, str(FLIGHTS)], capture_output=True, text=True, encoding="utf-8",
                         timeout=60, check=False)
    assert run.returncode == 0, run.stderr
    return json.loads(run.stdout)


def test_two_identical_reads_that_overlap_send_one_request(flown):
    got = flown["together"]
    assert got["sent"] == 1
    assert got["same"], "the caller that sent the request gets the parsed body itself"
    assert got["copied"] and got["equal"], "the caller that joined gets its own copy"


def test_a_caller_that_joined_cannot_change_what_another_holds(flown):
    assert flown["isolated"] == {"x": [2, 1], "y": [1, 2, 9]}


def test_nothing_is_kept_once_a_request_has_settled(flown):
    assert flown["afterwards"] == 2


def test_different_paths_are_different_requests(flown):
    assert flown["different"] == 2


def test_a_read_begun_after_a_write_never_joins_one_begun_before_it(flown):
    assert flown["write"] == {"sent": 2, "before": "old", "after": "new"}


def test_a_failure_reaches_every_caller_and_the_next_read_asks_again(flown):
    assert flown["failure"] == {"sent": 1, "same": True}
    assert flown["retry"] == "ok"


def test_a_text_or_empty_answer_is_passed_on_as_it_is(flown):
    assert flown["text"] == ["text", "text"]
    assert flown["nothing"] == [None, None]


# ---------------------------------------------------------------------------
# redraws that build many rows
# ---------------------------------------------------------------------------

#: The renders that draw one row per entity, case, hit, exhibit or list item, and the container
#: each one fills. Each builds its rows off the page and replaces the container's contents once.
_BATCHED = (
    ("renderList", "box.replaceChildren(built)"),
    ("renderEntities", "body.replaceChildren(built)"),
    ("renderAnalyticsTable", "body.replaceChildren(built)"),
    ("renderCases", "body.replaceChildren(built)"),
    ("renderEvidence", "list.replaceChildren(cards)"),
)


@pytest.mark.parametrize(("name", "swap"), _BATCHED)
def test_a_render_builds_its_rows_off_the_page_and_swaps_them_in_once(name, swap):
    body = _fn(name)
    assert "document.createDocumentFragment()" in body, name
    assert body.count(swap) == 1, name
    assert body.index("document.createDocumentFragment()") < body.index(swap), name
    live = re.findall(r"\b(?:box|body|list)\.appendChild\(", body)
    assert not live, f"{name} still appends to the live container: {live}"


def test_search_hits_are_appended_to_the_column_as_one_fragment():
    hits = _fn("renderHits")
    assert "document.createDocumentFragment()" in hits
    assert "for (const hit of hits) rows.appendChild(column.row(hit, q));" in hits
    assert hits.count("box.appendChild(rows);") == 1


# ---------------------------------------------------------------------------
# a filter that redraws on every keystroke
# ---------------------------------------------------------------------------

def test_the_entity_filter_redraws_after_a_pause_in_the_typing():
    wire = _fn("wireEntityList")
    assert "$('ent-find').addEventListener('input', debounce(renderEntities, 120));" in wire
    text = console_source()
    assert re.search(r"^function debounce\(fn, ms\)", text, re.M)
    assert "'input', renderEntities" not in text


@pytest.mark.parametrize("name", ["_refetchSoon", "_badgeSoon", "_triageSoon"])
def test_a_live_change_ends_the_shared_reads_before_its_refetch(name):
    """Somebody else's write arrives as a live change. Its refetch must not join a read that left
    before that write, or the pane draws the old answer and keeps it until the next event."""
    live = (MODULES / "live.js").read_text(encoding="utf-8")
    m = re.search(rf"^const {name} = debounce\((?:async )?\(\) => \{{\n(.*?)\n\}}, \d+\);", live,
                  flags=re.M | re.S)
    assert m, f"live.js has no debounced {name}"
    body = m.group(1)
    assert "dropFlights();" in body
    first_read = min(body.index(call) for call in ("loadCaseGraph", "refreshInboxBadge", "loadTriage")
                     if call in body)
    assert body.index("dropFlights();") < first_read
