"""The Telemetry page while it is reading: never a 0 that looks like an answer,
and the numbers do not wait for the Team and Department lists.
"""
import re

from tests.test_telemetry_pagination import HARNESS, HTML, _block, _node

TILES = ("messages", "blocked", "monitor", "warn", "tools")
LIVE = HARNESS.replace("function updateTelemetrySummary() {}", "").replace(
    "async function loadTelemetryTeams() {}",
    "let teamsDone; async function loadTelemetryTeams() { await new Promise(r => { teamsDone = r; }); TELEMETRY_TEAMS_LOADED = true; }")
START = """
TELEMETRY_TEAMS_LOADED = false;
const tile = k => ({ text: els['telemetry-stat-' + k].textContent,
                     loading: els['telemetry-stat-' + k].classList.contains('tel-loading') });
const shown = () => ({ messages: tile('messages'), tools: tile('tools'),
  status: !els['telemetry-status'].classList.contains('hidden'), text: els['telemetry-status'].textContent });
"""


def _summary():
    s = HTML[HTML.index("function updateTelemetrySummary("):]
    return s[:s.index("\n}\n") + 3]


def _run(body):
    return _node(_block() + LIVE + _summary() + START + body)


def test_the_page_opens_loading_not_at_zero():
    for k in TILES:
        assert f'<div id="telemetry-stat-{k}" class="stat-value tel-loading">--</div>' in HTML
    assert re.search(r'id="telemetry-status" class="tel-status hidden" role="status"', HTML)


def test_loading_until_the_answer_and_not_waiting_for_the_filter_lists():
    out = _run("""
let answer;
const real = apiCall;
apiCall = p => new Promise(r => { answer = () => r(real(p).then(d => ({ ...d, summary: { messages: 450, tool_calls: 7, by_status: {} } }))); });
(async () => {
  const done = loadTelemetry(true);
  const during = shown();
  answer();
  await new Promise(r => setTimeout(r, 20));
  const after = shown();                       // the team list has still not come
  teamsDone(); await done;
  console.log(JSON.stringify({ during, after, reads: calls.length }));
})();""")
    assert out["during"]["status"] and out["during"]["text"] == "Loading telemetry..."
    assert out["during"]["messages"]["loading"] and out["during"]["tools"]["loading"]
    assert out["after"]["messages"] == {"text": 450, "loading": False}
    assert out["after"]["tools"] == {"text": 7, "loading": False}
    assert out["after"]["status"] is False and out["reads"] == 1


def test_a_failed_read_shows_dashes_and_is_not_retried_without_the_range():
    out = _run("""
fail = true;
(async () => {
  const done = loadTelemetry(true); teamsDone(); await done;
  console.log(JSON.stringify({ s: shown(), calls, err: els['telemetry-error'].textContent }));
})();""")
    assert out["s"]["messages"] == {"text": "--", "loading": False} and out["s"]["status"] is False
    assert out["err"] == "boom"
    assert [c["since"] for c in out["calls"]] == ["SINCE30"]


def test_paging_keeps_the_tiles():
    out = _run("""
(async () => {
  let done = loadTelemetry(true); teamsDone(); await done;
  done = telemetryPage(1);
  const during = shown();
  await done;
  console.log(JSON.stringify({ during, after: shown() }));
})();""")
    assert out["during"]["status"] is True and out["during"]["messages"]["loading"] is False
    assert out["after"]["status"] is False


def test_a_late_answer_to_an_old_filter_does_not_end_the_newer_loading():
    out = _run("""
const real = apiCall, answers = [];
apiCall = p => new Promise(r => answers.push(() => r(real(p))));
(async () => {
  TELEMETRY_TEAMS_LOADED = true;
  const a = loadTelemetry(), b = loadTelemetry();
  answers[0](); await a;
  const between = shown();
  answers[1](); await b;
  console.log(JSON.stringify({ between, after: shown() }));
})();""")
    assert out["between"]["status"] and out["between"]["messages"]["loading"]
    assert not out["after"]["status"] and not out["after"]["messages"]["loading"]
