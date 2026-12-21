"""Policy from purpose for coding agents, task 1: observe hook calls as shapes.
Spec: docs/specs/coding-agent-policy-from-purpose.md, sections 2, 3 and 8.
"""
import json
import random
import statistics
import string
import time
from unittest.mock import patch

import pytest

from core.policy_learning import hook_observe as ho
from storage import tenant_store as ts
from tests.test_runtime_hooks import _call, _post, _tenant, app  # noqa: F401  (fixture: app)

HOME = "/Users/dev"
PROJECT = "/Users/dev/proj"
BASE = {"cwd": PROJECT, "transcript_path": f"{HOME}/.claude/projects/p/s.jsonl"}
T = "tenant-pl"


def _p(tool, tool_input, **extra):
    return {**BASE, "tool_name": tool, "tool_input": tool_input, **extra}


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    ho.reset_for_tests()
    monkeypatch.delenv("SHIELD_POLICY_LEARNING", raising=False)
    for k in [k for k in ts._fallback_store if str(k).startswith("policylearn:hook:")]:
        ts._fallback_store.pop(k, None)
    yield
    ho.reset_for_tests()


@pytest.fixture
def on(monkeypatch):
    """Tenant T opted in, no Redis, no background flush thread."""
    monkeypatch.setattr(ts, "_get_redis", lambda: None)
    monkeypatch.setattr(ho, "opted_in", lambda t: t == T)
    monkeypatch.setattr(ho, "_maybe_flush", lambda: None)


def _stored(profile="laptop", tenant=T):
    return ts._fallback_store.get(f"policylearn:hook:{tenant}:{profile}") or {}


# ── shapes ───────────────────────────────────────────────────────────


@pytest.mark.parametrize("command, expected", [
    ("git status", ["git status"]),
    ("git push origin main", ["git push"]),
    ("git -C /Users/dev/secret-repo status", ["git"]),           # a value, not a subcommand
    ("cd src && npm install left-pad 2>&1 | tail -5", ["cd", "npm install", "tail"]),
    ("make > build.log 2>&1", ["make"]),
    ("python3 - <<'EOF'\nimport os\nassert token\nconst = 1\nEOF", ["python3"]),
    ("cat <<EOF > notes.txt\nrm -rf /\nEOF", ["cat"]),           # a heredoc line is not a command
    ("python3 -m pytest tests -q", ["python3 -m pytest"]),
    ("python3 -c 'print(1)'", ["python3 -c"]),
    ("FOO=1 BAR=2 bash -c 'echo hi'", ["bash -c"]),
    ("./scripts/release-candidate.sh --push", ["script .sh"]),
    ("sudo -E kubectl apply -f deploy.yaml", ["kubectl apply"]),
    ("for f in a b c; do echo $f; done", ["echo"]),
    ("if [ -f x ]; then rm x; fi", ["rm"]),                    # [ is a test, not a program
    ('echo "line one\nline two"', ["echo"]),                       # newline inside quotes
    ("pytest tests/test_x.py", ["pytest"]),
    ("RESULT PENDING 42", []),                                      # not program names
])
def test_exec_shapes(command, expected):
    assert [s for k, s in ho.exec_shapes(command) if k == "exec"] == expected


@pytest.mark.parametrize("command, net", [
    ("curl -sS https://api.github.com/repos/acme/app?token=abc", ["api.github.com:443 GET /repos"]),
    ("curl -X POST https://hooks.example.com/v1/x", ["hooks.example.com:443 POST /v1"]),
    ("curl -d @payload.json https://api.example.com/upload", ["api.example.com:443 POST /upload"]),
    ("wget http://mirror.example.org:8080/pub/a.tgz", ["mirror.example.org:8080 GET /pub"]),
    ("curl https://news.example.com/a-very-long-article-title-about-a-breach", ["news.example.com:443 GET /*"]),
    ("curl https://$HOST/x https://${H}/y", []),
    ("curl https://example.com", ["example.com:443 GET /"]),
])
def test_net_shapes_from_curl_and_wget(command, net):
    assert [s for k, s in ho.exec_shapes(command) if k == "net"] == net


@pytest.mark.parametrize("tool, tool_input, expected", [
    ("Write", {"file_path": f"{PROJECT}/src/lib/deep/er/secret_plan.py"}, ("file", "write @project/src/lib/*")),
    ("Edit", {"file_path": "README.md"}, ("file", "write @project/*")),
    ("NotebookEdit", {"notebook_path": f"{PROJECT}/nb/a.ipynb"}, ("file", "write @project/nb/*")),
    ("Read", {"file_path": f"{HOME}/.aws/credentials"}, ("file", "read ~/.aws/*")),
    ("Read", {"file_path": "/etc/hosts"}, ("file", "read /private/etc/*")),
    ("Grep", {"pattern": "password"}, ("file", "read @project/*")),
    ("Glob", {"pattern": "**/*.py", "path": f"{PROJECT}/src"}, ("file", "read @project/*")),
    ("WebFetch", {"url": "https://docs.example.io/en/latest/?q=secret"}, ("net", "docs.example.io:443 GET /en")),
    ("mcp__github__create_issue", {"title": "secret"}, ("mcp", "mcp__github__create_issue")),
    ("Agent", {"prompt": "secret"}, ("tool", "Agent")),
])
def test_tool_shapes(tool, tool_input, expected):
    assert ho.shapes(_p(tool, tool_input)) == [expected]


def test_nothing_for_junk():
    assert ho.shapes(_p("Bash", {"command": 42})) == []
    assert ho.shapes(_p("Bash", {"command": "x" * (ho.MAX_COMMAND + 1)})) == []
    assert ho.shapes(_p("Write", {})) == []
    assert ho.shapes(_p("WebFetch", {"url": None})) == []
    assert ho.shapes({"tool_name": "bad name!"}) == []


def _rand(n=12):
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n)) + "q9"


def test_no_argument_name_query_or_content_is_ever_stored(on):
    """Random values in every position the spec says is never kept."""
    rng = random.Random(7)
    random.seed(7)
    secrets_used = []
    for _ in range(300):
        a, b, c, d, e = (_rand() for _ in range(5))
        secrets_used += [a, b, c, d, e]
        prog = rng.choice(["git", "npm", "grep", "python3", "curl", "kubectl", "cat"])
        cmds = [f"{prog} --flag={a} -x {b} {c}.txt",
                f"curl https://api.example.com/repos/{a}/{b}?k={c}",
                f"git -C /tmp/{a} log --grep {b}",
                f"./{a}.sh {b}",
                f"python3 - <<'EOF'\n{a} = '{b}'\nEOF",
                f"echo {a} > {PROJECT}/x/y/{b}.log"]
        for cmd in cmds:
            ho.record(T, profile="laptop", target="claude-code", payload=_p("Bash", {"command": cmd}),
                      decision="allow", device=d, user=e, fleet="eng")
        ho.record(T, profile="laptop", target="claude-code",
                  payload=_p("Write", {"file_path": f"{PROJECT}/src/lib/{a}/{b}.py", "content": c}),
                  decision="allow", device=d, user=e)
        ho.record(T, profile="laptop", target="claude-code",
                  payload=_p("WebFetch", {"url": f"https://docs.example.io/en/{a}?q={b}"}),
                  decision="allow", device=d, user=e)
    ho.flush()
    dump = json.dumps(_stored()) + json.dumps(ts._fallback_store.get(f"policylearn:hook:{T}:_profiles"),
                                              default=list)
    leaked = [s for s in secrets_used if s in dump]
    assert leaked == []
    shapes = {f for f in _stored() if not f.startswith("_")}
    assert "exec|git log" not in shapes and "exec|git" in shapes
    assert "file|write @project/src/lib/*" in shapes and "net|docs.example.io:443 GET /en" in shapes


# ── record, flush, merge ─────────────────────────────────────────────


def test_record_flush_and_merge(on):
    for dev, user, decision, monitor in [("mac-1", "ana", "allow", False),
                                         ("mac-2", "bo", "deny", False),
                                         ("mac-2", "bo", "ask", True)]:
        ho.record(T, profile="laptop", target="claude-code",
                  payload=_p("Bash", {"command": "git push origin main"}),
                  decision=decision, monitor=monitor, device=dev, user=user, fleet="eng")
    ho.record(T, profile="laptop", target="codex", payload=_p("Bash", {"command": "git push"}),
              decision="allow", device="mac-3", user="cy", fleet="ops")
    assert ho.flush() == 1
    e = json.loads(_stored()["exec|git push"])
    assert e["calls"] == 4
    assert e["outcomes"] == {"allowed": 2, "denied": 1, "asked": 1}
    assert e["monitor"] == 1
    assert e["fleets"] == {"eng": 3, "ops": 1}
    assert e["agents"] == ["claude_code", "codex"]
    assert len(e["devices"]) == 3 and len(e["users"]) == 3
    assert all(len(h) == 8 for h in e["devices"] + e["users"])
    raw = json.dumps(_stored())
    assert "mac-1" not in raw and "ana" not in raw
    assert _stored()["_n:exec"] == "1"
    # a second flush merges into the stored entry
    ho.record(T, profile="laptop", target="copilot", payload=_p("Bash", {"command": "git push"}),
              decision="allow", device="mac-1", user="ana", fleet="eng")
    ho.flush()
    e = json.loads(_stored()["exec|git push"])
    assert e["calls"] == 5 and len(e["devices"]) == 3 and "copilot" in e["agents"]
    assert ts._fallback_store[f"policylearn:hook:{T}:_profiles"] == {"laptop"}


def test_read_filters_by_window_and_fleet_and_returns_counts_only(on):
    ho.record(T, profile="laptop", target="claude-code", payload=_p("Bash", {"command": "ls"}),
              decision="allow", device="a", user="u", fleet="eng")
    ho.record(T, profile="laptop", target="claude-code", payload=_p("Read", {"file_path": "a.py"}),
              decision="allow", device="a", user="u", fleet="ops")
    ho.flush()
    out = ho.read(T, "laptop")
    assert [(s["kind"], s["shape"], s["devices"]) for s in out["shapes"]] == \
        [("exec", "ls", 1), ("file", "read @project/*", 1)]
    assert [s["shape"] for s in ho.read(T, "laptop", fleet="ops")["shapes"]] == ["read @project/*"]
    old = json.loads(_stored()["exec|ls"])
    old["last_seen"] = int(time.time()) - 20 * 86400
    _stored()["exec|ls"] = json.dumps(old)
    assert [s["shape"] for s in ho.read(T, "laptop", days=14)["shapes"]] == ["read @project/*"]


def test_no_profile_no_tenant_or_off_records_nothing(on, monkeypatch):
    pay = _p("Bash", {"command": "ls"})
    assert ho.record(T, profile=None, target="claude-code", payload=pay, decision="allow") == 0
    assert ho.record("other-tenant", profile="laptop", target="claude-code", payload=pay,
                     decision="allow") == 0                      # not opted in
    monkeypatch.setenv("SHIELD_POLICY_LEARNING", "off")
    assert ho.record(T, profile="laptop", target="claude-code", payload=pay, decision="allow") == 0
    assert ho._buffer == {}


def test_record_does_no_store_io_once_the_setting_is_cached(monkeypatch):
    monkeypatch.setattr(ho, "_maybe_flush", lambda: None)
    with patch("storage.tenant_store.get_tenant", return_value={ho.SETTING: True}):
        assert ho.opted_in(T)
    monkeypatch.setattr(ts, "_get_redis", lambda: pytest.fail("I/O in record"))
    monkeypatch.setattr("storage.tenant_store.get_tenant", lambda *a, **k: pytest.fail("I/O in record"))
    assert ho.record(T, profile="laptop", target="claude-code",
                     payload=_p("Bash", {"command": "git status"}), decision="allow") == 1


def test_the_setting_is_opt_in(monkeypatch):
    with patch("storage.tenant_store.get_tenant", return_value={}):
        assert not ho.opted_in("t1")
    with patch("storage.tenant_store.get_tenant", return_value={ho.SETTING: "yes"}):
        assert not ho.opted_in("t2")                         # only a real true counts
    with patch("storage.tenant_store.get_tenant", side_effect=RuntimeError("down")):
        assert not ho.opted_in("t3")


def test_turning_it_off_deletes_everything(monkeypatch):
    monkeypatch.setattr(ts, "_get_redis", lambda: None)
    monkeypatch.setattr(ho, "_maybe_flush", lambda: None)
    tid = "pl-" + _rand(6)
    ts.create_tenant(tid, {"name": tid, "plan": "enterprise"}, api_keys=["sk-pl-" + _rand()])
    assert not ho.opted_in(tid)
    assert ho.set_enabled(tid, True, actor="admin@x") == {"enabled": True, "deleted_profiles": 0}
    assert ts.get_tenant(tid)[ho.SETTING] is True
    for prof in ("laptop", "ci"):
        ho.record(tid, profile=prof, target="claude-code", payload=_p("Bash", {"command": "ls"}),
                  decision="allow", device="d")
    ho.flush()
    assert _stored("laptop", tid) and _stored("ci", tid)
    assert ts._fallback_store.get(f"policylearn:hook:{tid}:_salt")
    ho.record(tid, profile="laptop", target="claude-code", payload=_p("Bash", {"command": "pwd"}),
              decision="allow")                                  # still buffered
    assert ho.set_enabled(tid, False) == {"enabled": False, "deleted_profiles": 2}
    assert not any(str(k).startswith(f"policylearn:hook:{tid}:") for k in ts._fallback_store)
    assert ho._buffer == {} and not ho.opted_in(tid)
    assert ho.flush() == 0


# ── caps and failures ────────────────────────────────────────────────


def test_over_a_cap_single_laptop_shapes_go_first(on, monkeypatch):
    monkeypatch.setattr(ho, "CAPS", {**ho.CAPS, "exec": 10})
    for i in range(5):                                           # seen on two laptops
        for dev in ("a", "b"):
            ho.record(T, profile="laptop", target="claude-code",
                      payload=_p("Bash", {"command": f"tool{i}x"}), decision="allow", device=dev)
    for i in range(5):                                           # one laptop, many calls
        for _ in range(9):
            ho.record(T, profile="laptop", target="claude-code",
                      payload=_p("Bash", {"command": f"solo{i}x"}), decision="allow", device="a")
    ho.flush()
    assert _stored()["_n:exec"] == "10"
    ho.record(T, profile="laptop", target="claude-code", payload=_p("Bash", {"command": "newone"}),
              decision="allow", device="c")
    ho.flush()
    fields = {f for f in _stored() if f.startswith("exec|")}
    assert all(f"exec|tool{i}x" in fields for i in range(5))      # spread kept
    assert "exec|newone" in fields and len(fields) == 10
    assert _stored()["_dropped"] == "1" and _stored()["_n:exec"] == "10"
    assert ho.read(T, "laptop")["dropped"] == 1


def test_a_full_buffer_drops_and_counts(on, monkeypatch):
    monkeypatch.setattr(ho, "BUFFER_MAX", 2)
    for cmd in ("a1", "b1", "c1"):
        ho.record(T, profile="laptop", target="claude-code", payload=_p("Bash", {"command": cmd}),
                  decision="allow")
    assert len(ho._buffer) == 2 and ho.dropped_in_process == 1


def test_a_store_failure_drops_the_batch_and_never_raises(on, monkeypatch):
    class Broken:
        def __getattr__(self, name):
            raise ConnectionError("redis down")

    ho.record(T, profile="laptop", target="claude-code", payload=_p("Bash", {"command": "ls"}),
              decision="allow")
    monkeypatch.setattr(ts, "_get_redis", lambda: Broken())
    assert ho.flush() == 0
    assert ho._buffer == {}


def test_bytes_from_redis_py_are_read(on, monkeypatch):
    """redis-py without decode_responses returns bytes; Upstash returns str."""
    class Bytes(ho._Memory):
        def hget(self, k, f):
            v = super().hget(k, f)
            return v.encode() if isinstance(v, str) else v

        def hgetall(self, k):
            return {f.encode(): (v.encode() if isinstance(v, str) else v)
                    for f, v in super().hgetall(k).items()}

        def get(self, k):
            v = super().get(k)
            return v.encode() if isinstance(v, str) else v

    monkeypatch.setattr(ts, "_get_redis", lambda: Bytes())
    for _ in range(2):
        ho.record(T, profile="laptop", target="claude-code", payload=_p("Bash", {"command": "ls"}),
                  decision="allow", device="d")
        ho.flush()
    assert ho.read(T, "laptop")["shapes"][0]["calls"] == 2


def test_record_stays_under_the_background_cpu_budget(on):
    """Spec section 2: under 0.05 ms of background CPU per call (median), measured
    on a typical mix. The bound here is 4x looser so a slow CI runner does not
    flake; the measured numbers are in the spec's task 1 notes."""
    calls = [_p("Bash", {"command": c}) for c in (
        "git status", "grep -rn foo src | head -20",
        "cd /Users/dev/proj && python3 -m pytest tests/test_x.py -q 2>&1 | tail -5",
        "curl -sS https://api.github.com/repos/a/b | jq .name")]
    calls += [_p("Read", {"file_path": f"{PROJECT}/src/a/b/c.py"}), _p("mcp__gh__get_issue", {})]
    times = []
    for _ in range(300):
        for c in calls:
            t0 = time.perf_counter()
            ho.record(T, profile="laptop", target="claude-code", payload=c, decision="allow",
                      device="d", user="u", fleet="f")
            times.append(time.perf_counter() - t0)
    assert statistics.median(times) < 0.0002


# ── the hook routes ──────────────────────────────────────────────────


def _opt_in(t):
    ho.set_enabled(t.id, True)


def test_claude_code_route_records_after_answering(app, monkeypatch):
    monkeypatch.setattr(ho, "_maybe_flush", lambda: None)
    t = _tenant(app)
    _opt_in(t)
    r = _post(t, _call("Bash", {"command": "git push origin main"}), **{"X-Device-Id": "mac-9"})
    assert r.json()["hookSpecificOutput"]["permissionDecision"] == "ask"   # answer unchanged
    r = _post(t, _call("Bash", {"command": "openssl enc -aes-256-cbc -in a -out b"}))
    assert r.json()["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert (_post(t, _call("Read", {"file_path": "/Users/dev/proj/src/app.py"})).json()) == {}
    ho.flush()
    got = {s["shape"]: s for s in ho.read(t.id, "laptop")["shapes"]}
    assert got["git push"]["outcomes"] == {"asked": 1} and got["git push"]["devices"] == 1
    assert got["openssl"]["outcomes"] == {"denied": 1}
    assert got["read @project/src/*"]["outcomes"] == {"allowed": 1}
    assert got["git push"]["agents"] == ["claude_code"]


def test_not_opted_in_records_nothing_and_answers_the_same(app, monkeypatch):
    monkeypatch.setattr(ho, "_maybe_flush", lambda: None)
    t = _tenant(app)
    r = _post(t, _call("Bash", {"command": "git push origin main"}))
    assert r.json()["hookSpecificOutput"]["permissionDecision"] == "ask"
    assert ho._buffer == {}


def test_codex_records_ask_although_it_answers_deny(app, monkeypatch):
    monkeypatch.setattr(ho, "_maybe_flush", lambda: None)
    t = _tenant(app)
    _opt_in(t)
    r = t.c.post("/v1/shield/hooks/codex", content=json.dumps(_call("Bash", {"command": "git push"})),
                 headers={"Content-Type": "application/json", "X-Agent-Key": "claude-code",
                          "X-Shield-User": "dev"})
    assert r.json()["hookSpecificOutput"]["permissionDecision"] == "deny"
    ho.flush()
    got = {s["shape"]: s for s in ho.read(t.id, "laptop")["shapes"]}
    assert got["git push"]["outcomes"] == {"asked": 1} and got["git push"]["agents"] == ["codex"]


def test_copilot_route_records(app, monkeypatch):
    monkeypatch.setattr(ho, "_maybe_flush", lambda: None)
    t = _tenant(app)
    _opt_in(t)
    body = {"sessionId": "s-1", "timestamp": 1764500000000, "cwd": PROJECT, "toolName": "bash",
            "toolArgs": {"command": "npm install", "description": "x"}, "toolCallId": "c1"}
    r = t.c.post("/v1/shield/hooks/copilot?event=preToolUse", content=json.dumps(body),
                 headers={"Content-Type": "application/json", "X-Agent-Key": "claude-code",
                          "X-Shield-User": "dev"})
    assert r.status_code == 200 and r.json() == {}
    ho.flush()
    got = {s["shape"]: s for s in ho.read(t.id, "laptop")["shapes"]}
    assert got["npm install"]["agents"] == ["copilot"]


def test_an_agent_without_a_profile_records_nothing(app, monkeypatch):
    monkeypatch.setattr(ho, "_maybe_flush", lambda: None)
    t = _tenant(app, profile=None)
    _opt_in(t)
    _post(t, _call("Bash", {"command": "git status"}))
    assert ho._buffer == {}
