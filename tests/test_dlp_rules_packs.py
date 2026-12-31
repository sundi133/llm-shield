"""Every built-in DLP rule must provably work (docs/specs/builtin-dlp-rules.md, section 8).

The rules run through the same scan as live traffic. Secret-shaped samples are
templates, expanded here in memory only. These tests show that a rule behaves as
written; they say nothing about how often it matches real traffic.
"""
import json
import time
from pathlib import Path
from re import _constants as _c, _parser

import pytest

from core import dlp_rules
from core.dlp_rules import loader as cat
from tests.test_sigma_rule_pack import _expand

RULES = [pytest.param(r, id=r.id) for r in dlp_rules.catalog().rules]
ORDINARY = [json.loads(ln) for ln in (Path(__file__).parent / "fixtures" / "dlp_ordinary_messages.jsonl")
            .read_text(encoding="utf-8").splitlines()]
OPEN = 40           # what an unbounded repeat counts as in _reach
LONG = 10.0         # seconds: these tests are about matching, not speed


def _matches(rule, text) -> bool:
    res = dlp_rules.scan(_expand(text), [(rule, "warn")], rule.stages[0], limit_s=LONG)
    assert not res.unjudged
    return bool(res.matches)


def _width(tree) -> int:
    """The longest text a parsed regex can match, with `*` and `+` counted as OPEN."""
    n = 0
    for op, av in tree:
        if op in (_c.MAX_REPEAT, _c.MIN_REPEAT, _c.POSSESSIVE_REPEAT):
            n += (max(OPEN, av[0]) if av[1] == _c.MAXREPEAT else av[1]) * _width(av[2])
        elif op is _c.BRANCH:
            n += max(_width(b) for b in av[1])
        elif op is _c.SUBPATTERN:
            n += _width(av[3])
        elif op is _c.ATOMIC_GROUP:
            n += _width(av)
        elif op in (_c.ASSERT, _c.ASSERT_NOT):
            n += _width(av[1])
        elif op is not _c.AT:
            n += 1
    return n


def _reach(source: dict) -> int:
    patterns = [p for sel in source["detection"].values() if isinstance(sel, dict)
                for k, v in sel.items() if k.endswith("|re") for p in (v if isinstance(v, list) else [v])]
    return max((_width(_parser.parse(p)) for p in patterns), default=0)


@pytest.mark.parametrize("rule", RULES)
def test_the_window_covers_what_the_rule_can_match(rule):
    assert _reach(rule.source) <= rule.window or rule.window == cat.MAX_WINDOW


def test_every_pack_loads():
    assert dlp_rules.catalog().broken == ()
    assert {p.stem for p in cat.PACKS.glob("*")} <= set(dlp_rules.CATEGORIES)
    assert len(RULES) >= 399


@pytest.mark.parametrize("rule", RULES)
def test_rule_matches_its_samples_and_not_the_near_misses(rule):
    tests = rule.source["votal"]["tests"]
    assert len(tests["match"]) >= 3 and len(tests["no_match"]) >= 3
    assert [t for t in tests["match"] if not _matches(rule, t)] == []
    assert [t for t in tests["no_match"] if _matches(rule, t)] == []


@pytest.mark.parametrize("rule", RULES)
def test_rule_matches_inside_a_long_message(rule):
    """A rule reads only near its fixed words, so a long message must not hide a match."""
    filler = "nothing to see here\n" * 600
    missed = [t for t in rule.source["votal"]["tests"]["match"]
              if not _matches(rule, t + "\n" + filler)
              or (r"\A" not in str(rule.source["detection"]) and not _matches(rule, filler + t + "\n" + filler))]
    assert missed == []


@pytest.mark.parametrize("rule", RULES)
def test_a_repeated_near_miss_does_not_stall_a_rule(rule):
    """64 KB of almost-matches. Far above the normal time, so only a pattern that
    backtracks badly fails here."""
    for t in rule.source["votal"]["tests"]["no_match"]:
        line = _expand(t) + " "
        text = (line * (65536 // len(line) + 1))[:65536]
        assert not dlp_rules.scan(text, [(rule, "warn")], rule.stages[0], limit_s=1.0).unjudged, t


def test_the_window_is_per_rule_and_does_not_cut_a_number_short():
    rule = cat.build(_source(tests={}, suggested="warn", window=5), "personal")
    assert dlp_rules.scan("kyc " + "x" * 50, [(rule, "warn")], limit_s=LONG).matches == []
    digits = {"k": {"message|contains": "kyc", "message|re": r"(?<!\d)\d{4}(?!\d)"}, "condition": "k"}
    rule = cat.build(_source(suggested="warn", window=6) | {"detection": digits}, "personal")
    assert dlp_rules.scan("kyc 12345678" + " z" * 50, [(rule, "warn")], limit_s=LONG).matches == []
    assert dlp_rules.scan("kyc 1234" + " z" * 50, [(rule, "warn")], limit_s=LONG).matches


def test_no_rule_matches_an_ordinary_message():
    assert len(set(ORDINARY)) >= 300
    everything = [(r, "warn") for r in dlp_rules.catalog().rules]
    hits = [(m, [r.id for r, _a in res.matches]) for m in ORDINARY
            if (res := dlp_rules.scan(m, everything, limit_s=LONG)).matches or res.unjudged]
    assert hits == []


@pytest.mark.parametrize("rule", RULES)
def test_rule_is_described_and_has_a_level(rule):
    assert rule.title.strip() and rule.description.strip().endswith(".")
    assert rule.source.get("level") in ("low", "medium", "high", "critical")


def test_titles_are_unique():
    titles = [p.values[0].title for p in RULES]
    assert len(set(titles)) == len(titles)


# ── what the loader refuses ─────────────────────────────────────────────

def _source(**votal):
    return {"title": "T", "id": "t-1", "votal": votal,
            "detection": {"k": {"message|contains": "kyc", "message|re": r"\d{4}"}, "condition": "k"}}


@pytest.mark.parametrize("change", [
    {"id": "Bad Id"}, {"id": ""},
    {"detection": {"k": {"message|re": r"\d{4}"}, "condition": "k"}},              # no fixed word
    {"detection": {"k": {"message|contains": "a"}, "n": {"message|contains": "b"},
                   "condition": "k or not n"}},                                     # can match without one
    {"detection": {"k": {"tool_name": "x", "message|contains": "a"}, "condition": "k"}},
    {"votal": {"countries": ["India"]}}, {"votal": {"stages": ["reply"]}},
    {"votal": {"suggested": "redact"}},
    {"votal": {"checksum": {"selection": "k", "validator": "nope"}}},
    {"votal": {"checksum": {"selection": "missing", "validator": "luhn"}}},
])
def test_an_unusable_rule_is_refused(change):
    assert cat.build(_source(), "personal").id == "t-1"
    with pytest.raises(cat.SigmaRuleError):
        cat.build({**_source(), **change}, "personal")


def test_a_checksum_counts_only_the_named_part():
    src = _source(checksum={"selection": "k", "validator": "verhoeff"})
    src["detection"]["k"]["message|re"] = r"kyc 7 (?P<v>\d{12})\b"
    rule = cat.build(src, "personal")
    assert _matches(rule, "kyc 7 234567890124") and not _matches(rule, "kyc 7 234567890123")
    assert _matches(rule, "kyc 7 234567890123 kyc 7 234567890124")            # any match may pass


def test_the_result_is_the_same_without_the_word_scanner(monkeypatch):
    """pyahocorasick is optional. Without it every rule looks for its words itself."""
    on = [(r, "warn") for r in dlp_rules.catalog().rules]
    texts = [_expand(r.source["votal"]["tests"]["match"][0]) for r, _a in on[::20]] + ORDINARY[:40]
    want = [[r.id for r, _a in dlp_rules.scan(t, on, limit_s=LONG).matches] for t in texts]
    monkeypatch.setattr(dlp_rules, "_automaton", lambda literals: None)
    assert [[r.id for r, _a in dlp_rules.scan(t, on, limit_s=LONG).matches] for t in texts] == want
    assert any(want)


def test_blocking_rules_are_judged_before_warnings():
    rules = [r for r in dlp_rules.catalog().rules][:20]
    on = [(r, "warn" if i % 2 else "block") for i, r in enumerate(rules)]
    text = "\n".join(_expand(r.source["votal"]["tests"]["match"][0]) for r in rules)
    res = dlp_rules.scan(text, on, limit_s=0)
    order = [action for _r, action in res.unjudged]
    assert order and order == sorted(order) and set(order) == {"block", "warn"}


@pytest.mark.parametrize("rule", RULES)
def test_lower_case_matching_changes_no_result(rule, monkeypatch):
    """The same for ordinary letters. With look-alikes that fold to a plain letter
    (a dotless i, a Kelvin sign) it keeps every match and adds no false alarm."""
    def cases(name):
        texts = [_expand(t) for t in rule.source["votal"]["tests"][name]]
        return texts + [f(t) for t in texts for f in (str.upper, str.lower, str.title)]

    def odd(texts):
        return [t.replace("i", "\u0131").replace("I", "\u0130").replace("K", "\u212a").replace("s", "\u017f") for t in texts]

    sets = [cases("match") + cases("no_match"), odd(cases("match")), odd(cases("no_match"))]
    fast = [[_matches(rule, t) for t in texts] for texts in sets]
    monkeypatch.setattr(cat, "LOWER", "not used")
    slow = [[_matches(rule, t) for t in texts] for texts in sets]
    assert fast[0] == slow[0]
    assert all(f or not s for f, s in zip(fast[1], slow[1]))
    assert all(s or not f for f, s in zip(fast[2], slow[2]))


def test_a_broken_pack_turns_off_that_category_only(monkeypatch, tmp_path, caplog):
    for p in cat.PACKS.glob("*.yml"):
        (tmp_path / p.name).write_text(p.read_text(encoding="utf-8"), encoding="utf-8")
    (tmp_path / "banking.yml").write_text("title: [", encoding="utf-8")
    monkeypatch.setattr(cat, "PACKS", tmp_path)
    broken = cat.catalog.__wrapped__()
    assert broken.broken == ("banking",) and "banking.yml" in caplog.text
    assert {r.category for r in broken.rules} == \
        {r.category for r in dlp_rules.catalog().rules} - {"banking"}


# ── speed: all rules on ─────────────────────────────────────────────────

@pytest.mark.parametrize("size,limit_ms", [(2048, 5.0), (65536, 50.0)])
def test_all_rules_stay_within_the_time_limit(size, limit_ms):
    """64K characters may take 100 ms (budget_s); half of it is the most the rules
    may cost on a CI machine, which is two to three times slower than a laptop.
    A busy machine slows most runs, so the fastest one is held to the limit."""
    everything = [(r, "block") for r in dlp_rules.catalog().rules]
    text = (" ".join(ORDINARY) * (size // 1000 + 1))[:size]
    dlp_rules.scan(text, everything, limit_s=LONG)
    took = []
    for _ in range(30):
        start = time.perf_counter()
        dlp_rules.scan(text, everything, limit_s=LONG)
        took.append((time.perf_counter() - start) * 1000)
    assert min(took) < limit_ms, sorted(took)
