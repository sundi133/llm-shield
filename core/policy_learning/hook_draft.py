"""A draft of changes to a coding agent's runtime profile, from what its laptops did.

Spec: docs/specs/coding-agent-policy-from-purpose.md, section 4.2. Task 2 is the
deterministic draft, questions, review and simulation; the model step (purpose)
is task 3 and apply is task 4. Admin plane only, off the guard path.

What the hooks enforce on a laptop decides what a line can be:

  network.allow          a host not listed is denied              -> add, remove
  filesystem.read_write  a write outside it is denied             -> add
  process.allow_binaries checked by program name, only when set   -> add, remove
  process.ask_commands   a match asks the person at the laptop     -> add
  filesystem.deny, process.deny_commands                          -> never loosened here

Reads outside read_only/read_write are not denied by the hooks, and MCP tools
have no allow-list in a profile, so neither produces a line; when they were
denied (deny list, Tool Registry rule) the draft lists a notice.

Rules that keep the draft from loosening by accident:
  * Something that was allowed needs no line. Something that was denied is a
    QUESTION, never a line: an "allow" answer is what turns it into one.
  * A denied write under filesystem.deny or a protected folder is a question
    with a warning; a read denied there is only a notice.
  * Removals need a window of at least REMOVE_MIN_DAYS and REMOVE_MIN_LAPTOPS
    active laptops, and are never suggested (pre-ticked).
  * Ask lines for publish and deploy commands seen allowed are offered, never
    suggested.

Storage: policydraft:hook:{tenant}:{profile}  JSON, one current draft, TTL as
the observations (SHIELD_POLICY_LEARNING_TTL_DAYS).
"""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
import secrets
import time
from typing import Optional

from core.policy_learning import hook_observe
from core.policy_learning.observe import ttl_seconds

STATUSES = ("pending", "accepted", "rejected", "stale", "applied")
RISKS = ("low", "medium", "high")
OPS = ("add", "ask", "remove")
TARGETS = ("network.allow", "filesystem.read_write", "process.allow_binaries",
           "process.ask_commands")
QUESTIONS_MAX = 20
NOTICES_MAX = 20
REMOVE_MIN_DAYS = 14
REMOVE_MIN_LAPTOPS = 3
BINARY_DIR = "/usr/bin"     # laptops match allow_binaries by name; the folder is nominal

#: Folders a write is never allowed into by evidence alone (section 4.2 step 3).
PROTECTED = ("~/.ssh", "~/.aws", "~/.config/gcloud", "~/.azure", "~/.kube", "~/.gnupg",
             "~/.docker", "~/.netrc", "~/.npmrc", "~/.pypirc", "~/Library/Keychains",
             "~/Library/Application Support/Google/Chrome",
             "~/Library/Application Support/Microsoft Edge",
             "~/Library/Application Support/Firefox", "~/.mozilla", "~/.config/google-chrome",
             "~/.config/chromium", "~/.claude", "~/.codex", "/private/etc", "/etc",
             "/Library", "/System", "/usr", "/bin", "/sbin")
#: Commands that publish or deploy: offered as "ask" lines when seen allowed.
PUBLISH_DEPLOY = frozenset("""npm publish|pnpm publish|yarn publish|cargo publish|twine upload|
gem push|gh release|docker push|podman push|kubectl apply|kubectl delete|kubectl rollout|
helm install|helm upgrade|helm uninstall|terraform apply|terraform destroy|tofu apply|
tofu destroy|railway up|railway redeploy|railway down|gcloud deploy|vercel deploy|netlify deploy|
aws cloudformation|oc apply|oc delete""".replace("\n", "").split("|"))
#: Programs whose arrival is high risk: shells, code runners, network tools.
HIGH_PROGRAMS = frozenset("""sh bash zsh dash fish pwsh powershell curl wget nc ncat netcat socat
ssh scp sftp rsync ftp telnet openssl gpg base64 xxd osascript security""".split())
WRITE_METHODS = frozenset(("POST", "PUT", "PATCH", "DELETE", "*"))
_NET = re.compile(r"^(?P<host>[^\s:]+):(?P<port>\d+) (?P<method>[A-Z]+) /(?P<seg>\S*)$")


class NotFound(Exception):
    pass


class Stale(Exception):
    pass


# ── evidence ─────────────────────────────────────────────────────────


def _outcome(e: dict) -> str:
    """The one word for what happened to a shape in the window."""
    o = e.get("outcomes") or {}
    allowed, denied, asked = (int(o.get(k) or 0) for k in ("allowed", "denied", "asked"))
    if denied and not allowed and not asked:
        return "denied"
    if asked and not allowed:
        return "asked"
    if denied and not allowed:
        return "denied"
    return "allowed"


def _evidence(entries: list[dict], reason: str) -> dict:
    fleets: dict = {}
    for e in entries:
        for f, n in (e.get("fleets") or {}).items():
            fleets[f] = fleets.get(f, 0) + int(n)
    return {"calls": sum(int(e.get("calls") or 0) for e in entries),
            "devices": max([int(e.get("devices") or 0) for e in entries] or [0]),
            "users": max([int(e.get("users") or 0) for e in entries] or [0]),
            "fleets": fleets, "monitor": sum(int(e.get("monitor") or 0) for e in entries),
            "from_purpose": False, "reason": reason}


def _spread_text(ev: dict) -> str:
    n, d, u = ev["calls"], ev["devices"], ev["users"]
    return (f"{n} time{'s' if n != 1 else ''} on {d} laptop{'s' if d != 1 else ''}"
            + (f" by {u} {'people' if u != 1 else 'person'}" if u else ""))


def _id(prefix: str, *parts) -> str:
    return prefix + hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()[:12]


def _domain(host: str) -> str:
    return ".".join(host.lstrip("*.").split(".")[-2:])


# ── risk ─────────────────────────────────────────────────────────────


def net_risk(host: str, methods: set, profile: dict) -> tuple[str, str]:
    from core.runtime_policy.advisor import EXFIL_DOMAINS
    if any(host == d or host.endswith("." + d) for d in EXFIL_DOMAINS):
        return "high", "a site anyone can send data to"
    if methods & WRITE_METHODS:
        return "high", "sends data (" + ", ".join(sorted(methods & WRITE_METHODS)) + ")"
    family = {_domain(a["host"]) for a in profile["network"]["allow"]}
    if _domain(host) in family:
        return "low", "reads from a domain the profile already allows"
    return "medium", "reads from a new site"


def exec_risk(shape: str) -> tuple[str, str]:
    prog = shape.split(" ", 1)[0]
    if shape in PUBLISH_DEPLOY:
        return "high", "publishes or deploys"
    if prog in HIGH_PROGRAMS or shape.endswith(" -c"):
        return "high", "runs code or reaches the network"
    return "medium", "a new program"


def file_risk(folder: str) -> tuple[str, str]:
    if folder == "@project" or folder.startswith("@project/"):
        return "low", "inside the project"
    return "high", "outside the project"


# ── what the profile already does ────────────────────────────────────


def _alias(path: str) -> str:
    for a in ("/tmp", "/var", "/etc"):
        if path == a or path.startswith(a + "/"):
            return "/private" + path
    return path


def _under(path: str, root: str) -> bool:
    root = _alias(root.rstrip("/")) or "/"
    return path == root or path.startswith(root + "/") or root == "/"


def _protected(folder: str, profile: dict) -> Optional[str]:
    if folder in ("~", "/", ""):
        return "the whole home folder or disk"
    for p in PROTECTED:
        if _under(folder, p):
            return f"{p} holds credentials or system files"
    from core.runtime_policy.check import _path_re
    deny = _path_re(profile["filesystem"]["deny"])
    if deny is not None and (deny.match(folder) or deny.match(folder + "/x")):
        return "under the profile's filesystem.deny"
    return None


def _net_allowed(profile: dict, host: str, port: int, method: str, seg: str) -> bool:
    from core.runtime_policy.check import _glob_re, _path_re
    path = "/" + seg if seg and seg != "*" else "/"
    for a in profile["network"]["allow"]:
        if _glob_re([a["host"]]).fullmatch(host) and a["port"] == port and \
                ("*" in a["methods"] or method in a["methods"]):
            rx = _path_re(a["paths"])
            if rx is None or rx.match(path) or rx.match(path + "/x") or seg == "*":
                return True
    return False


def _folder(shape: str) -> tuple[str, str]:
    """`write @project/src/*` -> ("write", "@project/src")."""
    op, _, pattern = shape.partition(" ")
    folder = pattern[:-2] if pattern.endswith("/*") else pattern
    return op, folder or "/"


# ── the draft ────────────────────────────────────────────────────────


def _key(tenant_id: str, profile: str) -> str:
    return f"policydraft:hook:{tenant_id}:{profile}"


def load(tenant_id: str, profile: str) -> Optional[dict]:
    raw = hook_observe._store().get(_key(tenant_id, profile))
    if not raw:
        return None
    d = json.loads(hook_observe._s(raw))
    if not hook_observe.opted_in(tenant_id):
        d["evidence_deleted"] = True
    return d


def save(tenant_id: str, profile: str, draft: dict) -> None:
    r = hook_observe._store()
    r.set(_key(tenant_id, profile), json.dumps(draft, separators=(",", ":")))
    r.expire(_key(tenant_id, profile), ttl_seconds())


def profile_or_404(tenant_id: str, name: str) -> dict:
    from core.runtime_policy import store as rt_store
    p = rt_store.get_profile(tenant_id, name)
    if p is None:
        raise NotFound(f"runtime profile '{name}' not found")
    return p


def build(tenant_id: str, name: str, *, window_days: int = 14, actor: str = "",
          answers: Optional[dict] = None, previous: Optional[dict] = None,
          purpose: Optional[str] = None, profile: Optional[dict] = None,
          observations: Optional[dict] = None, model: Optional[dict] = None) -> dict:
    """Build the draft. Answers and item decisions from `previous` carry over
    to lines and questions that still exist. `model` is hook_purpose.interpret's
    result; without it the previous draft's is reused (answering questions does
    not ask the model again)."""
    from core.policy_learning import hook_purpose
    from core.runtime_policy.check import compile_checks
    from core.runtime_policy.model import profile_hash

    profile = profile if profile is not None else profile_or_404(tenant_id, name)
    obs = observations if observations is not None else \
        hook_observe.read(tenant_id, name, days=window_days)
    cp = compile_checks(name, profile)
    answers = dict(answers if answers is not None else (previous or {}).get("answers") or {})
    shapes = obs["shapes"]
    if model is None:
        model = (previous or {}).get("purpose_result")
    questions: list[dict] = []
    notices: list[dict] = []
    items: list[dict] = []

    # Denied network calls, one question per host and port.
    by_host: dict[tuple, list] = {}
    for e in shapes:
        if e["kind"] != "net" or _outcome(e) != "denied":
            continue
        m = _NET.match(e["shape"])
        if not m:
            continue
        host, port, method, seg = m["host"], int(m["port"]), m["method"], m["seg"]
        if _net_allowed(profile, host, port, method, seg):
            continue                      # allowed since: the profile changed
        by_host.setdefault((host, port), []).append((method, seg, e))
    for (host, port), rows in by_host.items():
        methods = {m for m, _, _ in rows}
        segs = sorted({s for _, s, _ in rows})
        ev = _evidence([e for _, _, e in rows], "denied by the network allow-list")
        risk, why = net_risk(host, methods, profile)
        q = {"id": _id("q_", "net", host, port), "kind": "net", "risk": risk, "risk_reason": why,
             "text": f"{host} ({', '.join(sorted(methods))}) was denied {_spread_text(ev)}. "
                     f"Allow it for everyone using this profile?",
             "value": {"host": host, "port": port, "methods": sorted(methods), "segments": segs},
             "options": [{"id": "allow", "label": "Allow"},
                         {"id": "keep_denied", "label": "Keep denied"}],
             "evidence": ev, "warning": ""}
        questions.append(q)

    seen_programs: set = set()
    for e in shapes:
        kind, shape, outcome = e["kind"], e["shape"], _outcome(e)
        if kind == "exec":
            prog = shape.split(" ", 1)[0]
            if prog != "script":
                seen_programs.add(prog)
            if outcome == "denied":
                ev = _evidence([e], "")
                if cp.bin_names and prog != "script" and prog not in cp.bin_names:
                    risk, why = exec_risk(shape)
                    ev["reason"] = "not in the profile's allowed programs"
                    questions.append({
                        "id": _id("q_", "exec", prog), "kind": "exec", "risk": risk,
                        "risk_reason": why,
                        "text": f"`{prog}` was denied {_spread_text(ev)} because it is not an "
                                f"allowed program. Allow it?",
                        "value": {"program": prog, "shape": shape},
                        "options": [{"id": "allow", "label": "Allow"},
                                    {"id": "ask", "label": "Allow, but ask each time"},
                                    {"id": "keep_denied", "label": "Keep denied"}],
                        "evidence": ev, "warning": ""})
                else:
                    notices.append({"kind": "exec", "shape": shape,
                                    "text": f"`{shape}` was denied {_spread_text(ev)} by a "
                                            f"denied-command pattern or another rule. Not "
                                            f"loosened here; edit the profile to change it.",
                                    "evidence": ev})
            elif outcome == "allowed" and shape in PUBLISH_DEPLOY and \
                    not _matches_ask(cp, shape):
                ev = _evidence([e], "publishes or deploys; seen allowed")
                items.append(_item("ask", "process.ask_commands", f"{shape}*", ev, "high",
                                   suggested=False))
        elif kind == "file":
            op, folder = _folder(shape)
            if outcome != "denied":
                continue
            ev = _evidence([e], "")
            guard = _protected(folder, profile)
            if op == "read":
                notices.append({"kind": "file", "shape": shape,
                                "text": f"Reads in {folder} were denied {_spread_text(ev)} "
                                        f"(filesystem.deny). Not loosened here.",
                                "evidence": ev})
                continue
            risk, why = file_risk(folder)
            if guard:
                risk, why = "high", guard
            ev["reason"] = "outside the profile's writable folders"
            questions.append({
                "id": _id("q_", "file", folder), "kind": "file", "risk": risk, "risk_reason": why,
                "text": f"Writes in {folder} were denied {_spread_text(ev)}. Allow writing there?",
                "value": {"folder": folder},
                "options": [{"id": "allow", "label": "Allow writes"},
                            {"id": "keep_denied", "label": "Keep denied"}],
                "evidence": ev,
                "warning": f"Careful: {guard}. Allowing it lets the agent change what is there."
                           if guard else ""})
        elif kind in ("mcp", "tool") and outcome == "denied":
            ev = _evidence([e], "")
            notices.append({"kind": kind, "shape": shape,
                            "text": f"{shape} was denied {_spread_text(ev)} by a Tool Registry "
                                    f"rule or a profile check on its arguments.",
                            "evidence": ev})

    for q in questions:
        q["purpose"] = hook_purpose.verdict_for(model, _question_keys(q, shapes))
    questions.sort(key=lambda q: (-q["evidence"]["devices"], -q["evidence"]["users"],
                                  -q["evidence"]["calls"], q["id"]))
    questions = questions[:QUESTIONS_MAX]
    questions += _purpose_questions(model, shapes, cp, notices)
    notices.sort(key=lambda n: -n["evidence"]["calls"])
    notices = notices[:NOTICES_MAX]

    # Answers become lines (accepted: the answer was the decision).
    valid = {q["id"]: q for q in questions}
    answers = {k: v for k, v in answers.items()
               if k in valid and v in {o["id"] for o in valid[k]["options"]}}
    for qid, answer in answers.items():
        q = valid[qid]
        q["answer"] = answer
        if answer == "keep_denied":
            continue
        ev = dict(q["evidence"], reason=f"answer to: {q['text']}")
        if q["kind"] == "net":
            v = q["value"]
            paths = ["/**"] if any(s in ("", "*") for s in v["segments"]) or \
                len(v["segments"]) > 5 else [f"/{s}/**" for s in v["segments"]] + \
                [f"/{s}" for s in v["segments"]]
            entry = {"host": v["host"], "port": v["port"], "methods": v["methods"],
                     "paths": sorted(set(paths))}
            items.append(_item("add", "network.allow", entry, ev, q["risk"], question=qid,
                               status="accepted"))
        elif q["kind"] == "exec":
            prog = q["value"]["program"]
            items.append(_item("add", "process.allow_binaries", f"{BINARY_DIR}/{prog}", ev,
                               q["risk"], question=qid, status="accepted"))
            if answer == "ask":
                items.append(_item("ask", "process.ask_commands", f"{q['value']['shape']}*", ev,
                                   q["risk"], question=qid, status="accepted"))
        elif q["kind"] == "file":
            items.append(_item("add", "filesystem.read_write", q["value"]["folder"], ev, q["risk"],
                               question=qid, status="accepted"))
        elif q["kind"] == "purpose" and answer == "ask":
            for shape in q["value"]["shapes"]:
                items.append(_item("ask", "process.ask_commands", f"{shape}*",
                                   dict(ev, from_purpose=True), exec_risk(shape)[0],
                                   question=qid, status="accepted"))
    for q in questions:
        q.setdefault("answer", None)

    # Ask lines the purpose suggests, for commands seen allowed (never suggested).
    have = {(i["op"], json.dumps(i["value"])) for i in items}
    entries = {(e["kind"], e["shape"]): e for e in shapes}
    for a in (model or {}).get("asks") or []:
        e = entries.get(("exec", a["shape"]))
        value = f"{a['shape']}*"
        if e is None or _outcome(e) != "allowed" or _matches_ask(cp, a["shape"]) or \
                ("ask", json.dumps(value)) in have:
            continue
        ev = dict(_evidence([e], a["reason"] or "the purpose suggests a person confirm it"),
                  from_purpose=True)
        items.append(_item("ask", "process.ask_commands", value, ev, exec_risk(a["shape"])[0],
                           suggested=False))
        have.add(("ask", json.dumps(value)))

    # Removals of allows nobody used (never suggested).
    removals_allowed = window_days >= REMOVE_MIN_DAYS and obs.get("laptops", 0) >= REMOVE_MIN_LAPTOPS
    if removals_allowed:
        used_net = [_NET.match(e["shape"]) for e in shapes
                    if e["kind"] == "net" and _outcome(e) != "denied"]
        from core.runtime_policy.check import _glob_re
        for a in profile["network"]["allow"]:
            rx = _glob_re([a["host"]])
            if not any(m and rx.fullmatch(m["host"]) and int(m["port"]) == a["port"]
                       for m in used_net):
                ev = _evidence([], f"no call to {a['host']}:{a['port']} in {window_days} days "
                                   f"on {obs['laptops']} laptops")
                items.append(_item("remove", "network.allow", a, ev, "low", suggested=False))
        for b in profile["process"]["allow_binaries"]:
            if posixpath.basename(b) not in seen_programs:
                ev = _evidence([], f"{posixpath.basename(b)} not run in {window_days} days on "
                                   f"{obs['laptops']} laptops")
                items.append(_item("remove", "process.allow_binaries", b, ev, "low",
                                   suggested=False))

    # Carry decisions over from the previous draft.
    old = {i["id"]: i for i in (previous or {}).get("items") or []}
    for it in items:
        prev = old.get(it["id"])
        if prev and not it.get("question") and prev.get("status") in ("accepted", "rejected"):
            it["status"] = prev["status"]

    now = int(time.time())
    return {"id": (previous or {}).get("id") or "pd_" + secrets.token_hex(6),
            "profile": name, "created_at": now, "created_by": actor[:200],
            "window_days": window_days, "base_hash": profile_hash(profile),
            "purpose": purpose if purpose is not None else
            ((previous or {}).get("purpose") or profile.get("description") or ""),
            "items": items, "questions": questions, "notices": notices, "answers": answers,
            "evidence": {"shapes": len(shapes), "calls": sum(int(e.get("calls") or 0)
                                                              for e in shapes),
                         "laptops": obs.get("laptops", 0), "people": obs.get("people", 0),
                         "dropped": obs.get("dropped", 0),
                         "removals": "offered" if removals_allowed else
                         f"not offered: needs a window of {REMOVE_MIN_DAYS}+ days and "
                         f"{REMOVE_MIN_LAPTOPS}+ laptops"},
            "model": dict((model or {}).get("meta") or {"used": False, "name": "", "error": ""}),
            "purpose_result": model}


def _question_keys(q: dict, shapes: list) -> list:
    """The observed shapes a deterministic question is about."""
    if q["kind"] == "net":
        v = q["value"]
        return [(e["kind"], e["shape"]) for e in shapes if e["kind"] == "net"
                and e["shape"].startswith(f"{v['host']}:{v['port']} ")]
    if q["kind"] == "exec":
        return [("exec", q["value"]["shape"])]
    if q["kind"] == "file":
        return [("file", f"write {q['value']['folder']}/*")]
    return []


def _purpose_questions(model: Optional[dict], shapes: list, cp, notices: list) -> list:
    """The model's questions, and commands used that the purpose says are not
    needed, as questions whose only answers are fixed here: ask each time, or
    keep. Other shapes the purpose says are not needed become notices."""
    from core.policy_learning import hook_purpose
    if not model:
        return []
    entries = {(e["kind"], e["shape"]): e for e in shapes}
    out, about = [], set()

    def add(text: str, about_shapes: list, reason: str) -> None:
        about_shapes = [s for s in about_shapes if not _matches_ask(cp, s)]
        if not about_shapes:
            return
        ev = _evidence([entries[("exec", s)] for s in about_shapes], reason)
        ev["from_purpose"] = True
        out.append({"id": hook_purpose.question_id(text, about_shapes), "kind": "purpose",
                    "risk": max((exec_risk(s)[0] for s in about_shapes), key=RISKS.index),
                    "risk_reason": "from the purpose", "text": text,
                    "value": {"shapes": about_shapes},
                    "options": list(hook_purpose.QUESTION_OPTIONS), "evidence": ev,
                    "warning": "", "purpose": None})
        about.update(about_shapes)

    for q in model.get("questions") or []:
        add(q["text"], q["shapes"], "a question from the purpose step")
    for v in model.get("shapes") or []:
        e = entries.get((v["kind"], v["shape"]))
        if v["needed"] != "no" or e is None or _outcome(e) == "denied":
            continue
        reason = v["reason"] or "no reason given"
        if v["kind"] == "exec":
            if v["shape"] not in about and len(out) < hook_purpose.QUESTIONS_MAX + 3:
                add(f"`{v['shape']}` was used {_spread_text(_evidence([e], ''))}, but the "
                    f"purpose suggests this team does not need it ({reason}). Ask each time "
                    f"from now on?", [v["shape"]], "the purpose says not needed")
        elif len(notices) < NOTICES_MAX:
            notices.append({"kind": v["kind"], "shape": v["shape"],
                            "text": f"{v['shape']} was used, but the purpose suggests this "
                                    f"team does not need it ({reason}).",
                            "evidence": _evidence([e], "the purpose says not needed")})
    return out


def _matches_ask(cp, shape: str) -> bool:
    from core.runtime_policy.check import match_command
    return match_command(cp.ask_cmd, shape) is not None or \
        match_command(cp.deny_cmd, shape) is not None


def _item(op: str, target: str, value, evidence: dict, risk: str, *, suggested: bool = True,
          question: str = "", status: str = "pending") -> dict:
    return {"id": _id("it_", op, target, json.dumps(value, sort_keys=True)), "op": op,
            "target": target, "value": value, "evidence": evidence, "risk": risk,
            "suggested": suggested, "question": question, "status": status}


# ── review ───────────────────────────────────────────────────────────


def decide(draft: dict, item_id: str, status: str) -> dict:
    if status not in ("accepted", "rejected"):
        raise ValueError("status: accepted or rejected")
    for it in draft["items"]:
        if it["id"] == item_id:
            if it["status"] == "stale":
                raise Stale("this line is out of date: rebuild the draft")
            it["status"] = status
            return it
    raise NotFound("no such line in the draft")


def accept_low_risk(draft: dict) -> int:
    n = 0
    for it in draft["items"]:
        if it["status"] == "pending" and it["risk"] == "low" and it["suggested"] \
                and it["op"] != "remove":
            it["status"] = "accepted"
            n += 1
    return n


def mark_stale_if_changed(draft: dict, profile: dict) -> bool:
    """When the profile changed since the draft, every undecided or accepted
    line is stale (apply would refuse it anyway)."""
    from core.runtime_policy.model import profile_hash
    if profile_hash(profile) == draft.get("base_hash"):
        return False
    for it in draft["items"]:
        if it["status"] in ("pending", "accepted"):
            it["status"] = "stale"
    draft["stale"] = True
    return True


# ── apply (task 4) ───────────────────────────────────────────────────


def apply_lines(profile: dict, items: list[dict]) -> tuple[dict, list[dict]]:
    """The profile with the accepted lines applied, and the lines used.
    Validated by the same model as every profile save (raises ProfileError).
    Nothing here writes; the route saves through the profile write path."""
    import copy

    from core.runtime_policy.model import validate_profile

    out = copy.deepcopy(profile)
    net, fs, proc = out["network"]["allow"], out["filesystem"], out["process"]
    used = []
    for it in items:
        if it.get("status") != "accepted":
            continue
        t, v, op = it["target"], it["value"], it["op"]
        if t == "network.allow" and op == "add":
            same = next((a for a in net if a["host"] == v["host"] and a["port"] == v["port"]), None)
            if same is None:
                net.append({"host": v["host"], "port": v["port"], "methods": list(v["methods"]),
                            "paths": list(v["paths"])})
            else:
                same["methods"] = ["*"] if "*" in same["methods"] + v["methods"] else \
                    sorted(set(same["methods"]) | set(v["methods"]))
                same["paths"] = sorted(set(same["paths"]) | set(v["paths"]))
        elif t == "network.allow" and op == "remove":
            net[:] = [a for a in net if not (a["host"] == v["host"] and a["port"] == v["port"]
                                              and a["methods"] == v["methods"]
                                              and a["paths"] == v["paths"])]
        elif t == "filesystem.read_write" and op == "add":
            if v not in fs["read_write"]:
                fs["read_write"].append(v)
            fs["read_only"] = [p for p in fs["read_only"] if p != v]
        elif t == "process.allow_binaries" and op == "add":
            if v not in proc["allow_binaries"]:
                proc["allow_binaries"].append(v)
        elif t == "process.allow_binaries" and op == "remove":
            proc["allow_binaries"] = [b for b in proc["allow_binaries"] if b != v]
        elif t == "process.ask_commands" and op == "ask":
            ask = proc.setdefault("ask_commands", [])
            if v not in ask:
                ask.append(v)
        else:
            continue
        used.append(it)
    return validate_profile(out), used


def mark_applied(draft: dict, used: list[dict], *, new_hash: str, actor: str) -> None:
    ids = {i["id"] for i in used}
    for it in draft["items"]:
        if it["id"] in ids:
            it["status"] = "applied"
    draft["applied"] = {"at": int(time.time()), "by": actor[:200], "hash": new_hash,
                        "lines": len(ids)}
    draft["base_hash"] = new_hash


def advisor_covered(used: list[dict], advice: list[dict]) -> list[str]:
    """Pending runtime-advisor suggestions that the applied network lines cover,
    so the same denial is not left waiting in the Advisor card too."""
    from core.runtime_policy.check import _glob_re
    out = []
    adds = [i["value"] for i in used if i["target"] == "network.allow" and i["op"] == "add"]
    for a in advice:
        if a.get("status") != "pending" or a.get("kind") not in ("network_allow", "network_method"):
            continue
        if any(_glob_re([v["host"]]).fullmatch(str(a.get("host") or "")) and
               v["port"] == int(a.get("port") or 0) for v in adds):
            out.append(a["id"])
    return out


# ── simulation ───────────────────────────────────────────────────────


def _covers(item: dict, e: dict) -> bool:
    kind, shape, v = e["kind"], e["shape"], item["value"]
    t = item["target"]
    if t == "network.allow" and kind == "net":
        m = _NET.match(shape)
        if not m:
            return False
        from core.runtime_policy.check import _glob_re
        return bool(_glob_re([v["host"]]).fullmatch(m["host"])) and int(m["port"]) == v["port"] \
            and (item["op"] == "remove" or "*" in v["methods"] or m["method"] in v["methods"])
    if t == "process.allow_binaries" and kind == "exec":
        return shape.split(" ", 1)[0] == posixpath.basename(v)
    if t == "process.ask_commands" and kind == "exec":
        import fnmatch
        return fnmatch.fnmatchcase(shape, v.lower()) or fnmatch.fnmatchcase(shape, v)
    if t == "filesystem.read_write" and kind == "file":
        op, folder = _folder(shape)
        return op == "write" and _under(folder, v)
    return False


def simulate(draft: dict, observations: dict) -> dict:
    """Replay the window's shapes: what happened, and what would happen with
    the accepted lines. Only shapes an accepted line touches can change."""
    accepted = [i for i in draft["items"] if i["status"] == "accepted"]
    before = {"allowed": 0, "asked": 0, "denied": 0}
    after = dict(before)
    changed = []
    for e in observations["shapes"]:
        b = _outcome(e)
        a = b
        for it in accepted:
            if not _covers(it, e):
                continue
            if it["op"] == "remove" and b != "denied":
                a = "denied"
            elif it["op"] == "ask":
                a = "asked"
            elif it["op"] == "add" and a == "denied":
                a = "allowed"
        before[b] += int(e.get("calls") or 0)
        after[a] += int(e.get("calls") or 0)
        if a != b and len(changed) < 100:
            changed.append({"kind": e["kind"], "shape": e["shape"], "before": b, "after": a,
                            "calls": int(e.get("calls") or 0)})
    return {"shapes": len(observations["shapes"]), "calls_before": before, "calls_after": after,
            "changed": changed, "accepted_lines": len(accepted)}
