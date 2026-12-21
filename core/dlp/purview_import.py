"""Map a Microsoft Purview export to a Shield draft (Purview spec task 3).

Pure: the export in, a draft config and a report out. No Redis, no network.
Runs on the admin plane only (import preview), never on the guard path.

The export is the JSON `scripts/purview/Export-ShieldPurview.ps1` writes:

    {"schema": "shield-purview-export/1", "exported_at": "...",
     "entra_tenant_id": "GUID",
     "labels":        [ Get-Label objects ],
     "dlp_policies":  [ Get-DlpCompliancePolicy objects ],
     "dlp_rules":     [ Get-DlpComplianceRule objects ],
     "sit_rulepacks": [ rule package XML strings ]}

or the three raw exports (`labels.json`, `dlp_rules.json`, `sit_rulepack.xml`)
passed separately to `import_parts`.

What maps where:

    Purview                                    Shield
    sensitivity label (ImmutableId/Guid)       labels[] (action chosen on apply, default monitor)
    SIT Entity > Pattern (confidenceLevel)     patterns[] "sit:<entity>:<level>": the IdMatch
                                               regex or keyword list, its validator, and
                                               keyword evidence as `near`
    DLP rule ContentContainsSensitive...       rules[] any_of / all_of over pattern counts
    ExceptIfContentContainsSensitive...        rules[].except_any_of
    BlockAccess / NotifyUser                   action block / warn (else monitor)
    rule or policy in a Test mode              action monitor, whatever the tenant mode

Built from Microsoft's documented formats; spec task 0 (a real export from a
test tenant) is owed and may refine field names. Every input item lands in
the report as mapped, approximated, skipped or unused, with a reason.

Spec: docs/specs/purview-dlp-integration.md sections 3 and 7.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Iterable, Optional

import regex
from defusedxml import ElementTree as DET

from core.dlp import validators

SCHEMA = 1
EXPORT_SCHEMA = "shield-purview-export/1"
MAX_PATTERNS = 500
MAX_RULES = 200
MAX_REGEX_BYTES = 4096
MAX_TERMS = 2000
MAX_CLAUSES = 64
NEAR_WINDOW_DEFAULT = 300
CONFIDENCE = {"low": 65, "medium": 75, "high": 85}
LABEL_ACTIONS = ("block", "warn", "monitor", "allow")
RULE_ACTIONS = ("block", "warn", "monitor")
_GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

# Purview's built-in functions (Func_*) that Shield has a validator for. The
# regex is Shield's own: Purview does not export the function's internals.
FUNCTIONS: dict[str, tuple[str, Any]] = {
    "func_credit_card": (r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)", "credit_card"),
    "func_ssn": (r"(?<!\d)\d{3}[- ]?\d{2}[- ]?\d{4}(?!\d)", "us_ssn"),
    "func_unformatted_ssn": (r"(?<!\d)\d{9}(?!\d)", "us_ssn"),
    "func_formatted_ssn": (r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)", "us_ssn"),
    "func_randomized_formatted_ssn": (r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)", "us_ssn"),
    "func_randomized_unformatted_ssn": (r"(?<!\d)\d{9}(?!\d)", "us_ssn"),
    "func_aba_routing": (r"(?<!\d)\d{4}-?\d{4}-?\d(?!\d)", "aba"),
    "func_iban": (r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b", "iban_mod97"),
    "func_india_aadhaar": (r"(?<!\d)\d{4}[ -]?\d{4}[ -]?\d{4}(?!\d)", "verhoeff"),
}


class ImportError_(ValueError):
    """The export cannot be read at all (400 with this message)."""


# ── small helpers ─────────────────────────────────────────────────────


def _g(obj: Any, *names: str, default: Any = None) -> Any:
    """First present field among `names`, case-insensitive (PowerShell output
    is not consistent about case across cmdlet versions)."""
    if not isinstance(obj, dict):
        return default
    low = {str(k).lower(): v for k, v in obj.items()}
    for n in names:
        v = low.get(n.lower())
        if v not in (None, ""):
            return v
    return default


def _guid(v: Any) -> Optional[str]:
    s = str(v or "").strip().strip("{}")
    return s.lower() if _GUID.match(s) else None


def _truthy(v: Any) -> bool:
    return v is True or str(v).strip().lower() in ("true", "1", "yes")


def _text(b: Any) -> str:
    """XML or JSON bytes as text. Purview's rule package export is UTF-16 with
    a byte order mark (`[System.IO.File]::WriteAllBytes` of the serialized
    collection); everything else is UTF-8."""
    if isinstance(b, str):
        return b
    if b[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return b.decode("utf-16")
    if len(b) > 1 and b[1:2] == b"\x00" and b[:1] != b"\x00":
        return b.decode("utf-16-le")
    return b.decode("utf-8-sig", "replace")


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _confidence(v: Any, default: int = 75) -> int:
    if v in (None, ""):
        return default
    s = str(v).strip().lower()
    if s in CONFIDENCE:
        return CONFIDENCE[s]
    try:
        return int(float(s))
    except ValueError:
        return default


def _int(v: Any, default: Optional[int]) -> Optional[int]:
    try:
        n = int(str(v).strip())
    except (TypeError, ValueError):
        return default
    return n


class Report:
    def __init__(self):
        self.items: list[dict] = []

    def add(self, kind: str, name: str, status: str, reason: str = "", **extra) -> None:
        self.items.append({"kind": kind, "name": name, "status": status,
                           **({"reason": reason} if reason else {}), **extra})

    def summary(self) -> dict:
        out = {"mapped": 0, "approximated": 0, "skipped": 0, "unused": 0}
        for it in self.items:
            out[it["status"]] = out.get(it["status"], 0) + 1
        return out


# ── labels ────────────────────────────────────────────────────────────


def map_labels(raw: Iterable[Any], report: Report) -> list[dict]:
    out, seen = [], set()
    for lab in raw or []:
        name = str(_g(lab, "DisplayName", "Name", default="") or "")[:200] or "(unnamed)"
        gid = _guid(_g(lab, "ImmutableId", "Guid", "Id"))
        if not gid:
            report.add("label", name, "skipped", "no label GUID")
            continue
        if gid in seen:
            report.add("label", name, "skipped", "duplicate label GUID")
            continue
        seen.add(gid)
        if _truthy(_g(lab, "Disabled")):
            report.add("label", name, "skipped", "disabled in Purview")
            continue
        encrypts = _truthy(_g(lab, "EncryptionEnabled", "Encryption", "EncryptionProtectionType"))
        parent = _guid(_g(lab, "ParentId"))
        # A sublabel starts with no action of its own: it takes its parent's.
        out.append({"id": gid, "name": name, "parent_id": parent,
                    "encrypts": encrypts, "action": None if parent else "monitor"})
        report.add("label", name, "mapped", id=gid,
                   **({"note": "applies encryption: Shield sees such files as "
                                "encrypted_unreadable, not by label"} if encrypts else {}))
    return out


# ── sensitive information types (rule package XML) ────────────────────


class RulePack:
    """Entities, regexes, keyword lists, validators and names from one or more
    classification rule packages."""

    def __init__(self):
        self.entities: dict[str, dict] = {}     # guid -> {name, proximity, patterns:[...]}
        self.regexes: dict[str, dict] = {}      # id -> {pattern, validators}
        self.keywords: dict[str, list[tuple[str, str]]] = {}   # id -> [(term, style)]
        self.validators: dict[str, Any] = {}    # id -> validator spec, or None
        self.names: dict[str, str] = {}

    def by_name(self, name: str) -> Optional[str]:
        n = (name or "").strip().lower()
        for gid, e in self.entities.items():
            if e["name"].lower() == n:
                return gid
        return None

    def load(self, xml_text: str) -> None:
        xml_text = _text(xml_text)
        try:
            root = DET.fromstring(xml_text.lstrip("﻿"))
        except Exception as e:                 # defusedxml raises its own on entities
            raise ImportError_(f"rule package XML cannot be read: {type(e).__name__}: {e}")
        for el in root.iter():
            tag = _local(el.tag)
            if tag == "Regex" and el.get("id"):
                self.regexes[el.get("id")] = {"pattern": (el.text or "").strip(),
                                              "validators": el.get("validators") or ""}
            elif tag == "Keyword" and el.get("id"):
                terms = []
                for grp in el:
                    if _local(grp.tag) != "Group":
                        continue
                    style = (grp.get("matchStyle") or "word").lower()
                    for t in grp:
                        if _local(t.tag) == "Term" and (t.text or "").strip():
                            terms.append(((t.text or "").strip(), style))
                self.keywords[el.get("id")] = terms
            elif tag == "Validators" and el.get("id"):
                self.validators[el.get("id")] = _validator_from_xml(el)
            elif tag == "Resource" and el.get("idRef"):
                for nm in el:
                    if _local(nm.tag) == "Name" and (nm.text or "").strip():
                        if nm.get("default") == "true" or el.get("idRef").lower() not in self.names:
                            self.names[el.get("idRef").lower()] = nm.text.strip()
        for el in root.iter():
            if _local(el.tag) != "Entity" or not _guid(el.get("id")):
                continue
            gid = _guid(el.get("id"))
            pats = []
            for p in el:
                if _local(p.tag) != "Pattern":
                    continue
                pats.append(_pattern_from_xml(p))
            self.entities[gid] = {"name": "", "patterns": pats,
                                  "proximity": _int(el.get("patternsProximity"),
                                                    NEAR_WINDOW_DEFAULT) or NEAR_WINDOW_DEFAULT}
        for gid, e in self.entities.items():
            e["name"] = self.names.get(gid, gid)


def _validator_from_xml(el) -> Any:
    for v in el:
        if _local(v.tag) != "Validator":
            continue
        params = {(p.get("name") or "").lower(): (p.text or "").strip()
                  for p in v if _local(p.tag) == "Param"}
        if (v.get("type") or "").lower() != "checksum":
            return None
        try:
            weights = [int(x) for x in re.split(r"[,\s]+", params.get("weights", "")) if x]
            modulus = int(params.get("mod", ""))
        except ValueError:
            return None
        if _truthy(params.get("allowalphabets")):
            return None
        pos = _int(params.get("checkdigit"), None)
        spec = {"name": "weighted_mod", "weights": weights, "modulus": modulus,
                "check_digit": "first" if pos == 1 else "last"}
        if (params.get("mathoperation") or "").lower() in ("subtract", "subtractmod"):
            spec["subtract"] = True
        return spec if validators.check_spec(spec) is None else None
    return None


def _pattern_from_xml(p) -> dict:
    out = {"level": _confidence(p.get("confidenceLevel"), 75), "id_match": None, "evidence": []}
    for c in p:
        tag = _local(c.tag)
        if tag == "IdMatch":
            out["id_match"] = c.get("idRef")
        elif tag == "Match":
            out["evidence"].append({"refs": [c.get("idRef")], "min": 1, "max": None})
        elif tag == "Any":
            refs = [m.get("idRef") for m in c if _local(m.tag) == "Match"]
            out["evidence"].append({"refs": refs, "min": _int(c.get("minMatches"), 1),
                                    "max": _int(c.get("maxMatches"), None)})
    return out


def _keyword_regex(terms: list[tuple[str, str]]) -> str:
    parts = []
    for t, style in sorted(set(terms), key=lambda x: -len(x[0])):
        e = regex.escape(t)
        parts.append(rf"(?<!\w){e}(?!\w)" if style == "word" else e)
    return "(?i)(?:" + "|".join(parts) + ")"


def _primary(pack: RulePack, ref: str, allow_no_checksum: bool) -> tuple[Optional[dict], str, str]:
    """(pattern fields, status, reason) for an IdMatch reference."""
    ref = ref or ""
    if ref.lower() in FUNCTIONS:
        rx, val = FUNCTIONS[ref.lower()]
        return {"regex": rx, "validator": val}, "mapped", ""
    if ref.lower().startswith("func_"):
        return None, "skipped", f"Purview function {ref} has no Shield validator"
    if ref in pack.keywords:
        terms = pack.keywords[ref]
        if not terms:
            return None, "skipped", f"keyword list {ref} is empty"
        if len(terms) > MAX_TERMS:
            return None, "skipped", f"keyword list {ref} has {len(terms)} terms (cap {MAX_TERMS})"
        return {"regex": _keyword_regex(terms)}, "mapped", ""
    if ref in pack.regexes:
        r = pack.regexes[ref]
        rx = r["pattern"]
        if len(rx.encode()) > MAX_REGEX_BYTES:
            return None, "skipped", f"regex {ref} is over {MAX_REGEX_BYTES} bytes"
        try:
            regex.compile(rx)
        except (regex.error, ValueError, OverflowError) as e:
            return None, "skipped", f"regex {ref} does not compile here: {e}"
        fields: dict = {"regex": rx}
        for vid in [v for v in r["validators"].split(",") if v.strip()]:
            vid = vid.strip()
            if vid.lower() in FUNCTIONS:
                fields["validator"] = FUNCTIONS[vid.lower()][1]
            elif pack.validators.get(vid):
                fields["validator"] = pack.validators[vid]
            elif allow_no_checksum:
                return fields, "approximated", f"validator {vid} not supported; imported " \
                                               "without the checksum"
            else:
                return None, "skipped", f"validator {vid} has no Shield equivalent"
        return fields, "mapped", ""
    return None, "skipped", f"{ref} is not defined in the rule package"


def map_entity(pack: RulePack, gid: str, allow_no_checksum: bool) -> tuple[list[dict], str, str]:
    """Floor patterns for one SIT, with the entity's overall status."""
    e = pack.entities[gid]
    out, notes, statuses = [], [], []
    for p in e["patterns"]:
        fields, status, reason = _primary(pack, p["id_match"], allow_no_checksum)
        if fields is None:
            statuses.append("skipped")
            notes.append(f"confidence {p['level']}: {reason}")
            continue
        terms, mins, approx = [], [], []
        for ev in p["evidence"]:
            if ev["max"] == 0:
                approx.append("an absence condition (maxMatches 0) was dropped")
                continue
            kw = [r for r in ev["refs"] if r in pack.keywords]
            if len(kw) < len(ev["refs"]):
                approx.append("supporting evidence that is not a keyword list was dropped")
            for r in kw:
                terms.extend(t for t, _s in pack.keywords[r])
            if kw:
                mins.append(max(1, ev["min"] or 1))
        if len([ev for ev in p["evidence"] if ev["max"] != 0]) > 1:
            approx.append("several required evidence groups were merged into one")
        pat = {"pattern_id": f"sit:{gid}:{p['level']}", "regex": fields["regex"],
               "description": f"{e['name']} ({p['level']})", "severity": "high",
               "action": "detect", "enabled": True, "replacement": "[REDACTED]",
               "sit_id": gid, "confidence": p["level"]}
        if fields.get("validator"):
            pat["validator"] = fields["validator"]
        if terms:
            pat["near"] = {"terms": sorted(set(terms))[:MAX_TERMS],
                           "window": max(1, min(2000, e["proximity"])), "min": min(mins)}
        out.append(pat)
        if status == "approximated" or approx:
            statuses.append("approximated")
            notes.extend(f"confidence {p['level']}: {a}" for a in ([reason] if reason else []) + approx)
        else:
            statuses.append("mapped")
    if not out:
        return [], "skipped", "; ".join(notes) or "no patterns"
    status = "mapped" if all(s == "mapped" for s in statuses) else "approximated"
    return out, status, "; ".join(notes)


# ── DLP rules ─────────────────────────────────────────────────────────


def _sit_conditions(value: Any) -> Optional[list[list[dict]]]:
    """A ContentContainsSensitiveInformation value as DNF: a list of AND
    clauses of sensitive-type conditions. None when it cannot be read."""
    if value in (None, "", []):
        return []
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return None
    if isinstance(value, dict):
        value = [value]
    if not isinstance(value, list):
        return None
    clauses: list[list[dict]] = []
    flat = [v for v in value if isinstance(v, dict) and not _g(v, "groups")]
    for v in flat:                                  # classic flat list: any of them
        clauses.append([v])
    for v in value:
        groups = _g(v, "groups") if isinstance(v, dict) else None
        if not groups:
            continue
        top = str(_g(v, "operator", default="Or")).lower()
        per_group = []
        for g in groups if isinstance(groups, list) else [groups]:
            types = _g(g, "sensitivetypes", default=[]) or []
            types = types if isinstance(types, list) else [types]
            op = str(_g(g, "operator", default="Or")).lower()
            per_group.append([[t] for t in types] if op == "or" else [list(types)])
        if top == "or":
            for gl in per_group:
                clauses.extend(gl)
        else:                                       # AND of ORs: product, capped
            prod: list[list[dict]] = [[]]
            for gl in per_group:
                prod = [a + b for a in prod for b in gl]
                if len(prod) > MAX_CLAUSES:
                    return None
            clauses.extend(prod)
    return clauses if len(clauses) <= MAX_CLAUSES else None


def _advanced(rule_json: Any) -> tuple[Optional[list[list[dict]]], list[str]]:
    """(conditions as DNF, dropped condition names) from an AdvancedRule. A
    `Not` branch (how AdvancedRule writes exceptions) is dropped and named."""
    try:
        doc = json.loads(rule_json) if isinstance(rule_json, str) else rule_json
    except ValueError:
        return None, []
    dropped: list[str] = []

    def walk(node) -> Optional[list[list[dict]]]:
        if not isinstance(node, dict):
            return None
        name = _g(node, "ConditionName")
        if name:
            if str(name).lower() == "contentcontainssensitiveinformation":
                return _sit_conditions(_g(node, "Value"))
            dropped.append(str(name))
            return [[]]                              # dropped: true for every text
        subs = _g(node, "SubConditions", default=[]) or []
        op = str(_g(node, "Operator", default="And")).lower()
        if op == "not":
            dropped.append("Not")
            return [[]]
        parts = [walk(s) for s in subs]
        if any(p is None for p in parts):
            return None
        if op == "or":
            return [c for p in parts for c in p]
        prod: list[list[dict]] = [[]]
        for p in parts:
            prod = [a + b for a in prod for b in p]
            if len(prod) > MAX_CLAUSES:
                return None
        return prod

    cond = walk(_g(doc, "Condition", default={}))
    # A clause left empty held only dropped conditions: Shield applies the
    # sensitive-type part of a rule, so it is not a clause that fires alone.
    return (None if cond is None else [c for c in cond if c]), dropped


def _clause(pack: RulePack, sit_index: dict, clause: list[dict]) -> tuple[Optional[dict], str]:
    conds = []
    for t in clause:
        gid = _guid(_g(t, "id", "Id"))
        name = str(_g(t, "name", "Name", default="") or "")
        if not gid and name:
            gid = pack.by_name(name)
        if not gid or gid not in pack.entities:
            return None, f"sensitive information type {name or gid or '?'} is not in the rule package"
        if gid not in sit_index:
            return None, f"sensitive information type {pack.entities[gid]['name']} was not imported"
        lo = _confidence(_g(t, "minConfidence", "Confidencelevel", "ConfidenceLevel"), 75)
        hi = _confidence(_g(t, "maxConfidence"), 100)
        pids = [p["pattern_id"] for p in sit_index[gid] if lo <= p["confidence"] <= hi]
        if not pids:
            return None, (f"no imported pattern of {pack.entities[gid]['name']} is at "
                          f"confidence {lo} to {hi}")
        mx = _int(_g(t, "maxCount", "Maxcount"), -1)
        conds.append({"pattern_ids": pids, "min_count": max(1, _int(_g(t, "minCount", "Mincount"), 1) or 1),
                      "max_count": None if mx is None or mx < 0 else mx,
                      "sit_id": gid, "name": pack.entities[gid]["name"]})
    return {"all_of": conds}, ""


def map_rules(raw_rules: Iterable[Any], policies: Iterable[Any], pack: RulePack,
              sit_index: dict, report: Report) -> list[dict]:
    pol_mode = {str(_g(p, "Name", default="")).lower(): str(_g(p, "Mode", default="Enable"))
                for p in policies or [] if isinstance(p, dict)}
    out = []
    for r in raw_rules or []:
        name = str(_g(r, "Name", "DisplayName", default="") or "")[:200] or "(unnamed)"
        rid = _guid(_g(r, "ImmutableId", "Guid", "Identity")) or \
            hashlib.sha256(name.encode()).hexdigest()[:32]
        if _truthy(_g(r, "Disabled")):
            report.add("rule", name, "skipped", "disabled in Purview")
            continue
        if len(out) >= MAX_RULES:
            report.add("rule", name, "skipped", f"over the cap of {MAX_RULES} rules")
            continue
        notes, dropped = [], []
        adv = _g(r, "AdvancedRule")
        if adv:
            cond, dropped = _advanced(adv)
        else:
            cond = _sit_conditions(_g(r, "ContentContainsSensitiveInformation"))
        exc = _sit_conditions(_g(r, "ExceptIfContentContainsSensitiveInformation"))
        if cond is None:
            report.add("rule", name, "skipped", "its conditions cannot be read")
            continue
        if not cond:
            report.add("rule", name, "skipped",
                       "no sensitive information type condition (only location, sender "
                       "or other conditions Shield does not apply to AI traffic)")
            continue
        any_of, why = [], ""
        for c in cond:
            m, why = _clause(pack, sit_index, c)
            if m is None:
                break
            any_of.append(m)
        if why:
            report.add("rule", name, "skipped", why)
            continue
        except_any_of = []
        for c in exc or []:
            m, w = _clause(pack, sit_index, c)
            if m is None:
                notes.append(f"exception dropped: {w}")
                continue
            except_any_of.append(m)
        if exc is None:
            notes.append("exceptions could not be read and were dropped")
        mode = str(_g(r, "Mode", default="") or
                   pol_mode.get(str(_g(r, "ParentPolicyName", "Policy", default="")).lower(),
                                "Enable"))
        if _truthy(_g(r, "BlockAccess")):
            action = "block"
        elif _g(r, "NotifyUser") or _g(r, "NotifyPolicyTipCustomText"):
            action = "warn"
        else:
            action = "monitor"
        if mode.lower().startswith("test"):
            notes.append(f"Purview mode {mode}: imported as monitor")
            action = "monitor"
        if dropped:
            notes.append("conditions Shield does not apply to AI traffic were dropped: "
                         + ", ".join(sorted(set(dropped))))
        out.append({"id": f"rule:{rid}", "name": name, "any_of": any_of,
                    "except_any_of": except_any_of, "action": action, "purview_mode": mode})
        report.add("rule", name, "approximated" if notes else "mapped", "; ".join(notes),
                   id=f"rule:{rid}", action=action)
    return out


def _referenced(raw_rules, pack: RulePack) -> set[str]:
    """SIT GUIDs that any rule (or exception) names."""
    found: set[str] = set()

    def visit(o):
        if isinstance(o, dict):
            gid = _guid(_g(o, "id", "Id"))
            nm = _g(o, "name", "Name")
            if gid and gid in pack.entities:
                found.add(gid)
            elif isinstance(nm, str) and pack.by_name(nm):
                found.add(pack.by_name(nm))
            for v in o.values():
                visit(v)
        elif isinstance(o, list):
            for v in o:
                visit(v)
        elif isinstance(o, str) and o.strip()[:1] in "[{":
            try:
                visit(json.loads(o))
            except ValueError:
                pass
    for r in raw_rules or []:
        if isinstance(r, dict) and not _truthy(_g(r, "Disabled")):
            for k in ("ContentContainsSensitiveInformation",
                      "ExceptIfContentContainsSensitiveInformation", "AdvancedRule"):
                visit(_g(r, k))
    return found


# ── entry points ──────────────────────────────────────────────────────


def import_export(export: dict, *, file_sha256: str = "",
                  allow_no_checksum: bool = False) -> dict:
    """The draft config (spec §3 active-config shape, mode monitor) with its report."""
    if not isinstance(export, dict):
        raise ImportError_("the export must be a JSON object")
    if export.get("schema") not in (None, EXPORT_SCHEMA):
        raise ImportError_(f"unknown export schema {export.get('schema')!r}; "
                           f"expected {EXPORT_SCHEMA}")
    report = Report()
    pack = RulePack()
    packs = export.get("sit_rulepacks") or []
    for x in packs if isinstance(packs, list) else [packs]:
        if isinstance(x, (str, bytes)) and x.strip():
            pack.load(x)
    labels = map_labels(_list(export.get("labels")), report)
    raw_rules = _list(export.get("dlp_rules"))
    used = _referenced(raw_rules, pack)

    sit_index: dict[str, list[dict]] = {}
    patterns: list[dict] = []
    for gid in sorted(pack.entities, key=lambda g: pack.entities[g]["name"].lower()):
        name = pack.entities[gid]["name"]
        if gid not in used:
            report.add("sit", name, "unused", "not used by any imported rule, not imported",
                       id=gid)
            continue
        pats, status, reason = map_entity(pack, gid, allow_no_checksum)
        if pats and len(patterns) + len(pats) > MAX_PATTERNS:
            report.add("sit", name, "skipped", f"over the cap of {MAX_PATTERNS} patterns", id=gid)
            continue
        if pats:
            sit_index[gid] = pats
            patterns.extend(pats)
        report.add("sit", name, status, reason, id=gid)
    rules = map_rules(raw_rules, _list(export.get("dlp_policies")), pack, sit_index, report)
    # Keep only patterns a kept rule counts on.
    live = {pid for r in rules for part in ("any_of", "except_any_of") for c in r[part]
            for cond in c["all_of"] for pid in cond["pattern_ids"]}
    patterns = [p for p in patterns if p["pattern_id"] in live]
    tid = _guid(export.get("entra_tenant_id"))
    return {
        "schema": SCHEMA, "enabled": True, "mode": "monitor", "fail_closed": False,
        "source": {"file_sha256": file_sha256, "exported_at": str(export.get("exported_at") or ""),
                   "entra_tenant_ids": [tid] if tid else []},
        "labels": labels,
        "label_defaults": {"unknown_label": "monitor", "foreign_tenant_label": "monitor",
                           "encrypted_unreadable": "monitor"},
        "patterns": patterns, "allowlist": [], "rules": rules,
        "report": {**report.summary(), "items": report.items},
    }


def _list(v: Any) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def import_bytes(data: bytes, *, allow_no_checksum: bool = False) -> dict:
    """One uploaded export file."""
    sha = hashlib.sha256(data).hexdigest()
    try:
        export = json.loads(_text(data))
    except (UnicodeDecodeError, ValueError) as e:
        raise ImportError_(f"the export is not JSON: {e}")
    return import_export(export, file_sha256=sha, allow_no_checksum=allow_no_checksum)


def import_parts(labels_json: Optional[bytes], rules_json: Optional[bytes],
                 rulepack_xml: Optional[bytes], *, allow_no_checksum: bool = False) -> dict:
    """The three raw exports uploaded separately."""
    def js(b, what):
        if not b:
            return []
        try:
            return json.loads(_text(b))
        except (UnicodeDecodeError, ValueError) as e:
            raise ImportError_(f"{what} is not JSON: {e}")
    sha = hashlib.sha256(b"".join(x or b"" for x in (labels_json, rules_json, rulepack_xml)))
    export = {"schema": EXPORT_SCHEMA, "labels": js(labels_json, "labels.json"),
              "dlp_rules": js(rules_json, "dlp_rules.json"),
              "sit_rulepacks": [_text(rulepack_xml)] if rulepack_xml else []}
    return import_export(export, file_sha256=sha.hexdigest(), allow_no_checksum=allow_no_checksum)
