"""Source code protection: the company's code going to an AI it has not approved.

docs/specs/github-account-restriction-and-code-uploads.md, part B. Regex and
string matching only, no model call, no Redis read. It fails when the text
(a prompt, or an upload's extracted text) shows the company's code:

- a git remote of one of the tenant's GitHub organisations
  (github.com/<org>/ or github.com:<org>/, also in an archive's .git/config);
- one of the tenant's markers (package prefixes, copyright lines,
  classification tags), case-sensitive;
- with `block_any_repo_archive`, any archive holding a .git directory;
- with the guardrail on, an archive Shield could not fully read (encrypted,
  over a limit): content nobody screened is not let through as code-free.

`unsanctioned_only` (default true) applies it only when the content goes to
an AI host the tenant has not approved: the hosts of the apps marked
sanctioned in Discovery (tenant config `sanctioned_ai_hosts`, kept in step by
core/discovery/actions.sync_sanctioned), plus any listed in this guardrail's
own `sanctioned_destinations`. The destination is the X-Shield-Destination the
client sent; none sent counts as unapproved.
"""

from __future__ import annotations

import re
from typing import Optional

from core.models import GuardrailResult
from guardrails.base import (BaseGuardrail, request_destination, request_sanctioned_hosts,
                             request_upload)

MAX_ORGS = 50
MAX_MARKERS = 200
MAX_MARKER_LEN = 200
MAX_DESTINATIONS = 200

_ORG_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_remote_cache: dict[tuple, re.Pattern] = {}


def _orgs(raw) -> list[str]:
    out = []
    for o in raw if isinstance(raw, list) else []:
        o = str(o).strip().strip("/")
        if _ORG_RE.match(o) and o.lower() not in out:
            out.append(o.lower())
    return out[:MAX_ORGS]


def _markers(raw) -> list[str]:
    out = []
    for m in raw if isinstance(raw, list) else []:
        m = str(m)
        if m.strip() and len(m) <= MAX_MARKER_LEN and m not in out:
            out.append(m)
    return out[:MAX_MARKERS]


def _hosts(raw) -> list[str]:
    out = []
    for h in raw if isinstance(raw, list) else []:
        h = str(h).strip().lower().rstrip(".")
        if h and h not in out:
            out.append(h)
    return out[:MAX_DESTINATIONS]


def _remote_pattern(orgs: list[str]) -> re.Pattern:
    key = tuple(orgs)
    pat = _remote_cache.get(key)
    if pat is None:
        alt = "|".join(re.escape(o) for o in orgs)
        # https://github.com/org/x, git@github.com:org/x, ssh://git@github.com/org/x,
        # and GitHub Enterprise Cloud's <ent>.ghe.com.
        pat = re.compile(r"(?i)(?:github\.com|\.ghe\.com)[:/](?:" + alt + r")/[A-Za-z0-9._-]+")
        if len(_remote_cache) > 256:
            _remote_cache.clear()
        _remote_cache[key] = pat
    return pat


def sanctioned(host: str, sanctioned_hosts: list[str]) -> bool:
    h = (host or "").lower().rstrip(".")
    return bool(h) and any(h == s or h.endswith("." + s) for s in sanctioned_hosts)


class SourceCodeProtectionGuardrail(BaseGuardrail):
    name = "source_code_protection"
    tier = "fast"
    stage = "input"

    async def check(self, content: str, context: Optional[dict] = None) -> GuardrailResult:
        s = self.settings or {}
        destination = request_destination()
        if destination is None:
            # Shield's own chat proxy or gateway: the content goes to the
            # tenant's own model, which is not an outside AI.
            return GuardrailResult(passed=True, action="pass", guardrail_name=self.name,
                                   message="Not a prompt or upload to an outside AI.")
        approved = _hosts(list(s.get("sanctioned_destinations") or [])
                          + list(request_sanctioned_hosts()))
        if s.get("unsanctioned_only", True) is not False and sanctioned(destination, approved):
            return GuardrailResult(passed=True, action="pass", guardrail_name=self.name,
                                   message=f"{destination} is an approved AI destination.")

        reasons: list[str] = []
        details: dict = {"destination": destination or None}

        orgs = _orgs(s.get("github_orgs"))
        if orgs:
            hits = []
            for m in _remote_pattern(orgs).finditer(content or ""):
                if m.group(0) not in hits:
                    hits.append(m.group(0))
                if len(hits) >= 5:
                    break
            if hits:
                reasons.append("a repository of your organisation (" + ", ".join(hits[:3]) + ")")
                details["repositories"] = hits

        markers = [m for m in _markers(s.get("markers")) if m in (content or "")]
        if markers:
            reasons.append("company code markers (" + ", ".join(markers[:3]) + ")")
            details["markers"] = markers[:20]

        upload = request_upload()
        if upload:
            if s.get("block_any_repo_archive") is True and upload.get("git"):
                reasons.append("an archive of a git repository")
            if upload.get("complete") is False:
                why = "; ".join(upload.get("reasons") or []) or "not fully read"
                reasons.append(f"an archive Shield could not fully screen ({why})")
            details["archive"] = {k: upload.get(k) for k in ("archive", "entries", "git", "complete")}

        if not reasons:
            return GuardrailResult(passed=True, action="pass", guardrail_name=self.name,
                                   message="No company source code found.")
        where = f" to {destination}" if destination else ""
        return GuardrailResult(
            passed=False, action=self.configured_action, guardrail_name=self.name,
            message=f"Company source code{where}: " + "; ".join(reasons) + ".",
            details=details,
        )
