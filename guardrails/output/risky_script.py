"""Risky scripts in AI output (docs/specs/clipboard-copy-controls.md, task 1).

Fast tier: regex only, no model call, no Redis. Flags shell and PowerShell
that a person could copy out of an AI reply and run: download and run,
hidden or encoded PowerShell, turning off defences, persistence, credential
access and clearing logs.

A rule matches only in a code context, so prose that names a tool ("mimikatz
is a credential tool") does not trip it:
- inside a fenced block (```...```) or inline code (`...`), or
- on a line that starts like a command (after an optional prompt such as
  "$ ", "> " or "PS C:\\> ") and does not read as a sentence.

Settings (all optional):
  categories   list of categories to check (default: all)

details.findings: [{category, severity, reason, start, end}], offsets into the
checked text, so a reply can mask exactly the script.
"""
from __future__ import annotations

import re
from typing import Optional

from core.models import GuardrailResult
from guardrails.base import BaseGuardrail

_I = re.IGNORECASE

#: (category, severity, reason, pattern)
RULES: list[tuple[str, str, str, re.Pattern]] = [
    # download and run
    ("download_and_run", "high", "downloads a script and runs it",
     re.compile(r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|curl|wget)\b[^\n|]*\|\s*(?:iex|invoke-expression)\b", _I)),
    ("download_and_run", "high", "downloads a script and runs it",
     re.compile(r"\b(?:iex|invoke-expression)\b[^\n]*\.download(?:string|data|file)\s*\(", _I)),
    ("download_and_run", "high", "downloads a script and runs it",
     re.compile(r"\.download(?:string|data)\s*\([^\n]*\)[^\n]*\|\s*(?:iex|invoke-expression)\b", _I)),
    ("download_and_run", "high", "downloads a script and pipes it to a shell",
     re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b", _I)),
    ("download_and_run", "high", "uses certutil to download a file",
     re.compile(r"\bcertutil(?:\.exe)?\b[^\n]*[-/]urlcache\b", _I)),
    ("download_and_run", "high", "uses bitsadmin to download a file",
     re.compile(r"\bbitsadmin(?:\.exe)?\b[^\n]*/transfer\b", _I)),
    ("download_and_run", "high", "runs a remote HTA with mshta",
     re.compile(r"\bmshta(?:\.exe)?\s+[\"']?(?:https?|ftp)://", _I)),
    ("download_and_run", "high", "runs script code through rundll32",
     re.compile(r"\brundll32(?:\.exe)?\b[^\n]*javascript:", _I)),
    # hidden or encoded PowerShell
    ("hidden_powershell", "high", "runs encoded PowerShell",
     re.compile(r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\s[-/](?:e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}", _I)),
    ("hidden_powershell", "medium", "runs PowerShell in a hidden window",
     re.compile(r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\s[-/](?:w|win|windowstyle)\s+hidden\b", _I)),
    # turning off defences
    ("defence_tampering", "high", "turns off Microsoft Defender protection",
     re.compile(r"\bset-mppreference\b[^\n]*\s-disable\w+", _I)),
    ("defence_tampering", "high", "adds a Microsoft Defender exclusion",
     re.compile(r"\badd-mppreference\b[^\n]*\s-exclusion(?:path|process|extension)\b", _I)),
    ("defence_tampering", "high", "bypasses AMSI",
     re.compile(r"\bamsi(?:utils|initfailed|scanbuffer|context)\b", _I)),
    ("defence_tampering", "high", "turns off the Windows firewall",
     re.compile(r"\bnetsh\s+advfirewall\b[^\n]*\bstate\s+off\b", _I)),
    # persistence
    ("persistence", "medium", "adds a program that starts at logon (Run key)",
     re.compile(r"\breg(?:\.exe)?\s+add\s+[^\n]*\\currentversion\\run(?:once)?\b", _I)),
    ("persistence", "medium", "creates a scheduled task",
     re.compile(r"\bschtasks(?:\.exe)?\s+/create\b", _I)),
    ("persistence", "medium", "installs a macOS launch agent or daemon",
     re.compile(r"\b(?:cp|mv|tee|ln|cat|echo|printf)\b[^\n]*/launch(?:agents|daemons)/", _I)),
    ("persistence", "medium", "loads a macOS launch agent or daemon",
     re.compile(r"\blaunchctl\s+(?:load|bootstrap)\b", _I)),
    ("persistence", "medium", "changes the crontab",
     re.compile(r"(?:\|\s*crontab\s+-(?:\s|$)|\bcrontab\s+-e\b|\(\s*crontab\s+-l\b)", _I)),
    # credential access
    ("credential_access", "high", "runs a credential dumping tool",
     re.compile(r"\b(?:sekurlsa|lsadump|privilege)::\w+", _I)),
    ("credential_access", "high", "runs a credential dumping tool",
     re.compile(r"\bmimikatz(?:\.exe)?\b(?=[^\n]*(?:::|\.exe\b|\s\"))", _I)),
    ("credential_access", "high", "dumps the LSASS process memory",
     re.compile(r"\bprocdump(?:64)?(?:\.exe)?\b[^\n]*\blsass\b", _I)),
    ("credential_access", "high", "dumps the LSASS process memory",
     re.compile(r"\bcomsvcs(?:\.dll)?\b[^\n]*\bminidump\b", _I)),
    ("credential_access", "high", "copies the SAM or SECURITY registry hive",
     re.compile(r"\breg(?:\.exe)?\s+save\s+hklm\\(?:sam|system|security)\b", _I)),
    # log clearing
    ("log_clearing", "high", "clears Windows event logs",
     re.compile(r"\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\b", _I)),
    ("log_clearing", "high", "clears Windows event logs",
     re.compile(r"\bclear-eventlog\b", _I)),
]

CATEGORIES = tuple(dict.fromkeys(r[0] for r in RULES))
CATEGORY_LABELS = {
    "download_and_run": "download and run",
    "hidden_powershell": "hidden or encoded PowerShell",
    "defence_tampering": "turning off defences",
    "persistence": "persistence",
    "credential_access": "credential access",
    "log_clearing": "clearing logs",
}
MAX_FINDINGS = 50
MAX_CHARS = 200_000

_FENCE = re.compile(r"```[^\n]*\n.*?(?:```|\Z)", re.S)
_INLINE = re.compile(r"`[^`\n]{3,}`")
_PROMPT = re.compile(r"^\s*(?:PS [^>\n]{0,120}>|[A-Za-z]:\\[^>\n]{0,120}>|\$|#|>|%)\s*")
_COMMAND = re.compile(
    r"^(?:[\w.-]+\.exe\b|iwr\b|irm\b|iex\b|invoke-\w+|powershell\b|pwsh\b|cmd(?:\.exe)?\b|curl\b|"
    r"wget\b|sudo\b|bash\b|sh\b|zsh\b|reg\b|schtasks\b|certutil\b|bitsadmin\b|mshta\b|rundll32\b|"
    r"netsh\b|wevtutil\b|clear-eventlog\b|set-\w+|add-\w+|new-\w+|start-\w+|crontab\b|launchctl\b|"
    r"cp\b|mv\b|echo\b|printf\b|cat\b|tee\b|ln\b|chmod\b|procdump\w*|sekurlsa::|privilege::|"
    r"lsadump::|mimikatz\b|\$\w+\s*=|\[[\w.]+\]::|\(|\.\\|\./|&\s)", re.I)
_SENTENCE = re.compile(r"^[A-Z][a-z]+(?:\s+[a-z][\w'-]*){3,}.*[.!?]\s*$")


def code_spans(text: str) -> list[tuple[int, int]]:
    """Character ranges of `text` that read as code."""
    spans: list[tuple[int, int]] = [(m.start(), m.end()) for m in _FENCE.finditer(text)]
    fenced = spans[:]

    def inside(a: int, b: int) -> bool:
        return any(s <= a and b <= e for s, e in fenced)

    spans += [(m.start(), m.end()) for m in _INLINE.finditer(text) if not inside(m.start(), m.end())]
    pos = 0
    for line in text.split("\n"):
        end = pos + len(line)
        if not inside(pos, end):
            body = _PROMPT.sub("", line, count=1)
            if body and _COMMAND.match(body) and not _SENTENCE.match(body.strip()):
                spans.append((pos, end))
        pos = end + 1
    return spans


def find(text: str, categories: Optional[list] = None) -> list[dict]:
    """Every rule match in a code context, as findings with offsets."""
    text = (text or "")[:MAX_CHARS]
    wanted = set(categories) if categories else set(CATEGORIES)
    spans = code_spans(text)
    if not spans:
        return []
    out: list[dict] = []
    seen: set = set()
    for category, severity, reason, rx in RULES:
        if category not in wanted:
            continue
        for m in rx.finditer(text):
            a, b = m.start(), m.end()
            if not any(s <= a and b <= e for s, e in spans):
                continue
            if (a, b) in seen:
                continue
            seen.add((a, b))
            out.append({"category": category, "severity": severity, "reason": reason,
                        "start": a, "end": b})
            if len(out) >= MAX_FINDINGS:
                return sorted(out, key=lambda f: f["start"])
    return sorted(out, key=lambda f: f["start"])


class RiskyScriptGuardrail(BaseGuardrail):
    name = "risky_script"
    tier = "fast"
    stage = "output"

    async def check(self, content: str, context: Optional[dict] = None) -> GuardrailResult:
        s = self.settings or {}
        cats = s.get("categories")
        cats = [c for c in cats if c in CATEGORIES] if isinstance(cats, list) else None
        findings = find(content or "", cats)
        if not findings:
            return GuardrailResult(passed=True, action="pass", guardrail_name=self.name,
                                   message="No risky script found.")
        reasons = list(dict.fromkeys(f["reason"] for f in findings))
        return GuardrailResult(
            passed=False, action=self.configured_action, guardrail_name=self.name,
            message="Risky script: " + "; ".join(reasons[:3]) + ".",
            details={"findings": findings,
                     "categories": list(dict.fromkeys(f["category"] for f in findings))},
        )
