#!/usr/bin/env python3
"""Write docs/builtin-dlp-rules-list.md from the built-in DLP rules.

The page names each rule and says what it finds. It leaves out the patterns.

    python scripts/build_dlp_rules_doc.py
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core import dlp_rules  # noqa: E402

PAGE = ROOT / "docs" / "builtin-dlp-rules-list.md"

COUNTRIES = {
    "AE": "United Arab Emirates", "AR": "Argentina", "AT": "Austria", "AU": "Australia",
    "BD": "Bangladesh", "BE": "Belgium", "BR": "Brazil", "CA": "Canada", "CH": "Switzerland",
    "CL": "Chile", "CN": "China", "CO": "Colombia", "CZ": "Czechia", "DE": "Germany",
    "DK": "Denmark", "EC": "Ecuador", "EG": "Egypt", "ES": "Spain", "FI": "Finland",
    "FR": "France", "GB": "United Kingdom", "GR": "Greece", "HK": "Hong Kong",
    "ID": "Indonesia", "IE": "Ireland", "IL": "Israel", "IN": "India", "IT": "Italy",
    "JP": "Japan", "KE": "Kenya", "KR": "South Korea", "LK": "Sri Lanka", "MX": "Mexico",
    "MY": "Malaysia", "NG": "Nigeria", "NL": "Netherlands", "NO": "Norway",
    "NZ": "New Zealand", "PH": "Philippines", "PK": "Pakistan", "PL": "Poland",
    "PT": "Portugal", "RO": "Romania", "RU": "Russia", "SA": "Saudi Arabia", "SE": "Sweden",
    "SG": "Singapore", "SK": "Slovakia", "TH": "Thailand", "TR": "Türkiye", "TW": "Taiwan",
    "US": "United States", "VN": "Vietnam", "ZA": "South Africa",
}
STAGES = {("input", "output"): "Prompts and AI replies", ("input",): "Prompts only",
          ("output",): "AI replies only"}

HEAD = """---
title: Built-in DLP rules list
layout: default
nav_order: 79
permalink: /builtin-dlp-rules-list/
description: Every built-in DLP rule in Shield, by category, with what it finds, the country or industry it is for, and its ID for the API.
---

<!-- Written by scripts/build_dlp_rules_doc.py. Do not edit by hand. -->

# Built-in DLP rules list
{: .no_toc }

All %(total)d built-in rules for sensitive data, by category. To turn them on, see
[Built-in DLP rules](/builtin-dlp-rules/).
{: .fs-6 .fw-300 }

<details open markdown="block">
<summary>Contents</summary>
{: .text-delta }
1. TOC
{:toc}
</details>

---

## How to read the list

- **For** names the countries or industries a rule belongs to. Such a rule runs only when you add
  one of them on the page, or give the rule its own setting. A rule for **Everyone** always
  follows its category.
- **Checks** says whether a rule reads prompts, AI replies or both. Prompts include text from
  uploaded files.
- **Rule ID** is the name to use in the API, under `settings.rules`.
- The suggested setting is only a suggestion. Start with **Warn** and look at what matches in
  your own traffic.

| Category | Rules | Suggested setting |
|---|---|---|
%(summary)s
| **Total** | **%(total)d** | |

Card numbers, IBAN, US routing numbers, SWIFT codes and US Social Security numbers are not in
this list. They have their own check. See
[Built-in financial detectors](/builtin-financial-detectors/).
"""


def _md(text: str) -> str:
    return re.sub(r"([\\`*_|<>{}\[\]])", r"\\\1", text)


def _for(rule) -> str:
    names = sorted(COUNTRIES[c] for c in rule.countries)
    names += sorted(i.capitalize() for i in rule.industries)
    return ", ".join(names) or "Everyone"


def render() -> str:
    rules = dlp_rules.catalog().rules
    summary, parts = [], []
    for key, label in dlp_rules.CATEGORIES.items():
        mine = [r for r in rules if r.category == key]
        # Rules for everyone first, then by country; the order of the pack within each.
        mine.sort(key=lambda r: (_for(r) != "Everyone", _for(r)))
        suggested = "/".join(sorted({r.suggested.capitalize() for r in mine}))
        summary.append(f"| {label} | {len(mine)} | {suggested} |")
        rows = [f"| {_md(r.title)} | {_md(r.description)} | {_for(r)} | {STAGES[r.stages]} | `{r.id}` |"
                for r in mine]
        parts.append("\n".join([f"\n## {label}\n", f"{len(mine)} rules. Setting name: `{key}`.\n",
                                "| Rule | What it finds | For | Checks | Rule ID |",
                                "|---|---|---|---|---|", *rows]) + "\n")
    return HEAD % {"total": len(rules), "summary": "\n".join(summary)} + "".join(parts)


if __name__ == "__main__":
    PAGE.write_text(render(), encoding="utf-8")
    print(f"wrote {PAGE.relative_to(ROOT)}")
