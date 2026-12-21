"""The tenant's imported Microsoft Purview DLP rules, on the guard path.

Spec: docs/specs/purview-dlp-integration.md (task 5).

Fast tier: regex and checksums only, no model call, with a hard deadline
(SHIELD_PURVIEW_SCAN_DEADLINE_MS, default 25). A block exits the pipeline
before any model guardrail runs.

Runs only for a tenant that imported and applied a Purview export, read by the
server-resolved tenant (never `context["tenant_id"]`) through an in-process
cache with a negative entry, so a tenant that never imported pays no Redis
read. SHIELD_PURVIEW_DLP=off turns it off for every tenant.

Verdicts:
    the strongest fired rule's action, in the import's mode:
        enforce: block -> block, warn -> warn, monitor -> log
        monitor: anything that fired -> log
    deadline reached: pass with timeout (fail_closed: block)

Tenant-wide monitor mode (core/policy_mode) still demotes a block afterwards.
Details name the Purview rules and types and their counts, never the values.
"""
from __future__ import annotations

import logging
import os
from typing import Optional

from core.models import GuardrailResult
from guardrails.base import BaseGuardrail, request_tenant_id

log = logging.getLogger("votal.guardrails")


def purview_enabled() -> bool:
    return os.environ.get("SHIELD_PURVIEW_DLP", "on").strip().lower() not in (
        "0", "off", "false", "no")


def active_config(tenant_id: Optional[str]) -> Optional[dict]:
    """The tenant's active Purview config, or None. Never raises."""
    if not tenant_id or not purview_enabled():
        return None
    try:
        from core.dlp import purview_store
        return purview_store.active_cached(tenant_id)
    except Exception:
        return None


def verdict_action(rule_action: str, mode: str) -> str:
    if mode != "enforce":
        return "log"
    return {"block": "block", "warn": "warn"}.get(rule_action, "log")


class PurviewDlpGuardrail(BaseGuardrail):
    name = "purview_dlp"
    tier = "fast"
    stage = "input"

    async def check(self, content: str, context: Optional[dict] = None) -> GuardrailResult:
        cfg = active_config(request_tenant_id())
        if cfg is None or not content:
            return GuardrailResult(passed=True, action="pass", guardrail_name=self.name,
                                   message="No Purview rules for this tenant")
        from core.dlp import purview_eval
        v = purview_eval.evaluate(cfg, content)
        mode = cfg.get("mode", "monitor")
        details = {"source": "rule", "mode": mode, "version": cfg.get("version"),
                   "truncated": v["truncated"], "timeout": v["timeout"]}
        if v["skipped_patterns"]:
            details["skipped_patterns"] = len(v["skipped_patterns"])
        if v["timeout"] and not v["fired"]:
            if cfg.get("fail_closed"):
                return GuardrailResult(passed=False, action="block", guardrail_name=self.name,
                                       message="Purview rules could not finish in time",
                                       details=details)
            log.warning("purview_dlp: scan deadline reached, failing open")
        if not v["fired"]:
            return GuardrailResult(passed=True, action="pass", guardrail_name=self.name,
                                   message="No Purview rule matched", details=details)
        top = max(v["fired"], key=lambda f: purview_eval._RANK.get(f["action"], 0))
        action = verdict_action(top["action"], mode)
        details.update({"rule_id": top["rule_id"], "rule_name": top["rule_name"],
                        "patterns": top["patterns"],
                        "fired": [{"rule_id": f["rule_id"], "rule_name": f["rule_name"],
                                   "action": f["action"]} for f in v["fired"]]})
        verb = {"block": "Blocked", "warn": "Flagged"}.get(action, "Matched")
        return GuardrailResult(passed=False, action=action, guardrail_name=self.name,
                               message=f"{verb} by Purview rule '{top['rule_name']}'",
                               details=details)


def label_result(cfg: dict, labels: list, encrypted: bool, fmt: Optional[str]) -> Optional[GuardrailResult]:
    """The verdict on a file's Purview label (or its being encrypted), for
    /guardrails/file before extraction. None when there is no label signal."""
    from core.dlp import purview_eval
    d = purview_eval.label_action(cfg, labels, encrypted=encrypted)
    if d is None or d["action"] == "allow":
        return None
    mode = cfg.get("mode", "monitor")
    action = verdict_action(d["action"], mode)
    details = {**{k: v for k, v in d.items() if k != "action"}, "mode": mode,
               "label_action": d["action"], "version": cfg.get("version")}
    if encrypted:
        details["format"] = fmt
        msg = "The file is encrypted, so Shield cannot read it"
    else:
        name = d.get("label_name") or d.get("label_id")
        msg = f"{'Blocked' if action == 'block' else 'Flagged'} by Purview label '{name}'"
    return GuardrailResult(passed=False, action=action, guardrail_name="purview_dlp",
                           message=msg, details=details)
