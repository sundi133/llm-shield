"""Storage operations for tenant-specific custom policies.

A custom policy is authored in one of two formats:
  * natural_language (default) -- a prompt the guardrail LLM evaluates;
  * sigma -- a Sigma detection rule the guardrail evaluates deterministically
    (core/sigma.py), stored normalized under `sigma_rule`.
Both are enforced by the same custom_policy_input / custom_policy_output
guardrails. Records written before `format` existed have no such key and are
natural language.

Stored within the existing tenant guardrail configuration structure.
Up to 25 enabled natural-language policies per stage (input/output), SHIELD_MAX_POLICIES_PER_STAGE.
"""

import copy
import logging
import os
import uuid
from datetime import datetime
from typing import Dict, List, Optional

from storage.tenant_store import get_tenant, set_tenant_policies

logger = logging.getLogger(__name__)

# Natural-language policies per stage. Each enabled one is a guardrail-model
# call per request (run concurrently), so the cap counts enabled policies only:
# a disabled policy costs nothing. SHIELD_MAX_POLICIES_PER_STAGE overrides it.
MAX_POLICIES_PER_STAGE = 25

FORMAT_NATURAL_LANGUAGE = "natural_language"
FORMAT_SIGMA = "sigma"
POLICY_FORMATS = (FORMAT_NATURAL_LANGUAGE, FORMAT_SIGMA)


def normalize_format(value: Optional[str]) -> str:
    """Resolve a policy format; absent means natural language."""
    fmt = (value or FORMAT_NATURAL_LANGUAGE).strip().lower()
    if fmt not in POLICY_FORMATS:
        raise ValueError(f"Invalid format. Must be one of: {list(POLICY_FORMATS)}")
    return fmt


def _load_sigma_rule(source) -> tuple:
    """Validate a Sigma rule (YAML text or object). Raises ValueError.

    Returns (rule, source_text): the parsed rule the guardrail evaluates, and
    the YAML the author wrote (kept so the portal edits exactly what was typed,
    comments included). An object is rendered to YAML.
    """
    from core.sigma import check_fields, dump_rule, load_rule, translate_fields
    if not source:
        raise ValueError("sigma_rule is required for a Sigma policy")
    # Common field names from other schemas (prompt, tool_args, ...) become
    # Shield's; a rule still reading a field Shield never provides could never
    # match, so it is rejected here rather than stored as a silent no-op.
    rule = translate_fields(load_rule(source))
    check_fields(rule)
    text = source if isinstance(source, str) else dump_rule(rule)
    return rule, text


def sigma_max_policies_per_stage() -> int:
    """Sigma policies get their own cap: each costs microseconds, not an LLM call."""
    try:
        return max(1, int(os.environ.get("SHIELD_SIGMA_MAX_POLICIES_PER_STAGE", "100")))
    except (TypeError, ValueError):
        return 100


def max_policies_per_stage() -> int:
    """The natural-language cap: SHIELD_MAX_POLICIES_PER_STAGE, default 25."""
    try:
        return max(1, int(os.environ.get("SHIELD_MAX_POLICIES_PER_STAGE", str(MAX_POLICIES_PER_STAGE))))
    except (TypeError, ValueError):
        return MAX_POLICIES_PER_STAGE


def _is_sigma(policy: Dict) -> bool:
    return policy.get("format") == FORMAT_SIGMA


def _is_enabled(policy: Dict) -> bool:
    return bool(policy.get("enabled", True))


def _check_cap(policies: List[Dict], sigma: bool, stage: str, exclude_id: Optional[str] = None) -> None:
    """Raise when one more enabled policy of this format would pass the cap.

    Only enabled policies count: they are the ones evaluated on a request.
    """
    in_use = sum(1 for p in policies
                 if _is_enabled(p) and _is_sigma(p) == sigma and p.get("policy_id") != exclude_id)
    if sigma:
        cap = sigma_max_policies_per_stage()
        if in_use >= cap:
            raise ValueError(f"Maximum {cap} enabled Sigma policies per {stage} stage exceeded")
    else:
        cap = max_policies_per_stage()
        if in_use >= cap:
            raise ValueError(f"Maximum {cap} enabled policies per {stage} stage exceeded")


def _persist_policy_stage(tenant_id: str, tenant_config: Dict, stage: str,
                          actor: str = "") -> None:
    """Persist only the guardrail stage touched by a custom policy change."""
    if stage == "input":
        set_tenant_policies(
            tenant_id,
            input_guardrails=tenant_config.get("input_guardrails", {}),
            actor=actor,
        )
    elif stage == "output":
        set_tenant_policies(
            tenant_id,
            output_guardrails=tenant_config.get("output_guardrails", {}),
            actor=actor,
        )
    else:
        raise ValueError("stage must be 'input' or 'output'")


def _ensure_custom_policy_guardrail(tenant_config: Dict, stage: str) -> Dict:
    """Ensure custom policy guardrail exists in tenant config."""
    guardrail_key = f"custom_policy_{stage}"
    stage_key = f"{stage}_guardrails"

    if stage_key not in tenant_config:
        tenant_config[stage_key] = {}

    if guardrail_key not in tenant_config[stage_key]:
        tenant_config[stage_key][guardrail_key] = {
            "enabled": True,
            "action": "pass",  # Custom policies manage their own actions
            "settings": {
                "policies": []
            }
        }

    return tenant_config


def _form_id(policy: Dict) -> Optional[str]:
    """The ID of the "your own rules" form this policy came from, if any."""
    rule = policy.get("sigma_rule") if _is_sigma(policy) else None
    votal = rule.get("votal") if isinstance(rule, dict) else None
    form = votal.get("form") if isinstance(votal, dict) else None
    return form.get("id") if isinstance(form, dict) else None


def replace_form_policies(tenant_id: str, form_id: str, rules: Dict[str, Dict], *,
                          name: str, description: str, action: str, enabled: bool,
                          actor: str) -> Optional[Dict]:
    """Store a form's rule as one Sigma policy per stage in ``rules``, and remove
    it from the other stages (docs/specs/own-dlp-rules.md). Both stages are
    written in one save. No rules deletes it. Raises ValueError when a stage has
    no free slot, before anything is written. Returns the new tenant config."""
    config = copy.deepcopy(get_tenant(tenant_id))
    if not config:
        return None
    now = datetime.utcnow().isoformat()
    sections = {}
    for stage in ("input", "output"):
        guardrail = (config.get(f"{stage}_guardrails") or {}).get(f"custom_policy_{stage}") or {}
        held = (guardrail.get("settings") or {}).get("policies") or []
        old = [p for p in held if _form_id(p) == form_id]
        if stage not in rules and not old:
            continue
        kept = [p for p in held if _form_id(p) != form_id]
        if stage in rules:
            if enabled:
                _check_cap(kept, True, stage)
            rule, source = _load_sigma_rule(rules[stage])
            first = old[0] if old else {}
            kept.append({
                "policy_id": str(uuid.uuid4()), "priority": 100, "confidence_threshold": 0.8,
                "multi_turn": False, "created_at": now, "created_by": actor, **first,
                "name": name, "description": description, "prompt": "", "format": FORMAT_SIGMA,
                "action": action, "stage": stage, "enabled": enabled, "updated_at": now,
                "updated_by": actor, "version": first.get("version", 0) + 1,
                "sigma_rule": rule, "sigma_source": source,
            })
            kept.sort(key=lambda p: p.get("priority", 100))
        if not config.get(f"{stage}_guardrails"):
            config[f"{stage}_guardrails"] = {}
        _ensure_custom_policy_guardrail(config, stage)
        guardrail = config[f"{stage}_guardrails"][f"custom_policy_{stage}"]
        guardrail["settings"] = {**(guardrail.get("settings") or {}), "policies": kept}
        sections[f"{stage}_guardrails"] = config[f"{stage}_guardrails"]
    if not sections:
        return config
    return set_tenant_policies(tenant_id, **sections, actor=actor)


def save_custom_policy(
    tenant_id: str,
    policy_data: Dict,
    created_by: str = "system",
    stage: str = "input"
) -> Dict:
    """Save a new custom policy for a tenant."""
    try:
        # Validate required fields (the definition depends on the format)
        fmt = normalize_format(policy_data.get("format"))
        required_fields = ["name", "description", "action"]
        for field in required_fields:
            if field not in policy_data:
                raise ValueError(f"Missing required field: {field}")
        definition = "prompt" if fmt == FORMAT_NATURAL_LANGUAGE else "sigma_rule"
        if not policy_data.get(definition):
            raise ValueError(f"Missing required field: {definition}")
        sigma_rule, sigma_source = (_load_sigma_rule(policy_data["sigma_rule"])
                                    if fmt == FORMAT_SIGMA else (None, None))

        # Validate action
        valid_actions = ["pass", "warn", "redact", "block"]
        if policy_data["action"] not in valid_actions:
            raise ValueError(f"Invalid action. Must be one of: {valid_actions}")

        # Get tenant config
        # A copy: the cached config must not change before the save does,
        # and version history compares the stored config with the new one.
        tenant_config = copy.deepcopy(get_tenant(tenant_id))
        if not tenant_config:
            raise ValueError(f"Tenant {tenant_id} not found")

        # Ensure custom policy guardrail exists
        tenant_config = _ensure_custom_policy_guardrail(tenant_config, stage)

        # Get existing policies
        guardrail_key = f"custom_policy_{stage}"
        existing_policies = tenant_config[f"{stage}_guardrails"][guardrail_key]["settings"]["policies"]

        # Check policy limit: NL and Sigma are capped separately (an NL policy is
        # an LLM call per request; a Sigma policy is deterministic matching).
        # A policy created disabled costs nothing, so it isn't checked.
        if policy_data.get("enabled", True):
            _check_cap(existing_policies, fmt == FORMAT_SIGMA, stage)

        # Generate policy ID and set defaults
        policy_id = str(uuid.uuid4())
        now = datetime.utcnow()

        policy = {
            "policy_id": policy_id,
            "name": policy_data["name"],
            "description": policy_data["description"],
            "prompt": policy_data.get("prompt") or "",
            "format": fmt,
            "action": policy_data["action"],
            "stage": stage,
            "enabled": policy_data.get("enabled", True),
            "confidence_threshold": policy_data.get("confidence_threshold", 0.8),
            "priority": policy_data.get("priority", 100),
            # Opt-in multi-turn awareness: when true, the guardrail feeds the last
            # N conversation turns into this policy's LLM evaluation. Default false
            # keeps existing policies single-turn (byte-identical prompt).
            "multi_turn": policy_data.get("multi_turn", False),
            "created_at": now.isoformat(),
            "created_by": created_by,
            "updated_at": now.isoformat(),
            "updated_by": created_by,
            "version": 1
        }
        if sigma_rule is not None:
            policy["sigma_rule"] = sigma_rule
            policy["sigma_source"] = sigma_source

        # Add policy to the list
        existing_policies.append(policy)

        # Sort by priority (lower number = higher priority)
        existing_policies.sort(key=lambda p: p.get("priority", 100))

        # Save back to tenant config
        _persist_policy_stage(tenant_id, tenant_config, stage, created_by)

        logger.info(f"Created custom {stage} policy {policy_id} for tenant {tenant_id}")
        return policy

    except Exception as e:
        logger.error(f"Error saving custom policy for tenant {tenant_id}: {e}")
        raise


def get_custom_policy(tenant_id: str, policy_id: str, stage: Optional[str] = None) -> Optional[Dict]:
    """Get a specific custom policy by ID."""
    try:
        tenant_config = get_tenant(tenant_id)
        if not tenant_config:
            return None

        # Search both stages if stage not specified
        stages_to_search = [stage] if stage else ["input", "output"]

        for search_stage in stages_to_search:
            guardrail_key = f"custom_policy_{search_stage}"
            stage_key = f"{search_stage}_guardrails"

            if (stage_key in tenant_config and
                guardrail_key in tenant_config[stage_key] and
                "settings" in tenant_config[stage_key][guardrail_key]):

                policies = tenant_config[stage_key][guardrail_key]["settings"].get("policies", [])
                for policy in policies:
                    if policy.get("policy_id") == policy_id:
                        return policy

        return None

    except Exception as e:
        logger.error(f"Error retrieving custom policy {policy_id} for tenant {tenant_id}: {e}")
        return None


def get_tenant_custom_policies(tenant_id: str, enabled_only: bool = True, stage: Optional[str] = None) -> List[Dict]:
    """Get all custom policies for a tenant."""
    try:
        tenant_config = get_tenant(tenant_id)
        if not tenant_config:
            return []

        all_policies = []
        stages_to_check = [stage] if stage else ["input", "output"]

        for check_stage in stages_to_check:
            guardrail_key = f"custom_policy_{check_stage}"
            stage_key = f"{check_stage}_guardrails"

            if (stage_key in tenant_config and
                guardrail_key in tenant_config[stage_key] and
                "settings" in tenant_config[stage_key][guardrail_key]):

                policies = tenant_config[stage_key][guardrail_key]["settings"].get("policies", [])
                for policy in policies:
                    if not enabled_only or policy.get("enabled", True):
                        # Ensure stage is set
                        if "stage" not in policy:
                            policy["stage"] = check_stage
                        all_policies.append(policy)

        # Sort by priority (lower number = higher priority)
        all_policies.sort(key=lambda p: p.get("priority", 100))

        return all_policies

    except Exception as e:
        logger.error(f"Error retrieving custom policies for tenant {tenant_id}: {e}")
        return []


def update_custom_policy(
    tenant_id: str,
    policy_id: str,
    updates: Dict,
    updated_by: str = "system"
) -> Optional[Dict]:
    """Update an existing custom policy."""
    try:
        # Get tenant config
        # A copy: the cached config must not change before the save does,
        # and version history compares the stored config with the new one.
        tenant_config = copy.deepcopy(get_tenant(tenant_id))
        if not tenant_config:
            return None

        # Find the policy and its stage
        policy_found = False
        target_stage = None

        for stage in ["input", "output"]:
            guardrail_key = f"custom_policy_{stage}"
            stage_key = f"{stage}_guardrails"

            if (stage_key in tenant_config and
                guardrail_key in tenant_config[stage_key] and
                "settings" in tenant_config[stage_key][guardrail_key]):

                policies = tenant_config[stage_key][guardrail_key]["settings"]["policies"]
                for i, policy in enumerate(policies):
                    if policy.get("policy_id") == policy_id:
                        # Validate updates
                        if "action" in updates:
                            valid_actions = ["pass", "warn", "redact", "block"]
                            if updates["action"] not in valid_actions:
                                raise ValueError(f"Invalid action. Must be one of: {valid_actions}")

                        # Format / definition: validate before mutating anything.
                        updates = dict(updates)
                        if "format" in updates or "sigma_rule" in updates:
                            format_given = "format" in updates
                            new_fmt = normalize_format(updates.get("format", policy.get("format")))
                            updates["format"] = new_fmt
                            if new_fmt == FORMAT_SIGMA:
                                if "sigma_rule" in updates:
                                    rule, text = _load_sigma_rule(updates["sigma_rule"])
                                    updates["sigma_rule"], updates["sigma_source"] = rule, text
                                elif not policy.get("sigma_rule"):
                                    raise ValueError("sigma_rule is required for a Sigma policy")
                            else:
                                if "sigma_rule" in updates and not format_given:
                                    raise ValueError(
                                        "sigma_rule given for a natural_language policy; "
                                        "set format to sigma")
                                if not (updates.get("prompt") or policy.get("prompt")):
                                    raise ValueError(
                                        "prompt is required for a natural_language policy")
                                for key in ("sigma_rule", "sigma_source"):
                                    updates.pop(key, None)
                                    policy.pop(key, None)

                        # Turning a policy on, or switching an enabled one to the
                        # other format, takes a slot under that format's cap.
                        will_enable = updates.get("enabled", _is_enabled(policy))
                        will_sigma = updates.get("format", policy.get("format")) == FORMAT_SIGMA
                        if will_enable and (not _is_enabled(policy) or will_sigma != _is_sigma(policy)):
                            _check_cap(policies, will_sigma, stage, exclude_id=policy_id)

                        # Apply updates
                        policy.update(updates)
                        policy["updated_at"] = datetime.utcnow().isoformat()
                        policy["updated_by"] = updated_by
                        policy["version"] = policy.get("version", 1) + 1

                        # Re-sort by priority
                        policies.sort(key=lambda p: p.get("priority", 100))

                        policy_found = True
                        target_stage = stage
                        break

            if policy_found:
                break

        if not policy_found:
            return None

        # Save updated config
        _persist_policy_stage(tenant_id, tenant_config, target_stage, updated_by)

        logger.info(f"Updated custom {target_stage} policy {policy_id} for tenant {tenant_id}")
        return get_custom_policy(tenant_id, policy_id, target_stage)

    except Exception as e:
        logger.error(f"Error updating custom policy {policy_id} for tenant {tenant_id}: {e}")
        raise


def delete_custom_policy(tenant_id: str, policy_id: str, deleted_by: str = "") -> bool:
    """Delete a custom policy."""
    try:
        # Get tenant config
        # A copy: the cached config must not change before the save does,
        # and version history compares the stored config with the new one.
        tenant_config = copy.deepcopy(get_tenant(tenant_id))
        if not tenant_config:
            return False

        # Find and remove the policy
        policy_found = False
        target_stage = None

        for stage in ["input", "output"]:
            guardrail_key = f"custom_policy_{stage}"
            stage_key = f"{stage}_guardrails"

            if (stage_key in tenant_config and
                guardrail_key in tenant_config[stage_key] and
                "settings" in tenant_config[stage_key][guardrail_key]):

                policies = tenant_config[stage_key][guardrail_key]["settings"]["policies"]
                for i, policy in enumerate(policies):
                    if policy.get("policy_id") == policy_id:
                        policies.pop(i)
                        policy_found = True
                        target_stage = stage
                        break

            if policy_found:
                break

        if not policy_found:
            return False

        # Save updated config
        _persist_policy_stage(tenant_id, tenant_config, target_stage, deleted_by)

        logger.info(f"Deleted custom {target_stage} policy {policy_id} for tenant {tenant_id}")
        return True

    except Exception as e:
        logger.error(f"Error deleting custom policy {policy_id} for tenant {tenant_id}: {e}")
        return False


def enable_custom_policy(tenant_id: str, policy_id: str, updated_by: str = "system") -> bool:
    """Enable a custom policy."""
    result = update_custom_policy(tenant_id, policy_id, {"enabled": True}, updated_by)
    return result is not None


def disable_custom_policy(tenant_id: str, policy_id: str, updated_by: str = "system") -> bool:
    """Disable a custom policy."""
    result = update_custom_policy(tenant_id, policy_id, {"enabled": False}, updated_by)
    return result is not None


def get_policy_stats(tenant_id: str) -> Dict:
    """Get statistics about tenant's custom policies."""
    try:
        all_policies = get_tenant_custom_policies(tenant_id, enabled_only=False)
        input_policies = get_tenant_custom_policies(tenant_id, enabled_only=False, stage="input")
        output_policies = get_tenant_custom_policies(tenant_id, enabled_only=False, stage="output")

        # Slots are used by enabled policies only (see _check_cap).
        nl_input = [p for p in input_policies if not _is_sigma(p) and _is_enabled(p)]
        nl_output = [p for p in output_policies if not _is_sigma(p) and _is_enabled(p)]
        sg_input = [p for p in input_policies if _is_sigma(p) and _is_enabled(p)]
        sg_output = [p for p in output_policies if _is_sigma(p) and _is_enabled(p)]
        cap = max_policies_per_stage()
        sigma_cap = sigma_max_policies_per_stage()
        stats = {
            "total_policies": len(all_policies),
            "enabled_policies": len([p for p in all_policies if p.get("enabled", True)]),
            "disabled_policies": len([p for p in all_policies if not p.get("enabled", True)]),
            "input_policies": len(input_policies),
            "output_policies": len(output_policies),
            # The per-stage cap applies to enabled natural-language policies.
            "max_allowed_per_stage": cap,
            "remaining_input_slots": max(0, cap - len(nl_input)),
            "remaining_output_slots": max(0, cap - len(nl_output)),
            "sigma_policies": len([p for p in all_policies if _is_sigma(p)]),
            "max_sigma_per_stage": sigma_cap,
            "remaining_sigma_input_slots": max(0, sigma_cap - len(sg_input)),
            "remaining_sigma_output_slots": max(0, sigma_cap - len(sg_output)),
            "actions": {}
        }

        # Count by action type
        for policy in all_policies:
            action = policy.get("action", "unknown")
            stats["actions"][action] = stats["actions"].get(action, 0) + 1

        return stats

    except Exception as e:
        logger.error(f"Error getting policy stats for tenant {tenant_id}: {e}")
        return {
            "total_policies": 0,
            "enabled_policies": 0,
            "disabled_policies": 0,
            "input_policies": 0,
            "output_policies": 0,
            "max_allowed_per_stage": max_policies_per_stage(),
            "remaining_input_slots": max_policies_per_stage(),
            "remaining_output_slots": max_policies_per_stage(),
            "actions": {}
        }


def validate_policy_prompt(prompt: str) -> Dict:
    """Validate that a policy prompt is well-formed."""
    try:
        validation_result = {
            "valid": True,
            "issues": [],
            "suggestions": []
        }

        # Basic validation checks
        if not prompt or not prompt.strip():
            validation_result["valid"] = False
            validation_result["issues"].append("Policy prompt cannot be empty")
            return validation_result

        if len(prompt) < 20:
            validation_result["issues"].append("Policy prompt is very short - consider adding more detail")

        if len(prompt) > 2000:
            validation_result["issues"].append("Policy prompt is very long - consider breaking into multiple policies")

        # Check for common patterns that might not work well with LLM evaluation
        problematic_patterns = [
            ("exact match", "contains exact phrases like"),
            ("regex", "uses regex patterns"),
            ("case sensitive", "requires case-sensitive matching")
        ]

        prompt_lower = prompt.lower()
        for pattern, description in problematic_patterns:
            if pattern in prompt_lower:
                validation_result["suggestions"].append(
                    f"Policy {description} - consider using more natural language descriptions"
                )

        return validation_result

    except Exception as e:
        logger.error(f"Error validating policy prompt: {e}")
        return {
            "valid": False,
            "issues": [f"Validation error: {str(e)}"],
            "suggestions": []
        }