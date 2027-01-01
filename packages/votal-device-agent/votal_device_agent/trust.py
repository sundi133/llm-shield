"""Which policy the agent enforces, and why (spec §7 "Bundle trust").

  verified   the bundle's signature checks against the key MDM pinned, it is for
             this tenant and fleet, and it has not expired
  grace      verified but expired less than `grace_s` ago: still used, reported
             as stale_bundle
  fallback   no bundle, one that does not verify, one expired past grace, or an
             older version than one already accepted: the MDM-shipped fallback
             (secrets only), or the built-in one below

Never an older bundle: the highest bundle_version ever accepted is kept on
disk, and a lower one is refused (a replay of a looser policy). Time is the
later of the device clock and the last time Shield's own clock was seen, so
winding the laptop's clock back does not extend a bundle.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from votal_device_agent._deps import BundleError, verify_bundle

# Only what a leak of cannot wait: credentials with a recognisable shape.
# Redacted, not blocked: with no tenant policy the agent should protect without
# breaking anyone's work.
# Held equal to icap.config.DEFAULT_AI_HOSTS by a test.
DEFAULT_AI_HOSTS = (
    "chatgpt.com", "claude.ai", "gemini.google.com", "copilot.microsoft.com",
    "copilot.com", "copilot.cloud.microsoft", "perplexity.ai", "grok.com", "deepseek.com", "meta.ai", "poe.com",
    "openai.com", "anthropic.com", "generativelanguage.googleapis.com",
    "githubcopilot.com", "api.cohere.ai", "mistral.ai", "api.groq.com",
    "api.x.ai", "openrouter.ai", "oaiusercontent.com", "oaistatic.com",
)

BUILTIN_FALLBACK = {
    "mode": "enforce",
    "ai_hosts": list(DEFAULT_AI_HOSTS),
    "rules": [
        {"id": "fallback-aws-access-key", "regex": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
         "action": "redact", "severity": "critical"},
        {"id": "fallback-private-key",
         "regex": r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]*?-----END "
                  r"(?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
         "action": "redact", "severity": "critical"},
        {"id": "fallback-github-token", "regex": r"\bgh[pousr]_[A-Za-z0-9]{36,}\b",
         "action": "redact", "severity": "critical"},
        {"id": "fallback-slack-token", "regex": r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b",
         "action": "redact", "severity": "critical"},
        {"id": "fallback-stripe-live", "regex": r"\b[sr]k_live_[A-Za-z0-9]{20,}\b",
         "action": "redact", "severity": "critical"},
    ],
    "blocklists": [],
    # Built-in financial detectors, monitor only: with no bundle the laptop
    # records findings but changes no traffic
    # (docs/specs/builtin-financial-patterns-decoded-pii.md).
    "detectors": {"schema": 1, "decode": True, "ignore_test_values": False, "items": [
        {"id": "card_number", "action": "monitor", "severity": "high"},
        {"id": "iban", "action": "monitor", "severity": "high"},
        {"id": "aba_routing", "action": "monitor", "severity": "medium"},
        {"id": "swift_bic", "action": "monitor", "severity": "low"},
        {"id": "bank_account", "action": "monitor", "severity": "medium"},
        {"id": "us_ssn", "action": "monitor", "severity": "high"},
    ]},
    "fail_mode": "allow",
}

REQUIRED = ("mode", "ai_hosts", "rules", "thresholds", "enforcement", "fail_mode")


@dataclass
class Trust:
    status: str                        # verified | grace | fallback
    policy: dict
    reason: str = ""
    header: dict = field(default_factory=dict)

    @property
    def state(self) -> str:
        """The heartbeat state this trust implies."""
        return {"verified": "ok", "grace": "stale_bundle"}.get(self.status, "no_bundle")

    @property
    def bundle_version(self) -> Optional[int]:
        return self.header.get("bundle_version")


ASSIGNMENT_KIND = "fleet_assignment"


class TrustStore:
    """Files in the agent's state directory:

      bundle.json        the last verified bundle
      trust_state.json   {max_bundle_version, last_server_time, max_assignment_version}
      assignment.json    the last verified fleet assignment, when the portal moved
                         this laptop (docs/specs/device-fleet-reassign.md)
      fallback.json      optional, installed by MDM (secrets-only rules)

    `fleet` is the fleet whose bundles this laptop takes: the install's
    (`initial_fleet`) until a verified assignment names another. While a move
    is on its way, `from_fleet` is the fleet it had, whose bundle stays good
    until the new fleet's bundle verifies, so a move never opens a gap.
    """

    def __init__(self, state_dir: str | Path, *, tenant_id: str, fleet: str,
                 pinned_key_hex: str, fallback_path: Optional[str | Path] = None):
        self.dir = Path(state_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.bundle_path = self.dir / "bundle.json"
        self.state_path = self.dir / "trust_state.json"
        self.assignment_path = self.dir / "assignment.json"
        self.fallback_path = Path(fallback_path) if fallback_path else self.dir / "fallback.json"
        self.tenant_id, self.fleet, self.pinned = tenant_id, fleet, pinned_key_hex
        self.initial_fleet = fleet
        self.from_fleet: Optional[str] = None

    # ── persisted state ────────────────────────────────────────────────

    def _state(self) -> dict:
        try:
            return json.loads(self.state_path.read_text())
        except (OSError, ValueError):
            return {}

    def _save_state(self, **changes) -> None:
        s = {**self._state(), **changes}
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(s))
        os.replace(tmp, self.state_path)

    def observe_server_time(self, t: float) -> None:
        if t > float(self._state().get("last_server_time", 0)):
            self._save_state(last_server_time=int(t))

    def now(self) -> int:
        return int(max(time.time(), float(self._state().get("last_server_time", 0))))

    # ── checking ───────────────────────────────────────────────────────

    def check(self, bundle: dict) -> tuple[dict, dict]:
        """(policy, header) for a bundle that verifies (expired or not) and is not
        older than one already accepted. Raises BundleError."""
        # This laptop's fleet, or the one it is moving from while the move is
        # on its way. Any other fleet is checked against ours, and fails.
        named = (bundle.get("header") or {}).get("fleet_id") if isinstance(bundle, dict) else None
        expect = named if named and named == self.from_fleet else self.fleet
        policy = verify_bundle(bundle, public_key_hex=self.pinned, expect_tenant=self.tenant_id,
                               expect_fleet=expect, now=self.now(), allow_expired=True)
        if "kind" in policy:
            # A fleet assignment, or any other signed document that is not a
            # policy: never enforced as one.
            raise BundleError(f"a signed {str(policy['kind'])[:40]!r} is not a policy bundle")
        header = bundle["header"]
        version = int(header.get("bundle_version", 0))
        highest = int(self._state().get("max_bundle_version", 0))
        if version < highest:
            raise BundleError(f"bundle version {version} is older than {highest}, already "
                              f"accepted: refusing a rollback")
        missing = [k for k in REQUIRED if k not in policy]
        if missing:
            raise BundleError(f"bundle policy lacks {', '.join(missing)}")
        return policy, header

    def accept(self, bundle: dict) -> dict:
        """Verify and store a bundle downloaded from Shield. Raises BundleError;
        a bundle that does not verify is never written."""
        _policy, header = self.check(bundle)
        tmp = self.bundle_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(bundle))
        os.replace(tmp, self.bundle_path)
        self._save_state(max_bundle_version=max(int(header["bundle_version"]),
                                                int(self._state().get("max_bundle_version", 0))))
        if header.get("fleet_id") == self.fleet and self.from_fleet is not None:
            self.from_fleet = None                  # the move is done
            self._write_assignment(moving_from=None)
        return header

    # ── fleet moves (docs/specs/device-fleet-reassign.md §4.3, §4.5) ──────

    def check_assignment(self, signed: dict, device_id: str) -> dict:
        """The assignment's policy {kind, device_id, fleet, from_fleet} when it
        is signed by the pinned key for this tenant, for this device, unexpired,
        and not older than the last one applied. Raises BundleError."""
        if not isinstance(signed, dict) or not isinstance(signed.get("header"), dict):
            raise BundleError("not a signed assignment")
        named = signed["header"].get("fleet_id")
        if not isinstance(named, str) or not named:
            raise BundleError("the assignment names no fleet")
        policy = verify_bundle(signed, public_key_hex=self.pinned, expect_tenant=self.tenant_id,
                               expect_fleet=named, now=self.now(), allow_expired=False)
        if policy.get("kind") != ASSIGNMENT_KIND:
            raise BundleError("not a fleet assignment")
        if not device_id or policy.get("device_id") != device_id:
            raise BundleError("the assignment is for another device")
        if policy.get("fleet") != named:
            raise BundleError("the assignment's fleet and its signed header differ")
        version = int(signed["header"].get("bundle_version", 0))
        last = int(self._state().get("max_assignment_version", 0))
        # The version is the time of the move, so the same version is the same
        # move: fine again (a reinstall gets it back for its new device id).
        # Only an older one is a replay.
        if version < last:
            raise BundleError(f"assignment version {version} is not newer than {last}, "
                              f"already applied: refusing a replay")
        return policy

    def apply_assignment(self, signed: dict, device_id: str) -> Optional[str]:
        """Take a verified assignment. Returns the fleet moved from, or None when
        it names the fleet already in force. Raises BundleError (nothing changes)."""
        policy = self.check_assignment(signed, device_id)
        version = int(signed["header"]["bundle_version"])
        new = policy["fleet"]
        # The file first, then the version mark: a crash between the two leaves
        # a file restore_assignment ignores, and the next fetch is still newer.
        if new == self.fleet:
            self._write_assignment(signed=signed, device_id=device_id, moving_from=self.from_fleet)
            self._save_state(max_assignment_version=version)
            return None
        # The bundle on disk is the fleet in force now; it stays good until the
        # new fleet's verifies. Moved twice while offline, it is still ours, not
        # the assignment's from_fleet, that is kept.
        before = self.fleet
        if self._disk_bundle_fleet() == before:
            self.from_fleet = before
        self.fleet = new
        if self.from_fleet == new:
            self.from_fleet = None                  # moved back before the move landed
        self._write_assignment(signed=signed, device_id=device_id, moving_from=self.from_fleet)
        self._save_state(max_assignment_version=version)
        try:
            (self.dir / "bundle.etag").unlink()     # never a 304 for another fleet's bundle
        except FileNotFoundError:
            pass
        return before

    def restore_assignment(self, device_id: str) -> None:
        """At start: the fleet an earlier verified assignment put this laptop in.
        Checked again (signature, tenant, device, the version last applied);
        anything off leaves the install's fleet."""
        try:
            saved = json.loads(self.assignment_path.read_text())
            signed = saved["signed"]
            policy = verify_bundle(signed, public_key_hex=self.pinned,
                                   expect_tenant=self.tenant_id,
                                   expect_fleet=signed["header"]["fleet_id"],
                                   now=self.now(), allow_expired=True)
        except (OSError, ValueError, KeyError, TypeError, BundleError):
            return
        if policy.get("kind") != ASSIGNMENT_KIND or not device_id \
                or policy.get("device_id") != device_id or saved.get("device_id") != device_id \
                or int(signed["header"].get("bundle_version", 0)) \
                != int(self._state().get("max_assignment_version", 0)):
            return
        self.fleet = policy["fleet"]
        moving = saved.get("moving_from")
        self.from_fleet = moving if isinstance(moving, str) and moving != self.fleet else None

    def clear_assignment(self) -> None:
        """Back to the install's fleet (enrolled again with no move on record)."""
        self.fleet, self.from_fleet = self.initial_fleet, None
        try:
            self.assignment_path.unlink()
        except FileNotFoundError:
            pass

    def _write_assignment(self, **changes) -> None:
        try:
            saved = json.loads(self.assignment_path.read_text())
        except (OSError, ValueError):
            saved = {}
        saved.update(changes)
        if "signed" not in saved:
            return
        tmp = self.assignment_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(saved))
        os.replace(tmp, self.assignment_path)

    def _disk_bundle_fleet(self) -> Optional[str]:
        try:
            return json.loads(self.bundle_path.read_text())["header"]["fleet_id"]
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def load(self) -> Trust:
        """The policy to enforce right now."""
        try:
            bundle = json.loads(self.bundle_path.read_text())
        except FileNotFoundError:
            return self._fallback("no bundle yet")
        except (OSError, ValueError) as e:
            return self._fallback(f"bundle unreadable: {e}")
        try:
            policy, header = self.check(bundle)
        except (BundleError, KeyError, TypeError, ValueError) as e:
            return self._fallback(f"bundle refused: {e}")
        now = self.now()
        expires = int(header.get("expires_at", 0))
        if now < expires:
            return Trust("verified", policy, "", header)
        grace = int(policy.get("grace_s", 0))
        if now < expires + grace:
            return Trust("grace", policy,
                         f"bundle expired {(now - expires) // 3600} h ago; grace ends in "
                         f"{(expires + grace - now) // 3600} h", header)
        return self._fallback(f"bundle expired {(now - expires) // 3600} h ago, past its "
                              f"{grace // 3600} h grace")

    def _fallback(self, reason: str) -> Trust:
        policy = dict(BUILTIN_FALLBACK)
        try:
            shipped = json.loads(self.fallback_path.read_text())
            if isinstance(shipped, dict) and isinstance(shipped.get("rules"), list):
                policy = {**policy, **{k: shipped[k] for k in ("rules", "blocklists", "mode",
                                                                "fail_mode", "ai_hosts")
                                       if k in shipped}}
                reason += "; using the MDM fallback rules"
            else:
                reason += "; using the built-in fallback rules"
        except (OSError, ValueError):
            reason += "; using the built-in fallback rules"
        return Trust("fallback", policy, reason, {})
