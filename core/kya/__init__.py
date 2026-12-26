"""Know Your Agent (docs/specs/know-your-agent.md).

Task 1: an operator registry (`registry`) and a Web Bot Auth verifier
(`verify`). The collector stamps every signed request it receives with the
verification result; nothing here is on the guard path.
"""

import os


def enabled() -> bool:
    """SHIELD_KYA (default on). Off: requests keep today's unverified stamp."""
    return (os.environ.get("SHIELD_KYA", "on") or "on").strip().lower() not in ("off", "0", "false", "no")
