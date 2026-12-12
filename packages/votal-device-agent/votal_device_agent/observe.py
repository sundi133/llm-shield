"""Observe mode: which sites this laptop visits that are not AI hosts
(docs/specs/unknown-ai-sites.md, task 4).

Off unless the tenant turned on unknown AI discovery for the device agent
(the signed bundle's `unknown_ai` section). Then the PAC sends every https
site to the agent. AI hosts are inspected as before; every other host is
relayed as a raw tunnel: the proxy reads only the host name of the CONNECT,
never decrypts (no certificate is minted for it) and never reads a body.
Plain http stays DIRECT, and the PAC keeps "; DIRECT" after the proxy so a
stopped agent never breaks browsing.

This module only counts host names. Dropped on the laptop, before anything
is sent: AI hosts and blocked hosts (handled by the proxy), IP addresses and
local names, the common-sites list from the bundle (search, Microsoft,
Google, banks, news and similar), and the tenant's exclusions. Once an hour
the heartbeat carries the 500 most visited of the rest, as
{"d": host, "n": count}: domain names and counts only.
"""
from __future__ import annotations

import ipaddress
import threading
import time
from typing import Callable, Iterable, Optional

REPORT_EVERY_S = 3600.0
MAX_REPORT = 500
MAX_TRACKED = 5000
_LOCAL_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".home", ".corp", ".arpa",
                   ".intranet", ".invalid")


def settings(policy: Optional[dict]) -> Optional[dict]:
    """The bundle's observe-mode section when it is on, else None."""
    s = (policy or {}).get("unknown_ai")
    return s if isinstance(s, dict) and s.get("enabled") is True else None


def _parents(host: str) -> Iterable[str]:
    labels = host.split(".")
    for i in range(len(labels) - 1):
        yield ".".join(labels[i:])


class Tally:
    def __init__(self, common: Iterable[str] = (), excludes: Iterable[str] = (),
                 clock: Callable[[], float] = time.time):
        self.common = frozenset(str(d).lower() for d in common)
        self.excludes = frozenset(str(d).lower().lstrip("*.") for d in excludes)
        self.clock = clock
        self._counts: dict[str, int] = {}
        self._lock = threading.Lock()
        self._last_report = clock()
        self.dropped = 0

    def update(self, common: Iterable[str], excludes: Iterable[str]) -> None:
        self.common = frozenset(str(d).lower() for d in common)
        self.excludes = frozenset(str(d).lower().lstrip("*.") for d in excludes)

    def keeps(self, host: str) -> bool:
        h = (host or "").strip().lower().rstrip(".")
        if not h or "." not in h or h.endswith(_LOCAL_SUFFIXES):
            return False
        try:
            ipaddress.ip_address(h.strip("[]"))
            return False
        except ValueError:
            pass
        return not any(p in self.common or p in self.excludes for p in _parents(h))

    def see(self, host: str) -> None:
        """Count one connection to `host` (the proxy calls this on CONNECT)."""
        h = (host or "").strip().lower().rstrip(".")
        if not self.keeps(h):
            return
        with self._lock:
            if h in self._counts:
                self._counts[h] += 1
            elif len(self._counts) < MAX_TRACKED:
                self._counts[h] = 1
            else:
                self.dropped += 1

    def due(self) -> bool:
        return self.clock() - self._last_report >= REPORT_EVERY_S

    def take(self) -> list[dict]:
        """The report for this hour (most visited first) and a fresh count."""
        with self._lock:
            counts, self._counts = self._counts, {}
            self._last_report = self.clock()
        top = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:MAX_REPORT]
        return [{"d": h, "n": n} for h, n in top]

    def put_back(self, report: list[dict]) -> None:
        """A heartbeat that did not reach Shield: count these again next hour."""
        with self._lock:
            for item in report:
                h, n = item.get("d"), int(item.get("n") or 0)
                if h and (h in self._counts or len(self._counts) < MAX_TRACKED):
                    self._counts[h] = self._counts.get(h, 0) + n
