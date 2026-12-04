"""Timestamps on the service's log lines (docs/specs/device-agent-074-diagnostics.md).

Before 0.7.4 agent.log had no times, so a customer's "502 for 30 minutes" could
not be matched to the log or to the Windows event log. The service entry (the
LaunchDaemon on macOS, the Windows service) wraps stdout and stderr so every
line starts with the local time and its offset:

    2026-12-04T12:15:23+05:30 votal-device-agent: running, ...
"""

from __future__ import annotations

import sys
import traceback
from datetime import datetime
from typing import Callable, TextIO


def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


class Timestamped:
    """A text stream that prefixes each line with a timestamp. Lines split
    across several writes get one prefix; several lines in one write get one
    each. Everything else (flush, encoding, fileno) is the wrapped stream's."""

    def __init__(self, stream: TextIO, clock: Callable[[], str] = _now):
        self._stream = stream
        self._clock = clock
        self._at_line_start = True

    @property
    def wrapped(self) -> TextIO:
        return self._stream

    def write(self, s: str) -> int:
        if not s:
            return 0
        out = []
        for part in s.splitlines(keepends=True):
            if self._at_line_start:
                out.append(self._clock() + " ")
            out.append(part)
            self._at_line_start = part.endswith(("\n", "\r"))
        self._stream.write("".join(out))
        return len(s)

    def writelines(self, lines) -> None:
        for line in lines:
            self.write(line)

    def __getattr__(self, name):
        return getattr(self._stream, name)


def install() -> None:
    """Wrap sys.stdout and sys.stderr (once; safe to call again)."""
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name)
        if stream is not None and not isinstance(stream, Timestamped):
            setattr(sys, name, Timestamped(stream))


def log_crash(exc: BaseException) -> None:
    """The service body raised: write it to the log before the process ends.
    On Windows pywin32 reports it only to the Application event log (Event
    7024, service-specific error 0x20000001), which customers rarely send."""
    try:
        print(f"votal-device-agent: service crashed: {exc!r}", file=sys.stderr, flush=True)
        traceback.print_exception(type(exc), exc, exc.__traceback__, file=sys.stderr)
        sys.stderr.flush()
    except Exception:
        pass
