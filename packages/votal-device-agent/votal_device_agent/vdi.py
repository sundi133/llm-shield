"""Pooled VDI images (docs/specs/vdi-multi-session.md §3, §6, §7).

Set by MSI properties baked into the golden image:

  VDIPOOL=<name>      this image's clones are seats of pool <name>: enrolment
                      sends {"vdi": {"pool", "persistent"}} and Shield keys a
                      non-persistent seat on pool + hostname
  VDIPERSISTENT=1     persistent desktops (default 0 with VDIPOOL): Shield
                      keeps the serial rule
  ENROLLATBOOT=1      do not enrol the image itself: the first host this
                      agent starts on is remembered as the image, and only a
                      host with another name (a clone) enrols

Two small files in the state folder, neither a secret:

  vdi_image.json  {"hostname"}  the golden image's host name (ENROLLATBOOT)
  vdi_seat.json   {"hostname"}  the host a non-persistent seat's key was issued
                                to; a key found on another host was baked into
                                the image and is dropped, so the clone enrols
                                as its own seat
"""

from __future__ import annotations

import json
import os
import platform
from pathlib import Path
from typing import Optional

IMAGE_FILE = "vdi_image.json"
SEAT_FILE = "vdi_seat.json"


def hostname() -> str:
    return (platform.node() or "").strip().lower()


def _read(path: Path) -> Optional[str]:
    try:
        h = json.loads(path.read_text()).get("hostname")
    except (OSError, ValueError, AttributeError):
        return None
    return h.strip().lower() if isinstance(h, str) and h.strip() else None


def _write(path: Path, host: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps({"hostname": host}))
    os.replace(tmp, path)


def enrol_body(cfg) -> Optional[dict]:
    """The enrolment's `vdi` object, or None for a laptop."""
    pool = getattr(cfg, "vdi_pool", "") or ""
    if not pool:
        return None
    return {"pool": pool, "persistent": bool(getattr(cfg, "vdi_persistent", False))}


def deferred(cfg, host: Optional[str] = None) -> bool:
    """ENROLLATBOOT: True while this is the golden image. The first host seen
    is recorded as the image; a different host name is a clone."""
    if not getattr(cfg, "enroll_at_boot", False):
        return False
    host = (host if host is not None else hostname()).strip().lower()
    path = Path(cfg.state_dir) / IMAGE_FILE
    image = _read(path)
    if image is None:
        try:
            _write(path, host)
        except OSError:
            return False                # cannot remember the image: enrol as before
        return True
    return image == host


def note_seat(cfg, host: Optional[str] = None) -> None:
    """After a non-persistent seat enrols: the host its key belongs to."""
    if not getattr(cfg, "vdi_pool", "") or getattr(cfg, "vdi_persistent", False):
        return
    try:
        _write(Path(cfg.state_dir) / SEAT_FILE, (host if host is not None else hostname()))
    except OSError:
        pass


def baked_key(cfg, has_creds: bool, host: Optional[str] = None) -> bool:
    """True when a non-persistent seat holds a key issued to another host (or
    to no recorded host): the key came with the image and must be dropped."""
    if not has_creds or not getattr(cfg, "vdi_pool", "") or getattr(cfg, "vdi_persistent", False):
        return False
    seat = _read(Path(cfg.state_dir) / SEAT_FILE)
    host = (host if host is not None else hostname()).strip().lower()
    return seat != host
