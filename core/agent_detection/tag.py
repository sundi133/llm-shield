"""The tag file, its version, SRI hash and install snippet (spec sections 2.3
and 11). One source of truth for the collector's /shs.js, the release script's
check and the portal's Tag page.
"""

from __future__ import annotations

import base64
import functools
import hashlib
import html
import pathlib
import re

PATH = pathlib.Path(__file__).resolve().parents[2] / "static" / "agent-detection" / "shs.js"
MAX_BYTES = 17 * 1024           # raised from 15 KB for tag 1.5.0 (spec tasks 1-3)
_VERSION_RE = re.compile(r"@version (\d+\.\d+\.\d+)")


@functools.lru_cache(maxsize=1)
def source() -> bytes:
    return PATH.read_bytes()


def version(src: bytes | None = None) -> str:
    m = _VERSION_RE.search((src or source())[:400].decode("utf-8", "replace"))
    if not m:
        raise ValueError("shs.js has no @version x.y.z in its first comment")
    return m.group(1)


def sri(src: bytes | None = None) -> str:
    return "sha384-" + base64.b64encode(hashlib.sha384(src or source()).digest()).decode()


def filename(src: bytes | None = None) -> str:
    return f"shs-{version(src)}.js"


# Released versions the collector still serves by name after a newer release,
# frozen byte for byte, so pages pinning their SRI hash keep loading until the
# owner copies the new snippet. Remove an entry (and its file) after its date.
LEGACY = {"shs-1.2.0.js": "2027-01-15", "shs-1.3.0.js": "2027-01-16", "shs-1.4.0.js": "2027-01-16"}


@functools.lru_cache(maxsize=None)
def legacy_source(name: str) -> bytes:
    if name not in LEGACY:
        raise KeyError(name)
    return PATH.with_name(name).read_bytes()


def snippet(site_key: str, tag_base: str, collector: str = "", consent: str = "none") -> str:
    """The <script> line a customer pastes. `tag_base` is where released
    files live (our CDN, or the collector for self-hosting)."""
    attrs = [f'src="{html.escape(tag_base.rstrip("/") + "/" + filename())}"',
             f'integrity="{sri()}"', 'crossorigin="anonymous"',
             f'data-site="{html.escape(site_key)}"']
    if collector:
        attrs.append(f'data-collector="{html.escape(collector.rstrip("/"))}"')
    if consent == "required":
        attrs.append('data-consent="required"')
    return "<script " + " ".join(attrs) + " async></script>"
