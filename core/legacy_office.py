"""Text from Office 97-2003 files: .doc, .xls, .ppt (NDML RFP AG-10/11).

These are OLE compound files (MS-CFB). Their text lives in one main stream:
WordDocument (.doc), Workbook or Book (.xls), PowerPoint Document (.ppt),
stored as runs of 8-bit or UTF-16LE characters. For screening, the runs are
enough: no layout, no formulas, no tracked-change history. This reads the
container with no extra library (the FAT and, for streams under 4 KB, the
mini stream) and pulls readable runs from the main stream. A file whose container cannot be read falls back to the same
scan over the raw bytes, so a damaged file still gets its visible text
checked. Never raises; bounded by the caller's max_chars and by the size
Shield already accepts for /guardrails/file.

Encrypted files are reported as such: there is no text to read.
"""
from __future__ import annotations

import re
import struct
from typing import Optional

MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
MAIN_STREAMS = {"doc": ("WordDocument",), "xls": ("Workbook", "Book"),
                "ppt": ("PowerPoint Document",)}
CONTENT_TYPES = {"application/msword": "doc", "application/vnd.ms-excel": "xls",
                 "application/vnd.ms-powerpoint": "ppt"}
ENCRYPTION_STREAMS = ("EncryptionInfo", "EncryptedPackage")

_FREE, _END = 0xFFFFFFFF, 0xFFFFFFFE
_MAX_SECTORS = 1 << 20

# Readable runs: UTF-16LE (Latin-1 range plus common punctuation and
# whitespace) of 4+ characters, and 8-bit runs of 6+ characters.
_U16 = re.compile(rb"(?:[\x09\x0a\x0d\x20-\x7e\xa0-\xff]\x00){4,}")
_A8 = re.compile(rb"[\x09\x0a\x0d\x20-\x7e]{6,}")
_LETTER = re.compile(r"[A-Za-z0-9]")


def kind_for(filename: str, content_type: str) -> Optional[str]:
    ext = (filename.rsplit(".", 1)[-1] if "." in (filename or "") else "").lower()
    if ext in MAIN_STREAMS:
        return ext
    return CONTENT_TYPES.get((content_type or "").split(";")[0].strip().lower())


def is_ole(data: bytes) -> bool:
    return data[:8] == MAGIC


class _CFB:
    def __init__(self, data: bytes):
        if len(data) < 512 or not is_ole(data):
            raise ValueError("not an OLE compound file")
        self.data = data
        shift = struct.unpack_from("<H", data, 30)[0]
        if shift not in (9, 12):
            raise ValueError("bad sector size")
        self.ss = 1 << shift
        n_fat, first_dir = struct.unpack_from("<I", data, 44)[0], struct.unpack_from("<I", data, 48)[0]
        first_difat, n_difat = struct.unpack_from("<I", data, 68)[0], struct.unpack_from("<I", data, 72)[0]
        fat_sectors = [s for s in struct.unpack_from("<109I", data, 76) if s not in (_FREE, _END)]
        s, hops = first_difat, 0
        while s not in (_FREE, _END) and hops < n_difat + 1 and len(fat_sectors) < n_fat:
            words = struct.unpack_from(f"<{self.ss // 4}I", self._sector(s))
            fat_sectors += [w for w in words[:-1] if w not in (_FREE, _END)]
            s, hops = words[-1], hops + 1
        fat = []
        for fs in fat_sectors[:n_fat]:
            fat += struct.unpack_from(f"<{self.ss // 4}I", self._sector(fs))
        self.fat = fat
        self.entries = self._directory(first_dir)
        self._mini_first = struct.unpack_from("<I", data, 60)[0]
        self._mini_cutoff = struct.unpack_from("<I", data, 56)[0] or 4096

    def _sector(self, n: int) -> bytes:
        off = (n + 1) * self.ss
        if n >= _MAX_SECTORS or off >= len(self.data):
            raise ValueError("sector out of range")
        return self.data[off:off + self.ss]

    def _chain(self, start: int, limit_bytes: Optional[int] = None) -> bytes:
        out, s, seen = [], start, set()
        while s not in (_FREE, _END):
            if s in seen or s >= len(self.fat):
                break                                    # a loop or a broken chain: stop here
            seen.add(s)
            out.append(self._sector(s))
            if limit_bytes is not None and len(out) * self.ss >= limit_bytes:
                break
            s = self.fat[s]
        return b"".join(out)

    def _directory(self, first: int) -> dict:
        raw = self._chain(first)
        entries = {}
        for off in range(0, len(raw) - 127, 128):
            e = raw[off:off + 128]
            name_len = struct.unpack_from("<H", e, 64)[0]
            kind = e[66]
            if kind not in (1, 2, 5) or not 2 <= name_len <= 64:
                continue
            name = e[:name_len - 2].decode("utf-16-le", errors="replace")
            start, size = struct.unpack_from("<I", e, 116)[0], struct.unpack_from("<Q", e, 120)[0]
            entries.setdefault(name, (kind, start, size))
        return entries

    def stream(self, name: str, max_bytes: int) -> Optional[bytes]:
        e = self.entries.get(name)
        if e is None or e[0] != 2 or not e[2]:
            return None
        size = min(int(e[2]), max_bytes)
        if e[2] >= self._mini_cutoff:
            return self._chain(e[1], size)[:size]
        return self._mini(e[1], size)

    def _mini(self, start: int, size: int) -> Optional[bytes]:
        """A small stream: 64-byte sectors inside the root entry's stream,
        chained by the mini FAT."""
        root = self.entries.get("Root Entry")
        if root is None or self._mini_first in (_FREE, _END):
            return None
        minifat_raw = self._chain(self._mini_first)
        minifat = struct.unpack_from(f"<{len(minifat_raw) // 4}I", minifat_raw)
        container = self._chain(root[1], int(root[2]))
        out, s, seen = [], start, set()
        while s not in (_FREE, _END) and s < len(minifat) and s not in seen and len(out) * 64 < size:
            seen.add(s)
            out.append(container[s * 64:(s + 1) * 64])
            s = minifat[s]
        return b"".join(out)[:size] or None


def _runs(raw: bytes, max_chars: int) -> str:
    """Readable runs in file order, UTF-16LE first where both match."""
    found = []
    for m in _U16.finditer(raw):
        found.append((m.start(), m.group().decode("utf-16-le", errors="ignore")))
    covered = sorted((a, a + 2 * len(t)) for a, t in found)
    for m in _A8.finditer(raw):
        a = m.start()
        if any(lo <= a < hi for lo, hi in covered):
            continue
        found.append((a, m.group().decode("latin-1")))
    found.sort()
    out, total = [], 0
    for _a, t in found:
        t = " ".join(t.split())
        if len(t) < 4 or not _LETTER.search(t):
            continue
        out.append(t)
        total += len(t) + 1
        if total >= max_chars:
            break
    return "\n".join(out)[:max_chars]


def extract(data: bytes, kind: str, max_chars: int) -> tuple[str, Optional[str]]:
    """(text, note) for a .doc, .xls or .ppt. note is None when the main
    stream was read, else says what happened."""
    budget = max(4096, max_chars * 4)
    if not is_ole(data):
        return _runs(data[:budget * 2], max_chars), "not an Office 97-2003 file; visible text scanned"
    try:
        cfb = _CFB(data)
    except (ValueError, struct.error, IndexError):
        return _runs(data[:budget * 2], max_chars), "damaged Office 97-2003 file; visible text scanned"
    if any(n in cfb.entries for n in ENCRYPTION_STREAMS):
        return "", "encrypted Office file: content not screenable"
    for name in MAIN_STREAMS.get(kind, ()):
        try:
            raw = cfb.stream(name, budget)
        except (ValueError, struct.error, IndexError):
            raw = None
        if raw:
            return _runs(raw, max_chars), None
    for names in MAIN_STREAMS.values():                  # a .doc saved as .xls, and similar
        for name in names:
            try:
                raw = cfb.stream(name, budget)
            except (ValueError, struct.error, IndexError):
                raw = None
            if raw:
                return _runs(raw, max_chars), None
    return _runs(data[:budget * 2], max_chars), "no main document stream; visible text scanned"
