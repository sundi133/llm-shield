"""Reading zip and tar uploads for /guardrails/file (data plane).

docs/specs/github-account-restriction-and-code-uploads.md, part B. An archive
used to get a filename-only screen and pass, which is exactly how a private
repository leaves as `repo.zip`. Now its file list, the git remotes in any
`.git/config`, and the text of its readable entries are screened like any
other upload.

Everything is read in memory, never written to disk, and stops at fixed
limits checked before data is read: entries, total and per-entry uncompressed
size, and a compression ratio cap (zip bombs). Nested archives are listed by
name, not opened. Escape hatch: SHIELD_FILE_ARCHIVES=off restores the old
filename-only screen.

The result also goes to the source_code_protection guardrail through
guardrails.base.request_upload(), so it can block an archive that could not
be fully read (encrypted, over a limit) or that holds a .git directory.
"""

from __future__ import annotations

import io
import os
import re
import tarfile
import zipfile
from dataclasses import dataclass, field
from typing import Callable, Optional

MAX_ENTRIES = 2000
MAX_TOTAL_BYTES = 50 * 1024 * 1024
MAX_ENTRY_BYTES = 2 * 1024 * 1024
MAX_RATIO = 100
#: File-list lines included in the screened text, so a huge listing cannot
#: crowd out every entry's content.
MAX_LISTED = 300
MAX_REMOTES = 20

ARCHIVE_EXTS = ("zip", "jar", "tar", "tgz", "gz")
_ZIP_TYPES = ("application/zip", "application/x-zip-compressed", "application/java-archive")
_TAR_TYPES = ("application/x-tar", "application/gzip", "application/x-gzip",
              "application/x-compressed-tar", "application/x-gtar")
_NESTED = (".zip", ".jar", ".tar", ".tgz", ".tar.gz", ".gz", ".7z", ".rar", ".bz2", ".xz")

_REMOTE_RE = re.compile(r"^\s*url\s*=\s*(\S+)\s*$", re.MULTILINE)


def enabled() -> bool:
    return os.environ.get("SHIELD_FILE_ARCHIVES", "on").strip().lower() not in ("0", "off", "false", "no")


def is_archive(filename: str, content_type: str) -> bool:
    """By the name's extension; by the content type only when the name has
    none (a .docx or .xlsx is a zip too, and some clients say so)."""
    name = (filename or "").lower()
    if name.endswith(tuple("." + e for e in ARCHIVE_EXTS)):
        return True
    if "." in name.rsplit("/", 1)[-1]:
        return False
    ctype = (content_type or "").lower().split(";")[0].strip()
    return ctype in _ZIP_TYPES or ctype in _TAR_TYPES


@dataclass
class ArchiveRead:
    """What was found in one archive."""
    kind: str = ""                         # "zip" | "tar"
    entries: int = 0
    names: list = field(default_factory=list)
    git: bool = False                      # holds a .git/ directory
    remotes: list = field(default_factory=list)
    complete: bool = True                  # every entry was looked at
    encrypted: bool = False
    reasons: list = field(default_factory=list)   # why it is not complete

    def stop(self, why: str) -> None:
        self.complete = False
        if why not in self.reasons:
            self.reasons.append(why)

    def info(self) -> dict:
        return {"archive": self.kind, "entries": self.entries, "git": self.git,
                "remotes": list(self.remotes), "complete": self.complete,
                "encrypted": self.encrypted, "reasons": list(self.reasons)}


def _is_git_path(name: str) -> bool:
    parts = name.replace("\\", "/").split("/")
    return ".git" in parts[:-1] or name.rstrip("/").endswith("/.git") or name.rstrip("/") == ".git"


def _is_git_config(name: str) -> bool:
    n = name.replace("\\", "/")
    return n == ".git/config" or n.endswith("/.git/config")


def _text_of(name: str, data: bytes, textlike: Callable[[str], bool]) -> Optional[str]:
    if _is_git_config(name):
        return data.decode("utf-8", errors="replace")
    if not textlike(name):
        return None
    if b"\x00" in data[:4096]:
        return None   # binary despite its name
    return data.decode("utf-8", errors="replace")


def read_archive(filename: str, content_type: str, data: bytes, max_chars: int,
                 textlike: Callable[[str], bool]) -> tuple[str, ArchiveRead]:
    """The text to screen for one archive, and what was found. Never raises:
    an archive that cannot be opened comes back not complete."""
    found = ArchiveRead()
    chunks: list[str] = []
    budget = [max_chars]

    def add_text(name: str, text: str) -> None:
        if budget[0] <= 0:
            return
        piece = f"\n--- {name}\n{text}"[: budget[0]]
        chunks.append(piece)
        budget[0] -= len(piece)

    def entry(name: str, size: int, read: Callable[[], bytes], compressed: Optional[int]) -> bool:
        """One archive member. False stops the walk."""
        found.entries += 1
        if found.entries > MAX_ENTRIES:
            found.entries -= 1
            found.stop(f"more than {MAX_ENTRIES} entries")
            return False
        if len(found.names) < MAX_LISTED:
            found.names.append(name)
        if _is_git_path(name):
            found.git = True
        if name.lower().endswith(_NESTED):
            found.stop("contains a nested archive, not opened")
            return True
        if size > MAX_ENTRY_BYTES:
            found.stop(f"an entry is larger than {MAX_ENTRY_BYTES // (1024 * 1024)} MB")
            return True
        if compressed is not None and compressed > 0 and size / compressed > MAX_RATIO:
            found.stop("an entry is compressed more than 100:1 (possible zip bomb)")
            return True
        total[0] += size
        if total[0] > MAX_TOTAL_BYTES:
            found.stop(f"more than {MAX_TOTAL_BYTES // (1024 * 1024)} MB uncompressed")
            return False
        if not (_is_git_config(name) or textlike(name)):
            return True
        if budget[0] <= 0 and not _is_git_config(name):
            return True
        body = read()[:MAX_ENTRY_BYTES]
        text = _text_of(name, body, textlike)
        if text is None:
            return True
        if _is_git_config(name):
            for url in _REMOTE_RE.findall(text):
                if url not in found.remotes and len(found.remotes) < MAX_REMOTES:
                    found.remotes.append(url)
        add_text(name, text)
        return True

    total = [0]
    try:
        if zipfile.is_zipfile(io.BytesIO(data)):
            found.kind = "zip"
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for info in z.infolist():
                    if info.is_dir():
                        if _is_git_path(info.filename + "x"):
                            found.git = True
                        continue
                    if info.flag_bits & 0x1:
                        found.encrypted = True
                        found.entries += 1
                        if len(found.names) < MAX_LISTED:
                            found.names.append(info.filename)
                        if _is_git_path(info.filename):
                            found.git = True
                        found.stop("encrypted archive, content not screenable")
                        continue
                    if not entry(info.filename, info.file_size,
                                 lambda i=info: _zip_read(z, i), info.compress_size):
                        break
        else:
            found.kind = "tar"
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as t:
                for member in t:
                    if member.isdir():
                        if _is_git_path(member.name + "/x"):
                            found.git = True
                        continue
                    if not member.isfile():
                        continue       # links, devices: never followed
                    if not entry(member.name, member.size,
                                 lambda m=member: _tar_read(t, m), None):
                        break
    except Exception as e:  # a corrupt or unsupported archive
        if not found.kind:
            found.kind = "zip" if (filename or "").lower().endswith((".zip", ".jar")) else "tar"
        found.stop(f"could not be opened ({type(e).__name__})")

    head = [f"archive: {found.kind}, {found.entries} entries"
            + (", git repository" if found.git else "")]
    head += [f"git remote: {r}" for r in found.remotes]
    head += ["files:"] + [f"  {n}" for n in found.names]
    if found.entries > len(found.names):
        head.append(f"  ... and {found.entries - len(found.names)} more")
    return "\n".join(head) + "".join(chunks), found


def _zip_read(z: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes:
    with z.open(info) as f:
        return f.read(MAX_ENTRY_BYTES + 1)


def _tar_read(t: tarfile.TarFile, member: tarfile.TarInfo) -> bytes:
    f = t.extractfile(member)
    return f.read(MAX_ENTRY_BYTES + 1) if f else b""


def note_for(found: ArchiveRead) -> Optional[str]:
    """The note the file verdict carries when the archive was not fully read."""
    if found.complete:
        return None
    return "archive not fully screened: " + "; ".join(found.reasons)
