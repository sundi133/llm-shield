"""Recognising a file upload and taking the file out of it
(docs/specs/device-agent-file-screening.md, task 3).

Pure functions and one small map; the proxy (task 4) calls them. The request
shapes are the ones measured in the spec's section 10:

  ChatGPT (web and Desktop)
    1. POST https://chatgpt.com/backend-api/files   JSON {file_name, ...}
       -> {upload_url: https://<region>.oaiusercontent.com/files/<id>/raw?<SAS>}
    2. PUT  <upload_url>   x-ms-blob-type: BlockBlob, the file as the body
  Claude (web and Desktop)
    POST https://claude.ai/api/<org>/upload   multipart/form-data, part "file"

The PUT carries no file name, so the name from step 1 is remembered by the
<id> in its upload_url (NameBook).

Nothing here raises on a malformed request: a matcher that cannot find a file
returns None, and the proxy passes the request and notes it.
"""

from __future__ import annotations

import json
import re
import threading
import time
from dataclasses import dataclass
from email.parser import BytesHeaderParser
from email.policy import HTTP
from typing import Callable, Optional
from urllib.parse import urlsplit

CHATGPT = "chatgpt"
CLAUDE = "claude"

CHATGPT_UPLOAD_DOMAIN = "oaiusercontent.com"
CHATGPT_FILES_HOSTS = ("chatgpt.com", "chat.openai.com")
CLAUDE_HOST = "claude.ai"

_CHATGPT_BLOB_PATH = re.compile(r"^/files/([A-Za-z0-9_-]{1,200})/raw$")
_CHATGPT_FILES_PATH = "/backend-api/files"
_CLAUDE_UPLOAD_PATH = re.compile(r"^/api/[A-Za-z0-9_-]{1,100}/upload$")

#: An answer to POST /backend-api/files is a few hundred bytes; anything far
#: larger is not that answer and is not read.
MAX_FILES_ANSWER = 64 * 1024
MAX_NAME = 255
DEFAULT_NAME = "attachment"
NAME_TTL_S = 600.0
NAME_MAX = 256


@dataclass(frozen=True)
class UploadFile:
    name: str
    mime: str
    data: bytes


def _host(host: str) -> str:
    return (host or "").lower().rstrip(".").split(":")[0]


def _path(path: str) -> str:
    return urlsplit(path or "").path


def _headers(headers: dict) -> dict:
    return {str(k).lower(): str(v) for k, v in (headers or {}).items()}


def _clean_name(name) -> str:
    """A file name as Shield screens it: no path, no control characters."""
    if not isinstance(name, str):
        return DEFAULT_NAME
    name = re.sub(r"[\x00-\x1f\x7f]", "", name.replace("\\", "/").rsplit("/", 1)[-1]).strip()
    return name[:MAX_NAME] or DEFAULT_NAME


def _mime(value: str) -> str:
    m = (value or "").split(";", 1)[0].strip().lower()
    return m if re.fullmatch(r"[a-z0-9.+-]+/[a-z0-9.+-]+", m) else "application/octet-stream"


# ── which request is an upload ──────────────────────────────────────


def match_upload(method: str, host: str, path: str, headers: dict) -> Optional[str]:
    """CHATGPT, CLAUDE, or None when the request is not a file upload."""
    method, host, p, h = (method or "").upper(), _host(host), _path(path), _headers(headers)
    if method == "PUT" and (host == CHATGPT_UPLOAD_DOMAIN or host.endswith("." + CHATGPT_UPLOAD_DOMAIN)) \
            and _CHATGPT_BLOB_PATH.match(p) and h.get("x-ms-blob-type", "").lower() == "blockblob":
        return CHATGPT
    if method == "POST" and host == CLAUDE_HOST and _CLAUDE_UPLOAD_PATH.match(p) \
            and h.get("content-type", "").lower().startswith("multipart/form-data"):
        return CLAUDE
    return None


def is_chatgpt_files_create(method: str, host: str, path: str) -> bool:
    """POST /backend-api/files: the request whose answer names the upload URL."""
    return (method or "").upper() == "POST" and _host(host) in CHATGPT_FILES_HOSTS \
        and _path(path).rstrip("/") == _CHATGPT_FILES_PATH


def chatgpt_blob_id(path: str) -> Optional[str]:
    m = _CHATGPT_BLOB_PATH.match(_path(path))
    return m.group(1) if m else None


# ── ChatGPT's file names ─────────────────────────────────────────────


class NameBook:
    """<blob id> -> file name, from POST /backend-api/files and its answer.
    At most NAME_MAX names for NAME_TTL_S each: enough for any burst of
    uploads, and nothing kept once the upload is long done."""

    def __init__(self, clock: Callable[[], float] = time.monotonic):
        self.clock = clock
        self._names: dict[str, tuple[float, str]] = {}
        self._lock = threading.Lock()

    def remember(self, request_body: bytes, answer_body: bytes) -> Optional[str]:
        """Record the name for the upload this exchange created. Returns the
        blob id, or None when the exchange is not one (never raises)."""
        if not request_body or not answer_body or len(request_body) > MAX_FILES_ANSWER \
                or len(answer_body) > MAX_FILES_ANSWER:
            return None
        try:
            req = json.loads(request_body)
            ans = json.loads(answer_body)
            url = ans.get("upload_url") if isinstance(ans, dict) else None
            name = req.get("file_name") if isinstance(req, dict) else None
        except (ValueError, UnicodeDecodeError, AttributeError):
            return None
        if not isinstance(url, str) or not isinstance(name, str):
            return None
        parts = urlsplit(url)
        host = _host(parts.hostname or "")
        if not (host == CHATGPT_UPLOAD_DOMAIN or host.endswith("." + CHATGPT_UPLOAD_DOMAIN)):
            return None
        blob = chatgpt_blob_id(parts.path)
        if blob is None:
            return None
        now = self.clock()
        with self._lock:
            if len(self._names) >= NAME_MAX:
                self._names = {k: v for k, v in self._names.items() if v[0] > now}
                while len(self._names) >= NAME_MAX:
                    self._names.pop(next(iter(self._names)))
            self._names[blob] = (now + NAME_TTL_S, _clean_name(name))
        return blob

    def take(self, blob: str) -> Optional[str]:
        """The name for this upload, once (an upload is sent once)."""
        with self._lock:
            hit = self._names.pop(blob, None)
        if hit is None or hit[0] <= self.clock():
            return None
        return hit[1]

    def __len__(self) -> int:
        return len(self._names)


# ── taking the file out ──────────────────────────────────────────────


def _multipart_file(content_type: str, body: bytes, field: str = "file") -> Optional[UploadFile]:
    """The named file part of a multipart/form-data body. The part headers are
    read with the standard library's header parser; the body is split on the
    boundary by hand, so binary content is never decoded."""
    m = re.search(r'boundary=(?:"([^"]{1,200})"|([^;\s]{1,200}))', content_type or "", re.I)
    if not m:
        return None
    delim = b"--" + (m.group(1) or m.group(2)).encode("latin-1")
    for chunk in body.split(delim)[1:]:
        if chunk.startswith(b"--"):
            break                                  # the closing delimiter
        if chunk.startswith(b"\r\n"):
            chunk = chunk[2:]
        head, sep, data = chunk.partition(b"\r\n\r\n")
        if not sep:
            continue
        if data.endswith(b"\r\n"):
            data = data[:-2]
        try:
            hdrs = BytesHeaderParser(policy=HTTP).parsebytes(head + b"\r\n\r\n")
        except Exception:
            continue
        if hdrs.get_param("name", header="content-disposition") != field:
            continue
        filename = hdrs.get_filename()
        if filename is None:
            continue                               # a form field, not a file
        return UploadFile(_clean_name(filename), _mime(hdrs.get("content-type", "")), data)
    return None


def extract_upload(kind: str, path: str, headers: dict, body: bytes,
                   names: Optional[NameBook] = None) -> Optional[UploadFile]:
    """The uploaded file, or None when the request holds none."""
    if not body:
        return None
    h = _headers(headers)
    if kind == CHATGPT:
        blob = chatgpt_blob_id(path)
        name = (names.take(blob) if names is not None and blob else None) or DEFAULT_NAME
        mime = _mime(h.get("x-ms-blob-content-type") or h.get("content-type", ""))
        return UploadFile(name, mime, body)
    if kind == CLAUDE:
        return _multipart_file(h.get("content-type", ""), body)
    return None
