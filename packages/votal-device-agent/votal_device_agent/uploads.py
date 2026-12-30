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

  claude, attached text (measured 2026-12-29, claude.ai web; Claude Desktop
  loads the same app). A text file (.txt, .md, code) is never uploaded: the
  browser reads it and sends its text inside the chat turn, the binary
  protobuf POST .../ConversationService/PerformAction (application/proto):
    2       the action
      2.3   the text the user typed
      2.15  one attached file, repeated: .1 name, .2 size, .3 type,
            .4 the file's text, .7 its sha256
  Each 2.15 is screened as an uploaded file; the typed text is still the
  prompt screen's. PDFs and images still go to /api/<org>/upload.

  generic (opt-in, docs/specs/device-agent-more-app-uploads.md, task 4)
    POST or PUT on any AI host, multipart/form-data, with a part that has a
    filename. Every such part is a file. A named app's upload is screened
    as that app when it is ticked; unticked, generic still takes it when it
    is multipart, so shipping a named matcher never drops coverage.

  perplexity (measured 2026-12-29)
    POST https://ppl-ai-file-upload.s3.amazonaws.com/, multipart/form-data:
    a presigned S3 form (policy fields) with the file in part "file", last.
    Recorded under perplexity.ai (engine.upload_destination).

  gemini (measured 2026-12-29), a Google resumable upload on Google's shared
  upload host, so only requests whose Origin is https://gemini.google.com
    1. POST push.clients6.google.com/upload/ with x-goog-upload-command:
       start, body "File name: <name>"; the answer's x-goog-upload-url is the
       same host and path with ?upload_id=<id> (NameBook, by upload_id).
    2. POST that URL with x-goog-upload-command: upload, finalize and
       x-goog-upload-offset: 0. The body is the whole file. Anything else (a
       chunk) is not one whole file: sent and noted, never screened in part.

  grok (measured 2026-12-29, docs/specs/device-agent-more-app-uploads.md 10)
    POST grok.com/http/upload-file-v2/direct, multipart/form-data, part "file".

  deepseek (measured 2026-12-29)
    POST chat.deepseek.com/api/v0/file/upload_file, multipart/form-data,
    part "file".

Nothing here raises on a malformed request: a matcher that cannot find a file
returns None, and the proxy passes the request and notes it.
"""

from __future__ import annotations

import json
import mimetypes
import re
import threading
import time
from dataclasses import dataclass
from email.parser import BytesHeaderParser
from email.policy import HTTP
from typing import Callable, Optional
from urllib.parse import parse_qs, urlsplit

CHATGPT = "chatgpt"
CLAUDE = "claude"
PERPLEXITY = "perplexity"
PERPLEXITY_UPLOAD_HOST = "ppl-ai-file-upload.s3.amazonaws.com"
GEMINI = "gemini"
GEMINI_UPLOAD_HOST = "push.clients6.google.com"
GEMINI_ORIGIN = "https://gemini.google.com"
_GEMINI_UPLOAD_PATH = "/upload"
_GEMINI_START_PREFIX = "File name: "
GROK = "grok"
DEEPSEEK = "deepseek"
GENERIC = "generic"
#: The named apps match_upload recognises (generic is decided by the caller).
NAMED_APPS = (CHATGPT, CLAUDE, PERPLEXITY, GEMINI, GROK, DEEPSEEK)
#: One multipart POST on the app's own host: (host, path) -> app.
_MULTIPART_UPLOADS = {(PERPLEXITY_UPLOAD_HOST, ""): PERPLEXITY,
                      ("grok.com", "/http/upload-file-v2/direct"): GROK,
                      ("chat.deepseek.com", "/api/v0/file/upload_file"): DEEPSEEK}
_CLAUDE_TURN_METHOD = "conversationservice/performaction"
#: Field numbers in a claude.ai PerformAction turn (see the module docstring).
_CLAUDE_ACTION, _CLAUDE_ATTACHMENT = 2, 15
_ATT_NAME, _ATT_TYPE, _ATT_TEXT = 1, 3, 4
#: At most this many files are read out of one generic request; a request
#: with more is screened on these and the rest noted (an upload form sends
#: one or a few).
MAX_GENERIC_FILES = 20
#: Bodies above this on an AI host that no matcher took are counted
#: (file_unmatched_ai_upload), so an app that changed its upload shows up.
UNMATCHED_MIN_BYTES = 64 * 1024
_BINARY_TYPES = ("multipart/", "application/octet-stream", "image/", "audio/", "video/",
                 "application/pdf", "application/zip")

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
    """The named app (CHATGPT, CLAUDE, PERPLEXITY, GEMINI, GROK, DEEPSEEK), or None when the
    request is not a file upload one of them makes."""
    method, host, p, h = (method or "").upper(), _host(host), _path(path), _headers(headers)
    if method == "PUT" and (host == CHATGPT_UPLOAD_DOMAIN or host.endswith("." + CHATGPT_UPLOAD_DOMAIN)) \
            and _CHATGPT_BLOB_PATH.match(p) and h.get("x-ms-blob-type", "").lower() == "blockblob":
        return CHATGPT
    if method == "POST" and host == CLAUDE_HOST and _CLAUDE_UPLOAD_PATH.match(p) \
            and h.get("content-type", "").lower().startswith("multipart/form-data"):
        return CLAUDE
    if _is_gemini_upload(method, host, p, h) and _gemini_command(h) == {"upload", "finalize"} \
            and h.get("x-goog-upload-offset", "").strip() == "0":
        return GEMINI
    app = _MULTIPART_UPLOADS.get((host, p.rstrip("/")))
    if app and method == "POST" and h.get("content-type", "").lower().startswith("multipart/form-data"):
        return app
    return None


def is_claude_turn(method: str, host: str, path: str) -> bool:
    """A claude.ai chat turn (web and Claude Desktop): the request that
    carries the typed text and any attached text files."""
    h = _host(host)
    return (method or "").upper() == "POST" and (h == CLAUDE_HOST or h.endswith("." + CLAUDE_HOST)) \
        and _path(path).lower().rstrip("/").endswith(_CLAUDE_TURN_METHOD)


def claude_attachments(body: bytes) -> list:
    """The text files attached to a claude.ai turn (field 2.15), up to
    MAX_GENERIC_FILES. [] when the body is not that message or has none;
    never raises."""
    from votal_device_agent._deps import WireError, iter_fields
    out: list = []
    if not body:
        return out
    try:
        for num, wire, action in iter_fields(body):
            if num != _CLAUDE_ACTION or wire != 2:
                continue
            for anum, awire, att in iter_fields(action):
                if anum != _CLAUDE_ATTACHMENT or awire != 2:
                    continue
                name, mime, text = None, "", None
                for fnum, fwire, val in iter_fields(att):
                    if fwire != 2:
                        continue
                    if fnum == _ATT_NAME:
                        name = val.decode("utf-8", errors="replace")
                    elif fnum == _ATT_TYPE:
                        mime = val.decode("utf-8", errors="replace")
                    elif fnum == _ATT_TEXT:
                        text = bytes(val)
                if text:
                    out.append(UploadFile(_clean_name(name), _mime(mime or "text/plain"), text))
                    if len(out) >= MAX_GENERIC_FILES:
                        return out
    except (WireError, ValueError):
        return []
    return out


def _gemini_command(h: dict) -> set:
    return {c.strip().lower() for c in h.get("x-goog-upload-command", "").split(",") if c.strip()}


def _is_gemini_upload(method: str, host: str, p: str, h: dict) -> bool:
    return method == "POST" and host == GEMINI_UPLOAD_HOST and p.rstrip("/") == _GEMINI_UPLOAD_PATH \
        and h.get("origin", "").rstrip("/").lower() == GEMINI_ORIGIN


def is_gemini_upload_start(method: str, host: str, path: str, headers: dict) -> bool:
    """Step 1 of a Gemini upload: its body names the file, its answer the
    upload_id the bytes go to."""
    h = _headers(headers)
    return _is_gemini_upload((method or "").upper(), _host(host), _path(path), h) \
        and _gemini_command(h) == {"start"}


def is_gemini_partial_upload(method: str, host: str, path: str, headers: dict) -> bool:
    """A Gemini upload request that is not one whole file (a chunk, or a
    finalize at an offset): sent and noted, never screened in part."""
    h = _headers(headers)
    cmd = _gemini_command(h)
    return _is_gemini_upload((method or "").upper(), _host(host), _path(path), h) \
        and "upload" in cmd and not (cmd == {"upload", "finalize"}
                                     and h.get("x-goog-upload-offset", "").strip() == "0")


def gemini_upload_id(url_or_path: str) -> Optional[str]:
    ids = parse_qs(urlsplit(url_or_path or "").query).get("upload_id") or []
    uid = ids[0] if ids else ""
    return uid if re.fullmatch(r"[A-Za-z0-9_-]{8,256}", uid) else None


def is_multipart_upload(method: str, headers: dict) -> bool:
    """POST or PUT with a multipart/form-data body: what the generic matcher
    looks at. Whether a part holds a file is read from the body."""
    return (method or "").upper() in ("POST", "PUT") and \
        _headers(headers).get("content-type", "").lower().startswith("multipart/form-data")


def looks_like_unmatched_upload(headers: dict, size: int) -> bool:
    """A multipart or binary body over 64 KB: the shape of an upload no
    matcher took, counted so a silent break shows in the heartbeat."""
    ct = _headers(headers).get("content-type", "").lower()
    return size > UNMATCHED_MIN_BYTES and ct.startswith(_BINARY_TYPES)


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
        return self._put(blob, name)

    def remember_gemini(self, request_body: bytes, upload_url: str) -> Optional[str]:
        """Record the name from a Gemini upload's start request ("File name:
        <name>") under the upload_id its answer gave. Returns the key, or None
        (never raises)."""
        try:
            parts = urlsplit(upload_url or "")
            if _host(parts.hostname or "") != GEMINI_UPLOAD_HOST or not request_body \
                    or len(request_body) > MAX_FILES_ANSWER:
                return None
            text = request_body.decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return None
        uid = gemini_upload_id(upload_url)
        if uid is None or not text.startswith(_GEMINI_START_PREFIX):
            return None
        name = text[len(_GEMINI_START_PREFIX):].strip()
        return self._put("gemini:" + uid, name) if name else None

    def _put(self, key: str, name: str) -> str:
        now = self.clock()
        with self._lock:
            if len(self._names) >= NAME_MAX:
                self._names = {k: v for k, v in self._names.items() if v[0] > now}
                while len(self._names) >= NAME_MAX:
                    self._names.pop(next(iter(self._names)))
            self._names[key] = (now + NAME_TTL_S, _clean_name(name))
        return key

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
    """The named file part of a multipart/form-data body."""
    files = _multipart_files(content_type, body, field=field, limit=1)
    return files[0] if files else None


def multipart_files(content_type: str, body: bytes) -> list:
    """Every file part (a part with a filename) of a multipart/form-data body,
    whatever its field name, up to MAX_GENERIC_FILES."""
    return _multipart_files(content_type, body, field=None, limit=MAX_GENERIC_FILES)


def _multipart_files(content_type: str, body: bytes, field: Optional[str],
                     limit: int) -> list:
    """File parts of a multipart/form-data body, only those named `field`
    when given. The part headers are read with the standard library's header
    parser; the body is split on the boundary by hand, so binary content is
    never decoded."""
    out: list = []
    m = re.search(r'boundary=(?:"([^"]{1,200})"|([^;\s]{1,200}))', content_type or "", re.I)
    if not m or not body:
        return out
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
        if field is not None and hdrs.get_param("name", header="content-disposition") != field:
            continue
        filename = hdrs.get_filename()
        if filename is None:
            continue                               # a form field, not a file
        if not filename and not data:
            continue                               # an empty file input (filename="")
        out.append(UploadFile(_clean_name(filename), _mime(hdrs.get("content-type", "")), data))
        if len(out) >= limit:
            break
    return out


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
    if kind == GEMINI:
        uid = gemini_upload_id(path)
        name = (names.take("gemini:" + uid) if names is not None and uid else None) or DEFAULT_NAME
        guessed = mimetypes.guess_type(name)[0] if name != DEFAULT_NAME else None
        return UploadFile(name, _mime(guessed or ""), body)
    if kind in (CLAUDE, PERPLEXITY, GROK, DEEPSEEK):
        return _multipart_file(h.get("content-type", ""), body)
    return None
