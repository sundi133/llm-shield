"""Read Microsoft Purview sensitivity labels from a document's own metadata.

Spec: docs/specs/purview-dlp-integration.md (task 1).

Purview writes the label into the file, so no call to Microsoft is needed:

  Office (.docx .xlsx .pptx)
    docMetadata/LabelInfo.xml   current format:
                                <clbl:label id="{GUID}" enabled="1" siteId="{GUID}"
                                            method="Standard" removed="0"/>
    docProps/custom.xml         legacy format: custom properties named
                                MSIP_Label_<guid>_Enabled / _SiteId / _Method / _Name
  PDF
    the document info dict and the XMP packet, with the same MSIP_Label_<guid>_*
    property names.

An Office file that Purview *encrypted* is an OLE compound file, not a zip, so
neither its text nor its label can be read here. That is reported as
`encrypted=True`; the caller decides what to do (spec §3 `encrypted_unreadable`).

Pure and bounded: bytes in, `LabelReadResult` out. No network, no shared
state. The reader is on the guard path (`/guardrails/file`) and parses files
users upload, so:
  * only the two label parts are read from a zip; their declared size is
    checked first and the read itself is capped, so a zip bomb is never
    decompressed;
  * XML is parsed with defusedxml (no external entities, no entity expansion);
  * nothing raises: an unreadable file is `unreadable=True` with a reason.

Decisions belong to the caller and must use the label GUID and `site_id`, never
the display name (spec §5).
"""
from __future__ import annotations

import io
import logging
import re
import zipfile
from dataclasses import dataclass, field
from typing import Optional

from defusedxml import ElementTree as SafeET
from defusedxml.common import DefusedXmlException

log = logging.getLogger("shield.purview_labels")

SCHEMA = 1
MAX_PART_BYTES = 64 * 1024
MAX_XMP_BYTES = 256 * 1024
MAX_FILE_BYTES = 64 * 1024 * 1024

OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
ZIP_MAGIC = b"PK\x03\x04"
PDF_MAGIC = b"%PDF-"

OOXML_EXTS = {"docx", "docm", "xlsx", "xlsm", "pptx", "pptm"}
OOXML_CTYPES = {
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
}

LABELINFO_PART = "docmetadata/labelinfo.xml"
CUSTOM_PART = "docprops/custom.xml"

_GUID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
_MSIP_NAME = re.compile(rf"^/?MSIP_Label_({_GUID})_([A-Za-z]+)$")
_TRUE = {"1", "true", "yes"}


@dataclass
class Label:
    id: str                       # lower-case GUID, no braces
    enabled: bool = True
    removed: bool = False
    site_id: Optional[str] = None  # issuing Entra tenant, lower-case GUID
    method: Optional[str] = None   # Standard | Privileged | Auto ...
    name: Optional[str] = None     # display name; informational only
    source: str = ""               # labelinfo | custom_xml | pdf_info | pdf_xmp

    @property
    def active(self) -> bool:
        return self.enabled and not self.removed


@dataclass
class LabelReadResult:
    format: Optional[str] = None   # ooxml | pdf | None (not a format we read)
    labels: list[Label] = field(default_factory=list)
    encrypted: bool = False
    unreadable: bool = False
    reasons: list[str] = field(default_factory=list)

    @property
    def active_labels(self) -> list[Label]:
        return [lb for lb in self.labels if lb.active]

    @property
    def primary(self) -> Optional[Label]:
        """The label the document carries. LabelInfo.xml (current format) wins
        over the legacy custom properties; PDF XMP and info dict agree in
        practice and the first active one is taken."""
        order = {"labelinfo": 0, "pdf_xmp": 1, "pdf_info": 2, "custom_xml": 3}
        active = sorted(self.active_labels, key=lambda lb: order.get(lb.source, 9))
        return active[0] if active else None

    def to_details(self) -> dict:
        """Ids only, for verdict details and telemetry. Never document text."""
        p = self.primary
        return {
            "format": self.format,
            "encrypted": self.encrypted,
            "unreadable": self.unreadable,
            "label_id": p.id if p else None,
            "site_id": p.site_id if p else None,
            "labels": [{"id": lb.id, "site_id": lb.site_id, "source": lb.source,
                        "active": lb.active} for lb in self.labels],
            "reasons": list(self.reasons),
        }


# ── helpers ──────────────────────────────────────────────────────────────────

def _guid(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    v = value.strip().strip("{}").lower()
    return v if re.fullmatch(_GUID, v) else None


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _parse_xml(raw: bytes):
    """Root element, or None. defusedxml refuses DTD entity tricks."""
    try:
        return SafeET.fromstring(raw)
    except (DefusedXmlException, SafeET.ParseError, ValueError) as exc:
        log.debug("purview label xml rejected: %s", exc)
        return None


def _detect_format(data: bytes, filename: str, content_type: str) -> Optional[str]:
    ext = (filename or "").rsplit(".", 1)[-1].lower() if "." in (filename or "") else ""
    ctype = (content_type or "").split(";", 1)[0].strip().lower()
    if data.startswith(PDF_MAGIC) or ext == "pdf" or ctype == "application/pdf":
        return "pdf"
    if ext in OOXML_EXTS or ctype in OOXML_CTYPES:
        return "ooxml"
    if data.startswith(ZIP_MAGIC):
        return "ooxml"  # an Office file with a wrong name; non-Office zips just have no label parts
    return None


# ── Office ───────────────────────────────────────────────────────────────────

def _read_part(z: zipfile.ZipFile, info: zipfile.ZipInfo, result: LabelReadResult) -> Optional[bytes]:
    if info.file_size > MAX_PART_BYTES:
        result.reasons.append(f"{info.filename}: {info.file_size} bytes, over the {MAX_PART_BYTES} cap")
        return None
    try:
        with z.open(info) as fh:
            raw = fh.read(MAX_PART_BYTES + 1)
    except (zipfile.BadZipFile, RuntimeError, OSError, NotImplementedError, EOFError) as exc:
        result.reasons.append(f"{info.filename}: unreadable ({type(exc).__name__})")
        return None
    if len(raw) > MAX_PART_BYTES:  # the header lied about the size
        result.reasons.append(f"{info.filename}: over the {MAX_PART_BYTES} cap")
        return None
    return raw


def _labels_from_labelinfo(raw: bytes) -> list[Label]:
    root = _parse_xml(raw)
    if root is None:
        return []
    out = []
    for el in root.iter():
        if _local(el.tag) != "label":
            continue
        gid = _guid(el.get("id"))
        if not gid:
            continue
        out.append(Label(
            id=gid,
            enabled=(el.get("enabled", "1").strip().lower() in _TRUE),
            removed=(el.get("removed", "0").strip().lower() in _TRUE),
            site_id=_guid(el.get("siteId")),
            method=el.get("method"),
            source="labelinfo",
        ))
    return out


def _labels_from_props(props: dict[str, str], source: str) -> list[Label]:
    """`props` maps property name -> value. Groups MSIP_Label_<guid>_<Field>."""
    grouped: dict[str, dict[str, str]] = {}
    for name, value in props.items():
        m = _MSIP_NAME.match(name.strip())
        if not m:
            continue
        grouped.setdefault(m.group(1).lower(), {})[m.group(2).lower()] = (value or "").strip()
    out = []
    for gid, f in grouped.items():
        out.append(Label(
            id=gid,
            enabled=f.get("enabled", "true").lower() in _TRUE,
            removed=f.get("removed", "false").lower() in _TRUE,
            site_id=_guid(f.get("siteid")),
            method=f.get("method") or None,
            name=f.get("name") or None,
            source=source,
        ))
    return out


def _labels_from_custom_xml(raw: bytes) -> list[Label]:
    root = _parse_xml(raw)
    if root is None:
        return []
    props: dict[str, str] = {}
    for el in root:
        if _local(el.tag) != "property":
            continue
        name = el.get("name") or ""
        value = "".join(child.text or "" for child in el)
        props[name] = value
    return _labels_from_props(props, "custom_xml")


def _read_ooxml(data: bytes, result: LabelReadResult) -> None:
    if data.startswith(OLE_MAGIC):
        result.encrypted = True
        result.reasons.append("Office file is an encrypted OLE container")
        return
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, ValueError, OSError) as exc:
        result.unreadable = True
        result.reasons.append(f"not a readable zip ({type(exc).__name__})")
        return
    with z:
        try:
            infos = z.infolist()
        except (zipfile.BadZipFile, ValueError, OSError):
            result.unreadable = True
            result.reasons.append("zip directory unreadable")
            return
        wanted = {LABELINFO_PART: _labels_from_labelinfo, CUSTOM_PART: _labels_from_custom_xml}
        for info in infos:
            parse = wanted.pop(info.filename.lower(), None)
            if parse is None:
                continue
            raw = _read_part(z, info, result)
            if raw is not None:
                result.labels.extend(parse(raw))
            if not wanted:
                break


# ── PDF ──────────────────────────────────────────────────────────────────────

def _read_pdf(data: bytes, result: LabelReadResult) -> None:
    try:
        from pypdf import PdfReader
        from pypdf.errors import PdfReadError
    except ImportError:  # pragma: no cover - pypdf is a runtime dependency
        result.unreadable = True
        result.reasons.append("pypdf not installed")
        return
    try:
        reader = PdfReader(io.BytesIO(data), strict=False)
        if reader.is_encrypted:
            # An owner-password-only PDF opens with an empty user password and
            # its metadata is readable; anything else is unreadable here.
            try:
                opened = reader.decrypt("")
            except Exception:  # noqa: BLE001 - pypdf raises several types
                opened = 0
            if not opened:
                result.encrypted = True
                result.reasons.append("PDF is encrypted")
                return
        info = reader.metadata or {}
        props = {}
        for k in list(info.keys()):
            if "MSIP_Label_" in str(k):
                try:
                    props[str(k)] = str(info[k])
                except Exception:  # noqa: BLE001 - malformed indirect objects
                    continue
        result.labels.extend(_labels_from_props(props, "pdf_info"))
        result.labels.extend(_labels_from_xmp(reader, result))
    except (PdfReadError, ValueError, KeyError, TypeError, OSError, RecursionError) as exc:
        result.unreadable = True
        result.reasons.append(f"PDF unreadable ({type(exc).__name__})")


def _labels_from_xmp(reader, result: LabelReadResult) -> list[Label]:
    try:
        meta = reader.trailer["/Root"].get_object().get("/Metadata")
        if meta is None:
            return []
        raw = meta.get_object().get_data()
    except Exception:  # noqa: BLE001 - malformed catalog; info dict already read
        return []
    if len(raw) > MAX_XMP_BYTES:
        result.reasons.append(f"XMP packet over the {MAX_XMP_BYTES} cap")
        return []
    if b"MSIP_Label_" not in raw:
        return []
    root = _parse_xml(raw.strip())
    if root is None:
        return []
    props: dict[str, str] = {}
    for el in root.iter():
        name = _local(el.tag)
        if name.startswith("MSIP_Label_"):
            props[name] = el.text or ""
        for attr, value in el.attrib.items():  # rdf:Description attribute form
            a = _local(attr)
            if a.startswith("MSIP_Label_"):
                props[a] = value
    return _labels_from_props(props, "pdf_xmp")


# ── entry point ──────────────────────────────────────────────────────────────

def read_labels(data: bytes, filename: str = "", content_type: str = "") -> LabelReadResult:
    """Labels on `data`, plus whether the file is encrypted or unreadable.
    Never raises."""
    result = LabelReadResult()
    if not data:
        return result
    if len(data) > MAX_FILE_BYTES:
        result.unreadable = True
        result.reasons.append(f"file over the {MAX_FILE_BYTES} byte cap")
        return result
    result.format = _detect_format(data, filename, content_type)
    try:
        if result.format == "ooxml":
            _read_ooxml(data, result)
        elif result.format == "pdf":
            _read_pdf(data, result)
    except Exception as exc:  # noqa: BLE001 - last resort: the guard path must not 500
        log.warning("purview label read failed: %s", type(exc).__name__)
        result.unreadable = True
        result.reasons.append(f"label read failed ({type(exc).__name__})")
    return result
