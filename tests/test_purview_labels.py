"""Purview sensitivity label reader (core/dlp/purview_labels.py).

Spec: docs/specs/purview-dlp-integration.md, task 1. The files here are
synthetic, built to the label layout the spec describes; task 0 adds real
samples from a Purview test tenant under tests/fixtures/purview/.
"""
import io
import uuid
import zipfile

import pytest

from core.dlp import purview_labels as pl

LABEL = "1b2c3d4e-0000-4000-8000-00000000aaaa"
PARENT = "1b2c3d4e-0000-4000-8000-00000000bbbb"
SITE = "9f8e7d6c-1111-4111-8111-000000000001"
OTHER_SITE = "9f8e7d6c-1111-4111-8111-000000000002"


def _labelinfo(label=LABEL, site=SITE, enabled="1", removed="0"):
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<clbl:labelList xmlns:clbl="http://schemas.microsoft.com/office/2020/mipLabelMetadata">'
        f'<clbl:label id="{{{label.upper()}}}" enabled="{enabled}" method="Privileged" '
        f'siteId="{{{site.upper()}}}" contentBits="0" removed="{removed}"/>'
        "</clbl:labelList>"
    ).encode()


def _custom_xml(label=LABEL, site=SITE, enabled="true", name="Highly Restricted"):
    def prop(pid, key, value):
        return (f'<property fmtid="{{D5CDD505-2E9C-101B-9397-08002B2CF9AE}}" pid="{pid}" '
                f'name="MSIP_Label_{label}_{key}"><vt:lpwstr>{value}</vt:lpwstr></property>')
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties" '
        'xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">'
        + prop(2, "Enabled", enabled) + prop(3, "SiteId", site) + prop(4, "Method", "Standard")
        + prop(5, "Name", name) +
        '<property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="6" name="Department">'
        "<vt:lpwstr>Finance</vt:lpwstr></property>"
        "</Properties>"
    ).encode()


def _ooxml(parts: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", "<w:document/>")
        for name, data in parts.items():
            z.writestr(name, data)
    return buf.getvalue()


def _pdf(info=None, xmp=None, encrypt=None) -> bytes:
    from pypdf import PdfWriter
    from pypdf.generic import NameObject, StreamObject

    w = PdfWriter()
    w.add_blank_page(72, 72)
    if info:
        w.add_metadata(info)
    if xmp is not None:
        s = StreamObject()
        s.set_data(xmp)
        s[NameObject("/Type")] = NameObject("/Metadata")
        s[NameObject("/Subtype")] = NameObject("/XML")
        w._root_object[NameObject("/Metadata")] = w._add_object(s)
    if encrypt:
        w.encrypt(**encrypt)
    buf = io.BytesIO()
    w.write(buf)
    return buf.getvalue()


# ── Office ───────────────────────────────────────────────────────────────────

def test_labelinfo_label_read_by_guid_and_site():
    r = pl.read_labels(_ooxml({"docMetadata/LabelInfo.xml": _labelinfo()}), "plan.docx")
    assert r.format == "ooxml" and not r.encrypted and not r.unreadable
    p = r.primary
    assert p.id == LABEL and p.site_id == SITE and p.source == "labelinfo"
    assert p.method == "Privileged"


def test_legacy_custom_xml_label_with_name():
    r = pl.read_labels(_ooxml({"docProps/custom.xml": _custom_xml()}), "q3.xlsx")
    p = r.primary
    assert p.id == LABEL and p.site_id == SITE and p.source == "custom_xml"
    assert p.name == "Highly Restricted"
    assert len(r.labels) == 1  # the unrelated "Department" property is ignored


def test_labelinfo_wins_when_formats_disagree():
    data = _ooxml({
        "docMetadata/LabelInfo.xml": _labelinfo(label=LABEL),
        "docProps/custom.xml": _custom_xml(label=PARENT),
    })
    r = pl.read_labels(data, "deck.pptx")
    assert r.primary.id == LABEL
    assert {lb.id for lb in r.labels} == {LABEL, PARENT}  # both recorded


def test_disabled_or_removed_label_is_not_active():
    for kwargs in ({"enabled": "0"}, {"removed": "1"}):
        r = pl.read_labels(_ooxml({"docMetadata/LabelInfo.xml": _labelinfo(**kwargs)}), "a.docx")
        assert r.labels and r.primary is None
    r = pl.read_labels(_ooxml({"docProps/custom.xml": _custom_xml(enabled="false")}), "a.docx")
    assert r.primary is None


def test_foreign_site_is_reported_not_judged():
    r = pl.read_labels(_ooxml({"docMetadata/LabelInfo.xml": _labelinfo(site=OTHER_SITE)}), "a.docx")
    assert r.primary.site_id == OTHER_SITE  # the caller compares against its tenant ids


def test_part_names_are_case_insensitive():
    r = pl.read_labels(_ooxml({"DocMetadata/labelinfo.XML": _labelinfo()}), "a.docx")
    assert r.primary.id == LABEL


def test_unlabeled_office_file():
    r = pl.read_labels(_ooxml({}), "a.docx")
    assert r.format == "ooxml" and r.labels == [] and r.primary is None
    assert not r.unreadable and not r.encrypted


def test_encrypted_office_file_is_ole_container():
    data = pl.OLE_MAGIC + b"\x00" * 512
    for name in ("secret.docx", "secret.xlsx", "secret.pptx"):
        r = pl.read_labels(data, name)
        assert r.encrypted and r.format == "ooxml" and r.labels == []


def test_ole_by_content_type_without_extension():
    r = pl.read_labels(pl.OLE_MAGIC + b"\x00" * 64, "upload",
                       "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
    assert r.encrypted


def test_legacy_doc_is_not_called_encrypted():
    r = pl.read_labels(pl.OLE_MAGIC + b"\x00" * 64, "old.doc")
    assert r.format is None and not r.encrypted


def test_garbage_named_docx_is_unreadable_not_an_error():
    r = pl.read_labels(b"this is not a zip", "a.docx")
    assert r.unreadable and r.reasons


def test_oversized_label_part_is_skipped():
    big = _labelinfo() + b"<!--" + b"x" * (pl.MAX_PART_BYTES + 10) + b"-->"
    r = pl.read_labels(_ooxml({"docMetadata/LabelInfo.xml": big}), "a.docx")
    assert r.labels == [] and any("cap" in x for x in r.reasons)


def test_zip_bomb_member_is_never_decompressed():
    # 50 MB of zeros compresses to ~50 KB; the declared size alone rejects it.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("docProps/custom.xml", b"\0" * (50 * 1024 * 1024))
    r = pl.read_labels(buf.getvalue(), "bomb.docx")
    assert r.labels == [] and any("cap" in x for x in r.reasons)


def test_other_zip_members_are_not_read(monkeypatch):
    opened = []
    real_open = zipfile.ZipFile.open

    def spy(self, name, *a, **kw):
        opened.append(getattr(name, "filename", name))
        return real_open(self, name, *a, **kw)

    data = _ooxml({"docMetadata/LabelInfo.xml": _labelinfo(), "word/media/big.bin": b"x" * 1000})
    monkeypatch.setattr(zipfile.ZipFile, "open", spy)
    pl.read_labels(data, "a.docx")
    assert opened == ["docMetadata/LabelInfo.xml"]


@pytest.mark.parametrize("payload", [
    # billion laughs
    b'<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aaaaaaaaaa">'
    b'<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]><labelList><label id="&b;"/></labelList>',
    # external entity
    b'<?xml version="1.0"?><!DOCTYPE l [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
    b'<labelList><label id="&x;"/></labelList>',
])
def test_hostile_xml_is_refused(payload):
    r = pl.read_labels(_ooxml({"docMetadata/LabelInfo.xml": payload}), "a.docx")
    assert r.labels == [] and not r.encrypted


def test_malformed_guid_is_ignored():
    raw = _labelinfo().replace(LABEL.upper().encode(), b"not-a-guid")
    r = pl.read_labels(_ooxml({"docMetadata/LabelInfo.xml": raw}), "a.docx")
    assert r.labels == []


def test_zip_without_office_name_is_still_checked():
    r = pl.read_labels(_ooxml({"docMetadata/LabelInfo.xml": _labelinfo()}), "renamed.bin")
    assert r.primary.id == LABEL


# ── PDF ──────────────────────────────────────────────────────────────────────

def _info(label=LABEL, site=SITE, enabled="true"):
    return {f"/MSIP_Label_{label}_Enabled": enabled, f"/MSIP_Label_{label}_SiteId": site,
            f"/MSIP_Label_{label}_Name": "Highly Restricted", "/Title": "Board pack"}


def test_pdf_info_dict_label():
    r = pl.read_labels(_pdf(info=_info()), "board.pdf")
    assert r.format == "pdf" and r.primary.id == LABEL and r.primary.site_id == SITE
    assert r.primary.source == "pdf_info"


def test_pdf_xmp_label_element_and_attribute_forms():
    element = (
        '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        '<rdf:Description rdf:about="" xmlns:pdfx="http://ns.adobe.com/pdfx/1.3/">'
        f"<pdfx:MSIP_Label_{LABEL}_Enabled>true</pdfx:MSIP_Label_{LABEL}_Enabled>"
        f"<pdfx:MSIP_Label_{LABEL}_SiteId>{SITE}</pdfx:MSIP_Label_{LABEL}_SiteId>"
        "</rdf:Description></rdf:RDF></x:xmpmeta>"
    ).encode()
    r = pl.read_labels(_pdf(xmp=element), "a.pdf")
    assert r.primary.id == LABEL and r.primary.source == "pdf_xmp"

    attr = (
        '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        '<rdf:Description rdf:about="" xmlns:pdfx="http://ns.adobe.com/pdfx/1.3/" '
        f'pdfx:MSIP_Label_{LABEL}_Enabled="true" pdfx:MSIP_Label_{LABEL}_SiteId="{SITE}"/>'
        "</rdf:RDF></x:xmpmeta>"
    ).encode()
    r = pl.read_labels(_pdf(xmp=attr), "a.pdf")
    assert r.primary.id == LABEL and r.primary.site_id == SITE


def test_pdf_hostile_xmp_is_refused():
    bomb = (b'<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "MSIP_Label_">]>'
            b"<x>&a;</x>")
    r = pl.read_labels(_pdf(xmp=bomb), "a.pdf")
    assert r.labels == [] and not r.unreadable


def test_unlabeled_pdf():
    r = pl.read_labels(_pdf(info={"/Title": "x"}), "a.pdf")
    assert r.format == "pdf" and r.labels == [] and not r.encrypted


def test_password_protected_pdf_is_encrypted():
    r = pl.read_labels(_pdf(info=_info(), encrypt={"user_password": uuid.uuid4().hex, "owner_password": "o"}), "a.pdf")
    assert r.encrypted and r.labels == []


def test_owner_only_encrypted_pdf_still_reads_label():
    r = pl.read_labels(_pdf(info=_info(), encrypt={"user_password": "", "owner_password": "o"}), "a.pdf")
    assert not r.encrypted and r.primary.id == LABEL


def test_truncated_pdf_is_unreadable_not_an_error():
    data = _pdf(info=_info())[:40]
    r = pl.read_labels(data, "a.pdf")
    assert r.unreadable or r.labels == []


# ── general ──────────────────────────────────────────────────────────────────

def test_empty_and_unknown_inputs():
    assert pl.read_labels(b"", "a.docx").format is None
    r = pl.read_labels(b"hello", "notes.txt")
    assert r.format is None and r.labels == [] and not r.unreadable


def test_details_carry_ids_only():
    r = pl.read_labels(_ooxml({"docProps/custom.xml": _custom_xml()}), "a.docx")
    d = r.to_details()
    assert d["label_id"] == LABEL and d["site_id"] == SITE
    assert "Highly Restricted" not in repr(d)  # names are informational, not shipped


def test_read_labels_never_raises(monkeypatch):
    monkeypatch.setattr(pl, "_read_ooxml", lambda data, result: 1 / 0)
    r = pl.read_labels(_ooxml({}), "a.docx")
    assert r.unreadable and "ZeroDivisionError" in r.reasons[0]


def test_defusedxml_declared_in_all_requirement_files():
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    for name in ("requirements.txt", "requirements-test.txt", "requirements-admin.txt"):
        lines = [ln.split("#", 1)[0].strip() for ln in (root / name).read_text().splitlines()]
        assert "defusedxml" in lines, name
