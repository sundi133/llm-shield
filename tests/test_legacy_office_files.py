"""NDML RFP AG-10/11: Office 97-2003 uploads (.doc, .xls, .ppt) are read
for screening (core/legacy_office.py). Before, /guardrails/file said
"content not screenable (unsupported type)" and let them through."""
from __future__ import annotations

import math
import struct
from pathlib import Path

from core import legacy_office as lo

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "legacy_office" / "textutil-short.doc"
FREE, END, FATSECT = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD


def cfb(streams: dict) -> bytes:
    """A minimal compound file (v3, 512-byte sectors) holding `streams`;
    those under 4096 bytes go in the mini stream, as Office writes them."""
    big = {n: d for n, d in streams.items() if len(d) >= 4096}
    small = {n: d for n, d in streams.items() if len(d) < 4096}
    fat: list = []
    body = b""
    starts = {}

    def chain(data: bytes) -> int:
        nonlocal body
        n = max(1, math.ceil(len(data) / 512))
        first = len(fat)
        for i in range(n):
            fat.append(first + i + 1 if i < n - 1 else END)
        body += data.ljust(n * 512, b"\0")
        return first

    for name, data in big.items():
        starts[name] = (chain(data), len(data))
    mini, minifat = b"", []
    for name, data in small.items():
        n = max(1, math.ceil(len(data) / 64))
        first = len(minifat)
        minifat += [first + i + 1 if i < n - 1 else END for i in range(n)]
        mini += data.ljust(n * 64, b"\0")
        starts[name] = (first, len(data))
    root_start = chain(mini) if mini else END
    minifat_first = chain(struct.pack(f"<{len(minifat)}I", *minifat)) if minifat else END
    names = ["Root Entry", *streams]
    entries = b""
    for i, name in enumerate(names):
        enc = name.encode("utf-16-le") + b"\0\0"
        kind = 5 if i == 0 else 2
        start, size = (root_start, len(mini)) if i == 0 else starts[name]
        child = 1 if i == 0 and len(names) > 1 else FREE
        right = i + 1 if 0 < i < len(names) - 1 else FREE
        e = enc.ljust(64, b"\0") + struct.pack("<HBB3I", len(enc), kind, 1, FREE, right, child)
        e += b"\0" * 36 + struct.pack("<IQ", start, size)
        entries += e
    dir_first = chain(entries)
    n_fat = 1
    while math.ceil((len(fat) + n_fat) / 128) > n_fat:
        n_fat += 1
    fat_ids = list(range(len(fat), len(fat) + n_fat))
    fat += [FATSECT] * n_fat
    fat += [FREE] * (n_fat * 128 - len(fat))
    body += struct.pack(f"<{len(fat)}I", *fat)
    header = (lo.MAGIC + b"\0" * 16 + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6) + b"\0" * 6
              + struct.pack("<IIIIIIIII", 0, n_fat, dir_first, 0, 4096, minifat_first,
                            1 if minifat else 0, END, 0)
              + struct.pack("<109I", *(fat_ids + [FREE] * (109 - n_fat))))
    assert len(header) == 512
    return header + body


def u16(s: str) -> bytes:
    return s.encode("utf-16-le")


SECRET = "Staff id EMP-123456 and PROJECT-ORCHID budget"


def test_a_real_word_97_file():
    text, note = lo.extract(FIXTURE.read_bytes(), "doc", 2000)
    assert note is None and "EMP-654321" in text


def test_xls_strings_from_the_workbook_stream():
    workbook = b"\x09\x08\x10\x00" + b"\x01" * 60 + b"\xfc\x00" + b"\x00" + SECRET.encode() + b"\x00" * 5000
    text, note = lo.extract(cfb({"Workbook": workbook, "\x05SummaryInformation": b"\0" * 200}), "xls", 2000)
    assert note is None and "EMP-123456" in text and "PROJECT-ORCHID" in text


def test_ppt_utf16_text_and_small_streams_in_the_mini_stream():
    ppt = b"\x00\x00\xa0\x0f" + u16("Board deck: " + SECRET) + b"\x00" * 100          # under 4096: mini
    text, note = lo.extract(cfb({"PowerPoint Document": ppt, "Current User": b"\0" * 40}), "ppt", 2000)
    assert note is None and SECRET in text


def test_a_doc_with_another_main_stream_is_still_read():
    text, _ = lo.extract(cfb({"Workbook": b"\x00" + SECRET.encode() + b"\x00" * 4200}), "doc", 2000)
    assert "EMP-123456" in text


def test_encrypted_damaged_and_fake_files():
    enc = cfb({"EncryptionInfo": b"\x01" * 100, "EncryptedPackage": b"\x02" * 5000})
    assert lo.extract(enc, "doc", 2000) == ("", "encrypted Office file: content not screenable")
    damaged = lo.MAGIC + b"\xff" * 600 + SECRET.encode()
    text, note = lo.extract(damaged, "doc", 2000)
    assert "EMP-123456" in text and note.startswith("damaged")
    text, note = lo.extract(b"plain words " + SECRET.encode(), "xls", 2000)
    assert "EMP-123456" in text and note.startswith("not an Office")


def test_loops_and_bad_sectors_never_hang_or_raise():
    good = bytearray(cfb({"WordDocument": b"\x00" + SECRET.encode() + b"\x00" * 5000}))
    fat_sector = struct.unpack_from("<I", good, 76)[0]
    off = (fat_sector + 1) * 512
    struct.pack_into("<I", good, off, 0)                 # sector 0 points at itself
    text, _ = lo.extract(bytes(good), "doc", 2000)
    assert "EMP-123456" in text
    assert lo.extract(lo.MAGIC + b"\0" * 20, "ppt", 50)[0] == ""


def test_output_is_bounded():
    big = cfb({"WordDocument": (SECRET + " ").encode() * 2000})
    text, _ = lo.extract(big, "doc", 300)
    assert len(text) <= 300


def test_kinds():
    assert lo.kind_for("plan.DOC", "") == "doc" and lo.kind_for("a.xls", "") == "xls"
    assert lo.kind_for("upload", "application/vnd.ms-powerpoint") == "ppt"
    assert lo.kind_for("a.docx", "") is None and lo.kind_for("a.pdf", "application/pdf") is None


def test_guardrails_file_extracts_them():
    from api.routes_classify import _extract_file_text
    text, note = _extract_file_text("plan.doc", "application/msword", FIXTURE.read_bytes(), 2000)
    assert note is None and "EMP-654321" in text
    text, note = _extract_file_text("q3.xls", "", cfb({"Workbook": b"\x00" + SECRET.encode() + b"\x00" * 5000}), 2000)
    assert "PROJECT-ORCHID" in text
    assert _extract_file_text("x.bin", "", b"\x00\x01", 100)[1] == "content not screenable (unsupported type)"
