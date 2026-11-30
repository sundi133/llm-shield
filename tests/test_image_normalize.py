"""core/image_normalize.py: sniffing, decoding limits and the model-ready JPEG.

Spec: docs/specs/extension-image-document-blocking.md (task 1, section 7).
Pillow and pillow-heif are declared in requirements.txt, so these tests do not
skip when they are missing: a missing dependency must fail CI.
"""

import asyncio
import io
import struct
import time
import zlib

import pytest
from PIL import Image

from core import image_normalize as norm
from core.image_normalize import ImageUnreadable, normalize_image, normalize_image_async, sniff_image_format


def _img(size=(400, 300), color=(200, 30, 30), mode="RGB"):
    return Image.new(mode, size, color)


def _encode(img, fmt, **kw):
    buf = io.BytesIO()
    if fmt == "GIF":
        img = img.convert("P", palette=Image.ADAPTIVE)
    img.save(buf, fmt, **kw)
    return buf.getvalue()


FORMATS = {
    "png": "PNG", "jpeg": "JPEG", "gif": "GIF", "bmp": "BMP",
    "tiff": "TIFF", "webp": "WEBP", "avif": "AVIF", "heic": "HEIF",
}


def _jpeg(result):
    return Image.open(io.BytesIO(result.jpeg))


# ── sniffing ────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("name,pil", FORMATS.items())
def test_sniffs_every_supported_format(name, pil):
    assert sniff_image_format(_encode(_img(), pil)) == name


@pytest.mark.parametrize("data", [
    b"",
    b"\x89PNG",  # too short
    b'<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"></svg>',
    b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj",
    b"PK\x03\x04\x14\x00\x06\x00\x08\x00\x00\x00!\x00",  # docx/zip
    b"hello, this is a plain text file",
    b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom",  # mp4 video
])
def test_non_images_are_not_sniffed(data):
    assert sniff_image_format(data) is None
    assert not norm.is_image(data)


def test_heif_with_generic_major_brand_is_found_in_compatible_brands():
    head = struct.pack(">I", 24) + b"ftyp" + b"mif1" + b"\x00\x00\x00\x00" + b"mif1" + b"heic"
    assert sniff_image_format(head + b"\x00" * 16) == "heic"


def test_avif_listed_as_compatible_brand():
    head = struct.pack(">I", 24) + b"ftyp" + b"mif1" + b"\x00\x00\x00\x00" + b"mif1" + b"avif"
    assert sniff_image_format(head + b"\x00" * 16) == "avif"


# ── normalising ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize("name,pil", FORMATS.items())
def test_every_format_becomes_a_jpeg(name, pil):
    res = normalize_image(_encode(_img((900, 600)), pil))
    assert res.format == name
    assert res.jpeg[:3] == b"\xff\xd8\xff"
    assert (res.width, res.height) == (900, 600)
    out = _jpeg(res)
    assert out.format == "JPEG" and out.mode == "RGB"
    r, g, b = out.getpixel((450, 300))
    assert r > 150 and g < 90 and b < 90  # still red after every codec


def test_renamed_file_is_read_by_bytes_not_name():
    # The module never sees a filename; a PNG handed over as "photo.jpg" is a PNG.
    assert normalize_image(_encode(_img(), "PNG")).format == "png"


def test_large_image_is_downscaled_keeping_aspect():
    res = normalize_image(_encode(_img((4000, 3000)), "JPEG"))
    assert _jpeg(res).size == (1280, 960)
    assert (res.width, res.height) == (4000, 3000)


def test_small_image_is_not_upscaled():
    res = normalize_image(_encode(_img((300, 200)), "PNG"))
    assert _jpeg(res).size == (300, 200)


def test_max_side_env_override(monkeypatch):
    monkeypatch.setenv("SHIELD_IMAGE_MAX_SIDE", "512")
    assert max(_jpeg(normalize_image(_encode(_img((2000, 1000)), "PNG"))).size) == 512


def test_bad_env_values_fall_back_to_defaults(monkeypatch):
    monkeypatch.setenv("SHIELD_IMAGE_MAX_SIDE", "lots")
    monkeypatch.setenv("SHIELD_IMAGE_MAX_BYTES", "")
    assert norm.max_side() == norm.DEFAULT_MAX_SIDE
    assert norm.max_bytes() == norm.DEFAULT_MAX_BYTES


def test_transparent_png_gets_a_white_background():
    img = Image.new("RGBA", (200, 200), (0, 0, 0, 0))
    img.paste((0, 0, 0, 255), (50, 50, 150, 150))  # black text-like block
    out = _jpeg(normalize_image(_encode(img, "PNG")))
    assert min(out.getpixel((10, 10))) > 240  # was transparent: white, not black
    assert max(out.getpixel((100, 100))) < 20


def test_exif_rotation_is_applied():
    img = _img((600, 300))
    exif = Image.Exif()
    exif[0x0112] = 6  # rotate 90 CW on display
    res = normalize_image(_encode(img, "JPEG", exif=exif))
    assert (res.width, res.height) == (300, 600)
    assert _jpeg(res).size == (300, 600)


def test_metadata_is_stripped():
    exif = Image.Exif()
    exif[0x010F] = "PhoneMaker"
    exif[0x8825] = {1: "N"}  # GPS IFD
    res = normalize_image(_encode(_img(), "JPEG", exif=exif))
    out = _jpeg(res)
    assert len(out.getexif()) == 0
    assert b"PhoneMaker" not in res.jpeg


def test_animated_gif_uses_first_frame():
    frames = [_img((200, 200), (220, 0, 0)), _img((200, 200), (0, 0, 220))]
    buf = io.BytesIO()
    frames[0].save(buf, "GIF", save_all=True, append_images=frames[1:], duration=100, loop=0)
    res = normalize_image(buf.getvalue())
    assert res.frames == 1
    r, _, b = _jpeg(res).getpixel((100, 100))
    assert r > 150 and b < 90


def test_multipage_tiff_uses_first_three_pages_stacked():
    pages = [_img((400, 200), c) for c in [(220, 0, 0), (0, 200, 0), (0, 0, 220), (200, 200, 0), (0, 0, 0)]]
    buf = io.BytesIO()
    pages[0].save(buf, "TIFF", save_all=True, append_images=pages[1:])
    res = normalize_image(buf.getvalue())
    assert res.frames == 3
    out = _jpeg(res)
    assert out.size == (400, 600)
    assert out.getpixel((200, 500))[2] > 150  # third page (blue) at the bottom


def test_tiny_image_is_flagged():
    assert normalize_image(_encode(_img((32, 32)), "PNG")).is_tiny
    assert not normalize_image(_encode(_img((400, 300)), "PNG")).is_tiny


# ── refusals (unscreened, never "passed") ───────────────────────────────────

def _reason(data, **kw):
    with pytest.raises(ImageUnreadable) as e:
        normalize_image(data, **kw)
    return e.value.reason


def test_empty_and_non_image_refused():
    assert _reason(b"") == norm.NOT_AN_IMAGE
    assert _reason(b"<svg xmlns='http://www.w3.org/2000/svg'/>          ") == norm.NOT_AN_IMAGE


def test_byte_cap(monkeypatch):
    monkeypatch.setenv("SHIELD_IMAGE_MAX_BYTES", "2048")
    assert _reason(_encode(Image.effect_noise((200, 200), 80), "PNG")) == norm.TOO_LARGE


def _png_claiming(width, height):
    """A real PNG whose header claims a huge size (decompression-bomb shape)."""
    data = bytearray(_encode(_img((8, 8)), "PNG"))
    ihdr = data.index(b"IHDR")
    data[ihdr + 4:ihdr + 12] = struct.pack(">II", width, height)
    crc = zlib.crc32(bytes(data[ihdr:ihdr + 17])) & 0xFFFFFFFF
    data[ihdr + 17:ihdr + 21] = struct.pack(">I", crc)
    return bytes(data)


def test_pixel_bomb_refused_before_decoding():
    t0 = time.perf_counter()
    assert _reason(_png_claiming(20000, 20000)) == norm.TOO_LARGE  # 400 MP
    assert time.perf_counter() - t0 < 1.0


def test_pixel_cap_env(monkeypatch):
    monkeypatch.setenv("SHIELD_IMAGE_MAX_PIXELS", "1000000")
    assert _reason(_encode(_img((1200, 1000)), "PNG")) == norm.TOO_LARGE


def test_truncated_image_is_corrupt():
    data = _encode(Image.effect_noise((600, 600), 60).convert("RGB"), "PNG")
    assert _reason(data[: len(data) // 2]) == norm.CORRUPT


def test_garbage_after_valid_magic_is_corrupt():
    assert _reason(b"\x89PNG\r\n\x1a\n" + b"\x00garbage" * 20) == norm.CORRUPT


def test_heic_without_pillow_heif_is_not_supported(monkeypatch):
    data = _encode(_img(), "HEIF")
    monkeypatch.setattr(norm, "HEIF_SUPPORTED", False)
    assert _reason(data) == norm.NOT_SUPPORTED


def test_user_facing_messages_have_no_internals():
    e = ImageUnreadable(norm.CORRUPT, "OSError: broken data stream at offset 81")
    assert e.message == "could not read image"
    assert "offset" not in e.message


# ── async wrapper ───────────────────────────────────────────────────────────

def test_async_returns_the_same_result():
    data = _encode(_img((800, 600)), "WEBP")
    res = asyncio.run(normalize_image_async(data))
    assert res.format == "webp" and res.jpeg[:3] == b"\xff\xd8\xff"


def test_async_timeout_is_unscreened(monkeypatch):
    def slow(data, side=None):
        time.sleep(0.5)
        raise AssertionError("should have timed out first")

    monkeypatch.setattr(norm, "normalize_image", slow)
    with pytest.raises(ImageUnreadable) as e:
        asyncio.run(normalize_image_async(b"x" * 20, timeout_s=0.05))
    assert e.value.reason == norm.TIMEOUT


def test_async_propagates_refusals():
    with pytest.raises(ImageUnreadable) as e:
        asyncio.run(normalize_image_async(b"not an image at all"))
    assert e.value.reason == norm.NOT_AN_IMAGE
