"""Turn an uploaded image into one small JPEG a vision model can read.

Spec: docs/specs/extension-image-document-blocking.md (task 1).

Used by the identity-document image guardrail on ``/guardrails/file`` (data
plane only). The format is read from the file's bytes, never its name or MIME
type, so a renamed file is still recognised. Supported: PNG, JPEG, GIF, BMP,
TIFF, WebP, AVIF (Pillow >= 11.3) and HEIC/HEIF (pillow-heif). SVG and every
other type are "not an image" here.

Uploads are attacker-controlled, so decoding is bounded before any pixel is
read: a byte cap, a pixel cap checked from the header, the first frame only
(first 3 pages of a TIFF), and a wall-clock timeout on a small dedicated
thread pool. Anything that cannot be read raises ``ImageUnreadable`` with a
machine reason; callers treat that as "unscreened", never as "passed".

The output JPEG is re-encoded from pixels only, so EXIF (GPS, device) and
other metadata are dropped before the image goes anywhere.
"""

from __future__ import annotations

import asyncio
import io
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Optional

from PIL import Image, ImageOps

try:  # HEIC/HEIF (iPhone photos). Optional at runtime: missing -> unscreened.
    import pillow_heif

    pillow_heif.register_heif_opener()
    HEIF_SUPPORTED = True
except ImportError:  # pragma: no cover - exercised by monkeypatching the flag
    HEIF_SUPPORTED = False

DEFAULT_MAX_BYTES = 25 * 1024 * 1024
DEFAULT_MAX_SIDE = 1280
DEFAULT_MAX_PIXELS = 60_000_000
DEFAULT_DECODE_TIMEOUT_S = 2.0
TIFF_MAX_PAGES = 3
JPEG_QUALITY = 85
TINY_SIDE = 64  # below this on either side: an icon, not a document

# Reasons carried by ImageUnreadable (stable strings: telemetry and tests use them).
NOT_AN_IMAGE = "not_an_image"
NOT_SUPPORTED = "format_not_supported"
TOO_LARGE = "too_large"
CORRUPT = "corrupt"
TIMEOUT = "timeout"

_MESSAGES = {
    NOT_AN_IMAGE: "not an image",
    NOT_SUPPORTED: "this image format is not supported on this server",
    TOO_LARGE: "image is too large to check",
    CORRUPT: "could not read image",
    TIMEOUT: "could not read image in time",
}


class ImageUnreadable(Exception):
    """The upload could not be turned into a model-ready JPEG."""

    def __init__(self, reason: str, detail: str = ""):
        self.reason = reason
        self.detail = detail
        super().__init__(_MESSAGES.get(reason, reason) + (f": {detail}" if detail else ""))

    @property
    def message(self) -> str:
        """Short user-facing note (no internals)."""
        return _MESSAGES.get(self.reason, "could not read image")


@dataclass(frozen=True)
class NormalizedImage:
    jpeg: bytes
    format: str  # sniffed source format, e.g. "heic"
    width: int  # source size, after EXIF rotation
    height: int
    frames: int  # frames/pages used (1, or up to TIFF_MAX_PAGES)

    @property
    def is_tiny(self) -> bool:
        return min(self.width, self.height) < TINY_SIDE


# ── limits (env-tunable) ────────────────────────────────────────────────────

def _env_int(name: str, default: int, minimum: int) -> int:
    try:
        return max(minimum, int(os.getenv(name, "") or default))
    except ValueError:
        return default


def _env_float(name: str, default: float, minimum: float) -> float:
    try:
        return max(minimum, float(os.getenv(name, "") or default))
    except ValueError:
        return default


def max_bytes() -> int:
    return _env_int("SHIELD_IMAGE_MAX_BYTES", DEFAULT_MAX_BYTES, 1024)


def max_side() -> int:
    return _env_int("SHIELD_IMAGE_MAX_SIDE", DEFAULT_MAX_SIDE, 256)


def max_pixels() -> int:
    return _env_int("SHIELD_IMAGE_MAX_PIXELS", DEFAULT_MAX_PIXELS, 1_000_000)


def decode_timeout_s() -> float:
    return _env_float("SHIELD_IMAGE_DECODE_TIMEOUT_S", DEFAULT_DECODE_TIMEOUT_S, 0.1)


# ── format sniffing ─────────────────────────────────────────────────────────

_HEIF_BRANDS = {b"heic", b"heix", b"hevc", b"hevx", b"heim", b"heis", b"mif1", b"msf1"}
_AVIF_BRANDS = {b"avif", b"avis"}


def sniff_image_format(data: bytes) -> Optional[str]:
    """The image format from the leading bytes, or None if it is not one we read."""
    if not data or len(data) < 12:
        return None
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if data.startswith(b"BM"):
        return "bmp"
    if data[:4] in (b"II*\x00", b"MM\x00*"):
        return "tiff"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    if data[4:8] == b"ftyp":
        brands = {data[8:12]}
        # compatible brands follow the minor version; a HEIF/AVIF file may lead
        # with a generic major brand (mif1) and name the real one here.
        box_len = int.from_bytes(data[0:4], "big")
        end = min(len(data), box_len if 16 <= box_len <= 256 else 64)
        brands.update(data[i:i + 4] for i in range(16, end - 3, 4))
        if brands & _AVIF_BRANDS:
            return "avif"
        if brands & _HEIF_BRANDS:
            return "heic"
    return None


def is_image(data: bytes) -> bool:
    return sniff_image_format(data) is not None


# ── decoding ────────────────────────────────────────────────────────────────

def _flatten(img: Image.Image) -> Image.Image:
    """RGB on a white background (transparent PNG text would turn black otherwise)."""
    if img.mode in ("RGBA", "LA") or (img.mode == "P" and "transparency" in img.info):
        rgba = img.convert("RGBA")
        bg = Image.new("RGB", rgba.size, (255, 255, 255))
        bg.paste(rgba, mask=rgba.getchannel("A"))
        return bg
    return img.convert("RGB")


def _check_pixels(img: Image.Image, limit: int) -> None:
    w, h = img.size
    if w <= 0 or h <= 0:
        raise ImageUnreadable(CORRUPT, "empty image")
    if w * h > limit:
        raise ImageUnreadable(TOO_LARGE, f"{w}x{h} pixels")


def _frame(img: Image.Image, limit: int, side: int) -> Image.Image:
    """Current frame: size-checked, decoded, EXIF-rotated, flattened, downscaled."""
    _check_pixels(img, limit)
    img.load()
    out = _flatten(ImageOps.exif_transpose(img))
    out.thumbnail((side, side), Image.LANCZOS)
    return out


def normalize_image(data: bytes, *, side: Optional[int] = None) -> NormalizedImage:
    """Decode ``data`` and return a JPEG no larger than ``side`` px on its long edge.

    Synchronous and CPU-bound; call ``normalize_image_async`` from request code.
    """
    if not data:
        raise ImageUnreadable(NOT_AN_IMAGE, "empty")
    if len(data) > max_bytes():
        raise ImageUnreadable(TOO_LARGE, f"{len(data)} bytes")
    fmt = sniff_image_format(data)
    if fmt is None:
        raise ImageUnreadable(NOT_AN_IMAGE)
    if fmt == "heic" and not HEIF_SUPPORTED:
        raise ImageUnreadable(NOT_SUPPORTED, "heic (pillow-heif not installed)")

    side = side or max_side()
    limit = max_pixels()
    try:
        with Image.open(io.BytesIO(data)) as img:
            # Size after EXIF rotation, read before decoding any pixels.
            src_w, src_h = img.size
            orientation = 0
            try:
                orientation = img.getexif().get(0x0112, 0)
            except Exception:  # noqa: BLE001 - bad EXIF must not stop the check
                orientation = 0
            if orientation in (5, 6, 7, 8):
                src_w, src_h = src_h, src_w

            pages = [_frame(img, limit, side)]
            if fmt == "tiff":
                n = getattr(img, "n_frames", 1)
                for i in range(1, min(n, TIFF_MAX_PAGES)):
                    img.seek(i)
                    pages.append(_frame(img, limit, side))
    except ImageUnreadable:
        raise
    except Image.DecompressionBombError as e:
        raise ImageUnreadable(TOO_LARGE, str(e)[:120]) from None
    except (OSError, ValueError, SyntaxError, EOFError, MemoryError) as e:
        raise ImageUnreadable(CORRUPT, f"{type(e).__name__}: {str(e)[:120]}") from None

    if len(pages) == 1:
        canvas = pages[0]
    else:  # TIFF pages stacked top to bottom, then fit to the same bound
        width = max(p.width for p in pages)
        canvas = Image.new("RGB", (width, sum(p.height for p in pages)), (255, 255, 255))
        y = 0
        for p in pages:
            canvas.paste(p, (0, y))
            y += p.height
        canvas.thumbnail((side, side), Image.LANCZOS)

    buf = io.BytesIO()
    canvas.save(buf, "JPEG", quality=JPEG_QUALITY, optimize=True)
    return NormalizedImage(jpeg=buf.getvalue(), format=fmt, width=src_w, height=src_h, frames=len(pages))


# A small pool of its own: a decode that overruns its timeout keeps running
# (threads cannot be killed), so it must not starve the event loop's default
# executor. The byte and pixel caps keep any single decode bounded.
_POOL = ThreadPoolExecutor(max_workers=2, thread_name_prefix="shield-image")


async def normalize_image_async(data: bytes, *, side: Optional[int] = None,
                                timeout_s: Optional[float] = None) -> NormalizedImage:
    """``normalize_image`` off the event loop, bounded by a wall-clock timeout."""
    loop = asyncio.get_running_loop()
    fut = loop.run_in_executor(_POOL, lambda: normalize_image(data, side=side))
    try:
        return await asyncio.wait_for(fut, timeout_s if timeout_s is not None else decode_timeout_s())
    except asyncio.TimeoutError:
        raise ImageUnreadable(TIMEOUT) from None
