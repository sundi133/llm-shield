// Which uploads are images, and how long to wait for Shield on a file.
// Pure functions; no chrome.* or fetch here (test/file_kind.test.js).
//
// Shield can check an uploaded image against the tenant's identity-document
// policy (passport, Aadhaar, ...) with one vision-model call, which is slower
// than reading text out of a document. Images therefore get a wait floor.
// The server decides what an image is from the file's bytes; this guess (MIME
// type or extension) only sets the timeout and the banner wording.
// docs/specs/extension-image-document-blocking.md, task 4.

const IMAGE_EXTENSIONS = [
  "png", "jpg", "jpeg", "jfif", "pjpeg", "pjp", "gif", "bmp", "dib",
  "tif", "tiff", "webp", "heic", "heif", "avif",
];
// The image check is one model call; at the cloud p95 that is several seconds.
const IMAGE_MIN_TIMEOUT_MS = 15000;

function isImageFile(name, mime) {
  const m = String(mime || "").toLowerCase();
  // SVG is text (XML); Shield screens it as text, not as a picture.
  if (m === "image/svg+xml") return false;
  if (m.startsWith("image/")) return true;
  // HEIC from an iPhone often arrives with an empty or generic MIME type.
  const ext = String(name || "").toLowerCase().split(".").pop();
  return String(name || "").includes(".") && IMAGE_EXTENSIONS.includes(ext);
}

// Configured base + 2 s per MB, capped at base + 18 s (uploads take longer
// than text); images never get less than IMAGE_MIN_TIMEOUT_MS.
function fileTimeoutMs(size, base, isImage) {
  const t = Math.min(base + Math.ceil((size || 0) / 1048576) * 2000, base + 18000);
  return isImage ? Math.max(t, IMAGE_MIN_TIMEOUT_MS) : t;
}

if (typeof module !== "undefined") {
  module.exports = { isImageFile, fileTimeoutMs, IMAGE_MIN_TIMEOUT_MS };
}
