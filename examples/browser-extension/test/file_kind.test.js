// node --test examples/browser-extension/test
// Image uploads: what counts as one, how long to wait, and what the banner
// says for an image verdict (docs/specs/extension-image-document-blocking.md).
const test = require("node:test");
const assert = require("node:assert");
const { isImageFile, fileTimeoutMs, IMAGE_MIN_TIMEOUT_MS } = require("../file_kind.js");
const { explainVerdict } = require("../verdict_text.js");

test("image MIME types count as images", () => {
  for (const mime of ["image/png", "image/jpeg", "image/webp", "image/gif", "image/heic", "image/avif", "IMAGE/TIFF"]) {
    assert.strictEqual(isImageFile("upload", mime), true, mime);
  }
});

test("an image with no or a generic MIME type is recognised by extension", () => {
  assert.strictEqual(isImageFile("IMG_2231.HEIC", ""), true);
  assert.strictEqual(isImageFile("scan.tif", "application/octet-stream"), true);
  assert.strictEqual(isImageFile("photo.jfif", undefined), true);
});

test("SVG, documents and extensionless files are not images", () => {
  assert.strictEqual(isImageFile("logo.svg", "image/svg+xml"), false);
  assert.strictEqual(isImageFile("report.pdf", "application/pdf"), false);
  assert.strictEqual(isImageFile("png", ""), false); // a name, not an extension
  assert.strictEqual(isImageFile("", ""), false);
});

test("file timeout scales with size and is capped", () => {
  assert.strictEqual(fileTimeoutMs(0, 45000, false), 45000);
  assert.strictEqual(fileTimeoutMs(3 * 1048576, 45000, false), 51000);
  assert.strictEqual(fileTimeoutMs(50 * 1048576, 45000, false), 63000);
});

test("images never wait less than the floor, even with a short configured timeout", () => {
  assert.strictEqual(fileTimeoutMs(200000, 2000, true), IMAGE_MIN_TIMEOUT_MS);
  assert.strictEqual(fileTimeoutMs(200000, 2000, false), 4000);
  assert.strictEqual(fileTimeoutMs(200000, 45000, true), 47000); // floor does not lower it
});

test("an image block names the policy and the document type", () => {
  const out = explainVerdict({
    safe: false, action: "block",
    guardrail_results: [{
      guardrail: "image_document_detection", passed: false, action: "block",
      message: "Image looks like a Passport",
      details: { policy_name: "Identity document images", image: { format: "heic", matched: [{ type: "passport" }] } },
    }],
  });
  assert.strictEqual(out.reason, "“Identity document images” policy: Image looks like a Passport");
});

test("an image that could not be checked says so", () => {
  const out = explainVerdict({
    safe: false, action: "block",
    guardrail_results: [{
      guardrail: "image_document_detection", passed: false, action: "block",
      message: "Could not check this image: could not read image",
      details: { unscreened: true, policy_name: "Identity document images" },
    }],
  });
  assert.strictEqual(out.reason, "“Identity document images” policy: Could not check this image: could not read image");
});

test("an image custom-policy violation names that policy", () => {
  const out = explainVerdict({
    safe: false, action: "block",
    guardrail_results: [{
      guardrail: "image_document_detection", passed: false, action: "block",
      message: "Image breaks this policy",
      details: { policy_name: "No whiteboards", policy_id: "p1" },
    }],
  });
  assert.strictEqual(out.reason, "“No whiteboards” policy: Image breaks this policy");
  assert.strictEqual(out.items[0].policyId, "p1");
});

// Archives over the cap: name and size only, so Shield's source code
// protection can block a repository archive it could not read
// (docs/specs/github-account-restriction-and-code-uploads.md).
const { isArchiveFile } = require("../file_kind.js");

test("archives by extension, or by MIME type only when the name has no extension", () => {
  for (const n of ["repo.zip", "lib.jar", "src.tar", "src.tgz", "src.tar.gz", "REPO.ZIP"]) {
    assert.equal(isArchiveFile(n, ""), true, n);
  }
  assert.equal(isArchiveFile("blob", "application/zip"), true);
  // An Office file is a zip too, and some sites say so: not an archive.
  assert.equal(isArchiveFile("report.docx", "application/zip"), false);
  assert.equal(isArchiveFile("notes.txt", "text/plain"), false);
  assert.equal(isArchiveFile("", ""), false);
});

test("an oversize archive is sent as name and size, never read", () => {
  const fs = require("node:fs");
  const path = require("node:path");
  const dir = path.join(__dirname, "..");
  const manifest = JSON.parse(fs.readFileSync(path.join(dir, "manifest.json"), "utf8"));
  const js = manifest.content_scripts[0].js;
  assert.ok(js.indexOf("file_kind.js") > -1 && js.indexOf("file_kind.js") < js.indexOf("content.js"));
  const content = fs.readFileSync(path.join(dir, "content.js"), "utf8");
  assert.match(content, /if \(!oversizeArchive\) dataB64 = await readAsB64\(file\)/);
  const bg = fs.readFileSync(path.join(dir, "background.js"), "utf8");
  assert.match(bg, /headers\["X-Shield-Upload-Size"\] = String\(meta\.size\)/);
  assert.match(bg, /probe \? new Uint8Array\(0\)/);
  assert.match(bg, /probe && resp\.status === 413/);   // protection off: unscreened, as before
});
