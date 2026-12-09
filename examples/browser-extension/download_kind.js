// Download types (docs/specs/ai-download-controls.md, section 3).
//
// The same table as core/ai_download.py on the server; a test ties the two.
// A double extension (report.pdf.exe) and a MIME type that disagrees with
// the extension give the most dangerous kind found.
//
// Loaded by background.js with importScripts; exported for node --test.

const DownloadKind = (() => {
  "use strict";

  const KIND_EXTS = {
    executable: ["exe", "msi", "msix", "appx", "dll", "scr", "com", "pif", "cpl", "sys", "app",
                 "pkg", "dmg", "deb", "rpm", "apk", "jar"],
    script: ["ps1", "psm1", "psd1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta",
             "sh", "bash", "zsh", "command", "py", "rb", "pl", "applescript", "scpt", "reg", "lnk",
             "url", "iso"],
    archive: ["zip", "7z", "rar", "tar", "gz", "tgz", "bz2", "xz", "cab"],
    document: ["pdf", "doc", "docx", "xls", "xlsx", "xlsm", "ppt", "pptx", "pptm", "csv", "txt",
               "md", "json", "html"],
  };
  const RANK = { other: 0, document: 1, archive: 2, script: 3, executable: 4 };
  const SETTING = { executable: "executables", script: "scripts", archive: "archives",
                    document: "documents" };
  const EXT_KIND = {};
  for (const [kind, exts] of Object.entries(KIND_EXTS)) for (const e of exts) EXT_KIND[e] = kind;

  const MIME_KIND = {
    "application/x-msdownload": "executable", "application/x-msdos-program": "executable",
    "application/vnd.microsoft.portable-executable": "executable", "application/x-msi": "executable",
    "application/x-ms-installer": "executable", "application/x-apple-diskimage": "executable",
    "application/java-archive": "executable", "application/vnd.android.package-archive": "executable",
    "application/x-executable": "executable", "application/x-mach-binary": "executable",
    "application/x-sh": "script", "text/x-shellscript": "script", "application/x-shellscript": "script",
    "text/x-python": "script", "text/x-script.python": "script", "application/x-python": "script",
    "application/x-bat": "script", "application/bat": "script", "application/hta": "script",
    "text/vbscript": "script", "application/x-powershell": "script", "text/x-powershell": "script",
    "application/x-perl": "script", "text/x-perl": "script", "application/x-ruby": "script",
    "application/x-iso9660-image": "script",
    "application/zip": "archive", "application/x-zip-compressed": "archive",
    "application/x-7z-compressed": "archive", "application/x-rar-compressed": "archive",
    "application/vnd.rar": "archive", "application/x-tar": "archive", "application/gzip": "archive",
    "application/x-gzip": "archive", "application/x-bzip2": "archive", "application/x-xz": "archive",
    "application/vnd.ms-cab-compressed": "archive",
    "application/pdf": "document", "application/msword": "document",
    "application/vnd.ms-excel": "document", "application/vnd.ms-powerpoint": "document",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "document",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "document",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": "document",
    "text/csv": "document", "text/plain": "document", "text/markdown": "document",
    "application/json": "document", "text/html": "document",
  };

  // The file's own name: never a path (a path holds the user name).
  function baseName(name) {
    const parts = String(name || "").split(/[\\/]/);
    return parts[parts.length - 1].trim().slice(0, 255);
  }

  function classify(name, mime) {
    const n = baseName(name).toLowerCase().replace(/[. ]+$/, "");
    const parts = n.includes(".") ? n.split(".").slice(1).slice(-3) : [];
    const kinds = parts.length ? parts.map((p) => EXT_KIND[p] || "other") : ["other"];
    const m = String(mime || "").split(";")[0].trim().toLowerCase();
    if (MIME_KIND[m]) kinds.push(MIME_KIND[m]);
    return kinds.reduce((a, b) => (RANK[b] > RANK[a] ? b : a), "other");
  }

  function extension(name) {
    const n = baseName(name).toLowerCase();
    return n.includes(".") ? n.slice(n.lastIndexOf(".") + 1) : "";
  }

  // The tenant's action for this kind: off | log | warn | block.
  function actionFor(controls, kind) {
    const field = SETTING[kind];
    const v = field && controls ? controls[field] : "off";
    return ["off", "log", "warn", "block"].includes(v) ? v : "off";
  }

  return { KIND_EXTS, MIME_KIND, RANK, SETTING, baseName, classify, extension, actionFor };
})();

if (typeof module !== "undefined") {
  module.exports = DownloadKind;
}
