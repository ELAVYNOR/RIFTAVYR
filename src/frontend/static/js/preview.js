// Pure, defensive preview parsing. Every input is untrusted text. Nothing here builds
// markup: callers render the results with text nodes only, so nothing can execute.

export const MAX_JSON_CHARS = 20000;
const IMAGE_SIGNATURES = Object.freeze({ "image/png": "iVBORw0KGgo", "image/jpeg": "/9j/", "image/gif": "R0lGOD", "image/webp": "UklGR" });
const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;
const RAW_URL = /^\/api\/demo\/files\/[A-Za-z0-9][A-Za-z0-9._-]{0,63}\/raw$/;

export function formatJson(text) {
  try {
    const pretty = JSON.stringify(JSON.parse(text), null, 2);
    return pretty.length > MAX_JSON_CHARS ? { ok: true, text: pretty.slice(0, MAX_JSON_CHARS), truncated: true } : { ok: true, text: pretty, truncated: false };
  } catch (error) {
    return { ok: false, error: error instanceof SyntaxError ? error.message.slice(0, 160) : "Invalid JSON." };
  }
}

export function parseCsv(text, { maxRows = 200, maxCols = 30, maxCell = 200 } = {}) {
  if (typeof text !== "string" || text.trim() === "") return { ok: false, error: "The file is empty." };
  const rows = [];
  let row = [];
  let cell = "";
  let quoted = false;
  let warning = "";
  const endCell = () => { row.push(cell); cell = ""; };
  const endRow = () => { endCell(); rows.push(row); row = []; };
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (quoted) {
      if (ch === '"') { if (text[i + 1] === '"') { cell += '"'; i += 1; } else quoted = false; } else cell += ch;
    } else if (ch === '"') {
      if (cell === "") quoted = true; else { warning = "A quote appeared inside an unquoted field."; cell += ch; }
    } else if (ch === ",") endCell();
    else if (ch === "\n") endRow();
    else if (ch === "\r") { if (text[i + 1] !== "\n") endRow(); } else cell += ch;
    if (rows.length > maxRows + 1) break;
  }
  if (quoted) return { ok: false, error: "A quoted field is never closed." };
  if (cell !== "" || row.length) endRow();
  while (rows.length && rows[rows.length - 1].every((c) => c === "")) rows.pop();
  if (rows.length === 0) return { ok: false, error: "The file has no rows." };
  const width = rows[0].length;
  const clip = (r) => r.slice(0, maxCols).map((c) => (c.length > maxCell ? `${c.slice(0, maxCell)}\u2026` : c));
  return {
    ok: true, header: clip(rows[0]), rows: rows.slice(1, maxRows + 1).map(clip), truncatedRows: rows.length - 1 > maxRows,
    truncatedCols: width > maxCols, ragged: rows.some((r) => r.length !== width), warning,
  };
}

// Small, safe Markdown subset: headings, bullet lists, fenced code, paragraphs, **bold** and `code`.
// Links, images and HTML are not interpreted; they stay as literal text.
export function parseMarkdown(text, { maxBlocks = 200 } = {}) {
  const blocks = [];
  let list = null;
  let para = [];
  const flush = () => {
    if (para.length) blocks.push({ type: "paragraph", text: para.join(" ") });
    para = []; list = null;
  };
  const lines = String(text).split(/\r?\n/);
  for (let i = 0; i < lines.length && blocks.length < maxBlocks; i += 1) {
    const line = lines[i];
    if (/^```/.test(line)) {
      flush();
      const code = [];
      i += 1;
      while (i < lines.length && !/^```/.test(lines[i])) { code.push(lines[i]); i += 1; }
      blocks.push({ type: "code", text: code.join("\n") });
      continue;
    }
    const heading = /^(#{1,6})\s+(.*)$/.exec(line);
    const bullet = /^\s*[-*]\s+(.*)$/.exec(line);
    if (heading) { flush(); blocks.push({ type: "heading", level: Math.min(heading[1].length, 4), text: heading[2] }); } else if (bullet) {
      if (para.length) { blocks.push({ type: "paragraph", text: para.join(" ") }); para = []; }
      if (!list) { list = { type: "list", items: [] }; blocks.push(list); }
      list.items.push(bullet[1]);
    } else if (line.trim() === "") flush();
    else { list = null; para.push(line.trim()); }
  }
  flush();
  return blocks;
}

export function inlineSegments(text) {
  const out = [];
  const pattern = /(`[^`]+`|\*\*[^*]+\*\*)/g;
  let last = 0;
  for (const m of String(text).matchAll(pattern)) {
    if (m.index > last) out.push({ kind: "text", text: text.slice(last, m.index) });
    out.push(m[0].startsWith("`") ? { kind: "code", text: m[0].slice(1, -1) } : { kind: "strong", text: m[0].slice(2, -2) });
    last = m.index + m[0].length;
  }
  if (last < text.length) out.push({ kind: "text", text: text.slice(last) });
  return out;
}

const REASONS = Object.freeze({
  missing: "This file is recorded but its content is missing.",
  too_large: "This file is too large to preview. Nothing was loaded.",
  invalid_id: "This file reference is not valid, so nothing was requested.",
  error: "The preview could not be loaded.",
});

// result: { state: "ok", payload } | { state: "missing" | "too_large" | "invalid_id" | "error" }
export function describePreview(result) {
  if (!result || result.state !== "ok") {
    const reason = Object.prototype.hasOwnProperty.call(REASONS, result?.state) ? result.state : "error";
    return { kind: "unavailable", reason, message: REASONS[reason] };
  }
  const p = result.payload || {};
  const mime = typeof p.mime === "string" ? p.mime : "";
  if (p.encoding === "html") {
    return typeof p.raw_url === "string" && RAW_URL.test(p.raw_url) ? { kind: "html", src: p.raw_url } : { kind: "unsupported", message: "The HTML preview reference is not valid." };
  }
  if (p.encoding === "binary") return { kind: "unsupported", message: "Binary files cannot be previewed. Download is available." };
  if (p.encoding === "base64") {
    const sig = IMAGE_SIGNATURES[mime];
    if (!sig) return { kind: "unsupported", message: "This image type is not previewed." };
    if (typeof p.content !== "string" || !BASE64.test(p.content) || !p.content.startsWith(sig)) return { kind: "invalid", format: "image", error: "The image data does not match its declared type.", text: "" };
    return { kind: "image", src: `data:${mime};base64,${p.content}`, alt: `Preview of ${String(p.name || "image").slice(0, 80)}` };
  }
  if (p.encoding !== "text" || typeof p.content !== "string") return { kind: "unsupported", message: "This file type cannot be previewed." };
  const truncated = Boolean(p.truncated);
  const text = p.content;
  if (mime === "application/json" && !truncated) {
    const out = formatJson(text);
    return out.ok ? { kind: "json", text: out.text, truncated: out.truncated } : { kind: "invalid", format: "JSON", error: out.error, text: text.slice(0, 4000) };
  }
  if (mime === "text/csv" && !truncated) {
    const out = parseCsv(text);
    return out.ok ? { kind: "csv", ...out } : { kind: "invalid", format: "CSV", error: out.error, text: text.slice(0, 4000) };
  }
  if (mime === "text/markdown") return { kind: "markdown", blocks: parseMarkdown(text), truncated };
  if (["application/json", "text/csv", "text/plain"].includes(mime)) return { kind: "text", text, truncated };
  return { kind: "unsupported", message: "This file type cannot be previewed." };
}
