// Pure helpers for the Output Files explorer. Files are addressed by stable artifact IDs.
// "dir" is a virtual folder label from the fixtures, never a filesystem path.

import { activePresentation } from "./presentation.js";
import { ID_PATTERN } from "./model.js";

export const FILE_STATUSES = Object.freeze(["available", "missing", "too_large"]);
const DIR_PATTERN = /^[a-z0-9][a-z0-9_-]{0,31}(\/[a-z0-9][a-z0-9_-]{0,31}){0,3}$/;

export const isSafeFileId = (id) => typeof id === "string" && ID_PATTERN.test(id);
export const filePreviewUrl = (id) => (isSafeFileId(id) ? `${activePresentation().filesBase}/${id}` : null);
export const fileDownloadUrl = (id) => (isSafeFileId(id) ? `${activePresentation().filesBase}/${id}/download` : null);

const knownSize = (v) => (typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : null);

// Accepts both the raw snapshot form (size_bytes) and an already normalized entry (size), and is
// idempotent: normalizing an entry again never loses its known size, timestamp or status.
export function normalizeFileEntry(f) {
  const declared = f.status;
  const status = declared === undefined || declared === null ? "available" : FILE_STATUSES.includes(declared) ? declared : "unavailable";
  const dir = typeof f.dir === "string" && DIR_PATTERN.test(f.dir) ? f.dir : "other";
  const size = f.size_bytes !== undefined && f.size_bytes !== null ? knownSize(f.size_bytes) : knownSize(f.size);
  const modified = typeof f.modified === "string" && f.modified && !Number.isNaN(Date.parse(f.modified)) ? f.modified : null;
  return {
    id: f.id, name: String(f.name), type: String(f.type || "file"), component: f.component, stage: f.stage || "",
    size, modified, dir, status,
  };
}

export const fileEntries = (model) => model.files.filter((f) => isSafeFileId(f.id)).map(normalizeFileEntry);
export const isDownloadable = (entry) => entry.status === "available" && isSafeFileId(entry.id);
export const isUnder = (dir, root) => root === "" || dir === root || dir.startsWith(`${root}/`);

// Unknown or hand-edited directory values fall back to the root.
export function normalizeDir(dir, entries) {
  if (typeof dir !== "string" || !DIR_PATTERN.test(dir)) return "";
  return entries.some((e) => isUnder(e.dir, dir)) ? dir : "";
}

export const entriesUnder = (entries, dir) => entries.filter((e) => isUnder(e.dir, dir));

export function childFolders(entries, dir) {
  const counts = new Map();
  const prefix = dir ? `${dir}/` : "";
  for (const e of entriesUnder(entries, dir)) {
    if (e.dir === dir) continue;
    const name = e.dir.slice(prefix.length).split("/")[0];
    counts.set(name, (counts.get(name) || 0) + 1);
  }
  return [...counts].sort(([a], [b]) => a.localeCompare(b)).map(([name, count]) => ({ name, path: `${prefix}${name}`, count }));
}

export function breadcrumbFor(dir) {
  const crumbs = [{ label: "Output files", dir: "" }];
  let path = "";
  for (const part of dir ? dir.split("/") : []) { path = path ? `${path}/${part}` : part; crumbs.push({ label: part, dir: path }); }
  return crumbs;
}
