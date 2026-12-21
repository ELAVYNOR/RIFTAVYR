// Pure log helpers: validation, bounded retention, filtering and windowing. No DOM.

export const LOG_LEVELS = Object.freeze(["debug", "info", "warn", "error"]);
export const DEFAULT_MAX_LOGS = 500;

const CONTROL = /[\u0000-\u001f\u007f]+/g;
const clean = (value, max) => (typeof value === "string" ? value.replace(CONTROL, " ").trim().slice(0, max) : "");

// Returns a safe log record or null. Control characters are replaced so a message cannot forge extra lines.
export function normalizeLog(raw, fallbackTs = null) {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return null;
  const id = clean(raw.id, 64);
  const ts = typeof raw.ts === "string" ? raw.ts : fallbackTs;
  const level = LOG_LEVELS.includes(raw.level) ? raw.level : null;
  const source = clean(raw.source, 64);
  const message = clean(raw.message, 300);
  if (!id || !level || !source || !message || typeof ts !== "string" || Number.isNaN(Date.parse(ts))) return null;
  return { id, ts, level, source, message };
}

// Stable chronological sort (ties keep their arrival order).
export function sortLogs(list) {
  return list.map((row, index) => ({ row, index, t: Date.parse(row.ts) })).sort((a, b) => a.t - b.t || a.index - b.index).map((x) => x.row);
}

// Keeps only the newest `max` rows and reports how many were dropped.
export function retainLogs(list, max = DEFAULT_MAX_LOGS) {
  const limit = Number.isInteger(max) && max > 0 ? max : DEFAULT_MAX_LOGS;
  if (list.length <= limit) return { logs: list, dropped: 0 };
  return { logs: list.slice(list.length - limit), dropped: list.length - limit };
}

export function filterLogs(logs, { query = "", level = "", source = "" } = {}) {
  const needle = String(query).trim().toLowerCase();
  return logs.filter((row) => (!level || row.level === level) && (!source || row.source === source)
    && (!needle || row.message.toLowerCase().includes(needle) || row.source.toLowerCase().includes(needle)));
}

// Page 1 is the newest window. Rows inside a window stay in chronological order.
export function pageFromEnd(list, page = 1, size = 100) {
  const pageSize = Number.isInteger(size) && size > 0 ? size : 100;
  const pages = Math.max(1, Math.ceil(list.length / pageSize));
  const current = Math.min(Math.max(1, Number.isInteger(page) ? page : 1), pages);
  const end = list.length - (current - 1) * pageSize;
  return { rows: list.slice(Math.max(0, end - pageSize), end), page: current, pages, total: list.length };
}

export const formatLogLine = (row, { showSource = true } = {}) => `${row.ts} ${row.level.toUpperCase().padEnd(5)} ${showSource ? `${row.source} ` : ""}${row.message}`;
export const logsToText = (rows, options) => rows.map((row) => formatLogLine(row, options)).join("\n");
