const dateTime = new Intl.DateTimeFormat("en-GB", { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" });
const timeOnly = new Intl.DateTimeFormat("en-GB", { timeStyle: "medium", timeZone: "UTC" });
const numbers = new Intl.NumberFormat("en-GB");

export function formatDateTime(iso) {
  const date = new Date(iso);
  return !iso || Number.isNaN(date.getTime()) ? "Unknown" : `${dateTime.format(date)} UTC`;
}

export function formatTime(iso) {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? "--:--:--" : timeOnly.format(date);
}

export function formatDuration(seconds) {
  if (!Number.isFinite(seconds) || seconds < 0) return "\u2014";
  if (seconds === 0) return "0s";
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = Math.floor(seconds % 60);
  if (h) return `${h}h ${String(m).padStart(2, "0")}m`;
  if (m) return `${m}m ${String(s).padStart(2, "0")}s`;
  return `${s}s`;
}

// Relative age measured against the snapshot time, never the browser clock, so a snapshot reads the same everywhere.
export function formatAgo(iso, snapshotMs) {
  const then = Date.parse(iso);
  if (!iso || Number.isNaN(then) || !Number.isFinite(snapshotMs)) return "Unknown";
  const seconds = Math.round((snapshotMs - then) / 1000);
  if (seconds < 0) return "Just now";
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} h ago`;
  return `${Math.floor(seconds / 86400)} d ago`;
}

export function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return "Unknown";
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB"];
  let value = bytes / 1024;
  let i = 0;
  while (value >= 1024 && i < units.length - 1) {
    value /= 1024;
    i += 1;
  }
  return `${value.toFixed(value < 10 ? 1 : 0)} ${units[i]}`;
}

export const formatNumber = (value) => (Number.isFinite(value) ? numbers.format(value) : "Unknown");

export function formatPercent(value) {
  return Number.isFinite(value) ? `${Math.round(value)}%` : "Unknown";
}

export function titleCase(text) {
  return String(text).replace(/[-_]/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}
