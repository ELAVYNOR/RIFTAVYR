// Versioned, read-only interface between this frontend and any data provider (the "adapter").
// A provider supplies a transport { snapshot(signal), subscribe(handler) }. Nothing here imports
// project code, and a transport that offers any way to act on a run is refused.

import { MESSAGE_TYPES, SNAPSHOT_COLLECTIONS, CONTRACT_VERSION } from "./contracts.js";
import { isSafeFileId } from "./files-model.js";

export const ADAPTER_INTERFACE_VERSION = "1.0.0";
export const CONNECTION_STATES = Object.freeze(["disconnected", "connecting", "connected", "reconnecting", "stale"]);
// Display metadata a report may carry. Paths, contents and any other field are dropped.
export const REPORT_META_FIELDS = Object.freeze(["id", "name", "type", "status", "size_bytes", "modified", "dir", "stage", "component"]);

export const ADAPTER_CONTRACT = Object.freeze({
  version: ADAPTER_INTERFACE_VERSION,
  snapshotSchema: CONTRACT_VERSION,
  snapshotCollections: SNAPSHOT_COLLECTIONS,
  eventTypes: MESSAGE_TYPES,
  connectionStates: CONNECTION_STATES,
  reportMetaFields: REPORT_META_FIELDS,
  transport: Object.freeze({ snapshot: "(signal?) => Promise<snapshot with meta.mode set to its true source>", subscribe: "(handler) => unsubscribe" }),
});

const ALLOWED_MEMBERS = new Set(["snapshot", "subscribe", "dispose", "describe"]);

// Returns a list of problems; an empty list means the transport may be used.
export function validateTransport(transport) {
  if (transport === null || typeof transport !== "object") return ["transport: must be an object"];
  const problems = [];
  if (typeof transport.snapshot !== "function") problems.push("transport.snapshot: must be a function");
  if (typeof transport.subscribe !== "function") problems.push("transport.subscribe: must be a function");
  for (const [key, value] of Object.entries(transport)) {
    if (typeof value === "function" && !ALLOWED_MEMBERS.has(key)) problems.push(`transport.${key}: read-only transports cannot expose actions`);
  }
  return problems;
}

// Keeps only the allowed display fields of a report entry. Returns null when the entry has no stable ID.
export function sanitizeReportMeta(entry) {
  if (entry === null || typeof entry !== "object" || !isSafeFileId(entry.id)) return null;
  const out = {};
  for (const key of REPORT_META_FIELDS) if (entry[key] !== undefined) out[key] = entry[key];
  return out;
}
