import { SCHEMA_VERSION } from "./model.js";
import { buildModel } from "./live-state.js";
import { filePreviewUrl, isSafeFileId } from "./files-model.js";

const STATE_URL = "/api/demo/state";
const MAX_STATE_BYTES = 512 * 1024;
const COLLECTIONS = ["stages", "components", "findings", "files", "logs", "history"];

export class DataSourceError extends Error {}

function validateDemoState(payload) {
  const ok = payload && typeof payload === "object" && !Array.isArray(payload) && payload.meta?.mode === "demo"
    && payload.meta.schema === SCHEMA_VERSION && payload.run && typeof payload.run === "object" && COLLECTIONS.every((name) => Array.isArray(payload[name]));
  if (!ok) throw new DataSourceError("The demo data is not in the expected format.");
  return payload;
}

// Loads and validates the raw snapshot. The live state works from this raw form.
export async function loadDemoPayload({ signal } = {}) {
  let response;
  try {
    response = await fetch(STATE_URL, { headers: { Accept: "application/json" }, cache: "no-store", signal });
  } catch (error) {
    if (error?.name === "AbortError") throw error;
    throw new DataSourceError("The local preview server could not be reached.");
  }
  if (!response.ok) throw new DataSourceError(`The preview server answered with status ${response.status}.`);
  const text = await response.text();
  if (text.length > MAX_STATE_BYTES) throw new DataSourceError("The demo data is larger than allowed.");
  let payload;
  try { payload = JSON.parse(text); } catch { throw new DataSourceError("The demo data could not be read."); }
  return validateDemoState(payload);
}

export async function loadDemoState(options) {
  return buildModel(await loadDemoPayload(options));
}

// Fetches a bounded preview for one artifact ID. Only validated IDs are ever requested.
export async function fetchFilePreview(id, { signal } = {}) {
  const url = filePreviewUrl(id);
  if (!url || !isSafeFileId(id)) return { state: "invalid_id" };
  let response;
  try {
    response = await fetch(url, { headers: { Accept: "application/json" }, cache: "no-store", signal });
  } catch (error) {
    if (error?.name === "AbortError") throw error;
    return { state: "error" };
  }
  if (response.status === 404) return { state: "missing" };
  if (response.status === 413) return { state: "too_large" };
  if (!response.ok) return { state: "error" };
  try { return { state: "ok", payload: await response.json() }; } catch { return { state: "error" }; }
}
