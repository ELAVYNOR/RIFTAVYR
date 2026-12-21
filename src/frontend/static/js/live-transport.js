// Read-only HTTP transport for the embedded monitor: GET snapshot, then poll for newer snapshots.
// It only ever issues GET requests and exposes nothing but snapshot, subscribe and dispose.

const BASE = "/api/live";
const MAX_BYTES = 8 * 1024 * 1024;
const MAX_EVENTS = 5;
const BACKOFF_MS = [1000, 2000, 5000, 10000];

export class TransportError extends Error {
  constructor(message, { waiting = false } = {}) { super(message); this.waiting = waiting; }
}

export async function getJson(fetchFn, url, signal) {
  let response;
  try { response = await fetchFn(url, { method: "GET", headers: { Accept: "application/json" }, cache: "no-store", signal }); }
  catch (error) { if (error?.name === "AbortError") throw error; throw new TransportError("The local monitor could not be reached."); }
  const text = await response.text();
  if (text.length > MAX_BYTES) throw new TransportError("The monitor response is larger than allowed.");
  let body = null;
  try { body = JSON.parse(text); } catch { /* handled below */ }
  if (!response.ok) {
    const waiting = body?.reason === "waiting_for_run";
    throw new TransportError(waiting ? "Waiting for the run to start. Data appears once the first stage is recorded." : `The monitor answered with status ${response.status}.`, { waiting });
  }
  if (body === null || typeof body !== "object") throw new TransportError("The monitor response could not be read.");
  return body;
}

export function createHttpTransport({ fetchFn = (...args) => fetch(...args), intervalMs = 2000, schedule = setTimeout, cancel = clearTimeout } = {}) {
  let cursor = 0;
  return {
    async snapshot(signal) {
      const payload = await getJson(fetchFn, `${BASE}/snapshot`, signal);
      const seq = payload?.meta?.seq;
      cursor = Number.isSafeInteger(seq) && seq >= 0 ? seq : 0;
      return payload;
    },
    // handler(event) gets envelopes; onState(state) gets connected | reconnecting.
    subscribe(handler, onState) {
      let timer = null;
      let stopped = false;
      let failures = 0;
      let controller = null;
      const tell = (state) => { try { onState?.(state); } catch (error) { console.error("state handler failed", error); } };
      const poll = async () => {
        timer = null;
        if (stopped) return;
        controller = new AbortController();
        let delay = intervalMs;
        try {
          const body = await getJson(fetchFn, `${BASE}/events?after=${cursor}`, controller.signal);
          if (stopped) return;
          failures = 0;
          tell("connected");
          const events = Array.isArray(body.events) ? body.events.slice(0, MAX_EVENTS) : [];
          for (const event of events) {
            if (Number.isSafeInteger(event?.seq) && event.seq > cursor) cursor = event.seq;
            try { handler(event); } catch (error) { console.error("event handler failed", error); }
          }
        } catch (error) {
          if (stopped || error?.name === "AbortError") return;
          failures += 1;
          tell("reconnecting");
          delay = BACKOFF_MS[Math.min(failures - 1, BACKOFF_MS.length - 1)];
        }
        if (!stopped) timer = schedule(poll, delay);
      };
      timer = schedule(poll, 0);
      return () => { stopped = true; if (timer !== null) cancel(timer); controller?.abort(); };
    },
    dispose() {},
  };
}
