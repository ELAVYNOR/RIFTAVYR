// Data-source boundary: the monitor reads from exactly one source, chosen at start-up.
// Demo data comes from the local preview. The live source is an interface only: it stays
// disconnected until a read-only transport is supplied, and it never serves demo data.

import { loadDemoPayload } from "./datasource.js";
import { validateEventEnvelope, validateRunSnapshot } from "./contracts.js";
import { ADAPTER_INTERFACE_VERSION, validateTransport } from "./adapter.js";

export const MODES = Object.freeze({ DEMO: "demo", LIVE: "live" });

export class SourceError extends Error {}

export const modeFromSearch = (search) => (new URLSearchParams(search || "").get("mode") === MODES.LIVE ? MODES.LIVE : MODES.DEMO);

// A small subscriber list. One failing subscriber never stops the others.
export function createEventBus() {
  const subscribers = new Set();
  return {
    subscribe(fn) {
      if (typeof fn !== "function") throw new TypeError("A subscriber must be a function.");
      subscribers.add(fn);
      return () => subscribers.delete(fn);
    },
    emit(event) {
      for (const fn of [...subscribers]) {
        try { fn(event); } catch (error) { console.error("event subscriber failed", error); }
      }
    },
    size: () => subscribers.size,
    dispose() { subscribers.clear(); },
  };
}

export function createDemoSource({ load = loadDemoPayload } = {}) {
  return {
    mode: MODES.DEMO,
    connected: true,
    interfaceVersion: ADAPTER_INTERFACE_VERSION,
    describe: () => ({ mode: MODES.DEMO, connected: true, interfaceVersion: ADAPTER_INTERFACE_VERSION }),
    async load(options) {
      const payload = await load(options);
      if (payload?.meta?.mode !== MODES.DEMO) throw new SourceError("The demo source returned data that is not marked as demo.");
      return payload;
    },
    subscribe: () => () => {},
    dispose() {},
  };
}

export function createDisconnectedLiveSource(reason = "") {
  return {
    mode: MODES.LIVE,
    connected: false,
    interfaceVersion: ADAPTER_INTERFACE_VERSION,
    describe: () => ({ mode: MODES.LIVE, connected: false, interfaceVersion: ADAPTER_INTERFACE_VERSION }),
    async load() { throw new SourceError(`Live monitoring is not connected${reason ? ` (${reason})` : ""}. No live data source is available on this page, and demo data is never shown in its place.`); },
    subscribe: () => () => {},
    dispose() {},
  };
}

// transport: { snapshot(signal) -> Promise<snapshot>, subscribe(handler) -> unsubscribe }, read-only by construction.
export function createLiveSource(transport) {
  if (!transport) return createDisconnectedLiveSource();
  const refused = validateTransport(transport);
  if (refused.length) return createDisconnectedLiveSource(refused[0]);
  const bus = createEventBus();
  const states = createEventBus();
  let stop = null;
  return {
    mode: MODES.LIVE,
    connected: true,
    interfaceVersion: ADAPTER_INTERFACE_VERSION,
    describe: () => ({ mode: MODES.LIVE, connected: true, interfaceVersion: ADAPTER_INTERFACE_VERSION }),
    async load(options) {
      const payload = await transport.snapshot(options?.signal);
      const problems = validateRunSnapshot(payload);
      if (payload?.meta?.mode !== MODES.LIVE) problems.unshift("meta.mode: live data must be marked live");
      if (problems.length) throw new SourceError(`Live data does not match the contract (${problems[0]}).`);
      return payload;
    },
    // fn receives validated events; onState (optional) receives the transport's connection state.
    subscribe(fn, onState) {
      const off = bus.subscribe(fn);
      const offState = typeof onState === "function" ? states.subscribe(onState) : () => {};
      if (!stop) stop = transport.subscribe((event) => { if (validateEventEnvelope(event).length === 0) bus.emit(event); }, (state) => states.emit(state));
      return () => {
        off(); offState();
        if (bus.size() === 0 && stop) { stop(); stop = null; }
      };
    },
    dispose() { stop?.(); stop = null; bus.dispose(); states.dispose(); transport.dispose?.(); },
  };
}

export function selectSource(search, transport) {
  return modeFromSearch(search) === MODES.LIVE ? createLiveSource(transport) : createDemoSource();
}
