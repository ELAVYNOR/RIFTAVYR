// Mode presentation, kept apart from the data source so demo and live wording can be tested in isolation.
// An unknown mode always falls back to the demo wording: fixture data is never presented as real status.

export const MODE = Object.freeze({ DEMO: "demo", LIVE: "live" });

const PRESENTATIONS = Object.freeze({
  [MODE.DEMO]: Object.freeze({
    mode: MODE.DEMO, name: "Demo", filesBase: "/api/demo/files", simulated: true, banner: "Demo", runNoun: "demo run", streamName: "Mock stream",
    modeLabel: "Demo (synthetic)", reportsSubtitle: "Demo files only", artifactsSubtitle: "Output metadata and safe demo previews",
    downloadNoun: "demo excerpts", sourceTip: "Source of the data on screen. Demo data is synthetic and loaded from the local preview.",
  }),
  [MODE.LIVE]: Object.freeze({
    mode: MODE.LIVE, name: "Live", filesBase: "/api/live/files", simulated: false, banner: null, runNoun: "run", streamName: "Live stream",
    modeLabel: "Live (read-only)", reportsSubtitle: "Eligible reports only", artifactsSubtitle: "Output metadata and bounded report previews",
    downloadNoun: "bounded copies of eligible reports", sourceTip: "Source of the data on screen. Live data is read-only.",
  }),
});

export const presentation = (mode) => PRESENTATIONS[mode] || PRESENTATIONS[MODE.DEMO];

// The mode of the page being shown, for helpers that have no data context (for example the file preview dialog).
let activeMode = MODE.DEMO;
export const setActiveMode = (mode) => { activeMode = PRESENTATIONS[mode] ? mode : MODE.DEMO; };
export const activePresentation = () => presentation(activeMode);

const CONNECTION_TEXT = Object.freeze({
  [MODE.DEMO]: Object.freeze({
    disconnected: ["neutral", "Live transport is disconnected (mock). Showing the loaded snapshot."],
    connecting: ["info", "Connecting to the mock stream\u2026"],
    connected: ["success", "Mock stream connected. Events are simulated, sanitized summaries."],
    reconnecting: ["warning", "Mock stream disconnected. Reconnecting; events are being missed."],
    stale: ["warning", "No events received recently. This data may be stale."],
  }),
  [MODE.LIVE]: Object.freeze({
    disconnected: ["neutral", "The live data stream is disconnected. Showing the last loaded snapshot."],
    connecting: ["info", "Connecting to the live data stream\u2026"],
    connected: ["success", "Live data stream connected. Events are read-only, sanitized summaries."],
    reconnecting: ["warning", "The live data stream was interrupted. Reconnecting; events may be missed."],
    stale: ["warning", "No events received recently. This data may be stale."],
  }),
});

// [tone, text] for the connection callout on the logs page.
export const connectionText = (mode, state) => (CONNECTION_TEXT[presentation(mode).mode][state] || ["neutral", "The connection state is unknown."]);

const STREAM_DOT = Object.freeze({ connected: "connected", stale: "connecting", connecting: "connecting", reconnecting: "connecting", disconnected: "offline" });

// The connection indicator in the top bar. dataStatus: loading | ready | error.
export function shellConnection({ mode, dataStatus, streamActive = false, streamState = "disconnected" } = {}) {
  const p = presentation(mode);
  if (dataStatus === "error") return { state: "offline", label: "Data unavailable" };
  if (dataStatus !== "ready") return { state: "connecting", label: `Loading ${p.name.toLowerCase()} data` };
  if (streamActive) return { state: STREAM_DOT[streamState] || "connecting", label: `${p.streamName}: ${streamState}` };
  return { state: "connected", label: `${p.name} data loaded` };
}
