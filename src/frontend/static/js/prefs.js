const KEY = "riftavyr.frontend.prefs";

export const DEFAULT_PREFS = Object.freeze({
  theme: "system",
  density: "comfortable",
  reducedMotion: false,
  sidebarCollapsed: false,
  showCharts: true,
  pageSize: 25,
  logWrap: false,
  logShowSource: true,
  logWindow: 100,
  logAutoScroll: true,
  scrollBehavior: "instant",
});

const VALID = {
  theme: (v) => ["system", "light", "dark"].includes(v),
  density: (v) => ["comfortable", "compact"].includes(v),
  reducedMotion: (v) => typeof v === "boolean",
  sidebarCollapsed: (v) => typeof v === "boolean",
  showCharts: (v) => typeof v === "boolean",
  pageSize: (v) => [10, 25, 50].includes(v),
  logWrap: (v) => typeof v === "boolean",
  logShowSource: (v) => typeof v === "boolean",
  logWindow: (v) => [50, 100, 200].includes(v),
  logAutoScroll: (v) => typeof v === "boolean",
  scrollBehavior: (v) => ["instant", "smooth"].includes(v),
};

export function sanitizePrefs(raw) {
  const clean = { ...DEFAULT_PREFS };
  if (raw && typeof raw === "object") {
    for (const key of Object.keys(VALID)) {
      if (VALID[key](raw[key])) clean[key] = raw[key];
    }
  }
  return clean;
}

export function loadPrefs() {
  try {
    return sanitizePrefs(JSON.parse(localStorage.getItem(KEY) || "{}"));
  } catch {
    return { ...DEFAULT_PREFS };
  }
}

export function savePrefs(prefs) {
  try {
    localStorage.setItem(KEY, JSON.stringify(sanitizePrefs(prefs)));
    return true;
  } catch {
    return false;
  }
}

export function clearPrefs() {
  try {
    localStorage.removeItem(KEY);
  } catch {
    /* storage unavailable: display preferences simply will not persist */
  }
}
