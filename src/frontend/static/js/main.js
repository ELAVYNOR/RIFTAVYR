import { h, clear, icon } from "./dom.js";
import { createStore } from "./store.js";
import { ROUTES } from "./routes.js";
import { createRouter } from "./router.js";
import { loadPrefs, savePrefs, clearPrefs, DEFAULT_PREFS } from "./prefs.js";
import { applyPreferences, resolveTheme, watchSystemTheme } from "./theme.js";
import { selectSource, createLiveSource } from "./source.js";
import { createHttpTransport } from "./live-transport.js";
import { presentation, shellConnection, setActiveMode } from "./presentation.js";
import { createLiveState } from "./live-state.js";
import { createNotifications } from "./notifications.js";
import { loadingState, errorState, iconButton, infoTip } from "./components.js";
import { isPageReady, loadPage, pageRenderer } from "./pages.js";

const NARROW = window.matchMedia("(max-width: 900px)");
// The serving process decides the source. A page served by the embedded monitor can never fall back to demo data.
const servedMode = document.querySelector('meta[name="riftavyr-mode"]')?.getAttribute("content");
const source = servedMode === "live" ? createLiveSource(createHttpTransport()) : selectSource(window.location.search);
setActiveMode(source.mode);
const PRES = presentation(source.mode);
const MODE_NAME = PRES.name;
// These pages update themselves from the live state, so a live update must not rebuild them.
const SELF_UPDATING = new Set(["live-logs", "settings"]);

const store = createStore({
  route: null,
  path: window.location.pathname,
  search: window.location.search,
  prefs: loadPrefs(),
  drawerOpen: false,
  data: { status: "loading", value: null, error: null },
});
const notifications = createNotifications();
let cleanups = [];
let loadController = null;
let retryTimer = null;
let retryCount = 0;
const RETRY_DELAYS_MS = [1000, 2000, 5000, 10000];
const cancelRetry = () => { if (retryTimer !== null) { clearTimeout(retryTimer); retryTimer = null; } };
const scheduleRetry = () => {
  cancelRetry();
  const delay = RETRY_DELAYS_MS[Math.min(retryCount, RETRY_DELAYS_MS.length - 1)];
  retryCount += 1;
  retryTimer = setTimeout(() => { retryTimer = null; loadData({ retry: true }); }, delay);
};
let live = null;
let stream = null;
let unsubscribeLive = null;
let unsubscribeSource = null;
let remountTimer = null;
let mountToken = 0;
let querySilent = false;
let renderedVersion = -1;
let hiddenPending = false;
const dataHandlers = [];

function disposeLive() {
  unsubscribeLive?.(); unsubscribeLive = null;
  unsubscribeSource?.(); unsubscribeSource = null;
  stream?.dispose(); stream = null; live?.dispose(); live = null;
}

// A live update rebuilds the view, but never while the person is typing or a dialog is open.
function interacting() {
  const active = document.activeElement;
  return Boolean(document.querySelector("dialog[open]")) || Boolean(active && ui.view.contains(active) && /^(INPUT|SELECT|TEXTAREA)$/.test(active.tagName));
}
function scheduleLiveRemount() {
  if (remountTimer) return;
  const run = () => {
    remountTimer = null;
    if (document.hidden) { hiddenPending = true; return; }
    if (live && live.status().version === renderedVersion) return;
    if (interacting()) { remountTimer = setTimeout(run, 1000); return; }
    mountView({ focus: false });
  };
  remountTimer = setTimeout(run, 300);
}
function cancelLiveRemount() { clearTimeout(remountTimer); remountTimer = null; hiddenPending = false; }
function onVisibility() { if (!document.hidden && hiddenPending) { hiddenPending = false; scheduleLiveRemount(); } }

function runCleanups() {
  for (const fn of cleanups.splice(0)) {
    try { fn(); } catch (error) { console.error("cleanup failed", error); }
  }
}

function setPrefs(patch) {
  const prefs = { ...store.get().prefs, ...patch };
  savePrefs(prefs);
  store.set({ prefs });
}

function resetPrefs() {
  clearPrefs();
  store.set({ prefs: { ...DEFAULT_PREFS } });
  notifications.push({ tone: "success", title: "Display preferences reset." });
  if (store.get().route?.id === "settings") mountView({ focus: false });
}

async function loadData(options = {}) {
  cancelRetry();
  const isRetry = options && options.retry === true;
  if (!isRetry) retryCount = 0;
  loadController?.abort();
  loadController = new AbortController();
  disposeLive();
  store.set({ data: { status: "loading", value: null, error: null, waiting: isRetry && store.get().data?.waiting === true } });
  try {
    const raw = await source.load({ signal: loadController.signal });
    live = createLiveState(raw);
    if (source.mode === "demo") {
      // The simulator exists only in the source-checkout preview; an installed package does not ship it.
      const { createStreamController } = await import("./mock-stream.js");
      stream = createStreamController({ live });
      stream.subscribe(syncChrome);
    } else if (source.connected) {
      live.setConnection("connecting", Date.now());
      unsubscribeSource = source.subscribe((event) => { live.apply(event, Date.now()); }, (state) => live.setConnection(state, Date.now()));
    }
    unsubscribeLive = live.subscribe(({ kind }) => {
      if (kind === "data") store.set({ data: { status: "ready", value: live.model(), error: null, source: "live" } });
      else syncChrome();
    });
    const value = live.model();
    store.set({ data: { status: "ready", value, error: null, source: "load" } });
    notifications.push({ tone: "success", title: `${MODE_NAME} data loaded.`, message: `${value.stages.length} stages.` });
    if (value.dataIssues.length) notifications.push({ tone: "warning", title: "Some records were not usable.", message: `${value.dataIssues.length} data issues; affected records are excluded or shown as unknown.` });
  } catch (error) {
    if (error.name === "AbortError") return;
    if (error.waiting === true && source.mode === "live") {
      // The monitor is up but no run is attached yet: keep waiting instead of reporting an invalid response.
      store.set({ data: { status: "loading", value: null, error: null, waiting: true } });
      scheduleRetry();
      return;
    }
    store.set({ data: { status: "error", value: null, error: error.message } });
    notifications.push({ tone: "danger", title: `${MODE_NAME} data unavailable.`, message: error.message });
  }
}

function buildShell() {
  const nav = h("nav", { class: "nav", "aria-label": "Primary" });
  for (const group of [...new Set(ROUTES.map((r) => r.group))]) {
    const headingId = `nav-${group.toLowerCase()}`;
    nav.append(h("div", { class: "nav__group" }, h("p", { class: "nav__heading", id: headingId }, group),
      h("ul", { class: "nav__list", "aria-labelledby": headingId }, ROUTES.filter((r) => r.group === group).map((r) =>
        h("li", {}, h("a", { class: "nav__link", href: r.path, title: r.label, dataset: { route: r.id } }, icon(r.icon), h("span", { class: "nav__label" }, r.label)))))));
  }
  const sidebar = h("aside", { class: "sidebar", id: "sidebar" },
    h("div", { class: "brand" }, h("img", { class: "brand__mark", src: "/static/img/mark.svg", alt: "", width: "32", height: "32" }),
      h("div", { class: "brand__text" }, h("p", { class: "brand__name" }, "RIFTAVYR"), h("p", { class: "brand__sub" }, "Monitor"))),
    nav, h("div", { class: "sidebar__foot" }, h("span", { class: "mode-chip" }, h("span", { class: "mode-chip__dot", "aria-hidden": "true" }), h("span", { class: "nav__label" }, `${MODE_NAME} data`))));

  const menuBtn = iconButton({ iconName: "menu", label: "Toggle navigation", expanded: true, controls: "sidebar", onClick: toggleNav });
  const crumb = h("p", { class: "topbar__crumb" });
  const connDot = h("span", { class: "conn__dot", "aria-hidden": "true" });
  const connText = h("span", { class: "conn__text" });
  const conn = h("div", { class: "conn", role: "status" }, connDot, connText, infoTip(PRES.sourceTip));
  const themeBtn = iconButton({ iconName: "moon", label: "Switch theme", onClick: () => setPrefs({ theme: resolveTheme(store.get().prefs.theme) === "dark" ? "light" : "dark" }) });
  const topbar = h("header", { class: "topbar" }, menuBtn, crumb, h("div", { class: "topbar__spacer" }), conn, themeBtn, notifications.element);
  const view = h("div", { class: "view", id: "view" });
  const main = h("main", { class: "main", id: "main", tabindex: "-1" }, view);
  const scrim = h("div", { class: "scrim", onClick: () => store.set({ drawerOpen: false }) });
  const app = h("div", { class: "app" }, sidebar, scrim, h("div", { class: "app__body" }, topbar, main));
  const root = document.getElementById("root");
  clear(root).append(h("a", { class: "skip-link", href: "#main", onClick: (e) => { e.preventDefault(); main.focus(); } }, "Skip to content"), app, notifications.toasts);
  return { app, nav, menuBtn, crumb, connDot, connText, themeBtn, main, view, scrim };
}

function toggleNav() {
  const s = store.get();
  if (NARROW.matches) store.set({ drawerOpen: !s.drawerOpen });
  else setPrefs({ sidebarCollapsed: !s.prefs.sidebarCollapsed });
}

const ui = buildShell();
let hasRendered = false;

function syncChrome() {
  const { prefs, drawerOpen, route, data } = store.get();
  applyPreferences(prefs);
  const collapsed = !NARROW.matches && prefs.sidebarCollapsed;
  ui.app.classList.toggle("is-collapsed", collapsed);
  ui.app.classList.toggle("is-drawer-open", NARROW.matches && drawerOpen);
  ui.menuBtn.setAttribute("aria-expanded", String(NARROW.matches ? drawerOpen : !collapsed));
  const dark = resolveTheme(prefs.theme) === "dark";
  ui.themeBtn.replaceChildren(icon(dark ? "sun" : "moon"));
  ui.themeBtn.setAttribute("aria-label", dark ? "Switch to light theme" : "Switch to dark theme");
  ui.themeBtn.title = ui.themeBtn.getAttribute("aria-label");
  const streamActive = source.mode === "live" ? Boolean(source.connected && live) : Boolean(stream?.status().running);
  const conn = shellConnection({ mode: source.mode, dataStatus: data.status, streamActive: data.status === "ready" && streamActive, streamState: live?.status().connection });
  ui.connDot.dataset.state = conn.state;
  ui.connText.textContent = conn.label;
  for (const link of ui.nav.querySelectorAll(".nav__link")) {
    if (route && link.dataset.route === route.parent) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  const detail = route?.params?.id ? ` / ${route.params.id}` : "";
  ui.crumb.textContent = route ? `${route.group} / ${route.label}${detail}` : "Not found";
  document.title = `${route ? (route.params?.id ? `${route.label} ${route.params.id}` : route.label) : "Not found"} \u00b7 RIFTAVYR Monitor (${MODE_NAME})`;
}

const labelOf = (el) => el.getAttribute("aria-label") || el.getAttribute("name") || (el.textContent || "").trim().slice(0, 80);

// Remembers where the person was (scroll position and focused control) across an automatic rebuild.
function captureView() {
  const active = document.activeElement;
  const scroll = window.scrollY;
  if (!active || active === document.body || !ui.view.contains(active)) return { scroll, focus: null };
  const label = labelOf(active);
  const same = [...ui.view.querySelectorAll(active.tagName)].filter((el) => labelOf(el) === label);
  return { scroll, focus: { tag: active.tagName, label, index: Math.max(0, same.indexOf(active)) } };
}

function restoreView(kept) {
  if (!kept) return;
  if (kept.focus) {
    const same = [...ui.view.querySelectorAll(kept.focus.tag)].filter((el) => labelOf(el) === kept.focus.label);
    (same[kept.focus.index] || same[0])?.focus({ preventScroll: true });
  }
  window.scrollTo(0, kept.scroll);
}

function mountView({ focus }) {
  cancelLiveRemount();
  const kept = focus ? null : captureView();
  runCleanups();
  dataHandlers.length = 0;
  renderedVersion = live ? live.status().version : -1;
  clear(ui.view);
  const token = ++mountToken;
  const { route, data, prefs } = store.get();
  const finish = () => {
    if (!focus) { restoreView(kept); return; }
    const heading = ui.view.querySelector("#page-title");
    (heading || ui.main).focus({ preventScroll: true });
    window.scrollTo(0, 0);
  };
  const failed = (title, error) => {
    console.error(error);
    clear(ui.view).append(errorState({ title, message: error.message, onRetry: () => mountView({ focus: true }) }));
  };
  if (data.status === "loading") { ui.view.append(loadingState(data.waiting ? "Waiting for the run to start. This page updates automatically." : `Loading ${MODE_NAME.toLowerCase()} data`)); finish(); return; }
  if (data.status === "error") { ui.view.append(errorState({ title: `${MODE_NAME} data could not be loaded`, message: data.error, onRetry: () => loadData() })); finish(); return; }
  const ctx = {
    data: data.value, prefs, route, setPrefs, resetPrefs, live, stream, notify: (n) => notifications.push(n),
    onData: (fn) => { if (typeof fn === "function") dataHandlers.push(fn); }, navigate: (path) => router.navigate(path), syncQuery: (params) => router.replaceQuery(params), onCleanup: (fn) => cleanups.push(fn),
  };
  // The page module is loaded first, then rendered synchronously, so a stale load can never register cleanups.
  const show = (render) => {
    if (token !== mountToken) return;
    try { clear(ui.view).append(render(ctx)); } catch (error) { runCleanups(); failed("This page failed to render", error); }
    finish();
  };
  if (isPageReady(route)) { show(pageRenderer(route)); return; }
  ui.view.append(loadingState("Loading page"));
  loadPage(route).then(show, (error) => { if (token === mountToken) { failed("This page could not be loaded", error); finish(); } });
}

let prev = store.get();
store.subscribe((state) => {
  syncChrome();
  // A filter, sort or page change the person just made already shows on screen: record it, do not rebuild.
  if (querySilent) { querySilent = false; prev = state; return; }
  const routeChanged = state.route?.id !== prev.route?.id || state.path !== prev.path;
  const searchChanged = state.search !== prev.search;
  const dataChanged = state.data !== prev.data;
  const liveOnly = dataChanged && !routeChanged && !searchChanged && state.data.source === "live";
  if (liveOnly) {
    // A page that registered an update handler refreshes itself in place; any other page is rebuilt once, debounced.
    if (dataHandlers.length) { for (const fn of [...dataHandlers]) { try { fn(state.data.value); } catch (error) { console.error("page update failed", error); } } renderedVersion = live ? live.status().version : renderedVersion; }
    else if (!SELF_UPDATING.has(state.route?.id)) scheduleLiveRemount();
  } else if (routeChanged || searchChanged || dataChanged) mountView({ focus: routeChanged && hasRendered });
  hasRendered = true;
  prev = state;
});

const router = createRouter({
  onChange: ({ path, search, route }) => store.set({ path, search, route, drawerOpen: false }),
  onQuery: ({ path, search, route }) => { querySilent = true; store.set({ path, search, route }); querySilent = false; },
});

watchSystemTheme(syncChrome);
NARROW.addEventListener("change", () => { store.set({ drawerOpen: false }); syncChrome(); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && store.get().drawerOpen) { store.set({ drawerOpen: false }); ui.menuBtn.focus(); } });

function reportError(title, error) {
  console.error(title, error);
  notifications.push({ tone: "danger", title, message: error instanceof Error ? error.message : String(error) });
}
window.addEventListener("error", (e) => reportError("Unexpected error.", e.error || e.message));
window.addEventListener("unhandledrejection", (e) => reportError("Unexpected error.", e.reason));

document.addEventListener("visibilitychange", onVisibility);
window.addEventListener("pagehide", () => { cancelRetry(); document.removeEventListener("visibilitychange", onVisibility); cancelLiveRemount(); mountToken += 1; runCleanups(); disposeLive(); source.dispose(); });

router.start();
syncChrome();
loadData();
