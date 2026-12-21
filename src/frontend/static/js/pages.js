import { h } from "./dom.js";
import { emptyState, pageHeader } from "./components.js";
import { createPageLoader } from "./page-loader.js";
import { COMPONENT_ROUTE_IDS } from "./routes.js";

export const PAGE_LOADERS = Object.freeze({
  dashboard: () => import("./page-dashboard.js").then((m) => m.dashboard),
  stages: () => import("./page-stages.js").then((m) => m.stagesPage),
  "stage-detail": () => import("./page-stage-detail.js").then((m) => m.stageDetailPage),
  findings: () => import("./page-findings.js").then((m) => m.findingsPage),
  settings: () => import("./page-settings.js").then((m) => m.settingsPage),
  "output-files": () => import("./page-files.js").then((m) => m.outputFilesPage),
  "live-logs": () => import("./page-logs.js").then((m) => m.liveLogsPage),
  "run-history": () => import("./page-history.js").then((m) => m.runHistoryPage),
  "run-detail": () => import("./page-history.js").then((m) => m.runDetailPage),
  ...Object.fromEntries(COMPONENT_ROUTE_IDS.map((id) => [id, () => import("./page-component.js").then((m) => m.componentPage(id))])),
});

const loader = createPageLoader(PAGE_LOADERS);

function notFound() {
  return h("div", { class: "page" }, pageHeader({ title: "Page not found" }),
    emptyState({ title: "This page does not exist", message: "Use the sidebar to open a monitoring page." }));
}

// True when the page can be rendered right now, without waiting for its module.
export const isPageReady = (route) => !route || !loader.knows(route.id) || loader.isReady(route.id);

// Returns the render function (ctx -> Node) for the route, loading its module if needed.
export async function loadPage(route) {
  if (!route) return notFound;
  return (await loader.load(route.id)) ?? notFound;
}

export function pageRenderer(route) {
  return (route && loader.get(route.id)) || notFound;
}
