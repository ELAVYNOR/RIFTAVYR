import { ID_PATTERN } from "./model.js";

export const ROUTES = Object.freeze([
  { id: "dashboard", path: "/", label: "Dashboard", group: "Monitor", icon: "dashboard" },
  { id: "stages", path: "/stages", label: "Stages", group: "Monitor", icon: "stages" },
  { id: "security-analyzer", path: "/security-analyzer", label: "Security Analyzer", group: "Components", icon: "shield" },
  { id: "riftavyr-evolution", path: "/riftavyr-evolution", label: "RIFTAVYR Evolution", group: "Components", icon: "evolution" },
  { id: "qito", path: "/qito", label: "Qito", group: "Components", icon: "bolt" },
  { id: "ai-agent", path: "/ai-agent", label: "AI Agent", group: "Components", icon: "agent" },
  { id: "browser", path: "/browser", label: "Browser", group: "Components", icon: "browser" },
  { id: "findings", path: "/findings", label: "Findings", group: "Results", icon: "findings" },
  { id: "output-files", path: "/output-files", label: "Output Files", group: "Results", icon: "files" },
  { id: "live-logs", path: "/live-logs", label: "Live Logs", group: "Results", icon: "logs" },
  { id: "run-history", path: "/run-history", label: "Run History", group: "Results", icon: "history" },
  { id: "settings", path: "/settings", label: "Settings", group: "System", icon: "settings" },
]);

// Detail routes are not listed in the sidebar; they highlight their parent entry.
export const DETAIL_ROUTES = Object.freeze([
  { id: "stage-detail", prefix: "/stages/", parent: "stages", label: "Stage details", group: "Monitor", icon: "stages" },
  { id: "run-detail", prefix: "/run-history/", parent: "run-history", label: "Run details", group: "Results", icon: "history" },
]);

export const COMPONENT_ROUTE_IDS = Object.freeze(["security-analyzer", "riftavyr-evolution", "qito", "ai-agent", "browser"]);

export function normalizePath(pathname) {
  if (pathname.length > 1 && pathname.endsWith("/")) return pathname.replace(/\/+$/, "") || "/";
  return pathname;
}

export function resolveRoute(pathname) {
  const path = normalizePath(pathname);
  const exact = ROUTES.find((route) => route.path === path);
  if (exact) return { ...exact, parent: exact.id, params: {} };
  for (const detail of DETAIL_ROUTES) {
    if (!path.startsWith(detail.prefix)) continue;
    const id = path.slice(detail.prefix.length);
    if (ID_PATTERN.test(id)) return { id: detail.id, label: detail.label, group: detail.group, icon: detail.icon, parent: detail.parent, path, params: { id } };
  }
  return null;
}

export const findRoute = resolveRoute;

export const routePath = (id) => (ROUTES.find((route) => route.id === id) || { path: "/" }).path;
export const stagePath = (id) => `/stages/${encodeURIComponent(id)}`;
export const runPath = (id) => `/run-history/${encodeURIComponent(id)}`;
