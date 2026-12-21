import { resolveRoute, normalizePath } from "./routes.js";

// Query parameters that belong to the whole app, not to one page. They survive navigation and view-state updates.
export const GLOBAL_PARAMS = Object.freeze(["mode"]);

// Pure helper: copies global parameters from the current query into a page's own parameters.
export function withGlobalParams(params, currentSearch) {
  const current = new URLSearchParams(currentSearch || "");
  const next = new URLSearchParams(params);
  for (const key of GLOBAL_PARAMS) if (current.has(key) && !next.has(key)) next.set(key, current.get(key));
  return next;
}

export function createRouter({ onChange, onQuery }) {
  let started = false;

  const currentPath = () => normalizePath(window.location.pathname);

  function snapshot() {
    const path = currentPath();
    const search = window.location.search;
    const route = resolveRoute(path);
    return { path, search, route: route ? { ...route, query: Object.fromEntries(new URLSearchParams(search)) } : null };
  }

  const emit = () => onChange(snapshot());

  function navigate(target, { replace = false } = {}) {
    const url = new URL(target, window.location.origin);
    const kept = withGlobalParams(url.searchParams, window.location.search).toString();
    const next = normalizePath(url.pathname) + (kept ? `?${kept}` : "");
    if (next === currentPath() + window.location.search && !replace) return;
    window.history[replace ? "replaceState" : "pushState"]({}, "", next);
    emit();
  }

  // Updates the query string for the current page (filters, sort, page) without a re-render.
  // The router's own view of the URL is refreshed so a later remount reads the state the person just chose.
  function replaceQuery(params) {
    const search = withGlobalParams(params, window.location.search).toString();
    const next = currentPath() + (search ? `?${search}` : "");
    if (next === currentPath() + window.location.search) return;
    window.history.replaceState({}, "", next);
    onQuery?.(snapshot());
  }

  function onClick(event) {
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    const anchor = event.target instanceof Element ? event.target.closest("a[href]") : null;
    if (!anchor || anchor.target || anchor.hasAttribute("download")) return;
    const url = new URL(anchor.href, window.location.href);
    if (url.origin !== window.location.origin || !resolveRoute(url.pathname)) return;
    event.preventDefault();
    navigate(url.pathname + url.search);
  }

  const onPop = () => emit();

  return {
    start() {
      if (started) return;
      started = true;
      document.addEventListener("click", onClick);
      window.addEventListener("popstate", onPop);
      emit();
    },
    stop() {
      started = false;
      document.removeEventListener("click", onClick);
      window.removeEventListener("popstate", onPop);
    },
    navigate,
    replaceQuery,
  };
}
