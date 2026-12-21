const query = () => window.matchMedia("(prefers-color-scheme: dark)");

export function resolveTheme(choice) {
  if (choice === "light" || choice === "dark") return choice;
  return query().matches ? "dark" : "light";
}

export function applyPreferences(prefs) {
  const root = document.documentElement;
  root.setAttribute("data-theme", resolveTheme(prefs.theme));
  root.setAttribute("data-density", prefs.density);
  root.setAttribute("data-motion", prefs.reducedMotion ? "reduce" : "system");
  root.setAttribute("data-charts", prefs.showCharts === false ? "hide" : "show");
}

export function watchSystemTheme(onChange) {
  const mq = query();
  const handler = () => onChange();
  mq.addEventListener("change", handler);
  return () => mq.removeEventListener("change", handler);
}
