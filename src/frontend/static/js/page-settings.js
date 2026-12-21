import { h } from "./dom.js";
import { badge, button, card, demoBanner, metricList, openDialog, pageHeader } from "./components.js";
import { titleCase } from "./format.js";
import { presentation } from "./presentation.js";

export function settingsPage({ data, prefs, setPrefs, resetPrefs, live, stream, onCleanup }) {
  const radio = (value, label) => h("label", { class: "choice" }, h("input", { type: "radio", name: "theme", value, checked: prefs.theme === value, onChange: () => setPrefs({ theme: value }) }), h("span", {}, label));
  const check = (key, label) => h("label", { class: "choice" }, h("input", { type: "checkbox", checked: Boolean(prefs[key]), onChange: (e) => setPrefs({ [key]: e.target.checked }) }), h("span", {}, label));
  const select = (key, id, label, options, parse = (v) => v) => h("div", { class: "field" }, h("label", { for: id }, label),
    h("select", { class: "select", id, onChange: (e) => setPrefs({ [key]: parse(e.target.value) }) }, options.map(([value, text]) => h("option", { value: String(value), selected: String(prefs[key]) === String(value) }, text))));
  const num = (v) => Number(v);
  const p = presentation(data.meta?.mode);

  const streamBox = h("div", {});
  const renderStream = () => {
    if (!live) { streamBox.replaceChildren(h("p", { class: "list__meta" }, `Not available until the ${p.name.toLowerCase()} data has loaded.`)); return; }
    const s = live.status();
    const running = Boolean(stream?.status().running);
    const active = p.simulated ? running : s.connection !== "disconnected";
    streamBox.replaceChildren(metricList([
      { label: "Mode", value: p.modeLabel }, { label: "Transport", value: p.simulated ? "Local JSON fixture. Live transport is not connected." : "Read-only live summary transport." },
      { label: p.streamName, value: active ? badge(s.connection === "connected" ? "success" : "warning", { label: titleCase(s.connection), tone: s.connection === "connected" ? "success" : "warning" }) : "Not running" },
      { label: "Events applied", value: String(s.counters.applied) }, { label: "Records in snapshot", value: `${data.stages.length} stages, ${data.files.length} files` }]));
  };
  renderStream();
  const unsubs = [live?.subscribe(renderStream), stream?.subscribe(renderStream)].filter(Boolean);
  onCleanup?.(() => unsubs.forEach((fn) => fn()));

  return h("div", { class: "page" },
    pageHeader({ title: "Settings", description: "Display preferences only. They never change how RIFTAVYR runs, and nothing sensitive is stored." }), demoBanner(data.meta),
    card({ title: "Appearance", body: h("div", { class: "form" },
      h("fieldset", { class: "fieldset" }, h("legend", {}, "Theme"), h("div", { class: "choices" }, radio("system", "System"), radio("light", "Light"), radio("dark", "Dark"))),
      select("density", "pref-density", "Density", [["comfortable", "Comfortable"], ["compact", "Compact"]]),
      check("reducedMotion", "Reduce motion"), check("sidebarCollapsed", "Collapse sidebar"), check("showCharts", "Show charts on the dashboard")) }),
    card({ title: "Tables", body: h("div", { class: "form" }, select("pageSize", "pref-page-size", "Rows per page", [[10, "10"], [25, "25"], [50, "50"]], num)) }),
    card({ title: "Live logs", subtitle: "How the log view is presented. Pausing the view never pauses anything running.", body: h("div", { class: "form" },
      check("logWrap", "Wrap long lines"), check("logShowSource", "Show the source column"),
      select("logWindow", "pref-log-window", "Rows shown at once", [[50, "50"], [100, "100"], [200, "200"]], num),
      check("logAutoScroll", "Scroll to the newest line automatically"),
      select("scrollBehavior", "pref-scroll", "Scroll style", [["instant", "Instant"], ["smooth", "Smooth"]]))}),
    card({ title: "Data source", body: streamBox }),
    card({ title: "Reset", body: button({ label: "Reset display preferences", variant: "danger", onClick: () => openDialog({
      title: "Reset display preferences?", body: h("p", {}, "Theme, density, motion, charts, table, log and scroll settings return to their defaults."), confirmLabel: "Reset", cancelLabel: "Cancel", danger: true, onConfirm: resetPrefs }) }) }));
}
