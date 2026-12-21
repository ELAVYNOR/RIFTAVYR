import { h } from "./dom.js";
import { card, metricList, breadcrumb, pageHeader } from "./components.js";
import { routePath, stagePath } from "./routes.js";
import { getJson } from "./live-transport.js";

const link = (href, label) => h("a", { href, class: "link" }, label);
const note = (message) => h("p", { class: "list__meta" }, message);
const files = (items) => items.length ? h("ul", { class: "list" }, items.map((name) =>
  h("li", { class: "mono" }, name))) : note("No file names recorded.");
const metrics = (values) => metricList(Object.entries(values).map(([label, value]) => ({ label, value: String(value) })));

function watch(ctx, query, paint) {
  let last = "";
  let timer;
  const controller = new AbortController();
  const { signal } = controller;
  const load = async () => {
    try {
      const result = await getJson(window.fetch.bind(window), "/api/live/stage-results?" + query, signal);
      const signature = JSON.stringify(result);
      if (!signal.aborted && last !== signature) {
        paint(result);
        last = signature;
      }
    } catch {
      if (!signal.aborted) { last = ""; paint(null); }
    } finally {
      if (!signal.aborted) timer = setTimeout(load, 5000);
    }
  };
  ctx.onCleanup(() => { clearTimeout(timer); controller.abort(); });
  load();
}

export function otherStages(ctx) {
  if (ctx.data.meta?.mode !== "live") return null;
  const el = h("div");
  watch(ctx, "", (result) => {
    const extra = result?.stages.filter((id) => !ctx.data.stageById.has(id)) || [];
    el.replaceChildren();
    if (extra.length) el.append(card({ title: "Stages in other output folders",
      body: h("ul", { class: "list" }, extra.map((id) => h("li", {}, link(stagePath(id), id.replaceAll("_", " "))))) }));
  });
  return el;
}

function toolCard(t) {
  return card({ title: t.name, subtitle: t.status, headingLevel: 3, body: [
    t.summary ? h("p", {}, t.summary) : null,
    Object.keys(t.metrics).length ? metrics(t.metrics) : null,
    t.inputs.length ? note("Inputs · " + t.inputs.join(", ")) : null,
    t.files.length ? files(t.files) : null,
    t.errors ? note(String(t.errors) + " errors recorded") : null,
    !t.files.length && !t.summary && !Object.keys(t.metrics).length ? note("No separate tool output recorded.") : null,
  ] });
}

function resultCards(d, run, path, offset) {
  const page = (start) => path + "?run=" + run.id + "&offset=" + start;
  return [
    card({ title: run.label, subtitle: "Selected output folder · " + d.status,
      actions: link(path, "Back to output folders"), body: [
        h("h3", {}, "Final summary"), d.summary.map((line) => h("p", {}, line)),
        d.error ? h("p", { role: "alert" }, d.error) : null,
        d.stale ? note("An earlier final record conflicts with this attempt and was omitted.") : null,
        Object.keys(d.metrics).length ? metrics(d.metrics) : null,
      ] }),
    h("div", { class: "grid grid--two" },
      card({ title: "Inputs", body: files(d.inputs) }),
      card({ title: "Distinct outputs", body: files(d.outputs) })),
    h("h2", {}, "Tools and results"),
    d.tools.length ? h("div", { class: "grid grid--two" }, d.tools.map(toolCard)) : note("No tool records available for this stage."),
    card({ title: "Stage log", subtitle: String(d.logCount) + " entries · newest first" + (d.logTail ? " · recent log segment only" : ""),
      body: [
        d.logs.length ? h("ol", { class: "stage-lines" }, d.logs.map((row) => h("li", {},
          h("span", {}, [row.time, row.source].filter(Boolean).join(" · ")), h("div", {}, row.message)))) :
          note("No saved log entries on this page."),
        h("nav", { class: "stage-nav", "aria-label": "Log pages" },
          offset ? link(page(Math.max(0, offset - 100)), "Newer entries") : null,
          offset + 100 < d.logCount ? link(page(offset + 100), "Older entries") : null),
      ] }),
  ];
}

export function runResults(ctx, stage) {
  const id = ctx.route.params.id;
  const path = stagePath(id);
  const run = ctx.route.query?.run || "";
  const raw = ctx.route.query?.offset || "";
  const offset = /^\d{1,8}$/.test(raw) ? Number(raw) : 0;
  const panel = h("div", { class: "page stage-results" }, note("Reading output folders…"));
  ctx.onData?.(() => {});
  watch(ctx, new URLSearchParams({ stage: id, run, offset: String(offset) }), (response) => {
    if (!response) {
      panel.replaceChildren(note("Cannot read the saved outputs. Retrying…"), link(path, "Back to output folders"));
      return;
    }
    if (!run) {
      panel.replaceChildren(card({ title: "Output folders", subtitle: "Choose a run to see its tools, results and stage log.",
        body: response.runs.length ? h("ul", { class: "list" }, response.runs.map((r) =>
          h("li", { class: "list__item" }, link(path + "?run=" + r.id, r.label),
            note(r.status + (r.current ? " · dashboard run" : ""))))) : note("No saved output for this stage yet.") }));
      return;
    }
    const selected = response.runs.find((item) => item.id === run);
    if (!selected || !response.detail) {
      panel.replaceChildren(note("This output is unavailable."), link(path, "Back to output folders"));
      return;
    }
    const scroll = panel.querySelector(".stage-lines")?.scrollTop || 0;
    panel.replaceChildren(...resultCards(response.detail, selected, path, offset));
    const lines = panel.querySelector(".stage-lines");
    if (lines) lines.scrollTop = scroll;
  });
  const title = stage?.name || id.replaceAll("_", " ");
  return h("div", { class: "page" },
    breadcrumb([{ label: "Stages", href: routePath("stages") }, { label: title }]),
    pageHeader({ title }), panel);
}
