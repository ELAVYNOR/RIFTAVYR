import { h, clear } from "./dom.js";
import { badge, breadcrumb, button, callout, card, dataTable, demoBanner, emptyState, errorState, loadingState, metricList, openDialog, pageHeader } from "./components.js";
import { presentation, activePresentation } from "./presentation.js";
import { formatBytes, formatDateTime, titleCase } from "./format.js";
import { fetchFilePreview } from "./datasource.js";
import { describePreview, inlineSegments } from "./preview.js";
import { FILE_STATUSES, isSafeFileId, breadcrumbFor, childFolders, entriesUnder, fileDownloadUrl, fileEntries, isDownloadable, normalizeDir, normalizeFileEntry } from "./files-model.js";
import { routePath } from "./routes.js";
import { queryToState, stateToQuery } from "./tablelogic.js";

const STATUS_TONE = { available: "success", missing: "danger", too_large: "warning", unavailable: "neutral" };
const STATUS_LABEL = { available: "Available", missing: "Missing", too_large: "Too large", unavailable: "Unavailable" };
const statusBadge = (status) => badge(status, { label: STATUS_LABEL[status] || titleCase(status), tone: STATUS_TONE[status] || "neutral" });
const FOLDER_PARAM = "folder";

// Every preview is built from text nodes or an inert/sandboxed element. Nothing is parsed as markup.
function renderBlocks(blocks) {
  const inline = (text) => inlineSegments(text).map((s) => (s.kind === "code" ? h("code", { class: "mono" }, s.text) : s.kind === "strong" ? h("strong", {}, s.text) : s.text));
  return h("div", { class: "md" }, blocks.map((b) => {
    if (b.type === "heading") return h(`h${Math.min(b.level + 2, 6)}`, { class: "md__heading" }, inline(b.text));
    if (b.type === "list") return h("ul", { class: "md__list" }, b.items.map((item) => h("li", {}, inline(item))));
    if (b.type === "code") return h("pre", { class: "preview mono", tabindex: "0" }, b.text);
    return h("p", {}, inline(b.text));
  }));
}

function renderCsv(d) {
  const notes = [d.truncatedRows ? "Showing the first rows only." : "", d.truncatedCols ? "Showing the first columns only." : "", d.ragged ? "Some rows have a different number of columns." : "", d.warning].filter(Boolean);
  return h("div", {},
    notes.length ? h("p", { class: "list__meta" }, notes.join(" ")) : null,
    h("div", { class: "table-wrap", role: "region", tabindex: "0", "aria-label": "CSV preview" },
      h("table", { class: "table" }, h("thead", {}, h("tr", {}, d.header.map((c) => h("th", { scope: "col" }, c)))),
        h("tbody", {}, d.rows.map((row) => h("tr", {}, row.map((c) => h("td", {}, c))))))));
}

export function renderPreview(d, name = "file") {
  switch (d.kind) {
    case "json": case "text":
      return h("div", {}, d.truncated ? h("p", { class: "list__meta" }, "Content was shortened for preview.") : null, h("pre", { class: "preview mono", tabindex: "0", "aria-label": `Preview of ${name}` }, d.text));
    case "markdown": return h("div", {}, d.truncated ? h("p", { class: "list__meta" }, "Content was shortened for preview.") : null, renderBlocks(d.blocks));
    case "csv": return renderCsv(d);
    case "image": return h("img", { class: "preview-image", src: d.src, alt: d.alt, width: 480 });
    case "html": return h("iframe", { class: "preview-frame", src: d.src, sandbox: "", referrerpolicy: "no-referrer", title: `Sandboxed preview of ${name}` });
    case "invalid":
      return h("div", {}, callout({ tone: "warning", iconName: "alert", title: `This ${d.format} could not be read.`, message: d.error }),
        d.text ? h("pre", { class: "preview mono", tabindex: "0", "aria-label": "Raw text" }, d.text) : null);
    case "unavailable": return emptyState({ title: "Preview unavailable", message: d.message, iconName: "files" });
    default: return emptyState({ title: "No preview for this type", message: d.message || "This file type cannot be previewed.", iconName: "files" });
  }
}

export function downloadControl(entry) {
  const url = fileDownloadUrl(entry.id);
  if (!isDownloadable(entry) || !url) return badge("unavailable", { label: "No download", tone: "neutral" });
  return h("a", { class: "btn btn--secondary btn--sm", href: url, download: entry.name, "aria-label": `Download ${entry.name}` }, "Download");
}

const previewNotice = () => (activePresentation().simulated
  ? { title: "Mock preview", message: "Synthetic content, shown as inert text or in a sandboxed frame. Nothing is executed." }
  : { title: "Report preview", message: "Bounded, sanitized report content, shown as inert text or in a sandboxed frame. Nothing is executed." });

// Opens a dialog and loads a bounded preview for one stable artifact ID.
export function openFilePreview(file) {
  const entry = normalizeFileEntry(file);
  const body = h("div", { class: "file-preview" });
  const controller = new AbortController();
  const render = (nodes) => clear(body).append(...nodes);
  render([loadingState("Loading preview")]);
  const dialog = openDialog({ title: entry.name, body });
  dialog.addEventListener("close", () => controller.abort());
  const head = () => h("div", {},
    callout({ tone: "info", ...previewNotice() }),
    metricList([{ label: "Type", value: titleCase(entry.type) }, { label: "Status", value: statusBadge(entry.status) }, { label: "Listed size", value: entry.size === null ? "Unknown" : formatBytes(entry.size) }, { label: "Modified", value: entry.modified ? formatDateTime(entry.modified) : "Unknown" }]));
  if (!isSafeFileId(entry.id)) { render([head(), emptyState({ title: "Preview unavailable", message: "This file has no stable ID, so it cannot be previewed.", iconName: "files" })]); return dialog; }
  fetchFilePreview(entry.id, { signal: controller.signal }).then((result) => {
    const desc = describePreview(result);
    render([head(), renderPreview(desc, entry.name), result.state === "ok" && result.payload.note ? h("p", { class: "list__meta" }, result.payload.note) : null, h("div", { class: "row-actions" }, downloadControl(entry))]);
  }).catch((error) => {
    if (error?.name !== "AbortError") render([errorState({ title: "Preview failed", message: "The preview could not be loaded." })]);
  });
  return dialog;
}

export function outputFilesPage({ data, route, prefs, syncQuery }) {
  const entries = fileEntries(data);
  const names = new Map(data.components.map((c) => [c.id, c.name]));
  const dir = normalizeDir(route?.query?.[FOLDER_PARAM], entries);
  const crumbs = breadcrumbFor(dir).map((c, i, all) => ({ label: c.label, href: i === all.length - 1 ? null : c.dir ? `${routePath("output-files")}?${FOLDER_PARAM}=${encodeURIComponent(c.dir)}` : routePath("output-files") }));
  const rows = entriesUnder(entries, dir).map((e) => ({ ...e, componentName: names.get(e.component) || e.component }));
  const folders = childFolders(entries, dir);
  const types = [...new Set(entries.map((e) => e.type))].sort();
  const initial = queryToState(route?.query, { filterOptions: { type: types, status: [...FILE_STATUSES, "unavailable"] }, sortKeys: ["name", "type", "status", "componentName", "size", "modified"] });
  const sizeValue = (row) => (row.size === null ? -1 : row.size);

  const body = entries.length === 0
    ? emptyState({ title: "No output files", message: "No output files are recorded for this run.", iconName: "files" })
    : [
      folders.length ? h("ul", { class: "folders", "aria-label": "Folders" }, folders.map((f) => h("li", {}, h("a", { class: "folder", href: `${routePath("output-files")}?${FOLDER_PARAM}=${encodeURIComponent(f.path)}` }, h("span", { class: "folder__name" }, f.name), h("span", { class: "folder__count" }, String(f.count)))))) : null,
      dataTable({
        label: "Output files", rows, pageSize: prefs?.pageSize || 25, searchKeys: ["name", "type", "componentName", "dir"], initial,
        onStateChange: (state) => { const params = stateToQuery(state, ["type", "status"]); if (dir) params.set(FOLDER_PARAM, dir); syncQuery?.(params); },
        filters: [{ key: "type", label: "Type", options: types.map((t) => ({ value: t, label: titleCase(t) })) }, { key: "status", label: "Status", options: [...FILE_STATUSES, "unavailable"].map((s) => ({ value: s, label: STATUS_LABEL[s] })) }],
        columns: [
          { key: "name", label: "Name", sortable: true, render: (r) => h("span", {}, h("span", { class: "file-name" }, r.name), h("span", { class: "list__meta mono file-dir" }, r.dir)) },
          { key: "type", label: "Type", sortable: true, render: (r) => titleCase(r.type) },
          { key: "status", label: "Status", sortable: true, render: (r) => statusBadge(r.status) },
          { key: "componentName", label: "Component", sortable: true },
          { key: "size", label: "Size", sortable: true, sortValue: sizeValue, align: "end", render: (r) => (r.size === null ? "Unknown" : formatBytes(r.size)) },
          { key: "modified", label: "Modified", sortable: true, render: (r) => (r.modified ? formatDateTime(r.modified) : "Unknown") },
          { key: "id", label: "Actions", render: (r) => h("div", { class: "row-actions" }, button({ label: "Preview", size: "sm", ariaLabel: `Preview ${r.name}`, onClick: () => openFilePreview(r) }), downloadControl(r)) },
        ],
      }),
    ];
  return h("div", { class: "page" }, breadcrumb(crumbs),
    pageHeader({ title: "Output Files", description: `Browse run artifacts by stable ID. Previews are bounded and safe; downloads are ${presentation(data.meta?.mode).downloadNoun}.` }), demoBanner(data.meta),
    card({ title: dir ? dir : "All files", subtitle: `${rows.length} ${rows.length === 1 ? "file" : "files"}`, body }));
}
