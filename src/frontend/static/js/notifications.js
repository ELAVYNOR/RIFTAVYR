import { h, clear } from "./dom.js";
import { iconButton, button, emptyState, badge } from "./components.js";
import { formatTime } from "./format.js";

export function createNotifications() {
  const items = [];
  let open = false;
  let seq = 0;

  const badgeEl = h("span", { class: "bell__count", hidden: true });
  const trigger = iconButton({ iconName: "bell", label: "Notifications", expanded: false, controls: "notify-panel", onClick: () => toggle() });
  trigger.classList.add("bell");
  trigger.append(badgeEl);
  const list = h("ul", { class: "notify__list" });
  const panel = h("div", { class: "notify__panel", id: "notify-panel", role: "region", "aria-label": "Notifications", hidden: true },
    h("div", { class: "notify__head" }, h("h2", { class: "notify__title" }, "Notifications"),
      button({ label: "Clear all", variant: "ghost", size: "sm", onClick: () => { items.length = 0; render(); } })),
    list);
  const element = h("div", { class: "notify" }, trigger, panel);
  const toasts = h("div", { class: "toast-region", role: "status", "aria-live": "polite" });

  function render() {
    const unread = items.filter((n) => !n.read).length;
    badgeEl.hidden = unread === 0;
    badgeEl.textContent = String(unread);
    trigger.setAttribute("aria-label", unread ? `Notifications, ${unread} unread` : "Notifications");
    clear(list);
    if (!items.length) list.append(h("li", {}, emptyState({ title: "No notifications", message: "Events from the app appear here." })));
    for (const n of items) {
      list.append(h("li", { class: `notify__item${n.read ? "" : " is-unread"}` },
        h("div", { class: "notify__row" }, badge(n.tone, { label: n.tone === "danger" ? "Error" : n.tone === "warning" ? "Warning" : n.tone === "success" ? "Success" : "Info", tone: n.tone }), h("time", { class: "notify__time" }, formatTime(n.at))),
        h("p", { class: "notify__msg" }, h("strong", {}, n.title), n.message ? ` ${n.message}` : "")));
    }
  }

  function setOpen(next) {
    open = next;
    panel.hidden = !open;
    trigger.setAttribute("aria-expanded", String(open));
    if (open) { items.forEach((n) => { n.read = true; }); render(); }
  }
  const toggle = () => setOpen(!open);

  const onDoc = (e) => { if (open && !element.contains(e.target)) setOpen(false); };
  const onKey = (e) => { if (open && e.key === "Escape") { setOpen(false); trigger.focus(); } };
  document.addEventListener("click", onDoc);
  document.addEventListener("keydown", onKey);

  function push({ tone = "info", title, message = "" }) {
    seq += 1;
    items.unshift({ id: seq, tone, title, message, at: new Date().toISOString(), read: open });
    if (items.length > 50) items.pop();
    render();
    const toast = h("div", { class: `toast toast--${tone}` }, h("strong", {}, title), message ? h("span", {}, message) : null);
    toasts.append(toast);
    setTimeout(() => toast.remove(), 5000);
  }

  render();
  return { element, toasts, push, destroy() { document.removeEventListener("click", onDoc); document.removeEventListener("keydown", onKey); } };
}
