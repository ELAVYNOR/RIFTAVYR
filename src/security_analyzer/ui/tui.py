"""RIFTAVYR terminal interfaces: legacy scan progress and optional agent dashboard."""
from __future__ import annotations

from typing import Any, Callable

from security_analyzer.ui.plain import PlainProgress


def run_tui(
    *,
    target: str,
    start: Callable[[Callable[[Any], None] | None], tuple[int, dict[str, Any]]],
) -> tuple[int, dict[str, Any]]:
    """Preserve the existing non-clickable 17-stage progress interface."""
    progress = PlainProgress(target=target)
    code, state = start(lambda orchestrator: orchestrator.add_listener(progress.on_event))
    progress.print_banner(target=target)
    return code, state


def run_agent_dashboard(service, *, title: str = "RIFTAVYR Agent Dashboard") -> None:
    """Launch the optional Textual dashboard; never required for ordinary CLI scans."""
    try:
        from textual import on
        from textual.app import App, ComposeResult
        from textual.widgets import Button, Footer, Header, Static, TabbedContent, TabPane
    except ImportError:
        import sys

        print(
            "The Textual dashboard needs the optional UI extra: pip install -e '.[ui]'\n"
            "Falling back to `riftavyr-agent view <run>` (built-in web viewer).",
            file=sys.stderr,
        )
        return

    class RiftavyrApp(App):
        TITLE = title
        CSS = """
        Screen { layout: vertical; }
        #summary { height: 9; border: round $primary; padding: 1; }
        #graph, #events, #messages, #findings, #approvals, #tools, #notes, #runtime, #resources {
            height: 1fr; overflow-y: auto; border: round $surface; padding: 1;
        }
        #refresh { width: 18; margin: 1 0; }
        TabPane { padding: 1; }
        """
        BINDINGS = [("r", "refresh_dashboard", "Refresh"), ("q", "quit", "Quit")]

        def compose(self) -> ComposeResult:
            yield Header()
            yield Static("Loading RIFTAVYR scan state…", id="summary", markup=False)
            yield Button("Refresh now (r)", id="refresh")
            with TabbedContent(initial="agents"):
                with TabPane("Agents", id="agents"):
                    yield Static(id="graph", markup=False)
                with TabPane("Timeline", id="timeline"):
                    yield Static(id="events", markup=False)
                    yield Static(id="messages", markup=False)
                with TabPane("Findings", id="finding_tab"):
                    yield Static(id="findings", markup=False)
                with TabPane("Approvals", id="approval_tab"):
                    yield Static(id="approvals", markup=False)
                with TabPane("Tools", id="tools_tab"):
                    yield Static(id="tools", markup=False)
                with TabPane("Investigation", id="investigation"):
                    yield Static(id="notes", markup=False)
                with TabPane("Runtime", id="runtime_tab"):
                    yield Button(
                        "Reconcile runtime sessions",
                        id="reconcile_sessions",
                        disabled=service.session_manager is None,
                    )
                    yield Static(id="runtime", markup=False)
                with TabPane("Resources", id="resources_tab"):
                    yield Static(id="resources", markup=False)
            yield Footer()

        def on_mount(self) -> None:
            self.set_interval(service.refresh_interval_sec, self.refresh_dashboard)
            self.refresh_dashboard()

        @on(Button.Pressed, "#refresh")
        def refresh_button(self, _event) -> None:
            self.refresh_dashboard()

        @on(Button.Pressed, "#reconcile_sessions")
        def reconcile_button(self, _event) -> None:
            try:
                service.reconcile_runtime_sessions()
                self.query_one("#runtime", Static).update("Runtime sessions reconciled.")
            except Exception as exc:  # noqa: BLE001
                self.query_one("#runtime", Static).update(
                    f"Runtime reconciliation unavailable: {type(exc).__name__}"
                )
            self.refresh_dashboard()

        def action_refresh_dashboard(self) -> None:
            self.refresh_dashboard()

        def refresh_dashboard(self) -> None:
            data = service.snapshot()
            nodes = data["graph"]["nodes"]
            summary = [
                f"Scan: {data['scan_id']}   Target: {data['target_origin']}",
                f"Overall: {data['overall_status']}   Tasks: {len(nodes)}   "
                f"Pending approvals: {len(data['approvals'])}",
                f"Events: {len(data['events'])}   Tools: {len(data['tool_history'])}   "
                f"Sessions: {len(data['runtime_sessions'])}   Notes: {len(data['notes'])}",
                f"Last refresh: {data['captured_at']}",
            ]
            from security_analyzer.ui.sanitize import sanitize_display_text
            recent_tool = data["tool_history"][-1] if data["tool_history"] else None
            if recent_tool:
                summary.append(
                    "Latest agent activity: "
                    + sanitize_display_text(str(recent_tool.get("agent_id", "agent")), limit=64)
                    + " → "
                    + sanitize_display_text(str(recent_tool.get("tool_name", "tool")), limit=96)
                    + " ("
                    + sanitize_display_text(str(recent_tool.get("status", "unknown")), limit=32)
                    + ")"
                )
            candidates = [event for event in data["events"]
                          if event.get("event_type") == "finding_candidate"]
            if candidates:
                summary.append("Latest candidate: " + sanitize_display_text(
                    str((candidates[-1].get("details") or {}).get("title", "candidate")), limit=80))
            self.query_one("#summary", Static).update("\n".join(summary))
            graph_lines = []
            for node in nodes:
                graph_lines.append(
                    f"[{node['status']}] {node['agent_id']} · {node['task_id']}\n"
                    f"  {node['objective']}\n"
                    f"  depends on: {', '.join(node['dependencies']) or 'none'}"
                )
            self.query_one("#graph", Static).update("\n\n".join(graph_lines) or "No agent tasks.")
            self.query_one("#events", Static).update(
                "\n".join(f"{e.get('timestamp','')}  {e.get('event_type','')}  "
                           f"{e.get('agent_id','')}  {e.get('status','')}"
                           for e in data["events"]) or "No agent events recorded."
            )
            self.query_one("#messages", Static).update(
                "\\n".join(
                    f"{m.get('timestamp', '')}  {m.get('sender_id', '')} → "
                    f"{m.get('recipient_id', '')} [{m.get('message_type', '')}]\\n"
                    f"  {m.get('content', '')}"
                    for m in data["messages"]
                ) or "No agent-to-agent messages recorded."
            )
            self.query_one("#findings", Static).update(
                "\\n\\n".join(
                    f"{f.get('created_at', '')} [{f.get('severity', '')}] "
                    f"{f.get('verdict', '')} · {f.get('title', '')}\\n"
                    f"  {f.get('summary', '')}\\n"
                    f"  Finding: {f.get('finding_id', '')} · {f.get('event_type', '')}"
                    for f in data["findings"]
                ) or "No finding lifecycle events recorded in the evidence store."
            )
            self.query_one("#approvals", Static).update(
                "\n\n".join(
                    f"{a.get('request_id')}  [{a.get('risk')}] {a.get('tool_name')}\n"
                    f"Target: {a.get('target')}\nExpires: {a.get('expires_at')}\n"
                    f"Arguments: {', '.join(a.get('argument_names', []))}"
                    for a in data["approvals"]
                ) or "No pending approvals. Decisions remain in the authenticated host application."
            )
            active_tool_lines = [
                f"[RUNNING] {item.get('agent_id')} → {item.get('tool_name')} "
                f"({item.get('risk')}) invocation={item.get('invocation_id')}"
                for item in data["active_tools"]
            ]
            history_lines = [
                f"{row.get('timestamp', '')} [{row.get('status', '')}] "
                f"{row.get('agent_id', '')} → {row.get('tool_name', '')} "
                f"({row.get('duration_sec', '?')}s)"
                for row in data["tool_history"]
            ]
            self.query_one("#tools", Static).update(
                "\n".join(active_tool_lines + history_lines)
                or "No active or completed tool executions recorded."
            )
            self.query_one("#notes", Static).update(
                "\n\n".join(f"[{n.get('category')}] {n.get('title')} · {n.get('agent_id')}\n"
                             f"{n.get('content')}" for n in data["notes"])
                or "No investigation notes recorded."
            )
            self.query_one("#runtime", Static).update(
                "\n".join(f"{s.get('session_id')} [{s.get('status')}] "
                          f"network={s.get('network_mode')} exit={s.get('exit_code')}"
                          for s in data["runtime_sessions"]) or "No runtime sessions recorded."
            )
            self.query_one("#resources", Static).update(
                "\n".join(f"{key}: {value}" for key, value in data["resources"].items())
            )

    RiftavyrApp().run()
