"""RIFTAVYR terminal progress and optional live agent monitoring interfaces."""

__all__ = [
    "AgentDashboardService",
    "render_dashboard_text",
    "run_agent_dashboard",
    "run_tui",
]


def __getattr__(name):
    if name in {"AgentDashboardService", "render_dashboard_text"}:
        from security_analyzer.ui.agent_dashboard import AgentDashboardService, render_dashboard_text
        return {
            "AgentDashboardService": AgentDashboardService,
            "render_dashboard_text": render_dashboard_text,
        }[name]
    if name in {"run_agent_dashboard", "run_tui"}:
        from security_analyzer.ui.tui import run_agent_dashboard, run_tui
        return {"run_agent_dashboard": run_agent_dashboard, "run_tui": run_tui}[name]
    raise AttributeError(name)
