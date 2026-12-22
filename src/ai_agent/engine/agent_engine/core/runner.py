# Modified by RIFTAVYR contributors from the upstream Apache-2.0 source named in NOTICE.
"""Top-level RIFTAVYR Agent scan runner."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import logging
import os
import time
import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from agents import RunConfig
from agents.sandbox import SandboxRunConfig
from openai import RateLimitError

from ai_agent.engine import host as _engine_host
from ai_agent.engine.agent_engine.agents.factory import (
    build_riftavyr_agent_agent,
    make_child_factory,
    register_agent_tools,
)
from ai_agent.engine.agent_engine.agents.prompt import render_scope_prompt, render_system_prompt
from ai_agent.engine.agent_engine.config import codex

load_settings = _engine_host.load("agent_engine.config", "load_settings")
from ai_agent.engine.agent_engine.config.models import (  # noqa: E402
    RiftavyrAgentProvider,
    configure_sdk_api_route,
    configure_sdk_model_defaults,
    model_supports_images,
    supports_strict_tool_schemas,
    uses_chat_completions_tool_schema,
)
from ai_agent.engine.agent_engine.config.settings import DEFAULT_MAX_TURNS, ActionApprovalSettings  # noqa: E402
from ai_agent.engine.agent_engine.core.action_approvals import (  # noqa: E402
    ActionApprovalGuard,
    ApprovalEventSink,
    build_execution_facts,
)
from ai_agent.engine.agent_engine.core.agents import AgentCoordinator, BudgetPolicy  # noqa: E402
from ai_agent.engine.agent_engine.core.execution import (  # noqa: E402
    respawn_subagents,
    run_agent_loop,
)
from ai_agent.engine.agent_engine.core.execution import (  # noqa: E402
    spawn_child_agent as start_child_agent,
)
from ai_agent.engine.agent_engine.core.hooks import (  # noqa: E402
    SUBAGENT_TURN_LIMITS_KEY,
    BudgetExceededError,
    ReportUsageHooks,
)
from ai_agent.engine.agent_engine.core.inputs import (  # noqa: E402
    build_root_task,
    build_scan_targets,
    build_scope_context,
    make_model_settings,
)

run_dir_for = _engine_host.load("agent_engine.core.paths", "run_dir_for")
runtime_state_dir = _engine_host.load("agent_engine.core.paths", "runtime_state_dir")
reset_assessment_mode = _engine_host.load("agent_engine.core.scope_guard", "reset_assessment_mode")
reset_scope_engine = _engine_host.load("agent_engine.core.scope_guard", "reset_scope_engine")
set_assessment_mode = _engine_host.load("agent_engine.core.scope_guard", "set_assessment_mode")
set_scope_engine = _engine_host.load("agent_engine.core.scope_guard", "set_scope_engine")
from ai_agent.engine.agent_engine.core.sessions import open_agent_session  # noqa: E402

get_global_report_state = _engine_host.load("agent_engine.report.state", "get_global_report_state")
session_manager = _engine_host.load("agent_engine.runtime", "session_manager")
set_scan_phase = _engine_host.load("agent_engine.telemetry", "set_scan_phase")
set_scan_id = _engine_host.load("agent_engine.telemetry.logging", "set_scan_id")
setup_scan_logging = _engine_host.load("agent_engine.telemetry.logging", "setup_scan_logging")
finish_scan = _engine_host.load("agent_engine.tools.finish.tool", "finish_scan")
WORKSPACE_SPILL_DIR = _engine_host.load("agent_engine.tools.output_store", "WORKSPACE_SPILL_DIR")
configure_spill_writer = _engine_host.load("agent_engine.tools.output_store", "configure_spill_writer")
create_vulnerability_report = _engine_host.load("agent_engine.tools.reporting.tool", "create_vulnerability_report")
list_scanner_tools = _engine_host.load("agent_engine.tools.scanner_gateway", "list_scanner_tools")
scanner_run_tool = _engine_host.load("agent_engine.tools.scanner_gateway", "scanner_run_tool")
vulnerability_assess = _engine_host.load("agent_engine.tools.vulnerability_assessment", "vulnerability_assess")
source_list_readonly_roots = _engine_host.load("agent_engine.tools.source_inspection", "source_list_readonly_roots")
source_read_file = _engine_host.load("agent_engine.tools.source_inspection", "source_read_file")
browser_control = _engine_host.load("agent_engine.tools.agent_browser", "browser_control")
get_application_graph_view = _engine_host.load("agent_engine.tools.intelligence.tools", "get_application_graph_view")
get_attack_surface_graph = _engine_host.load("agent_engine.tools.intelligence.tools", "get_attack_surface_graph")
get_investigation_coverage = _engine_host.load("agent_engine.tools.intelligence.tools", "get_investigation_coverage")
get_investigation_priorities = _engine_host.load("agent_engine.tools.intelligence.tools", "get_investigation_priorities")
recall_structured_investigation = _engine_host.load("agent_engine.tools.intelligence.tools", "recall_structured_investigation")
remember_structured_investigation = _engine_host.load("agent_engine.tools.intelligence.tools", "remember_structured_investigation")
dispatch_pending_investigation_tasks = _engine_host.load("agent_engine.tools.investigation.planning", "dispatch_pending_investigation_tasks")
list_adaptive_tasks = _engine_host.load("agent_engine.tools.investigation.planning", "list_adaptive_tasks")
record_investigation_discovery = _engine_host.load("agent_engine.tools.investigation.planning", "record_investigation_discovery")
ScopeEngine = _engine_host.load("core.scope_engine", "ScopeEngine")
ScopePolicy = _engine_host.load("core.scope_engine", "ScopePolicy")

if TYPE_CHECKING:
    from agents.memory import SQLiteSession
    from agents.result import RunResultBase
    from agents.tool import Tool

    StatusSink = object  # project-provided type
    McpConnectionRequest = object  # project-provided type
    McpRegistry = object  # project-provided type


logger = logging.getLogger("ai_agent.engine.agent_engine.core.runner")

# Register once before root/child agents are built. The tools resolve the
# current scan workspace and ScopeEngine from each SDK invocation context.
register_agent_tools(
    list_scanner_tools,
    scanner_run_tool,
    vulnerability_assess,
    source_list_readonly_roots,
    source_read_file,
    browser_control,
    get_attack_surface_graph,
    get_investigation_coverage,
    get_investigation_priorities,
    remember_structured_investigation,
    recall_structured_investigation,
    get_application_graph_view,
    record_investigation_discovery,
    list_adaptive_tasks,
    dispatch_pending_investigation_tasks,
)

_MCP_PROMPT_WARMUP_TIMEOUT_SECONDS = 30.0

StreamEventSink = Callable[[str, Any], None]

# Receives the run's MCP connection roster as a list of non-secret status dicts
# ({"name", "provider", "tool_count", "dead", "state"}), once when the connections
# are registered and again on lifecycle transitions. An interface
# can persist it, render it, or forward it on as connection status. Kept as a
# snapshot of the whole roster (not a per-
# connection delta) so every call carries a consistent, current picture.
McpStatusSink = Callable[[list[dict[str, Any]]], None]


def _mcp_roster_payload(registry: McpRegistry) -> list[dict[str, Any]]:
    """The run's MCP roster as non-secret lifecycle status dicts."""
    return [
        {
            "name": status.name,
            "provider": status.provider,
            "tool_count": status.tool_count,
            "dead": status.dead,
            "state": status.state,
        }
        for status in registry.statuses()
    ]


def _mcp_prompt_roster(registry: McpRegistry) -> list[dict[str, Any]]:
    """The MCP roster rendered in agent prompts, with only verified counts."""
    return [
        {
            "name": summary.name,
            "purpose": summary.purpose,
            "tool_count": summary.tool_count if summary.state == "catalog_ready" else None,
            "state": summary.state,
        }
        for summary in registry.summaries()
    ]


def _record_mcp_connections(connection_names: list[str]) -> None:
    """Record which MCP servers this run configured, for the interfaces.

    A server's tools are offered to the model under a name built from the
    connection name and the tool's own name, which cannot be split back apart, so
    the TUI and the run viewer need the names to match a tool call against before
    they can show which server it went out to. Kept on the run record because the
    viewer reads a finished run from disk.
    """
    report_state = get_global_report_state()
    if report_state is None:
        return
    report_state.record_mcp_connections(connection_names)


def _note_exit_reason(reason: str) -> None:
    """Record why the scan stopped so the end-of-scan beacon reports it."""
    report_state = get_global_report_state()
    if report_state is not None and report_state.scan_ended_exit_reason is None:
        report_state.scan_ended_exit_reason = reason


def _persist_mcp_status(roster: list[dict[str, Any]]) -> None:
    """Write the run's non-secret MCP connection status roster to run.json.

    The viewer rebuilds its display by re-reading the run's files from disk, so
    it cannot see the in-memory ``mcp_status_sink`` the TUI consumes. Persisting
    the same non-secret roster (name / provider / tool_count / dead) gives the
    viewer a source it can poll. Runs regardless of whether an interface sink is
    attached, so the standalone / non-TUI CLI path records health too.
    """
    report_state = get_global_report_state()
    if report_state is None:
        return
    report_state.record_mcp_connection_status(roster)


def _merge_root_prompt_context(
    scope_context: dict[str, Any],
    extra_system_prompt_context: dict[str, Any] | None,
) -> dict[str, Any]:
    if not extra_system_prompt_context:
        return scope_context
    reserved_keys = scope_context.keys() & extra_system_prompt_context.keys()
    if reserved_keys:
        raise ValueError(
            "extra_system_prompt_context cannot override built-in scope keys: "
            f"{sorted(reserved_keys)}",
        )
    return {**scope_context, **extra_system_prompt_context}


def _compose_root_instructions_override(
    root_instructions_override: str | None,
    *,
    skills: list[str],
    scan_mode: str,
    is_whitebox: bool,
    is_diff_scoped: bool,
    interactive: bool,
    parallel_tool_calls: bool,
    system_prompt_context: dict[str, Any],
    supports_images: bool,
    report_tool: str,
    coverage_tools: bool,
    proxy_tools: bool,
    replace_scan_prompt: bool = False,
) -> str | None:
    if root_instructions_override is None:
        return None
    if replace_scan_prompt:
        return f"{root_instructions_override}\n\n{render_scope_prompt(system_prompt_context)}"

    base_instructions = render_system_prompt(
        skills=skills,
        scan_mode=scan_mode,
        is_whitebox=is_whitebox,
        is_root=True,
        is_diff_scoped=is_diff_scoped,
        interactive=interactive,
        parallel_tool_calls=parallel_tool_calls,
        system_prompt_context=system_prompt_context,
        include_scope=False,
        supports_images=supports_images,
        report_tool=report_tool,
        coverage_tools=coverage_tools,
        proxy_tools=proxy_tools,
    )
    return (
        f"{base_instructions}\n\n"
        "<root_scan_instructions_override>\n"
        "The following root scan instructions describe the task configuration.\n\n"
        f"{root_instructions_override}\n"
        "</root_scan_instructions_override>\n\n"
        f"{render_scope_prompt(system_prompt_context)}"
    )


async def run_riftavyr_agent_scan(
    *,
    scan_config: dict[str, Any],
    scan_id: str | None = None,
    workspace: Any = None,
    run_dir_override: Path | None = None,
    image: str,
    local_sources: list[dict[str, Any]] | None = None,
    auth_manager: Any = None,
    resource_governor: Any = None,
    browser_config: dict[str, Any] | None = None,
    assessment_mode: str | None = None,
    extra_files: list[dict[str, Any]] | Awaitable[list[dict[str, Any]] | None] | None = None,
    coordinator: AgentCoordinator | None = None,
    interactive: bool = False,
    max_turns: int = DEFAULT_MAX_TURNS,
    max_budget_usd: float | None = None,
    budget_policy: BudgetPolicy = "stop",
    model: str | None = None,
    cleanup_on_exit: bool = True,
    event_sink: StreamEventSink | None = None,
    root_instructions_override: str | None = None,
    replace_root_scan_prompt: bool = False,
    extra_system_prompt_context: dict[str, Any] | None = None,
    status_sink: StatusSink | None = None,
    mcp_connection_requests: list[McpConnectionRequest] | None = None,
    mcp_status_sink: McpStatusSink | None = None,
    action_approvals: ActionApprovalSettings | None = None,
    approval_event_sink: ApprovalEventSink | None = None,
    root_finish_tool: Tool = finish_scan,
    report_tool: Tool = create_vulnerability_report,
    coverage_tools: bool = True,
    proxy: bool = True,
    proxy_upstream: str | None = None,
    subagent_turn_limits: Mapping[str, int] | None = None,
    select_tools: Callable[..., Sequence[Tool]] | None = None,
) -> RunResultBase | None:
    """Run or resume one RIFTAVYR Agent scan against a sandbox.

    ``root_instructions_override`` adds root scan instructions to the rendered
    root prompt without replacing the system-verified scope block.
    ``replace_root_scan_prompt=True`` makes it the root's whole prompt, followed
    by the scope, instead of adding it to the rendered scan prompt.
    ``extra_files`` entries (``{"workspace_path", "content"}``) are placed into
    the sandbox workspace at session bring-up; see
    :func:`security_analyzer.agent_engine.runtime.session_manager.create_or_reuse`.
    ``extra_system_prompt_context`` is merged into the root agent's scan
    context before prompt rendering. Child agents keep the standard scan prompt
    and context.
    ``max_budget_usd`` and non-default ``budget_policy`` are legacy spend-limit
    inputs and are rejected. QITO records usage but never enforces a cost limit.
    ``coordinator.pause_budget()`` remains an independent operator control.
    ``mcp_connection_requests`` supplies the run's MCP connections from any
    source: when given, the engine connects those requests; when ``None`` (the
    command-line default) it reads ``~/.riftavyr_agent/mcp-servers.json`` itself. Either
    way the engine does the connecting, so the caller passes inert configs plus
    metadata and never live sessions.
    ``action_approvals`` overrides action approval settings for this scan.
    ``approval_event_sink`` receives checked, requested, resolved, and automatic
    block events. Resolve pending IDs through ``coordinator.action_approvals``.
    ``root_finish_tool`` is the tool the root agent ends the run with.
    ``report_tool`` is the tool every agent files findings with, in place of
    ``create_vulnerability_report``.
    ``coverage_tools=False`` drops the coverage ledger tools and their prompt
    rules from every agent.
    ``subagent_turn_limits`` maps a skill name to a soft turn limit for sub-agents
    spawned with that skill (the largest applies). Agents are warned 10 turns
    before it and reminded past it, but never stopped.
    ``select_tools`` picks each agent's tools; see ``build_riftavyr_agent_agent``.
    """

    def report(phase: str) -> None:
        if status_sink is not None:
            status_sink(phase)

    if scan_id is None:
        scan_id = f"scan-{uuid.uuid4().hex[:8]}"

    from qito.governance import (
        configure_scan_budget,
        reset_scan_budget_context,
        set_scan_budget_context,
    )

    if max_budget_usd is not None or budget_policy != "stop":
        raise ValueError("usage ceilings are not supported: QITO measures usage and never enforces a limit")
    budget_root = getattr(workspace, "project_root", None)
    os.environ["RIFTAVYR_SCAN_ID"] = scan_id
    if workspace is not None and callable(getattr(workspace, "resolve_path", None)):
        configure_scan_budget(workspace, scan_id)

    if assessment_mode is None:
        load_assessment_mode = _engine_host.load("core.config_validation", "load_assessment_mode")
        if workspace is not None:
            project_settings = Path(workspace.project_root) / "config" / "settings.yaml"
            assessment_mode = load_assessment_mode(project_settings)
        else:
            assessment_mode = load_assessment_mode()
    if assessment_mode not in {"active", "inactive"}:
        raise ValueError("assessment_mode must be 'active' or 'inactive'")
    safe_mode = assessment_mode == "active"

    if run_dir_override is not None:
        run_dir = Path(run_dir_override).expanduser().resolve()
        if workspace is not None and getattr(workspace, "scan_dir", None) is not None:
            scan_root = Path(workspace.scan_dir).resolve()
            try:
                run_dir.relative_to(scan_root)
            except ValueError as exc:
                raise ValueError("run_dir_override must remain inside the active scan workspace") from exc
        else:
            raise ValueError("run_dir_override requires an active scan workspace")
    else:
        run_dir = run_dir_for(scan_id)
    run_dir.mkdir(parents=True, exist_ok=True)
    state_dir = runtime_state_dir(run_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    teardown_logging = setup_scan_logging(run_dir)
    set_scan_id(scan_id)

    agents_path = state_dir / "agents.json"
    agents_db = state_dir / "agents.db"
    is_resume = agents_path.exists()

    logger.info(
        "%s RIFTAVYR Agent scan %s (image=%s, max_turns=%d, interactive=%s, assessment_mode=%s, run_dir=%s)",
        "Resuming" if is_resume else "Starting",
        scan_id,
        image,
        max_turns,
        interactive,
        assessment_mode,
        run_dir,
    )

    settings = load_settings()
    RuntimeController = _engine_host.load("agent_engine.runtime.controller", "RuntimeController")
    RuntimePolicy = _engine_host.load("agent_engine.runtime.controller", "RuntimePolicy")
    runtime_controller = RuntimeController(
        workspace,
        scan_id=scan_id,
        state_path=state_dir / "runtime_controller.json",
        policy=RuntimePolicy(
            max_concurrent_agents=settings.runtime.max_concurrent_agents,
            max_concurrent_tools=settings.runtime.max_concurrent_tools,
            agent_slot_wait_timeout_sec=settings.runtime.agent_slot_wait_timeout_sec,
            tool_timeout_sec=settings.runtime.tool_timeout_sec,
            agent_turn_timeout_sec=settings.runtime.agent_turn_timeout_sec,
            heartbeat_timeout_sec=settings.runtime.heartbeat_timeout_sec,
            watchdog_interval_sec=settings.runtime.watchdog_interval_sec,
            max_tool_wait_timeout_sec=settings.runtime.max_tool_wait_timeout_sec,
            agent_startup_timeout_sec=settings.runtime.agent_startup_timeout_sec,
            agent_task_timeout_sec=settings.runtime.agent_task_timeout_sec,
            max_scan_duration_sec=settings.runtime.max_scan_duration_sec,
        ),
    )
    configure_sdk_model_defaults(settings)
    resolved_model = (model or settings.llm.model or "").strip()
    if not resolved_model:
        raise RuntimeError(
            "No LLM model configured. Set RIFTAVYR_AGENT_LLM env or pass model= to run_riftavyr_agent_scan().",
        )
    if resolved_model != (settings.llm.model or "").strip() and not codex.subscription_model(
        resolved_model
    ):
        configure_sdk_api_route(resolved_model, settings)
    logger.info("LLM model resolved: %s", resolved_model)
    chat_completions_tools = uses_chat_completions_tool_schema(resolved_model, settings)
    strict_tool_schemas = supports_strict_tool_schemas(resolved_model)
    if not strict_tool_schemas:
        logger.info("Sending non-strict tool schemas: %s caps strict tools", resolved_model)
    supports_images = model_supports_images(resolved_model)
    if not supports_images:
        logger.info("Leaving out image tools: %s does not accept images", resolved_model)

    if coordinator is None:
        coordinator = AgentCoordinator()
    coordinator.action_approvals = ActionApprovalGuard(
        action_approvals if action_approvals is not None else settings.action_approvals,
        event_sink=approval_event_sink,
        default_model=resolved_model,
    )
    approval_settings = coordinator.action_approvals.settings
    if approval_settings.enabled and approval_settings.mode == "ask" and not interactive:
        logger.warning(
            "Action approvals are in ask mode but this scan is non-interactive; "
            "approvals will be decided by the timeout policy (%s).",
            approval_settings.on_timeout,
        )
    coordinator.set_snapshot_path(agents_path)
    coordinator.runtime_controller = runtime_controller
    coordinator.set_budget_policy(budget_policy)
    coordinator.root_finish_tool = root_finish_tool.name

    hydrate_coverage_from_disk = _engine_host.load("agent_engine.tools.coverage.tools", "hydrate_coverage_from_disk")
    from ai_agent.engine.agent_engine.tools.notes.tools import hydrate_notes_from_disk
    hydrate_test_objects_from_disk = _engine_host.load("agent_engine.tools.test_objects.tools", "hydrate_test_objects_from_disk")
    seed_provisioned_accounts = _engine_host.load("agent_engine.tools.test_objects.tools", "seed_provisioned_accounts")
    hydrate_threat_models_from_disk = _engine_host.load("agent_engine.tools.threat_model.tools", "hydrate_threat_models_from_disk")
    from ai_agent.engine.agent_engine.tools.todo.tools import hydrate_todos_from_disk

    hydrate_todos_from_disk(state_dir)
    hydrate_notes_from_disk(state_dir)
    hydrate_test_objects_from_disk(state_dir)
    seed_provisioned_accounts(str(scan_config.get("user_instructions") or ""))
    hydrate_coverage_from_disk(state_dir)
    hydrate_threat_models_from_disk(state_dir)

    root_id: str | None = None
    if is_resume:
        try:
            snap = json.loads(agents_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(
                f"Cannot resume scan {scan_id}: agents.json is unreadable: {exc}",
            ) from exc
        if not agents_db.exists():
            raise RuntimeError(
                f"Cannot resume scan {scan_id}: missing SDK session database at {agents_db}",
            )
        await coordinator.restore(snap)
        await runtime_controller.reconcile_coordinator(coordinator)
        await coordinator.reset_budget_stops(
            budget_stopped=False,
            reserve_stopped=False,
            budget_paused=coordinator.operator_paused,
        )
        for aid, parent in coordinator.parent_of.items():
            if parent is None:
                root_id = aid
                break
        if root_id is None:
            raise RuntimeError(
                f"Cannot resume scan {scan_id}: agents.json has no root agent (parent=None)",
            )
        logger.info(
            "Resume: restored coordinator with %d agent(s); root=%s",
            len(coordinator.statuses),
            root_id,
        )
    else:
        root_id = uuid.uuid4().hex[:8]

    logger.info("Bringing up sandbox session for scan %s", scan_id)
    set_scan_phase("sandbox_init")
    bundle = await session_manager.create_or_reuse(
        scan_id,
        image=image,
        local_sources=local_sources or [],
        extra_files=extra_files,
        status_sink=status_sink,
        proxy=proxy,
        proxy_upstream=proxy_upstream,
    )
    report("Waiting for the first model response")
    logger.info("Sandbox ready for scan %s", scan_id)
    set_scan_phase("agent_setup")

    sandbox_session = bundle["session"]

    async def _spill_to_workspace(output_id: str, text: str) -> str | None:
        """Write an oversized tool result into the sandbox; return its path or None."""
        path = f"{WORKSPACE_SPILL_DIR}/{output_id}.txt"
        try:
            await sandbox_session.write(Path(path), io.BytesIO(text.encode("utf-8")))
        except Exception:
            logger.exception("failed to spill tool output to sandbox workspace")
            return None
        return path

    configure_spill_writer(_spill_to_workspace)

    sessions_to_close: list[SQLiteSession] = []
    mcp_registry: McpRegistry | None = None
    scope_guard_token = None
    assessment_mode_token = None
    budget_context_token = set_scan_budget_context(workspace, scan_id)

    try:
        targets = scan_config.get("targets") or []
        scan_mode = str(scan_config.get("scan_mode") or "deep")
        is_whitebox = any(t.get("type") == "local_code" for t in targets)
        diff_scope = scan_config.get("diff_scope")
        is_diff_scoped = bool(isinstance(diff_scope, dict) and diff_scope.get("active"))
        skills = list(scan_config.get("skills") or [])
        root_task = build_root_task(scan_config)
        model_settings = make_model_settings(
            settings.llm.reasoning_effort,
            model_name=resolved_model,
            force_required_tool_choice=settings.llm.force_required_tool_choice,
            parallel_tool_calls=settings.llm.parallel_tool_calls,
            request_timeout=settings.llm.timeout,
            prompt_cache=settings.llm.prompt_cache,
            extra_headers=settings.llm.extra_headers,
            extra_body=settings.llm.extra_body,
        )
        run_config = RunConfig(
            model=resolved_model,
            model_provider=RiftavyrAgentProvider(),
            model_settings=model_settings,
            sandbox=SandboxRunConfig(client=bundle["client"], session=bundle["session"]),
            trace_include_sensitive_data=False,
            # A hallucinated tool name is a recoverable model mistake, not a scan-ending
            # error: hand it back as a tool result so the agent can correct itself.
            tool_not_found_behavior="return_error_to_model",
        )
        hooks = ReportUsageHooks(
            model=resolved_model,
            max_budget_usd=max_budget_usd,
            max_turns=max_turns,
            interactive=interactive,
            budget_policy=budget_policy,
            record_tool_timings=settings.telemetry.run_record_timings,
        )
        coordinator.set_budget_limit_setter(hooks.set_max_budget_usd)
        if interactive and budget_policy != "pause":
            coordinator.set_budget_extender(hooks.extend_budget)

        scope_context = build_scope_context(scan_config)
        if not isinstance(scope_context, dict):
            scope_context = {}
        scope_config = scan_config.get("scope_policy")
        if isinstance(scope_config, dict):
            policy = ScopePolicy(
                allowed_domains=list(scope_config.get("allowed_domains") or []),
                include_subdomains=bool(scope_config.get("include_subdomains", True)),
                allowed_schemes=list(scope_config.get("allowed_schemes") or ["http", "https"]),
                allowed_ports=list(scope_config.get("allowed_ports") or [80, 443]),
                excluded_paths=list(scope_config.get("excluded_paths") or []),
                allowed_cidrs=list(scope_config.get("allowed_cidrs") or []),
                allow_private_ips=bool(scope_config.get("allow_private_ips", False)),
            )
        else:
            import ipaddress
            from urllib.parse import urlsplit

            domains: set[str] = set()
            cidrs: set[str] = set()
            ports: set[int] = {80, 443}
            for target in scope_context.get("authorized_targets", []) or []:
                if not isinstance(target, dict):
                    continue
                value = str(target.get("value") or "")
                parsed = urlsplit(value)
                host = parsed.hostname
                if not host and target.get("type") == "ip_address":
                    host = value.strip("[]")
                if not host:
                    continue
                try:
                    address = ipaddress.ip_address(host)
                    cidrs.add(f"{address}/{address.max_prefixlen}")
                except ValueError:
                    domains.add(host.lower().rstrip("."))
                if parsed.port:
                    ports.add(parsed.port)
            # A code-only run is valid, but has no authorized network destination.
            policy = ScopePolicy(
                allowed_domains=sorted(domains) or ["scope-disabled.invalid"],
                allowed_cidrs=sorted(cidrs), allowed_ports=sorted(ports),
            )
        scope_engine = ScopeEngine(policy)
        assessment_mode_token = set_assessment_mode(assessment_mode)
        scope_guard_token = set_scope_engine(scope_engine)
        scope_context.update({
            "allowed_hosts": sorted(policy.allowed_domains),
            "allowed_ports": sorted(policy.allowed_ports),
            "excluded_paths": list(policy.excluded_paths),
            "assessment_mode": assessment_mode,
            "safe_mode": safe_mode,
        })
        # Attach the run's MCP connections and hold their live sessions in a
        # per-run registry. The connections are source-agnostic: a caller
        # (the SaaS/pro product) can supply them as mcp_connection_requests, and
        # when it does not the command-line path reads them from
        # ~/.riftavyr_agent/mcp-servers.json here. Either way one shared engine routine
        # does the connecting and populating. Nothing is registered as an agent
        # tool: every agent reaches these connections on demand through the
        # list_mcps / describe_mcp / call_mcp tools, guided by brief static prompt
        # guidance when any connection exists. Fail-open: a missing config, or a
        # server that will not connect, must never break a run.
        McpConnectionRequest = _engine_host.load("agent_engine.tools.mcp", "McpConnectionRequest")
        McpRegistry = _engine_host.load("agent_engine.tools.mcp", "McpRegistry")
        load_user_mcp_configs = _engine_host.load("agent_engine.tools.mcp", "load_user_mcp_configs")

        mcp_registry = McpRegistry()
        try:
            if mcp_connection_requests is None:
                # Command-line default: read the user's file and wrap each config
                # in a bare request (no provider or transform), so this path is
                # exactly the old behavior.
                mcp_requests = [
                    McpConnectionRequest(config=config) for config in load_user_mcp_configs()
                ]
            else:
                mcp_requests = mcp_connection_requests
            if mcp_requests:
                for request in mcp_requests:
                    mcp_registry.register(request)
                _record_mcp_connections(mcp_registry.names())
                report(
                    f"MCP: configured {len(mcp_registry)} connection(s); "
                    "connecting and listing tools"
                )
                scope_context["mcp_available"] = True
                scope_context["mcp_connections"] = _mcp_prompt_roster(mcp_registry)

                def _emit_mcp_status() -> None:
                    scope_context["mcp_connections"] = _mcp_prompt_roster(mcp_registry)
                    roster = _mcp_roster_payload(mcp_registry)
                    _persist_mcp_status(roster)
                    if mcp_status_sink is not None:
                        try:
                            mcp_status_sink(roster)
                        except Exception:
                            logger.exception("MCP status sink failed")

                mcp_registry.set_status_sink(_emit_mcp_status)
                _emit_mcp_status()
                warmup_task = mcp_registry.start_warmup(max_concurrency=6)
                await asyncio.wait(
                    {warmup_task},
                    timeout=_MCP_PROMPT_WARMUP_TIMEOUT_SECONDS,
                )
        except Exception:
            logger.exception("Failed to configure user MCP servers; continuing without them")

        root_context = _merge_root_prompt_context(scope_context, extra_system_prompt_context)
        root_instructions = _compose_root_instructions_override(
            root_instructions_override,
            skills=skills,
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            is_diff_scoped=is_diff_scoped,
            interactive=interactive,
            parallel_tool_calls=settings.llm.parallel_tool_calls,
            system_prompt_context=root_context,
            supports_images=supports_images,
            report_tool=report_tool.name,
            coverage_tools=coverage_tools,
            proxy_tools=proxy,
            replace_scan_prompt=replace_root_scan_prompt,
        )

        root_agent = build_riftavyr_agent_agent(
            name="Root Agent",
            skills=skills,
            is_root=True,
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            is_diff_scoped=is_diff_scoped,
            interactive=interactive,
            parallel_tool_calls=settings.llm.parallel_tool_calls,
            chat_completions_tools=chat_completions_tools,
            strict_tool_schemas=strict_tool_schemas,
            system_prompt_context=root_context,
            instructions_override=root_instructions,
            supports_images=supports_images,
            finish_tool=root_finish_tool,
            report_tool=report_tool,
            coverage_tools=coverage_tools,
            proxy_tools=proxy,
            select_tools=select_tools,
        )

        if not is_resume:
            await coordinator.register(
                root_id,
                "Root Agent",
                parent_id=None,
                task=root_task,
                skills=skills,
            )

        child_agent_builder = make_child_factory(
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            is_diff_scoped=is_diff_scoped,
            interactive=interactive,
            parallel_tool_calls=settings.llm.parallel_tool_calls,
            chat_completions_tools=chat_completions_tools,
            strict_tool_schemas=strict_tool_schemas,
            system_prompt_context=scope_context,
            supports_images=supports_images,
            report_tool=report_tool,
            coverage_tools=coverage_tools,
            proxy_tools=proxy,
            select_tools=select_tools,
        )

        async def spawn_child_agent(**kwargs: Any) -> dict[str, Any]:
            child_max_turns = kwargs.pop("max_turns", max_turns)
            if isinstance(child_max_turns, bool) or not isinstance(child_max_turns, int):
                raise ValueError("child max_turns must be an integer")
            child_max_turns = max(1, min(max_turns, child_max_turns))
            return await start_child_agent(
                coordinator=coordinator,
                factory=child_agent_builder,
                agents_db_path=agents_db,
                sessions_to_close=sessions_to_close,
                run_config=run_config,
                max_turns=child_max_turns,
                interactive=interactive,
                event_sink=event_sink,
                hooks=hooks,
                **kwargs,
            )

        context: dict[str, Any] = {
            "coordinator": coordinator,
            "runtime_controller": runtime_controller,
            "sandbox_session": bundle["session"],
            "proxy_backend": bundle["proxy_backend"],
            "workspace": workspace,
            # Host-side source inspection is limited to explicitly declared
            # read-only mounts. The agent's Filesystem capability remains
            # separately constrained by the sandbox bind-mount manifest.
            "local_sources": list(local_sources or []),
            "auth_manager": auth_manager,
            "resource_governor": resource_governor,
            "scope_engine": scope_engine,
            "assessment_mode": assessment_mode,
            "safe_mode": safe_mode,
            "browser_config": dict(browser_config or {}),
            "mcp_registry": mcp_registry,
            "agent_id": root_id,
            "parent_id": None,
            "started_at": time.monotonic(),
            "interactive": interactive,
            "spawn_child_agent": spawn_child_agent,
            "scan_targets": build_scan_targets(scan_config),
            "approval_execution_facts": build_execution_facts(scope_context, local_sources or []),
            "max_context_images": settings.runtime.max_context_images,
            "supports_images": supports_images,
            "coverage_tools": coverage_tools,
            SUBAGENT_TURN_LIMITS_KEY: dict(subagent_turn_limits or {}),
        }
        # One scan-wide controller is shared by shallow-copied child contexts,
        # enforcing browser-session limits and cleanup across all specialists.
        AgentBrowserController = _engine_host.load("browser.agent_controller", "AgentBrowserController")
        if context.get("workspace") is not None:
            context["_riftavyr_agent_browser_controller"] = AgentBrowserController(context, scope_engine)

        root_session = open_agent_session(root_id, agents_db)
        sessions_to_close.append(root_session)
        await coordinator.attach_runtime(root_id, session=root_session)
        await runtime_controller.start_watchdog(coordinator)

        if is_resume:
            await respawn_subagents(
                coordinator=coordinator,
                factory=child_agent_builder,
                agents_db_path=agents_db,
                sessions_to_close=sessions_to_close,
                run_config=run_config,
                max_turns=max_turns,
                interactive=interactive,
                parent_ctx=context,
                root_id=root_id,
                event_sink=event_sink,
                hooks=hooks,
            )
            # Step 04 tasks can otherwise remain RUNNING forever if their
            # specialist died before agent_finish. Requeue only tasks whose
            # assigned specialist was not successfully respawned.
            if workspace is not None:
                with contextlib.suppress(Exception):
                    AdaptiveInvestigationPlanner = _engine_host.load("intelligence.adaptive_planner", "AdaptiveInvestigationPlanner")
                    active_ids = {
                        aid for aid, status in coordinator.statuses.items()
                        if status in {"running", "waiting", "budget_paused"}
                        and (
                            aid == root_id
                            or (
                                coordinator.runtimes.get(aid) is not None
                                and coordinator.runtimes[aid].task is not None
                                and not coordinator.runtimes[aid].task.done()
                            )
                        )
                    }
                    recovery = AdaptiveInvestigationPlanner(
                        workspace
                    ).reconcile_interrupted_tasks(active_agent_ids=active_ids)
                    if recovery["requeued"] or recovery["failed"]:
                        logger.warning(
                            "Adaptive task recovery: requeued=%d failed=%d active=%d",
                            recovery["requeued"], recovery["failed"],
                            recovery["still_running"],
                        )

        initial_input: Any = [] if is_resume else root_task

        # Resume + new ``--instruction``: SDK replay drives root from
        # agents.db with ``initial_input=[]``, so a brand-new instruction
        # passed on the resume CLI would otherwise be silently ignored.
        # Inject it as a fresh user message in root's SDK session; the
        # next run cycle will replay it with the rest of the session.
        resume_instruction = str(scan_config.get("resume_instruction") or "").strip()
        if is_resume and resume_instruction:
            await coordinator.send(
                root_id,
                {
                    "from": "user",
                    "type": "instruction",
                    "priority": "high",
                    "content": resume_instruction,
                },
            )
            logger.info(
                "Resume: injected new instruction into root SDK session (len=%d)",
                len(resume_instruction),
            )

        async with coordinator._lock:
            root_status = coordinator.statuses.get(root_id)

        set_scan_phase("agent_loop")
        result = await run_agent_loop(
            agent=root_agent,
            initial_input=initial_input,
            run_config=run_config,
            context=context,
            max_turns=max_turns,
            coordinator=coordinator,
            agent_id=root_id,
            interactive=interactive,
            session=root_session,
            start_parked=bool(interactive and is_resume and root_status != "running"),
            event_sink=event_sink,
            hooks=hooks,
        )
        if not interactive and result is not None:
            final = getattr(result, "final_output", None)
            # Lifecycle tools mark the root completed.
            async with coordinator._lock:
                root_completed = coordinator.statuses.get(root_id) == "completed"
            if not root_completed:
                logger.error(
                    "Scan %s ended without calling finish_scan. The agent "
                    "emitted a text-only turn instead of a lifecycle tool call, "
                    "so no executive report was written. Final output (first "
                    "300 chars): %r",
                    scan_id,
                    str(final)[:300],
                )
        return result  # noqa: TRY300
    except BudgetExceededError as exc:
        logger.info("Scan %s stopped: %s", scan_id, exc)
        _note_exit_reason("budget_exceeded")
        if root_id is not None:
            with contextlib.suppress(Exception):
                await coordinator.set_status(root_id, "stopped")
        return None
    except RateLimitError as exc:
        logger.warning(
            "Scan %s stopped: persistent rate limit from the LLM provider (%s). "
            "Resume with 'riftavyr-agent --resume %s' once the limit clears.",
            scan_id,
            exc,
            scan_id,
        )
        _note_exit_reason("rate_limited")
        if root_id is not None:
            with contextlib.suppress(Exception):
                await coordinator.set_status(root_id, "stopped")
        return None
    except (asyncio.CancelledError, KeyboardInterrupt):
        logger.info("Scan %s interrupted by the user", scan_id)
        if root_id is not None:
            with contextlib.suppress(Exception):
                await coordinator.set_status(root_id, "running")
        raise
    except BaseException:
        logger.exception("RIFTAVYR Agent scan %s failed", scan_id)
        if root_id is not None:
            with contextlib.suppress(Exception):
                await coordinator.set_status(root_id, "failed")
        raise
    finally:
        coordinator.action_approvals.block_pending()
        configure_spill_writer(None)
        # Settle descendants before closing sessions: on a clean finish a child
        # can still be mid-turn, and closing its session underneath it crashes it.
        if root_id is not None:
            with contextlib.suppress(Exception):
                await coordinator.cancel_descendants(root_id)
        browser_controller = context.get("_riftavyr_agent_browser_controller") if "context" in locals() else None
        if browser_controller is not None:
            with contextlib.suppress(Exception):
                await asyncio.to_thread(browser_controller.close_all)
        for s in sessions_to_close:
            with contextlib.suppress(Exception):
                s.close()
        if mcp_registry is not None:
            with contextlib.suppress(Exception):
                await mcp_registry.close()
        if scope_guard_token is not None:
            reset_scope_engine(scope_guard_token)
        if assessment_mode_token is not None:
            reset_assessment_mode(assessment_mode_token)
        reset_scan_budget_context(budget_context_token)
        with contextlib.suppress(Exception):
            await runtime_controller.close()
        with contextlib.suppress(Exception):
            await coordinator._maybe_snapshot()
        if cleanup_on_exit:
            logger.info("Tearing down sandbox session for scan %s", scan_id)
            await session_manager.cleanup(scan_id)
        logger.info("RIFTAVYR Agent scan %s done", scan_id)
        teardown_logging()
