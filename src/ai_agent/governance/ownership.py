"""Machine-readable AI responsibility inventory (Step 1 audit result). Paths are relative to src/."""
from __future__ import annotations

from dataclasses import dataclass

__all__ = ["OwnershipEntry", "INVENTORY", "destinations"]


@dataclass(frozen=True, slots=True)
class OwnershipEntry:
    path: str
    responsibility: str
    owner: str
    destination: str
    action: str
    generates: bool = False


_E = OwnershipEntry
_EV = "riftavyr_evolution/python/"
_SA = "security_analyzer/"
_EN = "ai_agent/engine/agent_engine/"

INVENTORY: tuple[OwnershipEntry, ...] = (
    _E(_EV + "ai/contracts.py", "model request/response contracts", "ai_agent", "ai_agent/contracts", "migrate"),
    _E(_EV + "ai/providers.py", "Evolution provider construction and deterministic offline reasoning", "riftavyr_evolution", _EV + "ai/providers.py", "keep", True),
    _E(_EV + "ai/router.py", "model routing, retries, fallback, budget, QITO call", "ai_agent", "ai_agent/models + orchestration", "migrate", True),
    _E(_EV + "ai/usage.py", "usage ledger", "ai_agent", "ai_agent/governance", "migrate"),
    _E(_EV + "ai/guard.py", "output schema validation and grounding", "ai_agent", "ai_agent/verification", "migrate"),
    _E(_EV + "ai/prompts.py", "compatibility facade for centrally owned Evolution prompts and schemas", "ai_agent", "ai_agent/prompts/projects/riftavyr_evolution.py", "adapter"),
    _E("ai_agent/prompts/registry.py", "reusable versioned prompt registry and templates", "ai_agent", "ai_agent/prompts/registry.py", "keep"),
    _E("ai_agent/prompts/texts.py", "reusable agent and runtime prompt texts", "ai_agent", "ai_agent/prompts/texts.py", "keep"),
    _E("ai_agent/prompts/templates/system_prompt.jinja", "generic agent system prompt template", "ai_agent", "ai_agent/prompts/templates/system_prompt.jinja", "keep"),
    _E("ai_agent/prompts/templates/scope.jinja", "generic scope context prompt template", "ai_agent", "ai_agent/prompts/templates/scope.jinja", "keep"),
    _E("ai_agent/memory/agent_memory.py", "generic append-only evidence-aware agent memory", "ai_agent", "ai_agent/memory/agent_memory.py", "keep"),
    _E("ai_agent/memory/sqlite_store.py", "durable project/tenant/run/agent-scoped memory store", "ai_agent", "ai_agent/memory/sqlite_store.py", "keep"),
    _E(_EV + "reasoning/ai_reasoner.py", "root-cause AI reasoning caller", "riftavyr_evolution", "integrations/ai_agent_client.py", "adapter"),
    _E(_EV + "reasoning/planner.py", "plan review AI caller", "riftavyr_evolution", "integrations/ai_agent_client.py", "adapter"),
    _E(_EV + "evolution/generator.py", "codegen AI caller", "riftavyr_evolution", "integrations/ai_agent_client.py", "adapter"),
    _E(_EV + "evolution/pipeline.py", "pipeline AI caller", "riftavyr_evolution", "integrations/ai_agent_client.py", "adapter"),
    _E(_EV + "continuous/engine.py", "continuous-loop AI caller", "riftavyr_evolution", "integrations/ai_agent_client.py", "adapter"),
    _E(_EV + "evaluation/intel_bench.py", "AI benchmark caller", "riftavyr_evolution", "integrations/ai_agent_client.py", "adapter"),
    _E(_EV + "step2_cli.py", "CLI constructing ModelRouter", "riftavyr_evolution", "integrations/ai_agent_client.py", "adapter"),
    _E(_SA + "core/ai_provider_registry.py", "provider metadata and trusted hosts", "ai_agent", "ai_agent/providers", "migrate"),
    _E(_SA + "core/model_capabilities.py", "model capability profile", "ai_agent", "ai_agent/models", "migrate"),
    _E(_SA + "core/model_price_overrides.py", "model pricing overrides", "ai_agent", "ai_agent/models", "migrate"),
    _E(_SA + "core/ai_budget.py", "scan-scoped AI spend ledger", "ai_agent", "ai_agent/governance", "migrate"),
    _E(_SA + "policy/orchestration.py", "AI preflight and provider probes", "ai_agent", "ai_agent/api.probe_providers", "split"),
    _E(_SA + "core/ai_response.py", "LLM response extraction", "ai_agent", "ai_agent/verification", "migrate"),
    _E(_SA + "core/easy_config.py", "resolve_ai provider config (mixed with project config)", "ai_agent", "ai_agent/config", "split"),
    _E(_SA + "policy/orchestration.py", "StructuredAIClient (litellm)", "ai_agent", "ai_agent/models + providers", "migrate", True),
    _E(_SA + "ai/review.py", "AI threat reasoning", "security_analyzer", "security_analyzer/ai/review.py", "keep"),
    _E(_SA + "intelligence/llm_logger.py", "scan-scoped LLM audit and decision provenance (retry and cost accounting are central)",
       "security_analyzer", "security_analyzer/intelligence", "keep"),
    _E(_SA + "intelligence/prompts.py", "compatibility facade for centrally owned Security Analyzer prompts and schemas", "ai_agent", "ai_agent/prompts/projects/security_analyzer.py", "adapter"),
    _E(_SA + "intelligence/agent_memory.py", "compatibility import for centrally owned append-only AgentMemory", "ai_agent", "ai_agent/memory/agent_memory.py", "adapter"),
    _E(_SA + "intelligence/investigation_memory.py", "investigation memory with verified state derived from stage-19 evidence", "security_analyzer", _SA + "intelligence/investigation_memory.py", "keep"),
    _E(_SA + "intelligence/context_budget.py", "re-export of QITO budget API", "qito", "qito", "keep"),
    _E(_SA + "intelligence/context_diet.py", "compatibility alias for centrally owned prompt context diet", "ai_agent", "ai_agent/integrations/qito/context_diet.py", "adapter"),
    _E(_SA + "intelligence/context_manager.py", "scan-local context assembly", "security_analyzer", "ai_agent/contracts.ProjectContextProvider", "keep"),
    _E(_SA + "intelligence/delegation.py", "security category map over the central delegation scheduler", "security_analyzer", "ai_agent/orchestration/delegation.py", "adapter"),
    _E("ai_agent/integrations/qito/messages.py", "central QITO lifecycle for engine message/prompt optimization (single application identity, exactly-once ledger)", "ai_agent", "ai_agent/integrations/qito/messages.py", "keep"),
    _E("ai_agent/config/connection.py", "provider connection, credential and endpoint-trust resolution", "ai_agent", "ai_agent/config/connection.py", "keep"),
    _E(_SA + "intelligence/skill_loader.py", "skill discovery", "ai_agent", "ai_agent/skills", "migrate"),
    _E(_SA + "intelligence/specialist_profiles.py", "specialist profile catalog", "ai_agent", "ai_agent/agents", "split"),
    _E(_SA + "intelligence/task_planner.py", "TODO planner", "ai_agent", "ai_agent/planning", "split"),
    _E(_SA + "intelligence/task_decomposer.py", "task decomposition", "ai_agent", "ai_agent/planning", "split"),
    _E(_SA + "intelligence/adaptive_planner.py", "evidence-triggered planning (deterministic)", "security_analyzer", "security_analyzer/intelligence", "keep"),
    _E(_SA + "intelligence/threat_model_stage.py", "deterministic threat-model stage", "security_analyzer", "security_analyzer/intelligence", "keep"),
    _E(_SA + "ai/triage.py", "OptionalAiTriage: provider client and triage", "ai_agent", "ai_agent/providers + api.triage", "split", True),
    _E(_SA + "ai/review.py", "AI final review stage", "security_analyzer", "security_analyzer/ai/review.py", "keep", True),
    _E(_SA + "ai/review.py", "AI decision stage", "security_analyzer", "security_analyzer/ai/review.py", "keep", True),
    _E(_SA + "agents/stage.py", "ai_agent_investigation pipeline stage", "security_analyzer", "security_analyzer/policy/orchestration.py", "adapter", True),
    _E(_SA + "agents/remediation_stage.py", "remediation preparation and application", "security_analyzer", "security_analyzer/policy/orchestration.py", "split", True),
    _E(_SA + "agents/budget_pause.py", "pause-on-budget supervision", "security_analyzer", "security_analyzer/agents", "keep"),
    _E(_SA + "qito_client.py", "Security Analyzer QITO facade", "security_analyzer", "ai_agent/integrations/qito", "adapter"),
    _E(_SA + "qito_integration.py", "Security Analyzer QITO adapter registration", "security_analyzer", "ProjectCapabilities.qito_adapter", "keep"),
    _E(_EN + "agents/factory.py", "agent factory (SDK agents)", "ai_agent", "ai_agent/agents", "split", True),
    _E(_EN + "config/models.py", "SDK model configuration and routing", "ai_agent", "ai_agent/models", "migrate", True),
    _E(_EN + "core/execution.py", "agent execution loop", "ai_agent", "ai_agent/runtime", "split", True),
    _E(_EN + "core/runner.py", "agent scan runner", "ai_agent", "ai_agent/runtime", "split", True),
    _E(_EN + "llm/compaction.py", "conversation compaction", "ai_agent", "ai_agent/integrations/qito", "split", True),
    _E(_EN + "report/pricing.py", "model pricing resolution", "ai_agent", "ai_agent/models", "migrate"),
    _E(_EN + "report/usage.py", "LLM usage aggregation", "ai_agent", "ai_agent/governance", "migrate"),
    _E(_SA + "ai/triage.py", "AI specialist runner over OptionalAiTriage", "ai_agent", "ai_agent/specialists", "migrate", True),
    _E(_SA + "agent_engine/specialists/__init__.py", "legacy specialist import names", "security_analyzer",
       "ai_agent/engine/agent_engine/specialists", "adapter"),
    _E(_EN + "specialists/coordinator.py", "specialist coordination", "ai_agent", "ai_agent/specialists", "split"),
    _E(_EN + "specialists/registry.py", "specialist registry", "ai_agent", "ai_agent/agents", "migrate"),
    _E(_SA + "policy/tool_runtime.py", "scanner tool gateway", "security_analyzer", "ai_agent/contracts.ToolProvider", "keep"),
    _E(_SA + "policy/orchestration.py", "sandbox runtime controller", "security_analyzer", "security_analyzer/agent_engine/runtime", "keep"),
    _E("ai_agent/models/sync_router.py", "compatibility exports for the synchronous provider contract", "ai_agent", "ai_agent/providers/sync.py", "adapter"),
    _E(_EV + "integrations/sync_router.py", "Evolution routing, config and policy adapter over the central router", "riftavyr_evolution", "riftavyr_evolution/python/integrations/sync_router.py", "keep", True),
    _E(_EV + "integrations/ai_agent_client.py", "Evolution task API over the project router", "riftavyr_evolution", "riftavyr_evolution/python/integrations/sync_router.py", "adapter"),
    _E("ai_agent/integrations/sync_bridge.py", "sync-to-async bridge for adapters", "ai_agent", "ai_agent/integrations", "keep"),
    _E("ai_agent/integrations/completion.py", "central text completion for direct-wire callers", "ai_agent", "ai_agent/integrations", "keep"),
    _E("ai_agent/integrations/backends.py", "internal backend dispatch (interactive agent runtime)", "ai_agent", "ai_agent/integrations", "keep"),
    _E("ai_agent/integrations/client.py", "generic project-bound client (RIFTAVYR Evolution uses its own integrations/ai_agent_client.py)", "ai_agent", "ai_agent/integrations", "keep"),
    _E("qito/api.py", "QITO controller", "qito", "qito", "keep"),
    _E("qito/provider_adapter.py", "QITO provider capabilities", "qito", "qito", "keep"),
)


def destinations(owner: str) -> list[OwnershipEntry]:
    return [e for e in INVENTORY if e.owner == owner]
