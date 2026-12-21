"""Security Analyzer generation-call inventory and QITO ownership notes."""
from __future__ import annotations

GENERATION_CALLS = {
    "ai/gateway.py::_probe_structured_json": "AI Agent complete_with_connection; QITO runs in AI Agent orchestration",
    "ai/gateway.py::StructuredAIClient.structured_completion": "AI Agent complete_with_connection; QITO runs in AI Agent orchestration",
    "ai/triage.py::_complete": "complete_text -> central AI Agent lifecycle (QitoContextClient)",
    "ai/triage.py::complete_text": "ai_agent.api.complete_text_sync -> orchestrator -> QITO exactly once",
    "ai/triage.py::decide": "complete_text -> central AI Agent lifecycle",
    "ai/triage.py::runner": "triage.complete_text -> central AI Agent lifecycle",
    "ai/review.py::run_ai_triage_decision": "triage.decide -> central AI Agent lifecycle",
    "ai/review.py::_run_final_review": "triage.decide -> central AI Agent lifecycle",
    "agent_engine/core/execution.py (LiteLLM acompletion)": "qito_client.engine().compact_session; message optimization uses ai_agent.integrations.qito.messages",
    "agent_engine/core/execution.py::_with_qito_filter": "per-request call_model_input_filter -> ai_agent.integrations.qito.messages.optimize_messages",
    "agent_engine/config/models.py::_qito_text_input": "ai_agent.integrations.qito.messages.optimize_prompt (stage model_text_call)",
    "agent_engine/config/models.py::_sanitize_model_request": "ai_agent.integrations.qito.messages.optimize_messages",
    "agent_engine/tools/web_search/tool.py::_perplexity_content": "ai_agent.integrations.qito.messages.optimize_messages",
    "agent_engine/tools/web_search/tool.py::_exa_content": "qito.compression.integrity.redact_secrets on the search query",
    "ai_agent/providers/embeddings.py::ollama_embed": "redact_secrets then qito.dispatch_native_sync (no compression)",
    "ai_agent/providers/direct.py::post_json_bounded": "QITO optimize_messages/redaction before POST",
}
DOCUMENTED_BYPASS = {
    "core/easy_config.py": "builds endpoint URL string, sends nothing",
    "agent_engine/llm/context_budget.py": "litellm token counting",
    "agent_engine/report/usage.py": "litellm completion_cost; reports usage to qito_client.telemetry() only",
    "agent_engine/report/pricing.py": "litellm pricing",
    "agent_engine/report/state.py": "provider usage/cost ledger, no generation call",
    "agent_engine/core/inputs.py": "provider-aware prompt-cache settings; no optimization call",
}

from qito import register_inventory  # noqa: E402

register_inventory("security_analyzer", GENERATION_CALLS, DOCUMENTED_BYPASS)
