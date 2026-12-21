"""Evolution-owned provider adapters; wire execution remains in AI Agent."""

from __future__ import annotations

import asyncio
import importlib
import json
import logging
from pathlib import Path
from typing import Any

from ai_agent.contracts.model_io import ModelRequest
from ai_agent.providers.sync import (
    AnthropicProvider,
    OpenAICompatProvider,
    Provider,
    ProviderError,
    build_provider,
)

LOG = logging.getLogger("ai.providers")

# The project that shares its AI connection is a runtime plugin, never a static dependency.
DEFAULT_CONNECTION_SOURCE = "security_analyzer.ai.gateway"
CONTEXT_MARK = "CONTEXT_JSON:"


class EvolutionOfflineProvider(Provider):
    TASKS = frozenset({"root_cause", "hypothesis", "plan_review", "summarize"})

    def complete(self, req: ModelRequest, timeout: float) -> dict[str, Any]:
        if req.task not in self.TASKS:
            raise ProviderError(f"offline provider cannot perform task {req.task}", False)
        marker = req.prompt.rfind(CONTEXT_MARK)
        context = json.loads(req.prompt[marker + len(CONTEXT_MARK):]) if marker >= 0 else {}
        if req.task == "root_cause":
            result = self._root_cause(context)
        elif req.task == "hypothesis":
            result = {"hypotheses": [{
                "statement": f"Change the {context.get('artifact_type', 'rule')} for {context.get('vuln_class', '')}",
                "falsification_test": "Holdout metric must move in the stated direction.",
                "evidence_refs": context.get("evidence_ids", [])[:3],
                "confidence": 0.5,
            }]}
        elif req.task == "plan_review":
            result = {"approved": bool(context.get("items")), "concerns": [],
                      "evidence_refs": context.get("evidence_ids", [])[:3]}
        else:
            result = {"summary": f"{len(context.get('evidence_ids', []))} evidence items",
                      "evidence_refs": context.get("evidence_ids", [])[:3]}
        text = json.dumps(result, sort_keys=True)
        return {"text": text, "tokens_in": len(req.prompt) // 4, "tokens_out": len(text) // 4}

    @staticmethod
    def _root_cause(context: dict[str, Any]) -> dict[str, Any]:
        rule = context.get("rule_diagnosis") or {}
        evidence = [item for item in context.get("evidence_ids", []) if item.startswith("ev:")]
        seen = int(context.get("repeat_count", 1))
        classification = ("root_cause" if rule.get("confidence", 0) >= 0.7 and seen >= 1
                          else "contributing_factor")
        if rule.get("cause") in (None, "cause_unknown"):
            classification = "symptom"
        return {
            "classification": classification,
            "cause": rule.get("cause", "cause_unknown"),
            "confidence": float(rule.get("confidence", 0.0)),
            "supporting_refs": evidence[:5],
            "contradicting_refs": [],
            "alternatives": [],
            "falsification_test": "A holdout case with the same stage status and no failure would contradict this cause.",
            "reasoning": "restated from the deterministic rule diagnosis",
        }


class SecurityAnalyzerProvider(Provider):
    """Reuse the AI connection shared by the configured connection source."""

    delegates_to_qito = True

    TASK_TYPES = {
        "root_cause": "triage",
        "hypothesis": "business_logic",
        "plan_review": "verification",
        "summarize": "report",
        "codegen": "general",
    }

    def __init__(self, name: str, cfg: dict[str, Any]) -> None:
        super().__init__(name, cfg)
        self.project_root = Path(cfg["project_root"]) if cfg.get("project_root") else None
        self._connection: dict[str, Any] | None = None
        self.source_name = str(cfg.get("connection_source") or DEFAULT_CONNECTION_SOURCE)

    def _source(self) -> Any:
        return importlib.import_module(self.source_name)

    def _resolve(self) -> bool:
        if self.project_root is None:
            return False
        try:
            connection: dict[str, Any] | None = self._source().resolve(self.project_root)
        except (ImportError, OSError, TypeError, ValueError) as exc:
            LOG.info("Shared Security Analyzer AI unavailable (%s)", type(exc).__name__)
            self._connection = None
            return False
        self._connection = connection
        if connection is None:
            return False
        self.model = str(connection["model"])
        self.version = str(connection["provider"])
        return True

    def available(self) -> bool:
        return self._resolve()

    def complete(self, req: ModelRequest, timeout: float) -> dict[str, Any]:
        if not self._resolve() or self._connection is None:
            raise ProviderError("shared Security Analyzer AI is unavailable", False)
        if req.task not in self.TASK_TYPES:
            raise ProviderError(f"unsupported shared AI task {req.task}", False)
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            pass
        else:
            raise ProviderError("shared AI provider cannot run inside an active event loop", False)

        try:
            source = self._source()
            result: dict[str, Any] = asyncio.run(
                source.complete(
                    self._connection,
                    timeout=timeout,
                    max_tokens=req.max_tokens,
                    budget_root=str(self.project_root) if self.project_root is not None else None,
                    system=req.system,
                    user=req.prompt,
                    purpose=req.task,
                    task_type=self.TASK_TYPES[req.task],
                )
            )
        except (ImportError, KeyError, TypeError, ValueError) as exc:
            raise ProviderError(f"shared AI completion failed ({type(exc).__name__})", False) from exc
        except Exception as exc:  # noqa: BLE001 - LiteLLM exposes provider-specific exception types
            raise ProviderError(f"shared AI completion failed ({type(exc).__name__})") from exc

        return {
            "text": result["text"],
            "tokens_in": result["tokens_in"],
            "tokens_out": result["tokens_out"],
            "cost_usd": result["cost_usd"],
        }


def build_evolution_provider(name: str, cfg: dict[str, Any]) -> Provider:
    kind = cfg.get("kind")
    if kind == "offline":
        return EvolutionOfflineProvider(name, cfg)
    if kind == "security_analyzer":
        return SecurityAnalyzerProvider(name, cfg)
    return build_provider(name, cfg)


OfflineProvider = EvolutionOfflineProvider

__all__ = [
    "AnthropicProvider", "EvolutionOfflineProvider", "OfflineProvider",
    "OpenAICompatProvider", "Provider", "ProviderError",
    "SecurityAnalyzerProvider", "build_evolution_provider",
]
