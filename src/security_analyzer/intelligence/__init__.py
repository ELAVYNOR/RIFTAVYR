"""RIFTAVYR intelligence analyzers and agent context services.

Agent memory and threat-model artifacts are advisory. Verified findings remain
owned by the existing verification/evidence subsystem.
"""

__all__ = [
    "AgentMemory", "AttackSurfaceGraph", "ContextBudget", "ContextManager",
    "CoverageEngine", "InvestigationMemory", "InvestigationNotes", "LLMRequestLogger",
    "PriorityEngine", "SkillLoader", "TaskPlanner", "ThreatModel",
    "build_attack_surface_graph", "refresh_scan_intelligence", "run_api_js_intelligence",
]


def __getattr__(name):
    if name == "run_api_js_intelligence":
        from security_analyzer.intelligence.api_intelligence import run_api_js_intelligence
        return run_api_js_intelligence
    if name == "AgentMemory":
        from security_analyzer.intelligence.agent_memory import AgentMemory
        return AgentMemory
    if name == "AttackSurfaceGraph":
        from security_analyzer.intelligence.attack_graph import AttackSurfaceGraph
        return AttackSurfaceGraph
    if name == "build_attack_surface_graph":
        from security_analyzer.intelligence.attack_graph import build_attack_surface_graph
        return build_attack_surface_graph
    if name == "ContextBudget":
        from security_analyzer.intelligence.context_budget import ContextBudget
        return ContextBudget
    if name == "ContextManager":
        from security_analyzer.intelligence.context_manager import ContextManager
        return ContextManager
    if name == "CoverageEngine":
        from security_analyzer.intelligence.coverage_engine import CoverageEngine
        return CoverageEngine
    if name == "InvestigationMemory":
        from security_analyzer.intelligence.investigation_memory import InvestigationMemory
        return InvestigationMemory
    if name == "InvestigationNotes":
        from security_analyzer.intelligence.notes import InvestigationNotes
        return InvestigationNotes
    if name == "LLMRequestLogger":
        from security_analyzer.intelligence.llm_logger import LLMRequestLogger
        return LLMRequestLogger
    if name == "PriorityEngine":
        from security_analyzer.intelligence.priority_engine import PriorityEngine
        return PriorityEngine
    if name == "refresh_scan_intelligence":
        from security_analyzer.intelligence.orchestrator import refresh_scan_intelligence
        return refresh_scan_intelligence
    if name == "SkillLoader":
        from security_analyzer.intelligence.skill_loader import SkillLoader
        return SkillLoader
    if name == "TaskPlanner":
        from security_analyzer.intelligence.task_planner import TaskPlanner
        return TaskPlanner
    if name == "ThreatModel":
        from security_analyzer.intelligence.threat_model import ThreatModel
        return ThreatModel
    raise AttributeError(name)
