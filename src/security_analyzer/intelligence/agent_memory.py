"""Backward-compatible import for the centrally owned AgentMemory."""
from ai_agent.memory.agent_memory import AgentMemory, MemoryRecord

__all__ = ["AgentMemory", "MemoryRecord"]
