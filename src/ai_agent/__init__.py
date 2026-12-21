"""AI Agent: the single AI execution authority of the RIFTAVYR ecosystem."""
__version__ = "0.1.0"

_LAZY = {"AIAgentApp": "ai_agent.main", "create_app": "ai_agent.main", "AIRequest": "ai_agent.contracts.common",
         "AIResponse": "ai_agent.contracts.common", "TaskType": "ai_agent.contracts.common",
         "ProjectIdentity": "ai_agent.contracts.common", "load_config": "ai_agent.config.loader"}
__all__ = ["__version__", *_LAZY]


def __getattr__(name: str):
    if name in _LAZY:
        import importlib
        return getattr(importlib.import_module(_LAZY[name]), name)
    raise AttributeError(name)
