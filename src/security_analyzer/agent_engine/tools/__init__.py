# Modified by RIFTAVYR contributors from the upstream Apache-2.0 source named in NOTICE.
"""Tool package.

Host-side SDK function tools live in ``<family>/tool[s].py`` and are
imported directly by :mod:`ai_agent.engine.agent_engine.agents.factory`. The sandbox-bound
shell + filesystem tools are emitted by the SDK's ``Shell`` and
``Filesystem`` capabilities and bound to the live sandbox session
per-run.

Import deeply so ``import security_analyzer.agent_engine.tools`` doesn't pull every submodule's
deps in eagerly.
"""
