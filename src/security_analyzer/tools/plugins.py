"""Opt-in discovery of third-party tools via the `riftavyr.tools` entry-point group.

A plugin package declares, in its pyproject.toml:

    [project.entry-points."riftavyr.tools"]
    my_tools = "my_pkg.riftavyr_tools:get_tools"

where get_tools() returns an iterable of security_analyzer.tools.models.ToolDefinition.
Loading is OFF unless RIFTAVYR_LOAD_PLUGIN_TOOLS=1, so installing a package never
silently adds scanner capabilities.
"""
from __future__ import annotations

import logging
import os
from importlib.metadata import entry_points

from security_analyzer.tools.models import ToolDefinition
from security_analyzer.tools.registry import ToolRegistry

logger = logging.getLogger(__name__)
ENTRY_POINT_GROUP = "riftavyr.tools"


def plugins_enabled() -> bool:
    return os.environ.get("RIFTAVYR_LOAD_PLUGIN_TOOLS", "").strip().lower() in {"1", "true", "yes", "on"}


def load_plugin_tools(registry: ToolRegistry) -> list[str]:
    """Register plugin tools; returns the names added. Bad plugins are skipped, not fatal."""
    if not plugins_enabled():
        return []
    added: list[str] = []
    for entry in entry_points(group=ENTRY_POINT_GROUP):
        try:
            tools = list(entry.load()())
        except (ImportError, AttributeError, TypeError, ValueError) as exc:
            logger.warning("plugin tool entry point %s failed to load (%s)", entry.name, type(exc).__name__)
            continue
        for tool in tools:
            if not isinstance(tool, ToolDefinition):
                logger.warning("plugin %s returned a non-ToolDefinition; skipped", entry.name)
                continue
            try:
                registry.register(tool)  # duplicates are rejected, never replaced
            except ValueError:
                logger.warning("plugin tool %s skipped: name already registered", tool.name)
                continue
            added.append(tool.name)
    return added
