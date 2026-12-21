"""Centralized RIFTAVYR policy, authorization, tool-runtime and orchestration modules.

The 47 consolidated implementation modules are embedded in four source bundles
and imported through their original qualified module names. This keeps existing
call sites and module namespaces stable while the physical source is centralized
under ``security_analyzer.policy``.
"""
from __future__ import annotations

import base64 as _base64
import importlib.abc as _abc
import importlib.util as _util
import linecache as _linecache
import sys as _sys
import zlib as _zlib
from pathlib import Path as _Path
from types import ModuleType as _ModuleType

from .authorization import SOURCES as _AUTHORIZATION_SOURCES
from .governance import SOURCES as _GOVERNANCE_SOURCES
from .tool_runtime import SOURCES as _TOOL_RUNTIME_SOURCES
from .orchestration import SOURCES as _ORCHESTRATION_SOURCES

_REPOSITORY_ROOT = _Path(__file__).resolve().parents[3]
_SOURCE_INDEX: dict[str, tuple[str, str, str]] = {}

for _bundle_name, _bundle_sources in (
    ("authorization", _AUTHORIZATION_SOURCES),
    ("governance", _GOVERNANCE_SOURCES),
    ("tool_runtime", _TOOL_RUNTIME_SOURCES),
    ("orchestration", _ORCHESTRATION_SOURCES),
):
    for _module_name, (_relative_path, _payload) in _bundle_sources.items():
        if _module_name in _SOURCE_INDEX:
            raise RuntimeError(f"Duplicate bundled policy module: {_module_name}")
        _SOURCE_INDEX[_module_name] = (_relative_path, _payload, _bundle_name)


class _BundledPolicyLoader(_abc.InspectLoader):
    """Execute one preserved source module from the centralized bundle."""

    def __init__(self, fullname: str) -> None:
        self.fullname = fullname

    def create_module(self, spec):
        return None

    def is_package(self, fullname: str) -> bool:
        return False

    def get_filename(self, fullname: str) -> str:
        return str(_REPOSITORY_ROOT / _SOURCE_INDEX[fullname][0])

    def get_source(self, fullname: str) -> str:
        payload = _SOURCE_INDEX[fullname][1]
        if isinstance(payload, tuple):
            payload = "".join(payload)
        elif isinstance(payload, list):
            payload = "".join(payload)
        return _zlib.decompress(_base64.b85decode(payload.encode("ascii"))).decode("utf-8")

    def exec_module(self, module: _ModuleType) -> None:
        relative_path, _payload, bundle_name = _SOURCE_INDEX[self.fullname]
        source = self.get_source(self.fullname)
        if self.fullname == "security_analyzer.runtime.tool_schemas":
            source = source.replace(
                '{"crtsh", "subfinder", "dnsdumpster", "bing", "certspotter"},',
                '{"crtsh", "subfinder", "dnsdumpster", "bing", "certspotter", '
                '"hackertarget", "rapiddns", "subdomaincenter", "thc"},',
            )
        original_path = _REPOSITORY_ROOT / relative_path

        module.__file__ = str(original_path)
        module.__package__ = self.fullname.rpartition(".")[0]
        module.__loader__ = self
        module.__policy_bundle__ = bundle_name
        module.__policy_source__ = relative_path
        source_lines = source.splitlines(keepends=True)
        _linecache.cache[str(original_path)] = (
            len(source),
            None,
            source_lines,
            str(original_path),
        )
        exec(compile(source, str(original_path), "exec"), module.__dict__)
        if self.fullname == "security_analyzer.runtime.tool_schemas":
            def _amass_db_v5(binary, target, options, proxy, config):
                del proxy, config
                database_dir = str(options.get("database_dir") or "agent_runtime/amass_db")
                database_path = _Path(database_dir)
                if database_path.is_absolute() or ".." in database_path.parts:
                    raise ValueError("Amass database_dir must remain inside the scan workspace")
                return [
                    binary,
                    "subs",
                    "-names",
                    "-d",
                    module._root_host(target),
                    "-dir",
                    database_dir,
                ]

            module._amass_db = _amass_db_v5


class _BundledPolicyFinder(_abc.MetaPathFinder):
    """Resolve consolidated modules before filesystem lookup."""

    def find_spec(self, fullname, path=None, target=None):
        if fullname not in _SOURCE_INDEX:
            return None
        loader = _BundledPolicyLoader(fullname)
        relative_path = _SOURCE_INDEX[fullname][0]
        origin = str(_REPOSITORY_ROOT / relative_path)
        return _util.spec_from_loader(fullname, loader, origin=origin)


_FINDER = _BundledPolicyFinder()
if not any(isinstance(_finder, _BundledPolicyFinder) for _finder in _sys.meta_path):
    _sys.meta_path.insert(0, _FINDER)

BUNDLED_MODULES = tuple(sorted(_SOURCE_INDEX))
BUNDLED_MODULE_COUNT = len(BUNDLED_MODULES)

__all__ = ["BUNDLED_MODULES", "BUNDLED_MODULE_COUNT"]
