
import importlib as _importlib
import importlib.abc as _abc
import importlib.util as _util
import os as _os
import sys as _sys
from importlib.machinery import ModuleSpec as _ModuleSpec
from importlib.machinery import PathFinder as _PathFinder

_OLD_PREFIX = f"{__name__}."
_NEW_PREFIX = "ai_agent.engine.agent_engine."
_HERE = _os.path.dirname(__file__) + _os.sep


class _MovedModuleAlias(_abc.MetaPathFinder, _abc.Loader):
    """Old ``security_analyzer.agent_engine.*`` paths return the module now owned by AI Agent."""

    def find_spec(self, fullname, path=None, target=None):
        if not fullname.startswith(_OLD_PREFIX):
            return None
        local = _PathFinder.find_spec(fullname, path)
        if local is not None and local.has_location and local.origin.startswith(_HERE):
            return None
        moved = _NEW_PREFIX + fullname[len(_OLD_PREFIX):]
        try:
            found = _util.find_spec(moved)
        except ModuleNotFoundError:
            return None
        if found is None:
            return None
        return _ModuleSpec(fullname, self, is_package=found.submodule_search_locations is not None)

    def create_module(self, spec):
        return _importlib.import_module(_NEW_PREFIX + spec.name[len(_OLD_PREFIX):])

    def exec_module(self, module):
        return None


if not any(type(finder).__name__ == "_MovedModuleAlias" for finder in _sys.meta_path):
    _sys.meta_path.insert(0, _MovedModuleAlias())
