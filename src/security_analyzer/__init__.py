"""Security Analyzer — Evidence-driven backend security assessment framework."""

__version__ = "0.2.0"

# Register the consolidated policy modules before any legacy import path is used.
import importlib as _importlib

_policy = _importlib.import_module(".policy", __name__)

from security_analyzer.qito_integration import register as _register_qito  # noqa: E402

_register_qito()


def _bind_engine_host() -> None:
    import importlib

    from ai_agent.engine import host

    host.bind(
        lambda name: importlib.import_module(f"{__name__}.{name}" if name else __name__),
        project=__name__,
        qito=lambda: importlib.import_module(f"{__name__}.qito_client").client(),
    )


_bind_engine_host()
