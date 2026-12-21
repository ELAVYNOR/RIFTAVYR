# Modified by RIFTAVYR contributors from the upstream Apache-2.0 source named in NOTICE.
"""Local telemetry hooks. Network reporting is intentionally disabled."""
from ai_agent.engine.agent_engine.telemetry._common import set_scan_phase


def report_error(_error_type: str, _exc: BaseException | None = None) -> None:
    """Keep the call contract without transmitting exception data."""
    return None


__all__ = ["report_error", "set_scan_phase"]
