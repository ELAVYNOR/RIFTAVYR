
"""Runtime readiness and session status reporting."""
from __future__ import annotations


async def runtime_status(runtime) -> dict:
    health = await runtime.health()
    sessions = runtime.sessions.list()
    counts = {}
    for item in sessions:
        state = str(item.get("status", "unknown"))
        counts[state] = counts.get(state, 0) + 1
    return {
        "ready": bool(health.get("ready")),
        "backend": health,
        "session_count": len(sessions),
        "sessions_by_status": counts,
    }
