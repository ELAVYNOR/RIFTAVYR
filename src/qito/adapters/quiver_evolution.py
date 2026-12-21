"""Static Quiver Evolution task classification (no import of the application)."""
from ..contracts import TaskType
from .base import ApplicationAdapter

EVOLUTION_TASKS = {
    "root_cause": TaskType.TRIAGE,
    "hypothesis": TaskType.BUSINESS_LOGIC,
    "plan_review": TaskType.VERIFICATION,
    "summarize": TaskType.REPORT,
    "codegen": TaskType.GENERAL,
}
EVOLUTION_ADAPTER = ApplicationAdapter(name="quiver_evolution", task_map=EVOLUTION_TASKS)
