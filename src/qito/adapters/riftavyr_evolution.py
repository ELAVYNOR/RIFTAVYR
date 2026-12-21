"""Static RIFTAVYR Evolution task classification (no import of the application)."""
from ..contracts import TaskType
from .base import ApplicationAdapter

EVOLUTION_TASKS = {
    "root_cause": TaskType.TRIAGE,
    "hypothesis": TaskType.BUSINESS_LOGIC,
    "plan_review": TaskType.VERIFICATION,
    "summarize": TaskType.REPORT,
    "codegen": TaskType.GENERAL,
}
EVOLUTION_ADAPTER = ApplicationAdapter(name="riftavyr_evolution", task_map=EVOLUTION_TASKS)
