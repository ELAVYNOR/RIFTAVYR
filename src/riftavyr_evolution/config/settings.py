"""Single authoritative configuration for RIFTAVYR Autonomous Evolution Engine (R-AEE).

Security & Governance Rules:
1. AUTO_APPLY_VALIDATED_UPGRADES defaults to False and must fail closed if
   this file is missing, unreadable, or contains invalid types.
2. The evolution engine must never modify this file programmatically.
3. No API keys, credentials, or external network endpoints belong here.
"""

from __future__ import annotations

import json
import sys

# Core approval policy gate (Phase 1 & Phase 5)
AUTO_APPLY_VALIDATED_UPGRADES: bool = False

# Execution & worker resource budgets
WORKER_TIMEOUT_SECONDS: int = 15
MAX_CONCURRENT_WORKERS: int = 2
MAX_PROTOCOL_MESSAGE_BYTES: int = 1048576  # 1 MiB strict cap

# Phase 2 telemetry, SQLite storage, and retention budgets
STATE_DIR: str = "state"
DB_FILENAME: str = "evolution_knowledge.db"
BACKUP_DIR: str = "state/backups"
LOG_DIR: str = "logs"

MAX_DB_SIZE_MB: int = 256
RAW_OBSERVATION_RETENTION_DAYS: int = 30
MAX_RAW_OBSERVATIONS_RETAINED: int = 50000

# Phase 3 learning, weakness discovery, and bounded candidate search budgets
MIN_EVIDENCE_SAMPLE_SIZE: int = 3
MAX_CANDIDATES_PER_RUN: int = 4
MAX_SEARCH_EVALUATIONS: int = 24
MAX_STRATEGY_PARAMETERS: int = 6
HOLDOUT_SPLIT_PERCENT: int = 20
DEFAULT_SEARCH_SEED: int = 42


def export_validated_config() -> dict:
    """Validate and return effective settings as a deterministic JSON-serializable dict."""
    if type(AUTO_APPLY_VALIDATED_UPGRADES) is not bool:
        raise ValueError("AUTO_APPLY_VALIDATED_UPGRADES must be strictly bool")
    if type(WORKER_TIMEOUT_SECONDS) is not int or WORKER_TIMEOUT_SECONDS < 1:
        raise ValueError("WORKER_TIMEOUT_SECONDS must be a positive integer")
    if type(MAX_CONCURRENT_WORKERS) is not int or not (1 <= MAX_CONCURRENT_WORKERS <= 16):
        raise ValueError("MAX_CONCURRENT_WORKERS must be between 1 and 16")
    if type(MAX_PROTOCOL_MESSAGE_BYTES) is not int or not (1024 <= MAX_PROTOCOL_MESSAGE_BYTES <= 16 * 1024 * 1024):
        raise ValueError("MAX_PROTOCOL_MESSAGE_BYTES must be within [1024, 16777216]")
    if type(MAX_DB_SIZE_MB) is not int or MAX_DB_SIZE_MB < 1:
        raise ValueError("MAX_DB_SIZE_MB must be a positive integer")
    if type(RAW_OBSERVATION_RETENTION_DAYS) is not int or RAW_OBSERVATION_RETENTION_DAYS < 1:
        raise ValueError("RAW_OBSERVATION_RETENTION_DAYS must be >= 1")
    if type(MAX_RAW_OBSERVATIONS_RETAINED) is not int or MAX_RAW_OBSERVATIONS_RETAINED < 10:
        raise ValueError("MAX_RAW_OBSERVATIONS_RETAINED must be >= 10")
    if type(MIN_EVIDENCE_SAMPLE_SIZE) is not int or MIN_EVIDENCE_SAMPLE_SIZE < 1:
        raise ValueError("MIN_EVIDENCE_SAMPLE_SIZE must be >= 1")
    if type(MAX_CANDIDATES_PER_RUN) is not int or not (1 <= MAX_CANDIDATES_PER_RUN <= 32):
        raise ValueError("MAX_CANDIDATES_PER_RUN must be between 1 and 32")
    if type(MAX_SEARCH_EVALUATIONS) is not int or not (1 <= MAX_SEARCH_EVALUATIONS <= 500):
        raise ValueError("MAX_SEARCH_EVALUATIONS must be between 1 and 500")
    if type(MAX_STRATEGY_PARAMETERS) is not int or not (1 <= MAX_STRATEGY_PARAMETERS <= 16):
        raise ValueError("MAX_STRATEGY_PARAMETERS must be between 1 and 16")
    if type(HOLDOUT_SPLIT_PERCENT) is not int or not (10 <= HOLDOUT_SPLIT_PERCENT <= 50):
        raise ValueError("HOLDOUT_SPLIT_PERCENT must be between 10 and 50")
    if type(DEFAULT_SEARCH_SEED) is not int or DEFAULT_SEARCH_SEED < 0:
        raise ValueError("DEFAULT_SEARCH_SEED must be a non-negative integer")

    return {
        "auto_apply_validated_upgrades": AUTO_APPLY_VALIDATED_UPGRADES,
        "worker_timeout_seconds": WORKER_TIMEOUT_SECONDS,
        "max_concurrent_workers": MAX_CONCURRENT_WORKERS,
        "max_protocol_message_bytes": MAX_PROTOCOL_MESSAGE_BYTES,
        "state_dir": STATE_DIR,
        "db_filename": DB_FILENAME,
        "backup_dir": BACKUP_DIR,
        "log_dir": LOG_DIR,
        "max_db_size_mb": MAX_DB_SIZE_MB,
        "raw_observation_retention_days": RAW_OBSERVATION_RETENTION_DAYS,
        "max_raw_observations_retained": MAX_RAW_OBSERVATIONS_RETAINED,
        "min_evidence_sample_size": MIN_EVIDENCE_SAMPLE_SIZE,
        "max_candidates_per_run": MAX_CANDIDATES_PER_RUN,
        "max_search_evaluations": MAX_SEARCH_EVALUATIONS,
        "max_strategy_parameters": MAX_STRATEGY_PARAMETERS,
        "holdout_split_percent": HOLDOUT_SPLIT_PERCENT,
        "default_search_seed": DEFAULT_SEARCH_SEED,
    }


if __name__ == "__main__":
    print(json.dumps(export_validated_config(), sort_keys=True))
    sys.exit(0)
