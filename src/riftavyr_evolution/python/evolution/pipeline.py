"""Plan -> specification -> generation -> isolated validation -> recorded decision."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from ai.router import ModelRouter
from context.assembler import load_root_causes
from context.code_index import build_index
from evolution import generator, patchset
from evolution.engineering import build_specs
from evolution.ledger import Ledger
from evolution.validator import Runner, guard_runner, validate
from memory.store import MemoryStore
from reasoning.ai_reasoner import reason_over
from reasoning.planner import build_plan
from reasoning.self_assessment import assess


def process(root: Path, spec: dict[str, Any], strategy: str, generated: dict[str, Any], ledger: Ledger,
            runner: Runner, guard: Path | None) -> dict[str, Any]:
    raw = json.dumps([spec["task_id"], strategy, generated["changes"]], sort_keys=True)
    cid = "cnd_" + hashlib.sha256(raw.encode()).hexdigest()[:16]
    previous = ledger.seen(cid)
    if previous in ("accepted", "rejected"):
        return {"candidate_id": cid, "status": "duplicate", "previous": previous}
    record: dict[str, Any] = {
        "spec": {k: v for k, v in spec.items() if k != "context"}, "strategy": strategy,
        "summary": generated.get("summary", ""), "provenance": generated.get("provenance", {"provider": "deterministic"}),
        "reasons": [],
    }
    base = root / "workspaces" / "candidates" / cid
    try:
        patchset.static_check(guard, generated["changes"])
        manifest = patchset.apply(root, base, generated["changes"])
        record["manifest"] = manifest
        report = validate(base, manifest, runner)
        extra = patchset.verify_manifest(base, manifest)
        if extra:
            report["accepted"] = False
            report["reasons"].append(f"unintended file modifications: {extra[:10]}")
        record.update(validation=report, reasons=report["reasons"])
        status = "accepted" if report["accepted"] else "rejected"
    except patchset.PatchSetError as exc:
        status, record["reasons"] = "rejected", [str(exc)]
    except Exception as exc:  # noqa: BLE001
        status, record["reasons"] = "error", [f"{type(exc).__name__}: {exc}"[:500]]
    if base.is_dir():
        (base / "report.json").write_text(json.dumps(record, indent=2, sort_keys=True), encoding="utf-8")
    ledger.record(cid, spec, strategy, status, record)
    return {"candidate_id": cid, "status": status, "reasons": record["reasons"], "workspace": str(base)}


def evolve(root: Path, main_db: Path, intel_db: Path, failed: set[str], guard: Path, router: ModelRouter | None = None,
           runner: Runner | None = None) -> dict[str, Any]:
    memory = MemoryStore(intel_db)
    ledger = Ledger(intel_db)
    owns_router = router is None
    router = router or ModelRouter(root, usage_db=intel_db)
    runner = runner or guard_runner(guard)
    try:
        index = build_index(root)
        rows = load_root_causes(main_db) if main_db.is_file() else []
        analyses = reason_over(root, main_db, rows, router, memory, index) if rows else []
        plan = build_plan(root, assess(root, index, analyses, memory), analyses, memory, router, failed)
        diagnoses = [{"cause": a["cause"], "confidence": a["confidence"], "vuln_class": a["vuln_class"], "stage_id": a["stage_id"],
                      "ref_id": "", "finding_id": r} for a in analyses for r in a["root_cause_ids"][:50]]
        results, skipped = [], []
        for spec in build_specs(root, index, plan):
            history = ledger.failed_approaches(spec["opportunity_id"])
            changes = generator.deterministic_changes(root, spec, diagnoses)
            if changes:
                results.append(process(root, spec, "deterministic", {"changes": changes}, ledger, runner, guard))
            for strategy in spec["strategies"]:
                generated = generator.ai_changes(router, spec, strategy, history)
                if not generated["ok"]:
                    skipped.append({"task_id": spec["task_id"], "strategy": strategy, "error": generated["error"]})
                    continue
                results.append(process(root, spec, strategy, generated, ledger, runner, guard))
                if results[-1]["status"] == "accepted":
                    break
        return {"plan_id": plan["plan_id"], "candidates": results, "skipped": skipped,
                "accepted": [r["candidate_id"] for r in results if r["status"] == "accepted"], "live_source_modified": False}
    finally:
        if owns_router:
            router.close()
