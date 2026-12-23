"""Post-run verifier: checks every registered pipeline stage against persisted execution state."""
from __future__ import annotations

import json
from typing import Any

from security_analyzer.core.stage_registry import (
    DEFAULT_STAGE_DEFINITIONS,
    SOURCE_STAGE_IDS,
    STAGE_DEFINITIONS,
    StageStatus,
    definitions_for_config,
    validate_stage_artifacts,
)


def _latest_status_event(events):
    """Latest execution event carrying a status (stage_reused events have none)."""
    for event in reversed(events):
        if str(event.get("status") or "").strip():
            return event
    return None

class RuntimeVerifier:
    def __init__(self, workspace, definitions=None):
        self.workspace=workspace
        self._definitions=tuple(definitions) if definitions is not None else None

    def _expected_definitions(self, state, stages):
        """Return the stage definitions this scan was actually configured to run.

        Priority: explicit caller override, stage ids/config persisted in
        scan_state.json, a config reconstructed from the persisted stage map
        (which the orchestrator initialises from its ordered stage ids), and
        finally the default (no source/agents/AI) definition set.
        """
        if self._definitions is not None:
            return self._definitions
        by_id={d.stage_id:d for d in STAGE_DEFINITIONS}
        for key in ("enabled_stage_ids","ordered_stage_ids","selected_stage_ids","stage_ids","enabled_stages"):
            raw=state.get(key)
            if isinstance(raw,(list,tuple)):
                ids=[str(x) for x in raw if str(x) in by_id]
                if ids:
                    return tuple(by_id[x] for x in dict.fromkeys(ids))
        config=state.get("config")
        if isinstance(config,dict):
            return definitions_for_config(config)
        if not stages:
            return DEFAULT_STAGE_DEFINITIONS
        persisted={str(x) for x in stages}
        reconstructed: dict[str,Any]={}
        if SOURCE_STAGE_IDS.intersection(persisted):
            reconstructed["source"]={"path":"persisted-stage-map"}
        if "ai_agent_investigation" in persisted:
            reconstructed["agents"]={"enabled":True}
        if "ai_triage" in persisted:
            reconstructed["ai_triage"]={"enabled":True,"decision_stage":True}
        if "remediation" in persisted:
            reconstructed["remediation"]={"enabled":True}
        candidate=definitions_for_config(reconstructed)
        # scan_state's stage map is initialised from the orchestrator's exact
        # ordered ids, so it is the persisted enabled set for completed scans.
        selected=tuple(d for d in candidate if d.stage_id in persisted)
        selected_ids={d.stage_id for d in selected}
        extras=tuple(by_id[x] for x in stages if isinstance(x,str) and x in by_id and x not in selected_ids)
        return selected+extras if selected or extras else candidate
    def verify(self) -> dict[str,Any]:
        state_path=self.workspace.state_file
        checks=[]; stage_rows=[]  # noqa: E702
        if not state_path.is_file():
            return {"scan_id":self.workspace.scan_id,"status":"FAILED","checks":[{"id":"scan_state","status":"FAILED","detail":"scan_state.json is missing"}],"stages":[],"summary":{"total":1,"passed":0,"failed":1,"partial":0,"skipped":0}}
        try: state=self.workspace.read_json("scan_state.json")  # noqa: E701
        except Exception as exc:  # noqa: BLE001
            return {"scan_id":self.workspace.scan_id,"status":"FAILED","checks":[{"id":"scan_state","status":"FAILED","detail":f"unreadable: {type(exc).__name__}"}],"stages":[],"summary":{"total":1,"passed":0,"failed":1,"partial":0,"skipped":0}}
        if state.get("scan_id")!=self.workspace.scan_id:
            checks.append({"id":"scan_identity","status":"FAILED","detail":"scan_state scan_id mismatch"})
        stages=state.get("stages") if isinstance(state.get("stages"),dict) else {}
        definitions = self._expected_definitions(state, stages)
        execution_events={}
        execution_log=self.workspace.resolve_path("logs/execution.jsonl")
        if execution_log.is_file():
            try:
                with execution_log.open(encoding="utf-8") as stream:
                    for line_no,line in enumerate(stream,1):
                        if line_no>500000: break  # noqa: E701
                        try: event=json.loads(line)  # noqa: E701
                        except ValueError: continue  # noqa: E701
                        if event.get("event") in {"stage_transition","stage_reused"}:
                            execution_events.setdefault(str(event.get("stage_id") or ""),[]).append(event)
            except OSError:
                checks.append({"id":"execution_log","status":"WARNING","detail":"Execution event log could not be read"})
        else:
            checks.append({"id":"execution_log","status":"WARNING","detail":"Execution event log is missing; persisted state cannot be cross-checked against stage events"})
        for definition in definitions:
            row=stages.get(definition.stage_id)
            if not isinstance(row,dict):
                stage_rows.append({"stage_id":definition.stage_id,"status":"MISSING","verification":"FAILED","detail":"No persisted stage execution record; stage was not proven to run"})
                continue
            status=str(row.get("status") or "UNKNOWN").upper()
            detail=str(row.get("error") or row.get("summary") or "")
            result={"stage_id":definition.stage_id,"status":status,"verification":"PASSED","detail":detail[:1000],"artifacts":[]}
            events=execution_events.get(definition.stage_id,[])
            latest_status_event=_latest_status_event(events)
            if not events:
                result["verification"]="FAILED"
                result["detail"]="No matching stage_transition/stage_reused execution event; stage execution is not independently corroborated"
            elif latest_status_event is not None and str(latest_status_event.get("status","")).upper() != status:
                result["verification"]="FAILED"
                result["detail"]=f"Latest execution event status {latest_status_event.get('status')} does not match scan_state status {status}"
            elif status in {StageStatus.SUCCESS.value,StageStatus.PARTIAL.value}:
                try:
                    loaded=validate_stage_artifacts(self.workspace,definition,require_producer_state=True)
                    recorded_hashes=row.get("artifact_hashes") if isinstance(row.get("artifact_hashes"),dict) else {}
                    result["artifacts"]=[]
                    for artifact_path,payload in loaded.items():
                        expected_hash=recorded_hashes.get(artifact_path)
                        actual_hash=self.workspace.file_sha256(artifact_path)
                        if not expected_hash or expected_hash != actual_hash:
                            raise ValueError(f"artifact SHA-256 missing or mismatched: {artifact_path}")
                        result["artifacts"].append({"path":artifact_path,"verified":True,"sha256":actual_hash,"keys":sorted(payload.keys())})
                    if status==StageStatus.PARTIAL.value:
                        result["verification"]="PARTIAL"
                        result["detail"]=detail or "Stage reports PARTIAL; this is not a full pass"
                except Exception as exc:  # noqa: BLE001
                    result["verification"]="FAILED"
                    result["detail"]=f"stage status={status} but artifact/provenance verification failed: {type(exc).__name__}: {str(exc)[:500]}"
            elif status==StageStatus.SKIPPED.value:
                result["verification"]="SKIPPED"
                result["detail"]=detail or "Stage was skipped without a recorded reason"
            elif status==StageStatus.FAILED.value:
                result["verification"]="FAILED"
                result["detail"]=detail or "Stage recorded FAILED without an error detail"
            elif status in {StageStatus.PENDING.value,StageStatus.RUNNING.value,"UNKNOWN"}:
                result["verification"]="FAILED"
                result["detail"]=detail or f"Stage did not reach a terminal status ({status})"
            else:
                result["verification"]="FAILED"
                result["detail"]=f"Unrecognized persisted stage status: {status}"
            stage_rows.append(result)
        known={d.stage_id for d in definitions}
        for extra in sorted(set(stages)-known):
            stage_rows.append({"stage_id":extra,"status":str((stages.get(extra) or {}).get("status","UNKNOWN")),"verification":"WARNING","detail":"Persisted stage is not in the verified stage set for this scan"})
        coverage={}
        try:
            coverage=self.workspace.read_json("coverage_summary.json") if self.workspace.coverage_file.is_file() else {}
            cov_stages=coverage.get("stages") or {}
            for definition in definitions:
                row=stages.get(definition.stage_id) or {}
                cov=cov_stages.get(definition.stage_id)
                if isinstance(cov,dict) and str(cov.get("status","")).upper()!=str(row.get("status","")).upper():
                    checks.append({"id":"coverage:"+definition.stage_id,"status":"WARNING","detail":f"scan_state={row.get('status')} coverage={cov.get('status')}"})
        except Exception as exc:  # noqa: BLE001
            checks.append({"id":"coverage_summary","status":"WARNING","detail":f"coverage unavailable: {type(exc).__name__}"})
        for item in (coverage.get("skipped_checks") or []):
            if isinstance(item,dict):
                checks.append({"id":"skipped_check:"+str(item.get("stage_id","unknown")),"status":"SKIPPED","detail":f"{item.get('check_name','unnamed')}: {item.get('reason','No reason recorded')}"})
        from security_analyzer.core.stage_registry import compute_overall_status
        terminal_statuses=[str((stages.get(d.stage_id) or {}).get("status","PENDING")) for d in definitions]
        calculated_overall=compute_overall_status(terminal_statuses).value
        persisted_overall=str(state.get("overall_status") or "UNKNOWN").upper()
        if persisted_overall != calculated_overall:
            checks.append({"id":"overall_status_consistency","status":"FAILED","detail":f"scan_state overall_status={persisted_overall}, derived from stage states={calculated_overall}"})
        else:
            checks.append({"id":"overall_status_consistency","status":"PASSED","detail":f"overall status corroborated: {persisted_overall}"})
        counts={key:sum(1 for x in stage_rows if x["verification"]==key) for key in ("PASSED","PARTIAL","FAILED","SKIPPED","WARNING")}
        total=len(stage_rows)
        failed=counts["FAILED"]>0
        partial=counts["PARTIAL"]>0 or counts["SKIPPED"]>0 or counts["WARNING"]>0
        status="FAILED" if failed else ("PARTIAL" if partial else "PASSED")
        checks.append({"id":"stage_registry_coverage","status":"PASSED" if len([x for x in stage_rows if x["status"]!="MISSING"])>=len(definitions) else "FAILED",
                       "detail":f"Registered stages: {len(definitions)}; persisted records: {sum(1 for x in stage_rows if x['status']!='MISSING')}"})
        return {"schema_version":1,"scan_id":self.workspace.scan_id,"target":state.get("target",""),
                "status":status,"stage_count":len(definitions),"stages":stage_rows,"checks":checks,
                "summary":{"total":total,"passed":counts["PASSED"],"partial":counts["PARTIAL"],"failed":counts["FAILED"],"skipped":counts["SKIPPED"],"warnings":counts["WARNING"]},
                "limitations":["This verifies stage-level persisted execution and required artifact provenance. It does not claim every Python source line or every internal branch executed; use instrumented coverage for line-level execution evidence."]}
