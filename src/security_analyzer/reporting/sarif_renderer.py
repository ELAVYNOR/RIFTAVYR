"""SARIF 2.1.0 export from RIFTAVYR's canonical report payload."""
from __future__ import annotations

from pathlib import PurePosixPath
from typing import Any

from security_analyzer.utils.redaction import scrub_text

_RULES = "https://riftavyr.local/rules/"

class SarifRenderer:
    VERSION = "2.1.0"

    @staticmethod
    def _location(finding: dict[str, Any]) -> dict[str, Any] | None:
        meta = finding.get("metadata") if isinstance(finding.get("metadata"), dict) else {}
        source = meta.get("source_location") if isinstance(meta.get("source_location"), dict) else {}
        uri = source.get("uri") or source.get("path") or meta.get("source_path")
        if not uri:
            return None
        uri = str(uri).replace("\\", "/")
        path = PurePosixPath(uri)
        if path.is_absolute() or ".." in path.parts or ":" in uri or not path.parts:
            return None
        uri = path.as_posix()
        region = {}
        line = source.get("start_line") or source.get("line") or meta.get("line_number")
        if isinstance(line, int) and line > 0:
            region["startLine"] = line
        end_line = source.get("end_line")
        if isinstance(end_line, int) and end_line >= region.get("startLine", 1):
            region["endLine"] = end_line
        return {"physicalLocation": {"artifactLocation": {"uri": str(uri)}, **({"region": region} if region else {})}}

    def render(self, report: dict[str, Any]) -> dict[str, Any]:
        results, rules = [], {}
        severity_map = {"CRITICAL":"error","HIGH":"error","MEDIUM":"warning","LOW":"note","INFO":"note"}
        security_severity = {"CRITICAL":"9.5","HIGH":"8.0","MEDIUM":"5.0","LOW":"2.0","INFO":"0.0"}
        groups = (
            "confirmed_findings", "confirmed_vulnerabilities",
            "confirmed_configuration_issues", "potential_findings",
            "needs_human_review", "review_queue",
        )
        seen = set()
        for group in groups:
            for finding in report.get(group) or []:
                if not isinstance(finding, dict):
                    continue
                fid = str(finding.get("finding_id") or "")
                signature = fid or (str(finding.get("category")), str(finding.get("title")), str(finding.get("asset_id")))
                if signature in seen:
                    continue
                seen.add(signature)
                rule_id = str(finding.get("category") or "riftavyr.unknown").strip().lower().replace(" ", "_")
                rule_id = "".join(c if c.isalnum() or c in "._-" else "_" for c in rule_id)[:128] or "riftavyr.unknown"
                severity = str(finding.get("severity") or "INFO").upper()
                rules.setdefault(rule_id, {
                    "id": rule_id,
                    "name": scrub_text(str(finding.get("title") or rule_id)),
                    "shortDescription": {"text": scrub_text(str(finding.get("title") or rule_id))},
                    "help": {"text": scrub_text(str(finding.get("remediation") or finding.get("description") or "Review finding evidence."))},
                    "properties": {"security-severity": security_severity.get(severity, "0.0")},
                })
                default_verdict = "CONFIRMED" if group.startswith("confirmed_") else "NEEDS_HUMAN_REVIEW"
                verdict = str(finding.get("verdict") or default_verdict).upper()
                result = {
                    "ruleId": rule_id,
                    "level": severity_map.get(severity, "note"),
                    "message": {"text": scrub_text(str(finding.get("description") or finding.get("title") or rule_id))},
                    "properties": {
                        "findingId": fid,
                        "severity": severity,
                        "verdict": verdict,
                        "confidence": finding.get("confidence"),
                        "assetId": finding.get("asset_id"),
                        "endpointId": finding.get("endpoint_id"),
                        "evidenceIds": list(finding.get("evidence_ids") or []),
                        "riftavyrVerificationBadge": finding.get("verification_badge"),
                        "riftavyrAiFinalVerdict": finding.get("ai_final_verdict"),
                        "riftavyrAiFinalConfidence": finding.get("ai_final_confidence"),
                        "riftavyrRootCauseId": finding.get("root_cause_id"),
                        "riftavyrProvenance": finding.get("provenance", {}),
                    },
                }
                location = self._location(finding)
                if location:
                    result["locations"] = [location]
                metadata = finding.get("metadata") if isinstance(finding.get("metadata"), dict) else {}
                code_locations = metadata.get("code_locations")
                if isinstance(code_locations, list):
                    artifact_changes = []
                    for code_location in code_locations:
                        if not isinstance(code_location, dict):
                            continue
                        uri = str(code_location.get("file_path") or code_location.get("path") or "").replace("\\\\", "/")
                        from pathlib import PurePosixPath
                        safe_path = PurePosixPath(uri)
                        before = code_location.get("fix_before")
                        after = code_location.get("fix_after")
                        if (not uri or safe_path.is_absolute() or ".." in safe_path.parts
                                or not isinstance(before, str) or not before
                                or not isinstance(after, str)):
                            continue
                        start_line = code_location.get("start_line")
                        region = {"startLine": start_line} if isinstance(start_line, int) and start_line > 0 else {}
                        artifact_changes.append({
                            "artifactLocation": {"uri": safe_path.as_posix()},
                            "replacements": [{
                                "deletedRegion": region,
                                "insertedContent": {"text": after},
                            }],
                        })
                    if artifact_changes:
                        result["fixes"] = [{
                            "description": {"text": str(finding.get("fix_explanation") or "Proposed fix; not runtime verified.")},
                            "artifactChanges": artifact_changes,
                        }]
                if finding.get("fix_status"):
                    result["properties"]["fixStatus"] = finding.get("fix_status")
                    result["properties"]["patchPath"] = finding.get("patch_path")
                # SARIF locations are optional. Do not invent README.md:1 for a
                # network-only finding because that creates a false source-code
                # attribution in IDEs and CI review systems.
                result["partialFingerprints"] = {
                    "riftavyrFindingId/v1": fid or (
                        str(finding.get("category") or "") + "|" +
                        str(finding.get("asset_id") or "") + "|" +
                        str(finding.get("title") or "")
                    )
                }
                result["kind"] = "fail" if verdict == "CONFIRMED" else "review"
                results.append(result)
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": self.VERSION,
            "runs": [{
                "tool": {"driver": {
                    "name": "RIFTAVYR",
                    "informationUri": "https://riftavyr.local/",
                    "rules": list(rules.values()),
                }},
                "automationDetails": {"id": str(report.get("scan_id") or "unknown") + "/"},
                "results": results,
                "properties": {
                    "scanId": report.get("scan_id"),
                    "overallPipelineStatus": report.get("overall_pipeline_status"),
                },
            }],
        }
