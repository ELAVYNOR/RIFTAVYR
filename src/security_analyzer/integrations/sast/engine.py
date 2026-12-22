"""Bounded SAST, secret and IaC scanning against a trusted local source tree."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import time
import uuid
from dataclasses import replace
from pathlib import Path

from security_analyzer.core.resource_governor import ResourceLimitExceeded
from security_analyzer.integrations.sast.models import SourceFinding, SourceScanResult
from security_analyzer.integrations.sast.runner import SafeCommandRunner, ScannerExecutionError, ScannerUnavailable
from security_analyzer.runtime.investigation_ledger import InvestigationLedger


class SourceAnalysisEngine:
    def __init__(self, workspace, source_root: str | Path, *, rules_root: str | Path | None = None,
                 runner: SafeCommandRunner | None = None):
        self.workspace = workspace
        self.source_root = Path(source_root).expanduser().absolute()
        probe = self.source_root
        while probe != probe.parent:
            if probe.is_symlink():
                raise ValueError("Source root path cannot contain symlinks")
            probe = probe.parent
        self.source_root = self.source_root.resolve(strict=True)
        if not self.source_root.is_dir():
            raise ValueError("Source root must be a directory")
        self.rules_root = Path(rules_root).expanduser().absolute() if rules_root else None
        if self.rules_root is not None:
            probe = self.rules_root
            while probe != probe.parent:
                if probe.is_symlink():
                    raise ValueError("Rules root path cannot contain symlinks")
                probe = probe.parent
            self.rules_root = self.rules_root.resolve()
            if not self.rules_root.is_dir():
                raise ValueError("Rules root must be a real directory")
        self.runner = runner or SafeCommandRunner()
        self.last_supply_chain_artifacts: list[str] = []
        # Source scanners are intentionally local and use their own strict
        # executable allowlist; their executions still share RIFTAVYR's ledger.
        resolver = getattr(workspace, "resolve_path", None)
        self.ledger = InvestigationLedger.for_workspace(workspace) if callable(resolver) else None
        self.stage_id = "source_intake_analysis"
        self._source_scope = hashlib.sha256(str(self.source_root).encode()).hexdigest()

    def _claim_local_execution(self, scanner: str, args: list[str], target: str,
                               strategy_id: str):
        if self.ledger is None:
            return None
        argv_digest = hashlib.sha256(json.dumps(args, separators=(",", ":")).encode()).hexdigest()
        invocation_id = uuid.uuid4().hex
        claim = self.ledger.claim(
            stage=self.stage_id, tool=scanner, target=f"source-tree:{self._source_scope}:{target}",
            strategy_id=strategy_id,
            options={"argv_sha256": argv_digest, "target_kind": "local_source"},
            scope=self._source_scope, invocation_id=invocation_id, executed_tool=scanner,
        )
        if not claim.granted:
            raise ScannerExecutionError(f"ledger prevented duplicate local scanner execution: {claim.reason}")
        return claim

    def _finish_local_execution(self, claim, category: str, *, reason: str = "",
                                exit_code: int | None = None, output_refs=(),
                                duration_sec: float | None = None) -> None:
        if claim is None or self.ledger is None:
            return
        self.ledger.finish(
            claim.key, category, reason=reason, exit_code=exit_code,
            invocation_id=claim.record.get("invocation_id"),
            executed_tool=claim.record.get("executed_tool"),
            output_refs=list(output_refs), duration_sec=duration_sec,
        )

    def _finish_pending_local(self, claims, reason: str, *, exclude=None) -> None:
        for pending_claim, _code in claims:
            if pending_claim is exclude:
                continue
            self._finish_local_execution(
                pending_claim, "partial", reason=reason,
            )

    def _artifact(self, name: str, payload: dict):
        rel = f"analysis/source/{name}.json"
        self.workspace.write_json_atomic(rel, payload)
        return rel

    def _normalize(
        self,
        scanner: str,
        raw: str,
        *,
        max_sections: int | None = None,
        max_records: int | None = None,
    ) -> tuple[SourceFinding, ...]:
        extra = self._normalize_extra(scanner, raw)
        if extra is not None:
            return extra
        try:
            data = json.loads(raw or "[]")
        except json.JSONDecodeError:
            return ()
        rows = []
        if scanner in {"semgrep", "opengrep"}:
            rows = data.get("results", []) if isinstance(data, dict) else []
            output = []
            for item in rows:
                extra = item.get("extra") or {}
                path = str(item.get("path", ""))[:1024]
                try:
                    candidate = Path(path)
                    candidate = candidate if candidate.is_absolute() else self.source_root / candidate
                    rel = candidate.resolve().relative_to(self.source_root).as_posix()
                except (ValueError, OSError):
                    continue
                line = item.get("start", {}).get("line")
                rule = str(item.get("check_id", "unknown"))[:256]
                msg = str(extra.get("message", ""))[:2000]
                severity = str(extra.get("severity", "INFO")).upper()
                fingerprint = hashlib.sha256(f"{scanner}:{rule}:{rel}:{line}".encode()).hexdigest()
                output.append(SourceFinding(rule, rule, severity, rel, line, msg, scanner, fingerprint))
            return tuple(output)
        if scanner in {"gitleaks", "gitleaks_history"}:
            rows = data if isinstance(data, list) else []
            output = []
            for item in rows:
                path = str(item.get("File", ""))[:1024]
                try:
                    candidate = Path(path)
                    candidate = candidate if candidate.is_absolute() else self.source_root / candidate
                    rel = candidate.resolve().relative_to(self.source_root).as_posix()
                except (ValueError, OSError):
                    continue
                rule = str(item.get("RuleID", "secret"))[:256]
                line = item.get("StartLine")
                # Never persist the leaked secret, match, or commit content.
                fingerprint = hashlib.sha256(f"gitleaks:{rule}:{rel}:{line}".encode()).hexdigest()
                output.append(SourceFinding(rule, "Potential secret exposure", "HIGH", rel, line,
                                            "Potential secret detected; raw secret intentionally omitted.",
                                            scanner, fingerprint))
            return tuple(output)
        if scanner == "checkov":
            sections = data if isinstance(data, list) else [data]
            output = []
            for section in sections:
                for item in (section.get("results", {}).get("failed_checks", []) if isinstance(section, dict) else []):
                    path_value = str(item.get("file_path", ""))[:1024]
                    try:
                        candidate = Path(path_value)
                        candidate = candidate if candidate.is_absolute() else self.source_root / candidate
                        path = candidate.resolve().relative_to(self.source_root).as_posix()
                    except (ValueError, OSError):
                        continue
                    line = (item.get("file_line_range") or [None])[0]
                    rule = str(item.get("check_id", "iac-check"))[:256]
                    fingerprint = hashlib.sha256(f"checkov:{rule}:{path}:{line}".encode()).hexdigest()
                    output.append(SourceFinding(rule, str(item.get("check_name", rule))[:512],
                                                str(item.get("severity", "MEDIUM")).upper(),
                                                path, line, str(item.get("check_result", {}).get("result", ""))[:1000],
                                                scanner, fingerprint))
            return tuple(output)
        if scanner == "trivy":
            results = data.get("Results", []) if isinstance(data, dict) else []
            output = []
            sections = results if max_sections is None else results[:max_sections]
            for section in sections:
                target_value = str(section.get("Target", "lockfile"))[:1024]
                target = self._rel(target_value) or Path(target_value).name[:256] or "lockfile"
                vulnerabilities = section.get("Vulnerabilities") or []
                if max_records is not None:
                    vulnerabilities = vulnerabilities[:max_records]
                for vuln in vulnerabilities:
                    vuln_id = str(vuln.get("VulnerabilityID", "unknown"))[:256]
                    package = str(vuln.get("PkgName", "unknown"))[:256]
                    installed = str(vuln.get("InstalledVersion", ""))[:128]
                    fixed = str(vuln.get("FixedVersion", ""))[:128]
                    severity = str(vuln.get("Severity", "UNKNOWN")).upper()
                    message = f"{package} {installed} is affected by {vuln_id}"
                    if fixed:
                        message += f"; fixed in {fixed}"
                    fingerprint = hashlib.sha256(
                        f"trivy:{target}:{package}:{installed}:{vuln_id}".encode()
                    ).hexdigest()
                    output.append(SourceFinding(
                        vuln_id, f"Dependency vulnerability: {vuln_id}", severity,
                        target, None, message[:2000], scanner, fingerprint,
                    ))
            return tuple(output)
        return ()

    def _rel(self, value: str) -> str | None:
        try:
            candidate = Path(str(value)[:1024])
            candidate = candidate if candidate.is_absolute() else self.source_root / candidate
            return candidate.resolve().relative_to(self.source_root).as_posix()
        except (ValueError, OSError):
            return None

    def _normalize_extra(self, scanner: str, raw: str):
        if scanner == "trufflehog":
            out = []
            for text in (raw or "").splitlines():
                try:
                    item = json.loads(text)
                except json.JSONDecodeError:
                    continue
                if not isinstance(item, dict):
                    continue
                metadata = item.get("SourceMetadata")
                data = metadata.get("Data") if isinstance(metadata, dict) else None
                fs = data.get("Filesystem") if isinstance(data, dict) else None
                fs = fs if isinstance(fs, dict) else {}
                rel = self._rel(fs.get("file", ""))
                if rel is None:
                    continue
                line = fs.get("line")
                rule = str(item.get("DetectorName", "secret"))[:256]
                fp = hashlib.sha256(f"trufflehog:{rule}:{rel}:{line}".encode()).hexdigest()
                out.append(SourceFinding(
                    rule, "Potential secret exposure", "HIGH", rel, line,
                    "Potential secret detected; raw secret intentionally omitted.",
                    scanner, fp, category="secret", sink=rule,
                ))
            return tuple(out)
        if scanner == "bandit":
            try:
                data = json.loads(raw or "{}")
            except json.JSONDecodeError:
                return ()
            if not isinstance(data, dict):
                return ()
            out = []
            for item in (data.get("results") or []):
                if not isinstance(item, dict):
                    continue
                rel = self._rel(item.get("filename", ""))
                if rel is None:
                    continue
                line = item.get("line_number")
                rule = str(item.get("test_id", "bandit"))[:64]
                fp = hashlib.sha256(f"bandit:{rule}:{rel}:{line}".encode()).hexdigest()
                out.append(SourceFinding(
                    rule, str(item.get("test_name", rule))[:256],
                    str(item.get("issue_severity", "LOW")).upper(), rel, line,
                    str(item.get("issue_text", ""))[:500], scanner, fp,
                ))
            return tuple(out)
        if scanner == "govulncheck":
            decoder, pos, out = json.JSONDecoder(), 0, []
            raw = raw or ""
            while pos < len(raw):
                while pos < len(raw) and raw[pos].isspace():
                    pos += 1
                if pos >= len(raw):
                    break
                try:
                    obj, pos = decoder.raw_decode(raw, pos)
                except json.JSONDecodeError:
                    break
                finding = obj.get("finding") if isinstance(obj, dict) else None
                if not isinstance(finding, dict):
                    continue
                osv = str(finding.get("osv", "unknown"))[:128]
                trace = finding.get("trace")
                frame = trace[0] if isinstance(trace, list) and trace and isinstance(trace[0], dict) else {}
                position = frame.get("position")
                position = position if isinstance(position, dict) else {}
                rel = self._rel(position.get("filename", "")) or "go.mod"
                line = position.get("line")
                package = str(frame.get("package", ""))[:128]
                fp = hashlib.sha256(f"govulncheck:{osv}:{rel}:{line}".encode()).hexdigest()
                out.append(SourceFinding(
                    osv, f"Go vulnerability: {osv}", "HIGH", rel, line,
                    f"Reachable vulnerable symbol in {package}", scanner, fp,
                    category="dependency", sink=package,
                ))
            return tuple(out)
        return None

    def run_trufflehog(self, *, allowed_paths: set[str] | None = None) -> SourceScanResult:
        return self._run("trufflehog", ["filesystem", str(self.source_root), "--json", "--no-update"],
                         "trufflehog", allowed_paths=allowed_paths)

    def run_bandit(self, paths: list[Path] | None = None,
                   *, allowed_paths: set[str] | None = None) -> SourceScanResult:
        has_python = (
            any(path.suffix == ".py" for path in paths)
            if paths is not None
            else any(self.source_root.rglob("*.py"))
        )
        if not has_python:
            return SourceScanResult("bandit", "unavailable", error_code="no_python_source")
        args = (
            ["-r", str(self.source_root), "-f", "json", "-q"]
            if paths is None
            else ["-f", "json", "-q", *(str(path) for path in paths)]
        )
        return self._run("bandit", args, "bandit",
                         allowed_paths=allowed_paths)

    def run_govulncheck(self, *, allowed_paths: set[str] | None = None) -> SourceScanResult:
        if not (self.source_root / "go.mod").is_file():
            return SourceScanResult("govulncheck", "unavailable", error_code="no_go_module")
        return self._run("govulncheck", ["-json", "./..."], "govulncheck",
                         allowed_paths=allowed_paths)

    _SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "ERROR": 3, "MEDIUM": 2,
                      "WARNING": 2, "LOW": 1, "INFO": 0, "UNKNOWN": 0}
    _CATEGORY_HINTS = (
        ("sql", "sql_injection"), ("nosql", "nosql_injection"), ("xss", "xss"),
        ("ssrf", "ssrf"), ("redirect", "open_redirect"),
        ("path-traversal", "path_traversal"), ("traversal", "path_traversal"),
        ("command", "command_injection"), ("exec", "command_injection"),
        ("deserial", "insecure_deserialization"), ("pickle", "insecure_deserialization"),
        ("jwt", "jwt"), ("csrf", "csrf"), ("secret", "secret"),
        ("password", "secret"), ("token", "secret"), ("crypto", "weak_crypto"),
        ("md5", "weak_crypto"), ("sha1", "weak_crypto"),
    )

    def _categorize(self, finding: SourceFinding) -> SourceFinding:
        if finding.category:
            return finding
        text = f"{finding.rule_id} {finding.title}".lower()
        category = next((cat for hint, cat in self._CATEGORY_HINTS if hint in text), "other")
        return replace(finding, category=category, sink=finding.sink or finding.rule_id[-80:])

    def merge_findings(self, results) -> tuple[SourceFinding, ...]:
        """Merge scanners; one finding per (path, line, category)."""
        merged: dict[tuple, SourceFinding] = {}
        for result in results:
            for raw in result.findings:
                finding = self._categorize(raw)
                key = ((finding.path, finding.line, finding.category) if finding.line is not None
                       else (finding.path, finding.rule_id, finding.category))
                current = merged.get(key)
                if current is None:
                    merged[key] = finding
                    continue
                best = finding if self._SEVERITY_RANK.get(finding.severity, 0) > self._SEVERITY_RANK.get(current.severity, 0) else current
                scanners = sorted(set(current.scanner.split(",")) | set(finding.scanner.split(",")))
                merged[key] = replace(best, scanner=",".join(scanners))
        return tuple(merged.values())

    def run_all(self, governor=None, *, timeout_sec: int = 900, scanners=None,
                paths: list[Path] | None = None):
        """Run configured scanners with governor-clamped timeouts."""
        plan = ["opengrep", "gitleaks", "gitleaks_history", "trufflehog", "trivy", "sbom", "bandit", "govulncheck"]
        self.last_supply_chain_artifacts = []
        results, stopped = [], False
        allowed_paths = (
            {path.relative_to(self.source_root).as_posix() for path in paths}
            if paths is not None else None
        )
        for name in plan:
            if scanners is not None and name not in scanners:
                continue
            try:
                if governor is not None:
                    self.runner.timeout_sec = max(1, int(governor.remaining_sec(timeout_sec)))
            except ResourceLimitExceeded:
                stopped = True
                break
            if name == "opengrep":
                result = self.run_sast(paths, allowed_paths=allowed_paths)
            elif name == "gitleaks":
                result = self.run_secret_scan(allowed_paths=allowed_paths)
            elif name == "gitleaks_history":
                result = (self.run_secret_history_scan() if paths is None else
                          SourceScanResult("gitleaks_history", "skipped", error_code="history_scan_not_run_in_diff_mode"))
            elif name == "trufflehog":
                result = self.run_trufflehog(allowed_paths=allowed_paths)
            elif name == "trivy":
                result = self.run_dependency_audit(paths=paths, allowed_paths=allowed_paths)
            elif name == "sbom":
                result = self.run_sbom(paths=paths)
            elif name == "bandit":
                result = self.run_bandit(paths, allowed_paths=allowed_paths)
            else:
                result = self.run_govulncheck(allowed_paths=allowed_paths)
            results.append(result)
        return results, stopped

    def _run(self, scanner: str, args: list[str], artifact_name: str,
             *, allowed_paths: set[str] | None = None, result_name: str | None = None,
             parser_name: str | None = None) -> SourceScanResult:
        started = time.monotonic()
        claim = None
        try:
            claim = self._claim_local_execution(
                scanner, args, ".", f"sast:{artifact_name}",
            )
            code, stdout, stderr = self.runner.run(scanner, args, cwd=self.source_root)
            findings = self._normalize(parser_name or scanner, stdout)
            if allowed_paths is not None:
                findings = tuple(finding for finding in findings if finding.path in allowed_paths)
            status = "succeeded" if code == 0 else ("findings" if findings else "failed")
            rel = self._artifact(artifact_name, {
                "schema_version": 1, "scanner": scanner, "exit_code": code,
                "findings": [f.to_dict() for f in findings],
                "stderr_type": "present" if stderr else None,
            })
            self._finish_local_execution(
                claim, "ok" if status in {"succeeded", "findings"} else "failed",
                reason="" if status != "failed" else "scanner_nonzero_exit",
                exit_code=code, output_refs=[rel],
                duration_sec=time.monotonic()-started,
            )
            return SourceScanResult(result_name or scanner, status, findings,
                                    None if code in (0, 1) or findings else "scanner_nonzero_exit",
                                    time.monotonic()-started, rel)
        except ScannerUnavailable:
            self._finish_local_execution(claim, "not_installed", reason="scanner_unavailable",
                                         duration_sec=time.monotonic()-started)
            return SourceScanResult(result_name or scanner, "unavailable", error_code="scanner_unavailable",
                                    duration_sec=time.monotonic()-started)
        except (ScannerExecutionError, ValueError) as exc:
            self._finish_local_execution(claim, "failed", reason=type(exc).__name__,
                                         duration_sec=time.monotonic()-started)
            return SourceScanResult(result_name or scanner, "failed", error_code="scanner_execution_failed",
                                    duration_sec=time.monotonic()-started)
        except BaseException as exc:
            self._finish_local_execution(claim, "failed", reason=type(exc).__name__,
                                         duration_sec=time.monotonic()-started)
            raise

    def run_sast(self, paths: list[Path] | None = None,
                 *, allowed_paths: set[str] | None = None) -> SourceScanResult:
        if self.rules_root is None or not any(self.rules_root.glob("*.yaml")) and not any(self.rules_root.glob("*.yml")):
            return SourceScanResult("semgrep", "unavailable", error_code="local_rules_not_configured")
        scanner = "opengrep" if shutil.which("opengrep") else "semgrep"
        targets = [str(path) for path in paths] if paths is not None else [str(self.source_root)]
        if not targets:
            return SourceScanResult(scanner, "unavailable", error_code="no_changed_files")
        return self._run(scanner, ["scan", "--json", "--metrics", "off", "--quiet",
                                   "--config", str(self.rules_root), *targets], "sast",
                         allowed_paths=allowed_paths)

    def run_secret_scan(self, *, allowed_paths: set[str] | None = None) -> SourceScanResult:
        return self._run("gitleaks", ["detect", "--source", str(self.source_root),
                                      "--report-format", "json", "--no-git", "--redact=100"],
                         "secrets", allowed_paths=allowed_paths)

    def run_secret_history_scan(self) -> SourceScanResult:
        """Scan Git history locally; scanner output is normalized and secret values discarded."""
        if not (self.source_root / ".git").exists():
            return SourceScanResult("gitleaks_history", "skipped", error_code="source_is_not_git_repository")
        return self._run(
            "gitleaks",
            ["git", "--report-format", "json", "--redact=100", "--no-banner", "."],
            "secrets_history", result_name="gitleaks_history", parser_name="gitleaks",
        )

    def run_iac_scan(self) -> SourceScanResult:
        return self._run("checkov", ["-d", str(self.source_root), "-o", "json", "--quiet",
                                     "--skip-download"], "iac")

    _DEPENDENCY_FILES = {
        "requirements.txt", "requirements-dev.txt", "pyproject.toml",
        "uv.lock", "poetry.lock", "Pipfile.lock", "package.json",
        "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "go.mod",
        "go.sum", "Cargo.toml", "Cargo.lock", "Gemfile", "Gemfile.lock",
        "pom.xml", "build.gradle", "build.gradle.kts",
    }

    def _dependency_targets(self, paths: list[Path] | None) -> list[Path]:
        if paths is None:
            return [self.source_root]
        selected: list[Path] = []
        for raw in paths:
            candidate = Path(raw)
            try:
                resolved = candidate.resolve(strict=True)
                relative = resolved.relative_to(self.source_root)
            except (OSError, ValueError):
                continue
            if candidate.is_symlink() or not resolved.is_file():
                continue
            if relative.name in self._DEPENDENCY_FILES:
                selected.append(resolved)
        return sorted(set(selected))

    def _has_dependency_manifest(self) -> bool:
        skip = {".git", ".venv", "venv", "node_modules", "__pycache__", ".terraform", "vendor"}
        for base, dirs, files in os.walk(self.source_root, followlinks=False):
            dirs[:] = [name for name in dirs if name not in skip and not (Path(base) / name).is_symlink()]
            if self._DEPENDENCY_FILES.intersection(files):
                return True
        return False

    def run_dependency_audit(self, *, requirements_file: str = "requirements.txt",
                             paths: list[Path] | None = None,
                             allowed_paths: set[str] | None = None) -> SourceScanResult:
        """Run offline Trivy SCA; diff mode scans only changed dependency manifests."""
        if paths is None:
            candidate = Path(requirements_file)
            if (candidate.is_absolute() or len(candidate.parts) != 1
                    or candidate.name not in self._DEPENDENCY_FILES):
                return SourceScanResult("trivy", "unavailable", error_code="invalid_lockfile_path")
            if (self.source_root / candidate).is_symlink():
                return SourceScanResult("trivy", "unavailable", error_code="lockfile_missing")
            if not self._has_dependency_manifest():
                return SourceScanResult("trivy", "unavailable", error_code="lockfile_missing")
            targets = [self.source_root]
        else:
            targets = self._dependency_targets(paths)
            if not targets:
                return SourceScanResult("trivy", "skipped", error_code="no_dependency_manifests_changed")

        all_findings: list[SourceFinding] = []
        target_results = []
        started = time.monotonic()
        claims = []
        for target in targets:
            argv = ["fs", "--scanners", "vuln", "--skip-db-update",
                    "--skip-java-db-update", "--format", "json", "--quiet", str(target)]
            target_rel = target.relative_to(self.source_root).as_posix() if target != self.source_root else "."
            claim = None
            try:
                claim = self._claim_local_execution(
                    "trivy", argv, target_rel, "sast:dependency_audit",
                )
                code, stdout, _stderr = self.runner.run(
                    "trivy", argv, cwd=self.source_root,
                )
                findings = self._normalize("trivy", stdout)
                if paths is not None:
                    allowed = {p.relative_to(self.source_root).as_posix() for p in targets}
                    findings = tuple(
                        item for item in findings
                        if item.path in allowed or item.path == target.name
                    )
                if paths is not None:
                    target_rel = target.relative_to(self.source_root).as_posix()
                    findings = tuple(replace(item, path=target_rel) for item in findings)
                all_findings.extend(findings)
                target_results.append({"target": target_rel,
                                       "exit_code": code, "findings": len(findings)})
                claims.append((claim, code))
            except ScannerUnavailable:
                self._finish_local_execution(claim, "not_installed", reason="scanner_unavailable",
                                             duration_sec=time.monotonic() - started)
                self._finish_pending_local(claims, "dependency aggregation stopped before completion")
                return SourceScanResult("trivy", "unavailable", error_code="scanner_unavailable",
                                        duration_sec=time.monotonic() - started)
            except (ScannerExecutionError, ValueError) as exc:
                self._finish_local_execution(claim, "failed", reason=type(exc).__name__,
                                             duration_sec=time.monotonic() - started)
                self._finish_pending_local(claims, "dependency aggregation stopped before completion")
                return SourceScanResult("trivy", "failed", error_code="scanner_execution_failed",
                                        duration_sec=time.monotonic() - started)
            except BaseException as exc:
                self._finish_local_execution(claim, "failed", reason=type(exc).__name__,
                                             duration_sec=time.monotonic() - started)
                self._finish_pending_local(claims, "dependency aggregation interrupted")
                raise
        if allowed_paths is not None and paths is None:
            all_findings = [item for item in all_findings if item.path in allowed_paths]
        try:
            rel = self._artifact("dependencies", {
                "schema_version": 1, "scanner": "trivy", "mode": "diff" if paths is not None else "full",
                "targets": target_results, "findings": [item.to_dict() for item in all_findings],
                "evidence_policy": "unverified_dependency_observations",
            })
        except BaseException as exc:
            for pending_claim, _code in claims:
                self._finish_local_execution(
                    pending_claim, "failed", reason=f"artifact_commit:{type(exc).__name__}",
                    duration_sec=time.monotonic() - started,
                )
            raise
        for claim, code in claims:
            self._finish_local_execution(
                claim, "ok" if code in (0, 1) else "failed",
                reason="" if code in (0, 1) else "scanner_nonzero_exit",
                exit_code=code, output_refs=[rel], duration_sec=time.monotonic() - started,
            )
        status = "findings" if all_findings else "succeeded"
        return SourceScanResult("trivy", status, tuple(all_findings), None,
                                time.monotonic() - started, rel)

    def run_sbom(self, *, paths: list[Path] | None = None) -> SourceScanResult:
        """Generate a normalized CycloneDX SBOM and dependency graph using local Trivy data."""
        from security_analyzer.integrations.sast.supply_chain import (
            build_dependency_graph,
            normalize_sbom,
        )

        targets = self._dependency_targets(paths) if paths is not None else [self.source_root]
        if not targets:
            return SourceScanResult("sbom", "skipped", error_code="no_dependency_manifests_changed")
        components: dict[str, dict] = {}
        edges: set[tuple[str, str]] = set()
        vulnerabilities: dict[tuple[str, tuple[str, ...]], dict] = {}
        started = time.monotonic()
        claims = []
        for target in targets:
            argv = ["fs", "--format", "cyclonedx", "--scanners", "vuln",
                    "--skip-db-update", "--skip-java-db-update", "--quiet", str(target)]
            target_rel = target.relative_to(self.source_root).as_posix() if target != self.source_root else "."
            claim = None
            try:
                claim = self._claim_local_execution(
                    "trivy", argv, target_rel, "sast:sbom",
                )
                code, stdout, _stderr = self.runner.run(
                    "trivy", argv, cwd=self.source_root,
                )
                if code not in (0, 1):
                    self._finish_local_execution(claim, "failed", reason="scanner_nonzero_exit",
                                                  exit_code=code, duration_sec=time.monotonic() - started)
                    self._finish_pending_local(claims, "SBOM generation stopped before completion")
                    return SourceScanResult("sbom", "failed", error_code="scanner_nonzero_exit",
                                            duration_sec=time.monotonic() - started)
                claims.append((claim, code))
                try:
                    raw = json.loads(stdout or "{}")
                    normalized = normalize_sbom(raw)
                except (json.JSONDecodeError, ValueError, TypeError):
                    self._finish_local_execution(
                        claim, "failed", reason="invalid_sbom_output",
                        exit_code=code, duration_sec=time.monotonic() - started,
                    )
                    self._finish_pending_local(
                        claims, "SBOM aggregation stopped after invalid output", exclude=claim,
                    )
                    return SourceScanResult("sbom", "failed", error_code="invalid_sbom_output",
                                            duration_sec=time.monotonic() - started)
                for item in normalized["components"]:
                    components[item["id"]] = item
                edges.update((edge["source"], edge["target"]) for edge in normalized["dependencies"])
                for vuln in normalized["vulnerabilities"]:
                    key = (vuln["id"], tuple(vuln["affects"]))
                    vulnerabilities[key] = vuln
            except ScannerUnavailable:
                self._finish_local_execution(claim, "not_installed", reason="scanner_unavailable",
                                             duration_sec=time.monotonic() - started)
                self._finish_pending_local(
                    claims, "SBOM generation stopped before completion", exclude=claim,
                )
                return SourceScanResult("sbom", "unavailable", error_code="scanner_unavailable",
                                        duration_sec=time.monotonic() - started)
            except (ScannerExecutionError, ValueError) as exc:
                self._finish_local_execution(claim, "failed", reason=type(exc).__name__,
                                             duration_sec=time.monotonic() - started)
                self._finish_pending_local(
                    claims, "SBOM generation stopped before completion", exclude=claim,
                )
                return SourceScanResult("sbom", "failed", error_code="scanner_execution_failed",
                                        duration_sec=time.monotonic() - started)
            except BaseException as exc:
                self._finish_local_execution(claim, "failed", reason=type(exc).__name__,
                                             duration_sec=time.monotonic() - started)
                self._finish_pending_local(
                    claims, "SBOM generation interrupted", exclude=claim,
                )
                raise

        normalized_bom = {
            "schema_version": 1, "scan_id": getattr(self.workspace, "scan_id", ""),
            "stage_id": "source_intake_analysis", "source_format": "CycloneDX",
            "component_count": len(components), "dependency_count": len(edges),
            "vulnerability_count": len(vulnerabilities),
            "metadata": {"generator": "trivy", "source_mode": "diff" if paths is not None else "full"},
            "components": sorted(components.values(), key=lambda item: item["id"]),
            "dependencies": [{"source": a, "target": b} for a, b in sorted(edges)],
            "vulnerabilities": sorted(vulnerabilities.values(), key=lambda item: item["id"]),
        }
        graph = build_dependency_graph(normalized_bom)
        graph["scan_id"] = getattr(self.workspace, "scan_id", "")
        graph["stage_id"] = "source_intake_analysis"
        try:
            sbom_path = self._artifact("sbom.cyclonedx", normalized_bom)
            graph_path = self._artifact("dependency_graph", graph)
        except BaseException as exc:
            for pending_claim, _code in claims:
                self._finish_local_execution(
                    pending_claim, "failed", reason=f"artifact_commit:{type(exc).__name__}",
                    duration_sec=time.monotonic() - started,
                )
            raise
        self.last_supply_chain_artifacts = [sbom_path, graph_path]
        for claim, code in claims:
            self._finish_local_execution(
                claim, "ok", exit_code=code, output_refs=[sbom_path, graph_path],
                duration_sec=time.monotonic() - started,
            )

        component_by_id = {item["id"]: item for item in normalized_bom["components"]}
        findings: list[SourceFinding] = []
        for vuln in normalized_bom["vulnerabilities"]:
            severity = str(vuln.get("severity", "UNKNOWN")).upper()
            if severity not in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}:
                severity = "UNKNOWN"
            for component_id in vuln["affects"]:
                component = component_by_id.get(component_id, {})
                package = component.get("name") or component.get("purl") or "unknown-package"
                version = component.get("version") or "unknown"
                purl = component.get("purl") or ""
                material = f"sbom:{vuln['id']}:{component_id}"
                fingerprint = hashlib.sha256(material.encode()).hexdigest()
                findings.append(SourceFinding(
                    vuln["id"], f"Dependency vulnerability: {vuln['id']}", severity,
                    f"dependency:{package}", None,
                    f"{package}@{version} is affected by {vuln['id']}"[:1500],
                    "trivy_sbom", fingerprint, category="dependency",
                    sink=purl or package, source="cyclonedx_sbom",
                ))
        return SourceScanResult(
            "sbom", "findings" if findings else "succeeded", tuple(findings), None,
            time.monotonic() - started, sbom_path,
        )
