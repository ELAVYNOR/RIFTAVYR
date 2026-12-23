from __future__ import annotations

import os
import shutil
import tempfile
import time
from pathlib import Path

from security_analyzer.core.stage_registry import StageResult, StageStatus
from security_analyzer.runtime.binary_resolver import scanner_binary
from security_analyzer.runtime.stage_tool_client import StageToolClient


def run_network_packet_analysis(ctx, stage_def) -> StageResult:
    """Analyze a supplied or RIFTAVYR-captured PCAP; without capture rights, fall back to rootless wire metadata."""
    pcap_path = ctx.config.get("supplied_pcap_path") or ctx.config.get("pcap_path")
    capture_info: dict = {"mode": "supplied_pcap"}
    if not pcap_path:
        from security_analyzer.core.stages.packet_capture import capture_scope_traffic, capture_settings
        cfg = capture_settings(ctx.config)
        skip_reason = "automatic capture disabled (packet_capture.enabled=false)"
        if cfg["enabled"]:
            captured, capture_info = capture_scope_traffic(ctx, stage_def, cfg)
            if captured is not None:
                pcap_path = str(captured)
            else:
                skip_reason = str(capture_info.get("reason") or "automatic capture unavailable")
        if not pcap_path and cfg.get("wire_fallback", True):
            # Raw capture is impossible here (usually missing OS privileges). Do not skip the step:
            # collect rootless, scope-checked wire metadata and label it as such.
            from security_analyzer.core.stages.wire_evidence import collect_wire_metadata
            payload = collect_wire_metadata(ctx, stage_def, cfg, reason=skip_reason)
            if payload is not None:
                payload["capture"] = capture_info
                from security_analyzer.core.stage_quality import (  # stage-quality hook
                    attach_quality,
                    build_packet_quality,
                )
                attach_quality(payload, build_packet_quality)  # stage-quality hook
                ctx.workspace.write_json_atomic("analysis/network_packet_analysis.json", payload)
                hosts = payload["tools"]["wire_metadata"]["hosts"]
                tls_eps = payload["tools"]["wire_metadata"]["tls_endpoints"]
                unreachable = len(payload.get("unreachable_targets", []))
                return StageResult(
                    stage_def.stage_id, StageStatus.PARTIAL,
                    f"Wire-level metadata collected for {hosts} in-scope host(s) ({tls_eps} TLS endpoint(s)); "
                    "raw packet capture needs OS privileges (see capture details in the artifact)",
                    artifacts=["analysis/network_packet_analysis.json"],
                    metrics={"targets_total": hosts, "targets_tested": hosts,
                             "targets_unreachable": unreachable, "tool_invocations": 0},
                )
        if not pcap_path:
            # Not applicable / not possible here: record why, so reports can see it.
            ctx.workspace.write_json_atomic("analysis/network_packet_analysis.json", {
                "schema_version": "1.0", "scan_id": ctx.workspace.scan_id,
                "stage_id": stage_def.stage_id, "status": "SKIPPED",
                "tools": {}, "reason": "no_pcap_available", "detail": skip_reason, "capture": capture_info,
            })
            return StageResult(stage_def.stage_id, StageStatus.SKIPPED,
                               f"No PCAP supplied ({skip_reason})",
                               artifacts=["analysis/network_packet_analysis.json"])
    pcap_path = _ensure_readable_pcap(ctx, pcap_path, capture_info)
    # Analyse a fresh private copy (new inode, 0600, owned by the RIFTAVYR UID). This removes any
    # odd ownership/ACL/label left on the original by a sudo/dumpcap capture.
    # PCAP inputs are processed as streams; no arbitrary file-size quota applies.
    pcap_path = _private_copy(pcap_path, capture_info)
    client = StageToolClient.from_context(ctx, stage_def.stage_id)
    # The ledger key includes strategy_id. Tie it to the capture's identity so a fresh capture is a
    # new investigation and a stale "retry limit reached" row from an earlier run cannot block it.
    # Stage a short-lived parser copy outside potentially private workspace
    # ancestors; the original RIFTAVYR capture stays private throughout.
    gateway_pcap, gateway_tmpd = _stage_pcap_for_tshark(pcap_path)
    try:
        result = client.run("tshark", ctx.target, {"pcap_path": str(gateway_pcap)},
                            strategy_id=_pcap_strategy_id(pcap_path))
    finally:
        shutil.rmtree(gateway_tmpd, ignore_errors=True)
    attempts: list[dict] = [{"method": "gateway_tshark", "ok": result.ok,
                             "detail": "" if result.ok else result.reason[:300]}]
    execution = "gateway"
    summary: dict | None = None
    if not result.ok:
        # Fallbacks read only the local capture file and stream metadata rows.
        summary, detail = _direct_tshark_summary(pcap_path)
        attempts.append({"method": "direct_tshark_stream", "ok": summary is not None, "detail": detail})
        if summary is not None:
            execution = "direct_tshark_stream"
        if summary is None:
            from security_analyzer.core.stages.pcap_reader import summarize_pcap
            summary = summarize_pcap(pcap_path)
            attempts.append({"method": "builtin_pcap_reader", "ok": summary is not None,
                             "detail": "" if summary else "not a readable pcap/pcapng"})
            if summary is not None:
                execution = "builtin_pcap_reader"
    capture_info["tshark_attempts"] = attempts
    tshark_ok = result.ok
    capture_incomplete = bool(
        capture_info.get("pending_requests")
        or capture_info.get("resource_stop")
        or capture_info.get("dns_resolution_failures")
        or capture_info.get("unresolved_hosts")
    )
    if result.ok or summary is not None:
        status = StageStatus.PARTIAL if capture_incomplete else StageStatus.SUCCESS
    elif result.category == "partial":
        status = StageStatus.PARTIAL
    else:
        # A user-supplied capture is the requested evidence source. If its parser fails,
        # do not substitute unrelated live wire metadata and report a false success.
        if capture_info.get("mode") == "supplied_pcap":
            status = StageStatus.FAILED
        else:
            status = _wire_or_failed(ctx, stage_def, capture_info, result)
        if isinstance(status, StageResult):
            return status
    tools: dict = {"tshark": {"status": "SUCCESS" if tshark_ok else "FAILED",
                              "invocation_id": result.invocation_id,
                              "output_refs": list(result.output_refs),
                              "execution": execution}}
    if summary is not None:
        if result.ok:
            tools["tshark"]["summary"] = summary
        else:
            tools["pcap_reader"] = {"status": "SUCCESS", "summary": summary, "output_refs": []}
    payload = {
        "schema_version": "1.0", "scan_id": ctx.workspace.scan_id,
        "stage_id": stage_def.stage_id, "status": status.value, "tools": tools,
        "input": {"pcap_path": "[project-local capture/supplied file]"},
        "capture": capture_info,
    }
    from security_analyzer.core.stage_quality import attach_quality, build_packet_quality  # stage-quality hook
    attach_quality(payload, build_packet_quality)  # stage-quality hook
    ctx.workspace.write_json_atomic("analysis/network_packet_analysis.json", payload)
    if result.ok:
        message = "PCAP metadata analysis completed"
    elif summary is not None:
        message = (f"PCAP metadata analysed for {summary.get('packets', 0)} packet(s) via {execution}; "
                   "details in capture.tshark_attempts of the artifact")
    else:
        message = result.reason
    return StageResult(stage_def.stage_id, status, message,
                       artifacts=["analysis/network_packet_analysis.json"],
                       metrics={"tool_invocations": 1 if result.ok else 0})



def _private_copy(pcap_path, info: dict) -> str:
    """Copy the capture in chunks to a fresh 0600 file, without a size ceiling."""
    import os
    import shutil
    from pathlib import Path
    src = Path(str(pcap_path))
    try:
        if src.is_symlink() or not src.is_file():
            return str(src)
        dst = src.with_name("analysis_input" + (src.suffix if src.suffix.lower() == ".pcap" else ".pcapng"))
        if dst == src:
            return str(src)
        if dst.is_symlink() or dst.exists():
            dst.unlink()
        fd = os.open(dst, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "wb") as out, open(src, "rb") as handle:
            shutil.copyfileobj(handle, out, 1024 * 1024)
            out.flush()
            os.fsync(out.fileno())
        info["analysis_copy"] = True
        return str(dst)
    except OSError as exc:
        info["analysis_copy"] = f"skipped:{type(exc).__name__}"
        return str(src)


def _pcap_strategy_id(pcap_path) -> str:
    import hashlib
    from pathlib import Path
    try:
        st = Path(str(pcap_path)).stat()
        digest = hashlib.sha256(f"{st.st_size}:{st.st_mtime_ns}".encode()).hexdigest()[:16]
    except OSError:
        digest = "unknown"
    return f"pcap-analysis:{digest}"


def _direct_tshark_summary(pcap_path, *, via_stdin: bool = False) -> tuple[dict | None, str]:
    """Stream metadata rows from an offline PCAP through TShark."""
    import selectors
    import subprocess
    from pathlib import Path
    binary = scanner_binary("tshark")
    path = Path(str(pcap_path))
    if not binary:
        return None, "tshark binary not found"
    if not path.is_file() or path.is_symlink():
        return None, "capture file missing or a symlink"
    if path.suffix.lower() != ".pcap" and not path.name.lower().endswith(".pcapng"):
        return None, "capture file has no .pcap/.pcapng suffix"
    fields = ["-T", "fields", "-n", "-e", "frame.time_epoch", "-e", "ip.src", "-e", "ip.dst",
              "-e", "tcp.srcport", "-e", "tcp.dstport", "-e", "dns.qry.name",
              "-e", "tls.handshake.extensions_server_name"]
    env = {k: v for k, v in os.environ.items() if k in {"PATH", "LANG", "LC_ALL"}}
    staged = None
    tmpd = None
    stderr_file = tempfile.TemporaryFile(mode="w+b")  # noqa: SIM115
    proc = None
    selector = None
    try:
        staged, tmpd = _stage_pcap_for_tshark(path)
        env["HOME"] = str(tmpd)
        argv = [binary, "-r", str(staged), *fields]
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=stderr_file, text=False, shell=False,
                                env=env, cwd=str(tmpd), bufsize=0)
        packets = 0
        columns: list[set[str]] = [set() for _ in range(5)]
        deadline = time.monotonic() + 90.0  # per-operation hang detection, not a record quota
        assert proc.stdout is not None
        selector = selectors.DefaultSelector()
        selector.register(proc.stdout, selectors.EVENT_READ)
        line_buffer = bytearray()
        eof = False
        while not eof:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.kill()
                proc.wait()
                return None, "TShark per-operation timeout (90s)"
            ready = selector.select(timeout=min(0.25, remaining))
            if not ready:
                if proc.poll() is not None:
                    chunk = proc.stdout.read()
                    if not chunk:
                        eof = True
                    else:
                        line_buffer.extend(chunk)
                continue
            chunk = os.read(proc.stdout.fileno(), 65536)
            if not chunk:
                eof = True
            else:
                line_buffer.extend(chunk)
                if len(line_buffer) > 4 * 1024 * 1024:
                    proc.kill()
                    proc.wait()
                    return None, "TShark emitted a metadata row larger than the 4 MiB parser safety bound"
            while b"\n" in line_buffer:
                raw_line, _, tail = line_buffer.partition(b"\n")
                line_buffer[:] = tail
                row = raw_line.rstrip(b"\r").decode("utf-8", errors="replace").split("\t")
                if not any(row):
                    continue
                packets += 1
                for target_index, source_index in enumerate((1, 2, 4, 5, 6)):
                    if len(row) > source_index and row[source_index]:
                        columns[target_index].add(row[source_index])
        if line_buffer:
            row = line_buffer.decode("utf-8", errors="replace").rstrip("\r").split("\t")
            if any(row):
                packets += 1
                for target_index, source_index in enumerate((1, 2, 4, 5, 6)):
                    if len(row) > source_index and row[source_index]:
                        columns[target_index].add(row[source_index])
        selector.close()
        return_code = proc.wait(timeout=max(0.1, deadline - time.monotonic()))
        stderr_file.seek(0, os.SEEK_END)
        stderr_size = stderr_file.tell()
        stderr_file.seek(max(0, stderr_size - 8192))
        error_text = stderr_file.read(8192).decode("utf-8", errors="replace")
        if return_code != 0:
            return None, f"exit {return_code}: {error_text.strip()[-240:]}"
        return ({"packets": packets, "source_ips": sorted(columns[0]),
                 "destination_ips": sorted(columns[1]), "destination_ports": sorted(columns[2]),
                 "dns_queries": sorted(columns[3]), "tls_server_names": sorted(columns[4])}, "")
    except (OSError, subprocess.SubprocessError) as exc:
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait()
        return None, f"{type(exc).__name__}: {str(exc)[:200]}"
    finally:
        if selector is not None:
            selector.close()
        stderr_file.close()
        if tmpd is not None:
            shutil.rmtree(tmpd, ignore_errors=True)


def _stage_pcap_for_tshark(pcap_path):
    """Stage an offline capture under /tmp so restricted ancestor directories do not block tshark."""
    source = Path(str(pcap_path))
    if source.is_symlink() or not source.is_file():
        raise ValueError("capture must be a regular, non-symlink file")
    tmpd = Path(tempfile.mkdtemp(prefix="riftavyr-pcap-", dir="/tmp"))
    try:
        # Keep the transient copy private. If TShark cannot read it under its
        # privilege model, the caller falls back to the built-in parser.
        os.chmod(tmpd, 0o700)
        staged = tmpd / "analysis_input.pcapng"
        shutil.copyfile(source, staged)
        os.chmod(staged, 0o600)
        return staged, tmpd
    except BaseException:
        shutil.rmtree(tmpd, ignore_errors=True)
        raise


def _wire_or_failed(ctx, stage_def, capture_info, result):
    """Last resort: rootless wire metadata, so the step still yields evidence. Else FAILED."""
    try:
        from security_analyzer.core.stages.packet_capture import capture_settings
        from security_analyzer.core.stages.wire_evidence import collect_wire_metadata
        cfg = capture_settings(ctx.config)
        payload = collect_wire_metadata(ctx, stage_def, cfg, reason=result.reason)
    except Exception:  # noqa: BLE001
        payload = None
    if payload is None:
        return StageStatus.FAILED
    payload["capture"] = capture_info
    from security_analyzer.core.stage_quality import attach_quality, build_packet_quality
    attach_quality(payload, build_packet_quality)
    ctx.workspace.write_json_atomic("analysis/network_packet_analysis.json", payload)
    hosts = payload["tools"]["wire_metadata"]["hosts"]
    return StageResult(stage_def.stage_id, StageStatus.PARTIAL,
                       f"Wire-level metadata collected for {hosts} in-scope host(s); "
                       "PCAP capture/analysis was unavailable; wire metadata is supplemental only "
                       "(see capture.tshark_attempts)",
                       artifacts=["analysis/network_packet_analysis.json"],
                       metrics={"targets_total": hosts, "targets_tested": hosts, "tool_invocations": 0})


def _ensure_readable_pcap(ctx, pcap_path, info: dict) -> str:
    """Make sure the RIFTAVYR UID can really open the capture before tshark -r runs.

    A capture taken through sudo/dumpcap can end up root-owned or with a non-traversable parent
    even though an earlier check passed. Repair ownership, else make a private readable copy.
    Diagnostics (owner, mode, readability) are stored in capture info for the artifact.
    """
    import os
    import shutil
    import subprocess
    from pathlib import Path
    path = Path(str(pcap_path)).expanduser()
    if not path.is_absolute():
        path = Path(ctx.workspace.project_root) / path

    def can_read(candidate: Path) -> bool:
        try:
            with open(candidate, "rb") as handle:
                return len(handle.read(4)) == 4
        except OSError:
            return False

    try:
        st = path.stat()
        info["pcap_diagnostics"] = {
            "owner_uid": st.st_uid, "owner_gid": st.st_gid, "mode": oct(st.st_mode & 0o777),
            "size": st.st_size, "riftavyr_uid": os.getuid(),
            "parent_mode": oct(path.parent.stat().st_mode & 0o777),
            "parent_owner_uid": path.parent.stat().st_uid,
        }
    except OSError as exc:
        info["pcap_diagnostics"] = {"stat_error": type(exc).__name__}
    if can_read(path):
        return str(path)
    sudo = shutil.which("sudo")
    attempts: list[str] = []
    if sudo:
        uid, gid = os.getuid(), os.getgid()
        for label, cmd in (
            ("chown_file", [sudo, "-n", "chown", f"{uid}:{gid}", "--", str(path)]),
            ("chmod_file", [sudo, "-n", "chmod", "600", "--", str(path)]),
            ("chmod_parent", [sudo, "-n", "chmod", "u+rwx", "--", str(path.parent)]),
        ):
            try:
                rc = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=10, check=False).returncode
            except (OSError, subprocess.SubprocessError):
                rc = -1
            attempts.append(f"{label}:{rc}")
        if can_read(path):
            info["pcap_repair"] = attempts
            return str(path)
        copy = path.with_name("readable_copy.pcapng")
        try:
            if copy.exists() and not copy.is_symlink():
                copy.unlink()
            fd = os.open(copy, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "wb") as out:
                rc = subprocess.run([sudo, "-n", "cat", "--", str(path)], stdin=subprocess.DEVNULL,
                                    stdout=out, stderr=subprocess.DEVNULL, timeout=60,
                                    check=False).returncode
            attempts.append(f"sudo_cat_copy:{rc}")
            if rc == 0 and can_read(copy):
                info["pcap_repair"] = attempts
                return str(copy)
        except (OSError, subprocess.SubprocessError):
            attempts.append("sudo_cat_copy:error")
    info["pcap_repair"] = attempts or ["sudo_unavailable"]
    info["pcap_unreadable"] = True
    return str(path)
