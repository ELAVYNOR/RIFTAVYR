import contextlib
import http.client
import json
import os
import shutil
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import _support  # noqa: F401

from frontend import monitor, projection
from frontend.fileservice import FileError
from frontend.monitor import MonitorService, ReportStore, start_monitor
from frontend.server import start_in_thread

JS_DIR = Path(__file__).resolve().parent / "js"
SECRET = "Bearer abcdef0123456789abcdef"
ABS_PATH = "/home/user/private/artifact.json"


def stage_entry(status, **extra):
    base = {"status": status, "summary": "", "error": "", "artifacts": [ABS_PATH], "started_at": "", "finished_at": "", "duration_sec": 0.0, "metrics": {"raw": SECRET}}
    base.update(extra)
    return base


DEFS = {
    "s_ok": SimpleNamespace(title="Preflight", phase="discovery", dependencies=()),
    "s_part": SimpleNamespace(title="Mapping", phase="discovery", dependencies=("s_ok",)),
    "s_fail": SimpleNamespace(title="Analysis", phase="analysis", dependencies=("s_ok",)),
    "s_skip": SimpleNamespace(title="Optional", phase="analysis", dependencies=()),
    "s_run": SimpleNamespace(title="Verify", phase="verify", dependencies=("s_part",)),
    "s_pend": SimpleNamespace(title="Report", phase="report", dependencies=("s_run",)),
    "s_odd": SimpleNamespace(title="Odd", phase="report", dependencies=()),
}


def make_state(scan_id="scan-one", **over):
    state = {
        "scan_id": scan_id, "target": "https://user:pw@example.com/app?token=zzz", "overall_status": "PARTIAL", "started_at": "2026-01-01T09:00:00+00:00",
        "stages": {
            "s_ok": stage_entry("SUCCESS", started_at="2026-01-01T09:00:01+00:00", finished_at="2026-01-01T09:00:05+00:00", duration_sec=4.0),
            "s_part": stage_entry("PARTIAL", summary="coverage reduced", started_at="2026-01-01T09:00:06+00:00", finished_at="2026-01-01T09:00:09+00:00", duration_sec=3.0),
            "s_fail": stage_entry("FAILED", error=f"boom {SECRET}", started_at="2026-01-01T09:00:06+00:00", finished_at="2026-01-01T09:00:08+00:00"),
            "s_skip": stage_entry("SKIPPED"),
            "s_run": stage_entry("RUNNING", started_at="2026-01-01T09:00:10+00:00"),
            "s_pend": stage_entry("PENDING"),
            "s_odd": stage_entry("WEIRD"),
        },
    }
    state.update(over)
    return state


class Fixture:
    def __init__(self, scan_id="scan-one"):
        self.tmp = tempfile.TemporaryDirectory()
        self.output = Path(self.tmp.name) / "output"
        self.scan_dir = self.output / scan_id
        (self.scan_dir / "reports").mkdir(parents=True)
        self.state_path = self.scan_dir / "scan_state.json"
        self.scan_id = scan_id
        self.write_state(make_state(scan_id))
        self.orchestrator = SimpleNamespace(
            workspace=SimpleNamespace(scan_dir=self.scan_dir, scan_id=scan_id, state_file=self.state_path),
            definitions=DEFS, ordered_ids=list(DEFS), state=make_state(scan_id), add_listener=lambda fn: None)

    def write_state(self, state):
        self.state_path.write_text(json.dumps(state), encoding="utf-8")

    def close(self):
        self.tmp.cleanup()


class ProjectionTests(unittest.TestCase):
    def test_status_mapping_keeps_partial_and_unknown_distinct(self):
        expected = {"PENDING": "pending", "RUNNING": "running", "SUCCESS": "complete", "PARTIAL": "partial", "FAILED": "failed", "SKIPPED": "skipped", "bogus": "unknown", "": "unknown", None: "unknown"}
        for raw, mapped in expected.items():
            self.assertEqual(projection.map_stage_status(raw), mapped)

    def test_run_status_uses_core_overall_status(self):
        self.assertEqual(projection.map_run_status(make_state(), attached=True, finished=False), "running")
        self.assertEqual(projection.map_run_status({"stages": {}}, attached=True, finished=False), "pending")
        self.assertEqual(projection.map_run_status(make_state(overall_status="SUCCESS"), attached=True, finished=True), "complete")
        self.assertEqual(projection.map_run_status(make_state(overall_status="PARTIAL"), attached=True, finished=True), "partial")
        self.assertEqual(projection.map_run_status(make_state(overall_status="FAILED"), attached=True, finished=True), "failed")
        self.assertEqual(projection.map_run_status(make_state(cancelled=True, overall_status="PARTIAL"), attached=True, finished=True), "failed")

    def test_snapshot_is_display_safe(self):
        fx = Fixture()
        self.addCleanup(fx.close)
        svc = MonitorService()
        svc.attach(fx.orchestrator)
        snap = svc.snapshot()
        text = json.dumps(snap)
        for forbidden in (SECRET, ABS_PATH, "zzz", "user:pw", "artifacts", "metrics\": {\"raw"):
            self.assertNotIn(forbidden, text)
        by_id = {s["id"]: s for s in snap["stages"]}
        self.assertEqual({k: v["status"] for k, v in by_id.items()}, {"s_ok": "complete", "s_part": "partial", "s_fail": "failed", "s_skip": "skipped", "s_run": "running", "s_pend": "pending", "s_odd": "unknown"})
        self.assertNotIn("progress", by_id["s_ok"])  # no fabricated percentage
        self.assertTrue(any("Partial result" in i["message"] for i in by_id["s_part"]["issues"]))
        self.assertEqual(snap["meta"]["mode"], "live")
        self.assertEqual(snap["run"]["status"], "running")
        unavailable = [c for c in snap["components"] if c["id"] != "security-analyzer"]
        self.assertEqual(len(unavailable), 4)
        self.assertTrue(all(c["status"] == "unavailable" and c["availability"] == "unavailable" for c in unavailable))

    def test_snapshot_satisfies_the_frontend_contract_and_reducer(self):
        if not shutil.which("node"):
            self.skipTest("node is not installed")
        fx = Fixture()
        self.addCleanup(fx.close)
        (fx.scan_dir / "reports" / "security_report.json").write_text(json.dumps({"findings": [{"title": "Reflected input", "severity": "HIGH", "description": "x"}, {"title": "", "severity": "LOW"}, {"title": "Odd", "severity": "bogus"}]}), encoding="utf-8")
        past = fx.output / "scan-old"
        past.mkdir()
        (past / "scan_state.json").write_text(json.dumps({"scan_id": "scan-old", "target": "https://example.com", "overall_status": "PARTIAL", "started_at": "2025-12-01T00:00:00+00:00", "stages": {"a": {"status": "PARTIAL"}}}), encoding="utf-8")
        svc = MonitorService()
        svc.attach(fx.orchestrator)
        snap = svc.snapshot()
        self.assertEqual([f["title"] for f in snap["findings"]], ["Reflected input"])
        self.assertEqual({h["id"] for h in snap["history"]}, {"scan-one", "scan-old"})
        target = Path(fx.tmp.name) / "snap.json"
        target.write_text(json.dumps(snap), encoding="utf-8")
        out = subprocess.run(["node", str(JS_DIR / "live_snapshot_check.mjs"), str(target)], capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        result = json.loads(out.stdout)
        self.assertEqual(result["problems"], [])
        self.assertEqual(result["counts"]["partial"], 1)
        self.assertEqual(result["counts"]["unknown"], 1)
        self.assertEqual(result["counts"]["complete"], 1)
        self.assertEqual(result["reducer"], "snapshot")

    def test_modules_import_no_execution_components(self):
        for name in ("projection.py", "monitor.py"):
            source = (Path(projection.__file__).parent / name).read_text(encoding="utf-8")
            for banned in ("import qito", "from qito", "ai_agent", "import browser", "from browser", "riftavyr_evolution", "subprocess", "orchestrator.run"):
                self.assertNotIn(banned, source, f"{name} references {banned}")


class ServiceTests(unittest.TestCase):
    def test_sequence_changes_only_when_content_changes(self):
        fx = Fixture()
        self.addCleanup(fx.close)
        now = [0.0]
        svc = MonitorService(clock=lambda: now[0])
        with self.assertRaises(FileError) as ctx:
            svc.snapshot()
        self.assertEqual((ctx.exception.status, ctx.exception.reason), (503, "waiting_for_run"))
        svc.attach(fx.orchestrator)
        first = svc.snapshot()
        now[0] += 1
        again = svc.snapshot()
        self.assertEqual(first["meta"]["seq"], again["meta"]["seq"])
        self.assertEqual(first["meta"]["generated"], again["meta"]["generated"])
        self.assertEqual(svc.events_after(first["meta"]["seq"])["events"], [])
        changed = make_state()
        changed["stages"]["s_run"] = stage_entry("SUCCESS", started_at="2026-01-01T09:00:10+00:00", finished_at="2026-01-01T09:00:20+00:00")
        fx.write_state(changed)
        now[0] += 1
        events = svc.events_after(first["meta"]["seq"])["events"]
        self.assertEqual(len(events), 1)
        self.assertGreater(events[0]["seq"], first["meta"]["seq"])
        self.assertGreater(events[0]["data"]["state"]["meta"]["generated"], first["meta"]["generated"])
        self.assertEqual(events[0]["type"], "snapshot")

    def test_finish_marks_the_run_terminal_and_new_run_replaces_old(self):
        fx = Fixture()
        self.addCleanup(fx.close)
        svc = MonitorService(clock=lambda: 0.0)
        svc.attach(fx.orchestrator)
        fx.write_state(make_state(overall_status="PARTIAL"))
        svc.finish(0)
        self.assertEqual(svc.snapshot()["run"]["status"], "partial")
        other = Fixture("scan-two")
        self.addCleanup(other.close)
        svc.attach(other.orchestrator)
        self.assertEqual(svc.snapshot()["run"]["id"], "scan-two")
        self.assertEqual(svc.snapshot()["run"]["status"], "running")

    def test_report_store_only_serves_eligible_plain_files(self):
        fx = Fixture()
        self.addCleanup(fx.close)
        reports = fx.scan_dir / "reports"
        (reports / "security_report.json").write_text(json.dumps({"note": f"{SECRET} https://example.com/p?token=abc"}), encoding="utf-8")
        (reports / "notes.md").write_text("# Notes", encoding="utf-8")
        (reports / "page.html").write_text("<script>1</script>", encoding="utf-8")
        (reports / ".hidden.json").write_text("{}", encoding="utf-8")
        outside = Path(fx.tmp.name) / "outside.json"
        outside.write_text("{}", encoding="utf-8")
        with contextlib.suppress(OSError):
            (reports / "link.json").symlink_to(outside)
        (fx.scan_dir / "secrets.json").write_text("{}", encoding="utf-8")
        store = ReportStore(fx.scan_dir)
        names = sorted(r["name"] for r in store.listing())
        self.assertEqual(names, ["notes.md", "security_report.json"])
        rid = ReportStore.report_id("security_report.json")
        meta, mime, text = store.read(rid)
        self.assertEqual(mime, "application/json")
        self.assertNotIn("abcdef0123456789", text)
        self.assertNotIn("token=abc", text)
        for bad, status in (("../secrets", 400), ("r-" + "0" * 16, 404)):
            with self.assertRaises(FileError) as ctx:
                store.read(bad)
            self.assertEqual(ctx.exception.status, status)
        with mock.patch.object(monitor, "MAX_REPORT_BYTES", 3):
            self.assertEqual(store.listing()[0]["status"], "too_large")
            with self.assertRaises(FileError) as ctx:
                store.read(rid)
            self.assertEqual(ctx.exception.status, 413)


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fx = Fixture()
        (cls.fx.scan_dir / "reports" / "notes.md").write_text("# Notes\nhello", encoding="utf-8")
        cls.svc = MonitorService(clock=lambda: 0.0)
        cls.server, cls.thread = start_in_thread(port=0, provider=cls.svc)
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)
        cls.fx.close()

    def get(self, path, method="GET", host=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(method, path, headers={"Host": host or f"127.0.0.1:{self.port}"})
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        return resp.status, dict(resp.getheaders()), body

    def test_waiting_then_live_data_and_no_demo_fallback(self):
        waiting_svc = MonitorService()
        waiting_server, waiting_thread = start_in_thread(port=0, provider=waiting_svc)
        try:
            conn = http.client.HTTPConnection("127.0.0.1", waiting_server.server_address[1], timeout=5)
            conn.request("GET", "/api/live/snapshot")
            resp = conn.getresponse()
            self.assertEqual((resp.status, json.loads(resp.read())["reason"]), (503, "waiting_for_run"))
            conn.close()
        finally:
            waiting_server.shutdown()
            waiting_server.server_close()
            waiting_thread.join(timeout=5)
        self.svc.attach(self.fx.orchestrator)
        status, headers, body = self.get("/api/live/snapshot")
        snap = json.loads(body)
        self.assertEqual((status, snap["meta"]["mode"]), (200, "live"))
        self.assertIn("no-store", headers["Cache-Control"])
        self.assertEqual(self.get("/api/demo/state")[0], 404)
        self.assertEqual(self.get("/api/demo/files/o01")[0], 404)
        self.assertEqual(json.loads(self.get("/healthz")[2])["mode"], "live")
        status, _, body = self.get("/")
        self.assertIn(b'content="live"', body)
        self.assertNotIn(b"(Demo)", body)
        self.assertIn(b'content="live"', self.get("/static/index.html")[2])

    def test_events_validation_and_host_and_methods(self):
        self.svc.attach(self.fx.orchestrator)
        self.assertEqual(self.get("/api/live/events?after=0")[0], 200)
        for bad in ("-1", "abc", "9" * 30):
            self.assertEqual(self.get(f"/api/live/events?after={bad}")[0], 400)
        self.assertEqual(self.get("/api/live/snapshot", host="evil.example:80")[0], 421)
        self.assertEqual(self.get("/api/live/snapshot", method="DELETE")[0], 405)

    def test_report_preview_and_download(self):
        self.svc.attach(self.fx.orchestrator)
        files = json.loads(self.get("/api/live/snapshot")[2])["files"]
        self.assertEqual([f["name"] for f in files], ["notes.md"])
        rid = files[0]["id"]
        status, _, body = self.get(f"/api/live/files/{rid}")
        payload = json.loads(body)
        self.assertEqual((status, payload["encoding"], payload["demo"]), (200, "text", False))
        self.assertIn("hello", payload["content"])
        status, headers, body = self.get(f"/api/live/files/{rid}/download")
        self.assertEqual((status, headers["Content-Disposition"]), (200, 'attachment; filename="notes.md"'))
        self.assertEqual(self.get("/api/live/files/%2E%2E")[0], 400)
        self.assertEqual(self.get("/api/live/files/..%2Fscan_state.json")[0], 404)
        self.assertEqual(self.get("/api/live/files/r-0000000000000000")[0], 404)
        self.assertEqual(self.get(f"/api/live/files/{rid}/raw")[0], 404)


class LifecycleTests(unittest.TestCase):
    def test_port_conflict_falls_back_and_stop_releases(self):
        blocker = socket.socket()
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        busy = blocker.getsockname()[1]
        self.addCleanup(blocker.close)
        svc = MonitorService()
        url = svc.start("127.0.0.1", busy)
        self.assertNotIn(f":{busy}", url)
        port = svc.server.server_address[1]
        svc.stop()
        with socket.socket() as probe:
            probe.settimeout(1)
            self.assertNotEqual(probe.connect_ex(("127.0.0.1", port)), 0)

    def test_non_loopback_bind_is_refused(self):
        with self.assertRaises(ValueError):
            from frontend.server import PreviewServer
            PreviewServer("0.0.0.0", 0)  # noqa: S104

    def test_disabled_by_environment_and_start_failure_is_silent(self):
        with mock.patch.dict(os.environ, {"RIFTAVYR_MONITOR": "off"}):
            self.assertIsNone(start_monitor())
        with mock.patch.object(MonitorService, "start", side_effect=OSError("nope")):
            self.assertIsNone(start_monitor(stream=open(os.devnull, "w")))  # noqa: SIM115

    def test_runner_attaches_reads_and_stops_without_changing_the_result(self):
        from security_analyzer.ui import runner
        fx = Fixture()
        self.addCleanup(fx.close)
        seen = {}

        def start(on_ready):
            on_ready(fx.orchestrator)
            conn = http.client.HTTPConnection("127.0.0.1", int(seen["svc"].server.server_address[1]), timeout=5)
            conn.request("GET", "/api/live/snapshot")
            seen["status"] = conn.getresponse().status
            conn.close()
            return 3, {"scan_id": fx.scan_id}

        real = monitor.start_monitor

        def capture(**kw):
            seen["svc"] = real(stream=open(os.devnull, "w"), **kw)  # noqa: SIM115
            return seen["svc"]

        listeners = []
        fx.orchestrator.add_listener = listeners.append
        original_stop = monitor.MonitorService.stop
        with mock.patch.object(monitor, "start_monitor", capture), mock.patch.object(monitor.MonitorService, "stop", lambda self, *a, **k: original_stop(self, 0)):  # noqa: SIM117
            with mock.patch("sys.stderr", open(os.devnull, "w")):
                code, state = runner.run_scan_with_ui(mode="plain", target="https://example.com", start=start)
        self.assertEqual((code, state), (3, {"scan_id": fx.scan_id}))
        self.assertEqual(seen["status"], 200)
        self.assertEqual(len(listeners), 1)
        self.assertIsNone(seen["svc"].server)

    def test_runner_off_mode_and_monitor_failure_do_not_touch_the_scan(self):
        from security_analyzer.ui import runner
        with mock.patch.object(runner, "_start_monitor") as starter:
            self.assertEqual(runner.run_scan_with_ui(mode="off", target="t", start=lambda cb: (0, {})), (0, {}))
            starter.assert_not_called()
        with mock.patch.object(monitor, "start_monitor", side_effect=RuntimeError("x")), mock.patch("sys.stderr", open(os.devnull, "w")):
            self.assertEqual(runner.run_scan_with_ui(mode="plain", target="t", start=lambda cb: (0, {"a": 1})), (0, {"a": 1}))


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class JsTests(unittest.TestCase):
    def test_live_transport_source_and_status_logic(self):
        out = subprocess.run(["node", "--test", str(JS_DIR / "live.test.mjs")], capture_output=True, text=True, timeout=120)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)


if __name__ == "__main__":
    unittest.main()
