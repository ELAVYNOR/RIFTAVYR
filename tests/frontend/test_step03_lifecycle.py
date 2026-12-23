import json
import socket
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

import _support  # noqa: F401

from frontend.monitor import MonitorService
from frontend.recorded import RecordedRun, RecordedRunError, serve_recorded


def get(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:  # noqa: S310
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or "{}")


def make_run(root: Path, name="run-1") -> Path:
    d = root / name
    d.mkdir()
    state = {"scan_id": name, "overall_status": "SUCCESS", "target": "t",
             "stages": {"s1": {"status": "SUCCESS", "started_at": "2026-01-01T00:00:00Z", "finished_at": "2026-01-01T00:00:03Z", "duration_sec": 3}}}
    (d / "scan_state.json").write_text(json.dumps(state), encoding="utf-8")
    return d


class LifecycleTests(unittest.TestCase):
    def test_waiting_then_available(self):
        service = MonitorService()
        url = service.start("127.0.0.1", 0)
        try:
            status, body = get(url + "/api/live/snapshot")
            self.assertEqual(status, 503)
            self.assertEqual(body.get("reason"), "waiting_for_run")
            with tempfile.TemporaryDirectory() as tmp:
                service.attach(RecordedRun(make_run(Path(tmp))))
                status, body = get(url + "/api/live/snapshot")
                self.assertEqual(status, 200)
                self.assertEqual(body["meta"]["mode"], "live")
        finally:
            service.stop(drain_seconds=0)

    def test_recorded_run_is_labelled_not_live(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = serve_recorded(make_run(Path(tmp)), "127.0.0.1", 0)
            try:
                status, body = get(service.url + "/api/live/snapshot")
                self.assertEqual(status, 200)
                self.assertTrue(body["meta"]["recorded"])
                self.assertIn("not live", body["meta"]["label"])
                self.assertEqual(body["run"]["status"], "complete")
                self.assertEqual(len(body["stages"]), 1)
                self.assertEqual(get(service.url + "/healthz")[1]["mode"], "live")
            finally:
                service.stop(drain_seconds=0)

    def test_live_monitor_not_labelled_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = MonitorService()
            service.attach(RecordedRun(make_run(Path(tmp))))
            snap = service.snapshot()
            self.assertNotIn("recorded", snap["meta"])
            self.assertEqual(snap["meta"]["label"], "Live (read-only)")

    def test_port_released_after_stop(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = serve_recorded(make_run(Path(tmp)), "127.0.0.1", 0)
            port = service.server.server_address[1]
            service.stop(drain_seconds=0)
            s = socket.socket()
            try:
                s.bind(("127.0.0.1", port))
            finally:
                s.close()

    def test_invalid_run_dirs_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(RecordedRunError):
                RecordedRun(root / "missing")
            empty = root / "empty"
            empty.mkdir()
            with self.assertRaises(RecordedRunError):
                RecordedRun(empty)
            bad = root / "bad"
            bad.mkdir()
            (bad / "scan_state.json").write_text("[1]", encoding="utf-8")
            with self.assertRaises(RecordedRunError):
                RecordedRun(bad)
            link = root / "link"
            link.symlink_to(make_run(root, "real"))
            with self.assertRaises(RecordedRunError):
                RecordedRun(link)

    def test_inspect_rejects_non_loopback(self):
        from frontend.recorded import main
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(main([str(make_run(Path(tmp))), "--host", "0.0.0.0"]), 2)  # noqa: S104

    def test_no_write_endpoints(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = serve_recorded(make_run(Path(tmp)), "127.0.0.1", 0)
            try:
                req = urllib.request.Request(service.url + "/api/live/snapshot", data=b"{}", method="POST")  # noqa: S310
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req, timeout=5)  # noqa: S310
                self.assertGreaterEqual(ctx.exception.code, 400)
            finally:
                service.stop(drain_seconds=0)


if __name__ == "__main__":
    unittest.main()
