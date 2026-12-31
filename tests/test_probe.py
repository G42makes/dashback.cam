"""Tests for tools/probe.py against fake cameras. Run: python3 -m unittest discover tests"""

import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import probe  # noqa: E402

VIDEO = bytes(range(256)) * 4096 * 5  # 5 MiB

SCAN = """BSS aa:bb:cc:dd:ee:ff(on wlan0)
\tlast seen: 40 ms ago
\tfreq: 5745.0
\tsignal: -51.00 dBm
\tSSID: CAR-1234
\tRSN:\t * Version: 1
BSS 11:22:33:44:55:66(on wlan0)
\tlast seen: 90000 ms ago
\tfreq: 2437
\tsignal: -40.00 dBm
\tSSID: stale
"""


class FakeCamera(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, kind, ranges=True, needs_playback=False, list_stops_recording=False):
        super().__init__(("127.0.0.1", 0), Handler)
        self.kind, self.ranges = kind, ranges
        self.needs_playback, self.list_stops_recording = needs_playback, list_stops_recording
        self.is_recording, self.playback, self.requests = True, False, []
        threading.Thread(target=self.serve_forever, daemon=True).start()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, body, status=200, headers=()):
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass

    def do_GET(self):
        cam = self.server
        cam.requests.append(self.path)
        if "/clip" in self.path:
            wanted = self.headers.get("Range")
            if wanted and cam.ranges:
                first, last = map(int, wanted.split("=")[1].split("-"))
                return self.reply(VIDEO[first:last + 1], 206)
            return self.reply(VIDEO)
        answer = getattr(self, cam.kind)(cam)
        self.reply(answer.encode(), 200 if answer else 404)

    def novatek(self, cam):
        if not self.path.startswith(probe.NOVATEK):
            return ""
        command = self.path[len(probe.NOVATEK):]
        value = ""
        if command == "3015":
            if cam.list_stops_recording:
                cam.is_recording = False
            if cam.needs_playback and not cam.playback:
                return "<Function><Cmd>3015</Cmd><Status>-1</Status></Function>"
            files = "".join(
                "<ALLFile><File><FPATH>A:\\CARDV\\%s\\clip%d.MP4</FPATH><SIZE>%d</SIZE>"
                "<TIME>2026/12/31 10:0%d:00</TIME><ATTR>%d</ATTR></File></ALLFile>"
                % ("EMR" if i == 0 else "MOVIE", i, len(VIDEO), i, 33 if i == 0 else 32)
                for i in range(6))
            return "<LIST>%s</LIST>" % files
        if command == "3001&par=2":
            cam.playback, cam.is_recording = True, False
        elif command == "3001&par=1":
            cam.playback = False
        elif command == "2001&par=1":
            cam.is_recording = True
        elif command == "2016":
            value = "<Value>%d</Value>" % (12 if cam.is_recording else 0)
        return "<Function><Cmd>%s</Cmd><Status>0</Status>%s</Function>" % (
            command.split("&")[0], value)

    def viidure(self, cam):
        if self.path.startswith("/app/getfilelist?folder=loop"):
            files = [{"name": "/mnt/sdcard/VIDEO_F/clip%d.ts" % i, "size": len(VIDEO) // 1024,
                      "createtimestr": "2026123110000%d" % i} for i in range(5)]
            return json.dumps({"result": 0, "info": [{"folder": "loop", "files": files}]})
        if self.path.startswith("/app/getfilelist"):
            return json.dumps({"result": 0, "info": []})
        if self.path == "/app/getparamvalue?param=rec":
            return json.dumps({"result": 0, "info": {"value": int(cam.is_recording)}})
        if self.path.startswith("/app/"):
            return json.dumps({"result": 0, "info": {"ssid": "CAR-1234", "uuid": "46e1"}})
        return ""


class ProbeTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.results = probe.Results(folder.name, ("CAR-1234", "hunter22"))
        quiet = mock.patch.object(probe, "log")
        self.log = quiet.start()
        self.addCleanup(quiet.stop)

    def probe(self, playback=False, **options):
        fake = FakeCamera(**options)
        self.addCleanup(fake.server_close)
        self.addCleanup(fake.shutdown)
        camera = probe.detect_camera(["127.0.0.1"], None, self.results, fake.server_port, 0)
        self.assertIsNotNone(camera)
        probe.run_tests(camera, self.results, playback)
        return fake, json.loads((self.results.dir / "report.json").read_text())

    def test_novatek(self):
        fake, report = self.probe(kind="novatek")
        self.assertEqual(report["protocol"], "novatek")
        self.assertEqual(report["clips"], 6)
        self.assertTrue(report["groups"]["/CARDV/EMR attr=33"]["maybe_locked"])
        self.assertFalse(report["groups"]["/CARDV/MOVIE attr=32"]["maybe_locked"])
        self.assertEqual(report["download"]["bytes"], len(VIDEO))
        self.assertEqual(report["download"]["resume"], "works")
        self.assertTrue(report["recording"]["after_download"])

    def test_viidure(self):
        fake, report = self.probe(kind="viidure")
        self.assertEqual(report["protocol"], "viidure")
        self.assertEqual(report["clips"], 5)
        self.assertEqual(report["download"]["resume"], "works")

    def test_default_run_sends_no_control_requests(self):
        for kind in ("novatek", "viidure"):
            fake, _ = self.probe(kind=kind)
            self.assertFalse(probe.CONTROL_REQUESTS.intersection(fake.requests))

    def test_ignored_range_is_reported(self):
        _, report = self.probe(kind="novatek", ranges=False)
        self.assertEqual(report["download"]["resume"], "not supported (HTTP 200)")

    def test_warns_when_listing_stops_recording(self):
        _, report = self.probe(kind="novatek", list_stops_recording=True)
        self.assertEqual(report["recording"],
                         {"before": True, "after_list": False, "after_download": False})
        self.assertIn("WARNING", " ".join(str(c) for c in self.log.call_args_list))

    def test_playback_lists_then_restores(self):
        fake, report = self.probe(playback=True, kind="novatek", needs_playback=True)
        self.assertEqual(report["clips"], 0)
        self.assertEqual(report["playback_test"]["clips"], 6)
        self.assertEqual(report["playback_test"]["download"]["resume"], "works")
        self.assertTrue(report["playback_test"]["restored"])
        self.assertTrue(fake.is_recording)
        self.assertFalse(fake.playback)

    def test_playback_restores_after_interrupt(self):
        with mock.patch.object(probe.Novatek, "list_clips", side_effect=[[], KeyboardInterrupt]):
            fake = FakeCamera("novatek")
            self.addCleanup(fake.server_close)
            self.addCleanup(fake.shutdown)
            camera = probe.Novatek("127.0.0.1", fake.server_port, pause=0)
            with self.assertRaises(KeyboardInterrupt):
                probe.run_tests(camera, self.results, playback=True)
        self.assertTrue(fake.is_recording)
        self.assertFalse(fake.playback)

    def test_requests_outside_the_lists_are_refused(self):
        camera = probe.Novatek("127.0.0.1", 1, pause=0)
        for path in (probe.NOVATEK + "4003&str=A:\\x.MP4", probe.NOVATEK + "3010&par=1"):
            with self.assertRaises(ValueError):
                camera.read(path)
            with self.assertRaises(ValueError):
                camera.control(path)

    def test_results_are_redacted(self):
        self.probe(kind="viidure")
        self.results.raw("extra", 'CAR-1234 hunter22 aa:bb:cc:dd:ee:ff <SSID>x9</SSID> "sn": 7700123')
        saved = "".join(p.read_text() for p in self.results.dir.iterdir())
        for secret in ("CAR-1234", "hunter22", "aa:bb:cc", "46e1", "x9", "7700123"):
            self.assertNotIn(secret, saved)

    def test_scan_parsing_drops_stale_networks(self):
        self.assertEqual(probe.parse_scan(SCAN), [
            {"ssid": "CAR-1234", "freq_mhz": 5745, "band": "5 GHz",
             "signal_dbm": -51.0, "secured": True}])

    def test_only_hosts_on_the_camera_network_are_probed(self):
        info = {"address": "192.168.1.33/24", "dhcp_hosts": ["192.168.1.254", "10.51.11.1"]}
        self.assertEqual(probe.candidate_hosts(info), ["192.168.1.254"])


if __name__ == "__main__":
    unittest.main()
