"""Hồi quy các lỗi review: dữ liệu biên, DB đồng thời và bảo vệ file."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support import ROOT, alert, detection, run_case
from src.alert.config import parse_time
from src.alert.manager import AlertManager
from src.alert.repository import AlertRepository
from src.report.generator import generate_report, write_report


class RobustnessTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.db = self.folder / "alerts.db"
        self.repo = AlertRepository(self.db)
        self.addCleanup(self.repo.close)
        self.manager = AlertManager(self.repo)

    def run_cli(self, script, *arguments):
        return subprocess.run([sys.executable, str(ROOT / script), *map(str, arguments)],
                              cwd=ROOT, capture_output=True, text=True, timeout=30)

    def test_invalid_text_and_timestamp(self):
        for changes in ({"timestamp": 1e100}, {"msg": "\ud800"},
                        {"application_protocol": []}, {"application_protocol": False},
                        {"matched_information": {"field": "\ud800"}}):
            with self.subTest(changes=repr(changes)):
                result = self.manager.process(detection(**changes))
                self.assertEqual(result["status"], "rejected")
        for value in (1e100, 10**1000):
            with self.assertRaises(ValueError):
                parse_time(value)

    def test_indexed_fields_update_together(self):
        self.repo.save(alert())
        self.repo.save(alert(sid=20002, severity="LOW"))
        self.assertEqual(self.repo.query(sid=10001), [])
        self.assertEqual(self.repo.query(sid=20002, severity="LOW")[0]["sid"], 20002)

    def test_concurrent_count(self):
        self.manager.process(detection())
        barrier = Barrier(4)
        def update(_):
            connection = AlertRepository(self.db)
            try:
                worker = AlertManager(connection)
                barrier.wait(timeout=10)
                for _ in range(20):
                    self.assertEqual(worker.process(detection())["status"], "aggregated")
            finally:
                connection.close()
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(update, range(4)))
        self.assertEqual(self.repo.query()[0]["count"], 81)

    def test_fractional_window_boundary(self):
        self.manager.process(detection(timestamp=0.2))
        result = self.manager.process(detection(timestamp=60.2))
        self.assertEqual(result["status"], "aggregated")
        self.assertEqual(result["alert"]["count"], 2)

    def test_hard_link_output_cannot_overwrite_database(self):
        self.repo.save(alert())
        linked = self.folder / "linked.txt"
        os.link(self.db, linked)
        original = self.db.read_bytes()
        result = self.run_cli("report.py", "--db", self.db, "--text-output", linked,
                              "--json-output", self.folder / "report.json")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.db.read_bytes(), original)

    def test_hard_link_outputs_are_distinct(self):
        text = self.folder / "report.txt"
        text.write_text("keep")
        alias = self.folder / "alias.json"
        os.link(text, alias)
        with self.assertRaises(ValueError):
            write_report(generate_report([]), text, alias)
        self.assertEqual(text.read_text(), "keep")

    def test_sqlite_companion_input_is_protected(self):
        rules = Path(str(self.db) + "-journal")
        rules.write_text('alert tcp any any -> any 80 (msg:"test"; sid:1; rev:1;)\n')
        original = rules.read_bytes()
        result = self.run_cli("main.py", "--pcap",
                              ROOT / "TEST/BT2/T01_HTTP_URL_decode/http_url_decode.pcap",
                              "--rules", rules, "--alert-db", self.db,
                              "--output", self.folder / "events.jsonl",
                              "--flow-output", self.folder / "flows.jsonl",
                              "--detection-output", self.folder / "detections.jsonl")
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(rules.exists())
        self.assertEqual(rules.read_bytes(), original)

    def test_bad_config_and_sid_fail_without_traceback(self):
        config = self.folder / "bad.json"
        for values in ({"aggregation_window": 10**400}, {"storage_path": "bad\x00path"}):
            config.write_text(json.dumps(values))
            result = self.run_cli("main.py", "--pcap", "missing.pcap", "--rules", "missing.rules",
                                  "--alert-config", config)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("Traceback", result.stderr)
        self.repo.save(alert())
        result = self.run_cli("report.py", "--db", self.db, "--sid", 2**63,
                              "--text-output", self.folder / "report.txt",
                              "--json-output", self.folder / "report.json")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("Traceback", result.stderr)


def test():
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(RobustnessTests)
    result = unittest.TextTestRunner(stream=sys.stdout, verbosity=1).run(suite)
    assert result.wasSuccessful(), "Robustness regression failed"
    return {"regression_checks": result.testsRun, "concurrent_count": 81,
            "fractional_boundary": True, "hard_links_and_journal_protected": True}


if __name__ == "__main__":
    run_case(__file__, test)
