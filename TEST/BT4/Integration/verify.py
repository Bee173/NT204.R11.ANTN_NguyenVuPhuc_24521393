"""PCAP -> Detection -> SQLite -> CLI report, và bảo vệ input/output."""
import json
import subprocess
import sys
import tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support import ROOT, run_case
from src.alert.repository import AlertRepository


def test():
    with tempfile.TemporaryDirectory() as temporary:
        folder = Path(temporary)
        config = folder / "config.json"
        config.write_text(json.dumps({"storage_path": "alerts.db", "report_top_n": 1}))
        rules = folder / "input.rules"
        rules.write_text('alert tcp any any -> any 80 (msg:"SQLi"; content:"OR 1=1"; sid:10001; rev:1; priority:1;)\n')
        db = folder / "alerts.db"
        command = [sys.executable, str(ROOT / "main.py"),
                   "--pcap", str(ROOT / "TEST/BT2/T01_HTTP_URL_decode/http_url_decode.pcap"),
                   "--rules", str(rules), "--alert-config", str(config),
                   "--output", str(folder / "events.jsonl"),
                   "--flow-output", str(folder / "flows.jsonl"),
                   "--detection-output", str(folder / "detections.jsonl")]
        def run(args):
            return subprocess.run(args, cwd=ROOT, capture_output=True, text=True, timeout=30)
        for _ in range(2):
            completed = run(command)
            assert completed.returncode == 0, completed.stderr
            assert "[ALERT] sid=10001" in completed.stdout
        repo = AlertRepository(db, read_only=True)
        stored = repo.query()
        repo.close()
        assert len(stored) == 1 and stored[0]["count"] == 2, stored
        report_command = [sys.executable, str(ROOT / "report.py"), "--config", str(config),
                          "--text-output", str(folder / "report.txt"),
                          "--json-output", str(folder / "report.json")]
        completed = run(report_command)
        assert completed.returncode == 0, completed.stderr
        report = json.loads((folder / "report.json").read_text())
        assert report["total_alerts"] == 1 and report["total_events"] == 2
        assert report["top_n"] == 1
        assert "Total alerts: 1" in completed.stdout
        config.write_text(json.dumps({"storage_path": "alerts.db", "suppressed_sids": [10001]}))
        completed = run(command)
        assert completed.returncode == 0, completed.stderr
        assert "[ALERT]" not in completed.stdout
        repo = AlertRepository(db, read_only=True)
        assert repo.query()[0]["count"] == 2
        repo.close()
        original = rules.read_bytes()
        collision = command + ["--alert-db", str(rules)]
        assert run(collision).returncode != 0
        assert rules.read_bytes() == original
        original_db = db.read_bytes()
        collision = report_command.copy()
        collision[collision.index("--text-output") + 1] = str(db)
        assert run(collision).returncode != 0
        assert db.read_bytes() == original_db
        missing = folder / "missing.db"
        completed = run([sys.executable, str(ROOT / "report.py"), "--db", str(missing)])
        assert completed.returncode != 0 and not missing.exists()
    return {"pcap_detection_alert_report": True, "persisted_count_after_restart": 2,
            "suppression_hides_console_alert": True, "protected_paths": True,
            "missing_db_not_created": True}


if __name__ == "__main__":
    run_case(__file__, test)
