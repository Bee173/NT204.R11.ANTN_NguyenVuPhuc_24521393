import sys
import tempfile
import json
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support import alert, run_case
from src.report.generator import generate_report, format_report, write_report


def test():
    alerts = [alert(), alert(alert_id="b", first_seen=1795957199),
              alert(alert_id="c", first_seen=1795957200, protocol="UDP", application_protocol="DNS")]
    report = generate_report(alerts, 1795953600, 1795957200)
    assert report["by_protocol"] == {"TCP": 2, "UDP": 1}
    assert report["by_application_protocol"] == {"DNS": 1, "HTTP": 2}
    assert report["alerts_per_hour"] == {"2026-11-29T12:00:00Z": 2, "2026-11-29T13:00:00Z": 1}
    assert sum(report["alerts_per_hour"].values()) == report["total_alerts"]
    return {"tcp": 2, "udp": 1, "hour_boundary": True, "timezone": "UTC"}


if __name__ == "__main__":
    run_case(__file__, test)
