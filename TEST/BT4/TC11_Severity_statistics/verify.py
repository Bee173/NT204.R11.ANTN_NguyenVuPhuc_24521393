import sys
import tempfile
import json
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support import alert, run_case
from src.report.generator import generate_report, format_report, write_report


def test():
    alerts = [alert(count=5), alert(alert_id="b", severity="LOW", count=2),
              alert(alert_id="c", severity="HIGH", count=3)]
    report = generate_report(alerts, 1795953600, 1795957200)
    assert report["total_alerts"] == 3 and report["total_events"] == 10
    assert report["by_severity"] == {"LOW": 1, "MEDIUM": 0, "HIGH": 2, "CRITICAL": 0}
    empty = generate_report([], 1795953600, 1795957200)
    assert empty["total_alerts"] == empty["total_events"] == 0
    assert all(n == 0 for n in empty["by_severity"].values())
    selected = generate_report([alert(first_seen=1000, count=8, last_seen=1100)], 1000, 1000)
    assert selected["total_events"] == 8
    assert "first_seen" in selected["counting_policy"]
    assert generate_report([alert(first_seen=999)], 1000, 1000)["total_alerts"] == 0
    return {"total_alerts": 3, "total_events": 10, "severity_high": 2,
            "empty_report": True, "time_policy_explicit": True}


if __name__ == "__main__":
    run_case(__file__, test)
