import sys
import tempfile
import json
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support import alert, run_case
from src.report.generator import generate_report, format_report, write_report


def test():
    alerts = [alert(), alert(alert_id="b"),
              alert(alert_id="c", sid=10002, src_ip="10.0.0.3", dst_ip="10.0.0.4", classtype=None)]
    report = generate_report(alerts, 1795953600, 1795957200, top_n=1)
    assert report["top_sids"] == [{"sid": 10001, "alerts": 2}]
    assert report["top_sources"] == [{"ip": "10.0.0.1", "alerts": 2}]
    assert report["top_destinations"] == [{"ip": "10.0.0.2", "alerts": 2}]
    assert report["by_sid"] == {"10001": 2, "10002": 1}
    assert report["by_classtype"] == {"UNCLASSIFIED": 1, "web-application-attack": 2}
    tie = generate_report([alert(sid=10002), alert(sid=10001)], None, None, top_n=1)
    assert tie["top_sids"] == [{"sid": 10001, "alerts": 1}]
    for top_n in (0, -1, True):
        try:
            generate_report([], None, None, top_n=top_n)
        except ValueError:
            pass
        else:
            raise AssertionError("top_n invalid được chấp nhận")
    return {"top_sid": 10001, "top_source": "10.0.0.1", "deterministic_ties": True}


if __name__ == "__main__":
    run_case(__file__, test)
