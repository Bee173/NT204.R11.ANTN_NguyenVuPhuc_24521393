import sys
import tempfile
import json
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support import alert, run_case
from src.report.generator import generate_report, format_report, write_report


def test():
    report = generate_report([alert(count=3)], 1795953600, 1795957200)
    text = format_report(report)
    for fragment in ("IDS SECURITY REPORT", "Total alerts: 1", "Total events: 3", "HIGH",
                     "10001", "10.0.0.1", "10.0.0.2", "TCP", "HTTP", "2026-11-29T12:00:00Z"):
        assert fragment in text, fragment
    with tempfile.TemporaryDirectory() as temporary:
        folder = Path(temporary)
        write_report(report, folder / "report.txt", folder / "report.json")
        assert json.loads((folder / "report.json").read_text()) == report
        assert (folder / "report.txt").read_text() == text
        protected = folder / "same.txt"
        protected.write_text("keep")
        try:
            write_report(report, protected, protected)
        except ValueError:
            pass
        else:
            raise AssertionError("Hai output trùng nhau phải bị từ chối")
        assert protected.read_text() == "keep"
    write_report(report, Path(__file__).with_name("report.txt"), Path(__file__).with_name("report.json"))
    assert "Total alerts: 0" in format_report(generate_report([], 0, 10))
    return {"text_and_json_consistent": True, "empty_report": True, "path_collision_rejected": True}


if __name__ == "__main__":
    run_case(__file__, test)
