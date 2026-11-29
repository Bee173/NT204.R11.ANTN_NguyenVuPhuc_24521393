"""Fixtures và ghi kết quả cho các script BT4; không dùng database thật."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))


def detection(**changes):
    event = {
        "timestamp": 1795953600.0,
        "sid": 10001,
        "rev": 1,
        "msg": "Test signature",
        "priority": 1,
        "classtype": "web-application-attack",
        "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.2",
        "src_port": 12000,
        "dst_port": 80,
        "protocol": "TCP",
        "application_protocol": "HTTP",
        "flow_id": "F123",
        "matched_information": {"content": [{"content": "EVIL"}]},
    }
    return event | changes


def alert(**changes):
    return detection() | {
        "alert_id": "sample-alert",
        "severity": "HIGH",
        "first_seen": 1795953600.0,
        "last_seen": 1795953600.0,
        "count": 1,
    } | changes


def run_case(script, test):
    evidence = test()
    folder = Path(script).resolve().parent
    result = {"test": folder.name, "status": "PASS", "evidence": evidence}
    (folder / "result.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"PASS {folder.name}")
