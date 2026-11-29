"""Một dictionary thống kê dùng chung cho cả báo cáo text và JSON."""
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from src.alert.config import SEVERITIES, check_paths, parse_time, positive_integer


def _top(counts, name, limit):
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    return [{name: value, "alerts": count} for value, count in ordered[:limit]]


def generate_report(alerts, from_time=None, to_time=None, top_n=10):
    top_n = positive_integer(top_n, "top_n")
    start = parse_time(from_time) if from_time is not None else None
    end = parse_time(to_time) if to_time is not None else None
    if start is not None and end is not None and start > end:
        raise ValueError("from_time must not exceed to_time")
    selected = [
        alert for alert in alerts
        if (start is None or alert["first_seen"] >= start)
        and (end is None or alert["first_seen"] <= end)
    ]
    severity = Counter(alert["severity"] for alert in selected)
    sids = Counter(alert["sid"] for alert in selected)
    sources = Counter(alert["src_ip"] for alert in selected)
    destinations = Counter(alert["dst_ip"] for alert in selected)
    hours = Counter(
        datetime.fromtimestamp(alert["first_seen"], timezone.utc).strftime("%Y-%m-%dT%H:00:00Z")
        for alert in selected
    )
    return {
        "period": {"from": start, "to": end, "timezone": "UTC"},
        "counting_policy": (
            "Select groups by first_seen (inclusive). Distributions count groups; "
            "total_events sums their entire count, including events outside the selected period."
        ),
        "total_alerts": len(selected),
        "total_events": sum(alert["count"] for alert in selected),
        "by_severity": {name: severity[name] for name in SEVERITIES},
        "by_sid": {str(sid): count for sid, count in sorted(sids.items())},
        "by_classtype": dict(sorted(Counter(
            alert.get("classtype") or "UNCLASSIFIED" for alert in selected
        ).items())),
        "by_protocol": dict(sorted(Counter(alert["protocol"] for alert in selected).items())),
        "by_application_protocol": dict(sorted(Counter(
            alert["application_protocol"] for alert in selected
        ).items())),
        "alerts_per_hour": dict(sorted(hours.items())),
        "top_n": top_n,
        "top_sids": _top(sids, "sid", top_n),
        "top_classtypes": _top(Counter(
            alert.get("classtype") or "UNCLASSIFIED" for alert in selected
        ), "classtype", top_n),
        "top_sources": _top(sources, "ip", top_n),
        "top_destinations": _top(destinations, "ip", top_n),
    }


def _time_label(timestamp):
    if timestamp is None:
        return "unbounded"
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat()


def format_report(report):
    period = report["period"]
    lines = [
        "IDS SECURITY REPORT",
        f"Period (UTC): {_time_label(period['from'])} -> {_time_label(period['to'])}",
        f"Total alerts: {report['total_alerts']} | Total events: {report['total_events']}",
        f"Counting policy: {report['counting_policy']}",
    ]
    for title, field in (
        ("Severity", "by_severity"), ("SID", "by_sid"),
        ("Classtype", "by_classtype"), ("Transport protocol", "by_protocol"),
        ("Application protocol", "by_application_protocol"),
        ("Alerts per hour (UTC)", "alerts_per_hour"),
    ):
        values = ", ".join(f"{key}: {count}" for key, count in report[field].items())
        lines.append(f"{title}: {values or '(none)'}")
    for title, field, key in (
        ("Top SID", "top_sids", "sid"),
        ("Top classtype", "top_classtypes", "classtype"),
        ("Top source IP", "top_sources", "ip"),
        ("Top destination IP", "top_destinations", "ip"),
    ):
        values = ", ".join(f"{item[key]} ({item['alerts']})" for item in report[field])
        lines.append(f"{title}: {values or '(none)'}")
    return "\n".join(lines) + "\n"


def write_report(report, text_path, json_path):
    text_path, json_path = Path(text_path), Path(json_path)
    check_paths([text_path, json_path])
    text = format_report(report)
    machine = json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    for path, content in ((text_path, text), (json_path, machine)):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
