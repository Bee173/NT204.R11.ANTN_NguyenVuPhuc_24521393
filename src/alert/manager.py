"""Detection Event -> validation -> severity/filter -> aggregation -> storage."""
import json
import sqlite3
from ipaddress import ip_address
from uuid import uuid4

from src.alert.config import AlertConfig, SEVERITIES, parse_time, positive_integer


def _text(value, field):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")
    return value.strip()


def _port(value, field):
    if isinstance(value, str) and value.isascii() and value.isdigit():
        value = int(value)
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 65535:
        raise ValueError(f"{field} must be an integer between 0 and 65535")
    return value


class AlertManager:
    def __init__(self, repository, config=None):
        self.repository = repository
        self.config = config if config is not None else AlertConfig()

    def _normalize(self, detection):
        if not isinstance(detection, dict):
            raise ValueError("Detection Event must be a dictionary")
        alert = {
            "alert_id": str(uuid4()),
            "timestamp": parse_time(detection.get("timestamp")),
            "sid": positive_integer(detection.get("sid"), "sid"),
            "rev": positive_integer(detection.get("rev"), "rev"),
            "msg": _text(detection.get("msg"), "msg"),
            "protocol": _text(detection.get("protocol"), "protocol").upper(),
            "application_protocol": _text(
                "UNKNOWN" if detection.get("application_protocol") is None
                else detection["application_protocol"], "application_protocol"
            ).upper(),
        }
        if alert["sid"] >= 2**63 or alert["rev"] >= 2**63:
            raise ValueError("sid and rev must fit a signed 64-bit integer")
        if alert["protocol"] not in {"TCP", "UDP"}:
            raise ValueError("protocol must be TCP or UDP")
        for field in ("src_ip", "dst_ip"):
            alert[field] = str(ip_address(_text(detection.get(field), field)))
        for field in ("src_port", "dst_port"):
            alert[field] = _port(detection.get(field), field)
        for field in ("flow_id", "classtype"):
            value = detection.get(field)
            alert[field] = _text(value, field) if value is not None else None
        priority = detection.get("priority")
        alert["priority"] = (
            positive_integer(priority, "priority") if priority is not None else None
        )
        alert["severity"] = self.config.severity_mapping.get(
            alert["priority"], self.config.default_severity
        )
        information = detection.get("matched_information", {})
        if not isinstance(information, dict):
            raise ValueError("matched_information must be a dictionary")
        # Copy JSON data so callers cannot mutate the stored/returned snapshot.
        alert["matched_information"] = json.loads(json.dumps(information, allow_nan=False))
        alert["first_seen"] = alert["last_seen"] = alert["timestamp"]
        alert["count"] = 1
        json.dumps(alert, ensure_ascii=False, allow_nan=False).encode("utf-8")
        return alert

    def _is_filtered(self, alert):
        if alert["sid"] in self.config.suppressed_sids:
            return "SID is suppressed"
        if SEVERITIES.index(alert["severity"]) < SEVERITIES.index(self.config.minimum_severity):
            return "severity is below minimum_severity"
        return None

    def _aggregate(self, alert):
        if not self.config.aggregation_enabled:
            return alert, "created"
        existing = self.repository.find_group(alert, self.config.aggregation_window)
        if existing is None:
            return alert, "created"
        existing["last_seen"] = max(existing["last_seen"], alert["timestamp"])
        existing["count"] += 1
        return existing, "aggregated"

    def process(self, detection):
        try:
            alert = self._normalize(detection)
        except (ValueError, TypeError, OverflowError) as error:
            return {"status": "rejected", "reason": str(error), "alert": None}
        reason = self._is_filtered(alert)
        if reason:
            return {"status": "filtered", "reason": reason, "alert": None}
        try:
            with self.repository.transaction():
                alert, status = self._aggregate(alert)
                self.repository.save(alert)
        except (sqlite3.Error, OSError) as error:
            return {"status": "error", "reason": f"alert storage: {error}", "alert": None}
        return {"status": status, "reason": None, "alert": alert}
