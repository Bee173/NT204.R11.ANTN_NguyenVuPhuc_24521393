"""Cấu hình BT4 dùng chung cho Alert và Report."""
import json
import math
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path


SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


def parse_time(value):
    """Unix seconds hoặc ISO 8601; chuỗi thiếu timezone được hiểu là UTC."""
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise ValueError("timestamp must be Unix seconds or ISO 8601")
    try:
        number = float(value)
    except OverflowError as error:
        raise ValueError("timestamp is too large") from error
    except ValueError:
        try:
            date = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
            number = date.replace(tzinfo=date.tzinfo or timezone.utc).timestamp()
        except (ValueError, OverflowError, OSError) as error:
            raise ValueError("invalid timestamp") from error
    if not math.isfinite(number) or number < 0:
        raise ValueError("timestamp must be finite and nonnegative")
    try:
        datetime.fromtimestamp(number, timezone.utc)
    except (ValueError, OverflowError, OSError) as error:
        raise ValueError("timestamp must be representable as a UTC date") from error
    return number


def positive_integer(value, name):
    if isinstance(value, bool):
        raise ValueError(f"{name} must be a positive integer")
    if isinstance(value, str) and value.isascii() and value.isdigit():
        value = int(value)
    if not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer")
    return value


def severity_name(value):
    if not isinstance(value, str) or value.strip().upper() not in SEVERITIES:
        raise ValueError("severity must be LOW, MEDIUM, HIGH or CRITICAL")
    return value.strip().upper()


def check_paths(outputs, inputs=()):
    """Refuse identical names, symlinks and existing hard links before writing."""
    outputs = [Path(path).resolve() for path in outputs]
    inputs = [Path(path).resolve() for path in inputs]
    for index, path in enumerate(outputs):
        for other in outputs[index + 1:] + inputs:
            if path == other or (path.exists() and other.exists() and path.samefile(other)):
                raise ValueError("output paths must be distinct and must not overwrite inputs")


def database_paths(path):
    """SQLite reserves these companion filenames even without explicit WAL mode."""
    path = str(Path(path).resolve())
    return [path, path + "-journal", path + "-wal", path + "-shm"]


@dataclass
class AlertConfig:
    storage_path: str = "output/alerts.db"
    minimum_severity: str = "LOW"
    suppressed_sids: set[int] = field(default_factory=set)
    aggregation_enabled: bool = True
    aggregation_window: float = 60
    severity_mapping: dict[int, str] = field(
        default_factory=lambda: {1: "HIGH", 2: "MEDIUM", 3: "LOW"}
    )
    default_severity: str = "MEDIUM"
    report_top_n: int = 10

    def __post_init__(self):
        if (not isinstance(self.storage_path, str) or not self.storage_path.strip()
                or "\x00" in self.storage_path):
            raise ValueError("storage_path must be a non-empty path")
        self.minimum_severity = severity_name(self.minimum_severity)
        self.default_severity = severity_name(self.default_severity)
        self.report_top_n = positive_integer(self.report_top_n, "report_top_n")
        if not isinstance(self.aggregation_enabled, bool):
            raise ValueError("aggregation_enabled must be a boolean")
        try:
            window = float(self.aggregation_window)
        except (TypeError, ValueError, OverflowError):
            window = float("nan")
        if (isinstance(self.aggregation_window, bool)
                or not isinstance(self.aggregation_window, (int, float))
                or not math.isfinite(window) or window <= 0):
            raise ValueError("aggregation_window must be positive and finite")
        self.aggregation_window = window
        if not isinstance(self.suppressed_sids, (list, tuple, set)):
            raise ValueError("suppressed_sids must be a list of positive integers")
        self.suppressed_sids = {
            positive_integer(sid, "suppressed SID") for sid in self.suppressed_sids
        }
        if not isinstance(self.severity_mapping, dict):
            raise ValueError("severity_mapping must be an object")
        self.severity_mapping = {
            positive_integer(priority, "priority"): severity_name(severity)
            for priority, severity in self.severity_mapping.items()
        }


def load_config(path=None):
    if path is None:
        return AlertConfig()
    path = Path(path).resolve()
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("alert config must be a JSON object")
    unknown = set(data) - AlertConfig.__dataclass_fields__.keys()
    if unknown:
        raise ValueError(f"unknown config fields: {', '.join(sorted(unknown))}")
    config = AlertConfig(**data)
    if not Path(config.storage_path).is_absolute():
        config.storage_path = str(path.parent / config.storage_path)
    return config
