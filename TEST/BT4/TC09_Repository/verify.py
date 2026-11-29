"""Bắt lỗi mất field, truncate DB và lỗi cập nhật nhóm sau restart."""
import sys
import tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support import alert, run_case
from src.alert.config import AlertConfig, load_config
from src.alert.repository import AlertRepository


def test():
    with tempfile.TemporaryDirectory() as temporary:
        path = Path(temporary) / "alerts.db"
        first = alert()
        repo = AlertRepository(path)
        repo.save(first)
        repo.close()
        repo = AlertRepository(path)
        assert repo.query() == [first], "Mất dữ liệu khi mở lại DB"
        updated = first | {"count": 2, "last_seen": first["first_seen"] + 10}
        repo.save(updated)
        assert repo.query() == [updated], "Update không được tạo bản sao"
        assert repo.find_group(alert(timestamp=first["first_seen"] + 60), 60) == updated
        assert repo.find_group(alert(timestamp=first["first_seen"] + 61), 60) is None
        repo.close()
        config_path = Path(temporary) / "config.json"
        config_path.write_text('{"storage_path":"data/alerts.db","severity_mapping":{"1":"CRITICAL"}}')
        config = load_config(config_path)
        assert Path(config.storage_path) == (Path(temporary) / "data/alerts.db").resolve()
        assert config.severity_mapping == {1: "CRITICAL"}
        for changes in ({"aggregation_window": 0}, {"minimum_severity": "BAD"},
                        {"report_top_n": True}, {"suppressed_sids": [False]},
                        {"severity_mapping": {1: "BAD"}}, {"aggregation_enabled": "false"}):
            try:
                AlertConfig(**changes)
            except ValueError:
                pass
            else:
                raise AssertionError(f"Config invalid không bị từ chối: {changes}")
    return {"round_trip": True, "restart": True, "updated_count": 2, "config_validation": True}


if __name__ == "__main__":
    run_case(__file__, test)
