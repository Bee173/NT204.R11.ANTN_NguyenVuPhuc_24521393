"""Bắt lỗi bỏ điều kiện lọc, SQL injection và sai biên thời gian."""
import sys
import tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support import alert, run_case
from src.alert.repository import AlertRepository


def test():
    with tempfile.TemporaryDirectory() as temporary:
        repo = AlertRepository(Path(temporary) / "alerts.db")
        first = alert(first_seen=1000, last_seen=1000, timestamp=1000)
        second = alert(alert_id="second", sid=10002, severity="LOW", src_ip="10.0.0.3",
                       first_seen=1100, last_seen=1100, timestamp=1100)
        repo.save(first)
        repo.save(second)
        assert repo.query(1000, 1000, severity="HIGH", sid=10001,
                          src_ip="10.0.0.1", dst_ip="10.0.0.2") == [first]
        assert repo.query(1001, 1200) == [second]
        assert repo.query(sid=10002) == [second]
        assert repo.query(severity="LOW") == [second]
        assert repo.query(src_ip="' OR 1=1 --") == []
        assert repo.query(dst_ip="10.0.0.99") == []
        for start, end in ((1200, 1000), (float("nan"), 1200), (-1, 1200)):
            try:
                repo.query(start, end)
            except ValueError:
                pass
            else:
                raise AssertionError("Khoảng thời gian lỗi không bị từ chối")
        repo.close()
    return {"inclusive_boundary": True, "combined_filters": True, "sql_injection_blocked": True}


if __name__ == "__main__":
    run_case(__file__, test)
