import sys
import tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support import detection, run_case
from src.alert.config import AlertConfig
from src.alert.manager import AlertManager
from src.alert.repository import AlertRepository


def test():
    with tempfile.TemporaryDirectory() as temporary:
        repo = AlertRepository(Path(temporary) / "alerts.db")
        config = AlertConfig(aggregation_window=60)
        manager = AlertManager(repo, config)
        first = manager.process(detection())
        for seconds in (10, 60, 30):
            result = manager.process(detection(timestamp=1795953600 + seconds))
            assert result["status"] == "aggregated"
            assert result["alert"]["alert_id"] == first["alert"]["alert_id"]
        stored = repo.query()[0]
        assert stored["first_seen"] == 1795953600
        assert stored["last_seen"] == 1795953660 and stored["count"] == 4
        assert first["alert"]["count"] == 1, "Không sửa snapshot đã trả về"
        repo.close()
        repo = AlertRepository(Path(temporary) / "alerts.db")
        manager = AlertManager(repo, config)
        assert manager.process(detection(timestamp=1795953640))["alert"]["count"] == 5
        assert len(repo.query()) == 1
        repo.close()
    return {"inclusive_window": 60, "count_after_restart": 5, "last_seen": 1795953660}


if __name__ == "__main__":
    run_case(__file__, test)
