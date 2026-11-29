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
        manager = AlertManager(repo, AlertConfig(aggregation_window=60))
        first = manager.process(detection())
        manager.process(detection(timestamp=1795953659))
        outside = manager.process(detection(timestamp=1795953661))
        earlier = manager.process(detection(timestamp=1795953599))
        assert outside["status"] == earlier["status"] == "created"
        assert outside["alert"]["alert_id"] != first["alert"]["alert_id"]
        assert sorted(a["count"] for a in repo.query()) == [1, 1, 2]
        repo.close()
    return {"fixed_window": True, "outside_creates_group": True,
            "earlier_event_creates_group": True, "counts": [1, 1, 2]}


if __name__ == "__main__":
    run_case(__file__, test)
