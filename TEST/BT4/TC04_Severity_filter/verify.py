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
        manager = AlertManager(repo, AlertConfig(minimum_severity="HIGH"))
        low = manager.process(detection(priority=3))
        high = manager.process(detection(priority=1))
        assert low["status"] == "filtered" and low["reason"]
        assert high["status"] == "created"
        assert len(repo.query()) == 1 and repo.query()[0]["severity"] == "HIGH"
        repo.close()
    return {"below_threshold": "filtered", "at_threshold": "created", "stored_alerts": 1}


if __name__ == "__main__":
    run_case(__file__, test)
