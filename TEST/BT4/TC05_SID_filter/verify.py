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
        manager = AlertManager(repo, AlertConfig(suppressed_sids={10001}))
        assert manager.process(detection())["status"] == "filtered"
        assert manager.process(detection(sid=10002))["status"] == "created"
        assert [a["sid"] for a in repo.query()] == [10002]
        repo.close()
    return {"suppressed_sid": 10001, "stored_sids": [10002]}


if __name__ == "__main__":
    run_case(__file__, test)
