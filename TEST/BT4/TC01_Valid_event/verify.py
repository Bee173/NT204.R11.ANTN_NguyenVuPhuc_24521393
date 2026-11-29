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
        manager = AlertManager(repo, AlertConfig(aggregation_enabled=False))
        event = detection(protocol=" tcp ", application_protocol="http", sid="10001")
        first = manager.process(event)
        second = manager.process(event)
        assert first["status"] == second["status"] == "created"
        a, b = first["alert"], second["alert"]
        assert a["alert_id"] != b["alert_id"]
        assert a["protocol"] == "TCP" and a["application_protocol"] == "HTTP"
        assert a["sid"] == 10001 and a["flow_id"] == "F123"
        assert a["count"] == 1 and a["first_seen"] == a["last_seen"] == 1795953600
        assert a["matched_information"] == event["matched_information"]
        assert event["protocol"] == " tcp ", "Không sửa input của Core Engine"
        assert len(repo.query()) == 2
        repo.close()
    return {"unique_ids": True, "normalized_protocol": "TCP", "stored_alerts": 2}


if __name__ == "__main__":
    run_case(__file__, test)
