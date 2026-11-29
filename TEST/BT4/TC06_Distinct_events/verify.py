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
        manager = AlertManager(repo, AlertConfig())
        events = [detection(), detection(sid=10002), detection(src_ip="10.0.0.3"),
                  detection(dst_ip="10.0.0.4"), detection(priority=2),
                  detection(protocol="UDP", application_protocol="DNS"),
                  detection(classtype="attempted-admin")]
        results = [manager.process(e) for e in events]
        assert all(r["status"] == "created" for r in results)
        assert len({r["alert"]["alert_id"] for r in results}) == 7
        assert len(repo.query()) == 7
        repo.close()
    return {"distinct_groups": 7, "classification_preserved": True}


if __name__ == "__main__":
    run_case(__file__, test)
