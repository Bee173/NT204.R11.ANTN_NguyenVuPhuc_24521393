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
        missing = detection()
        del missing["src_ip"]
        bad = [None, [], missing, detection(timestamp=float("nan")),
               detection(timestamp=True), detection(sid=False), detection(rev=0),
               detection(src_ip="bad"), detection(dst_port=65536),
               detection(msg=" "), detection(protocol="ICMP"),
               detection(matched_information=[]), detection(flow_id=[])]
        for event in bad:
            result = manager.process(event)
            assert result["status"] == "rejected", result
            assert result["reason"] and result["alert"] is None
        assert repo.query() == []
        assert manager.process(detection())["status"] == "created"
        repo.close()
        result = manager.process(detection())
        assert result["status"] == "error" and result["reason"]
    return {"invalid_inputs_rejected": len(bad), "continues_after_errors": True,
            "storage_failure_reported": True}


if __name__ == "__main__":
    run_case(__file__, test)
