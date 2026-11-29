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
        config = AlertConfig(severity_mapping={1: "CRITICAL", 2: "HIGH", 3: "LOW"},
                             default_severity="MEDIUM", aggregation_enabled=False)
        manager = AlertManager(repo, config)
        actual = [manager.process(detection(priority=p))["alert"]["severity"]
                  for p in (1, 2, 3, None, 99)]
        assert actual == ["CRITICAL", "HIGH", "LOW", "MEDIUM", "MEDIUM"]
        repo.close()
    return {"severities": actual, "fallback_tested": True}


if __name__ == "__main__":
    run_case(__file__, test)
