"""Chạy mọi verifier BT4 và lưu stdout/exit code thực tế."""
import json
import subprocess
import sys
from pathlib import Path


def main():
    folder = Path(__file__).resolve().parent
    results = []
    for script in sorted(folder.glob("*/verify.py")):
        completed = subprocess.run(
            [sys.executable, str(script)], cwd=folder.parents[1],
            capture_output=True, text=True, timeout=60,
        )
        result = {
            "test": script.parent.name,
            "returncode": completed.returncode,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
        }
        results.append(result)
        print(completed.stdout.strip() or completed.stderr.strip())
    passed = sum(result["returncode"] == 0 for result in results)
    summary = {"passed": passed, "total": len(results), "results": results}
    (folder / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"BT4: {passed}/{len(results)} PASS")
    raise SystemExit(passed != len(results))


if __name__ == "__main__":
    main()
