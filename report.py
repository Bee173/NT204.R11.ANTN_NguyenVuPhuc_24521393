"""Sinh báo cáo BT4 từ SQLite, không cần chạy lại capture hay rule matching."""
import argparse
import sqlite3
from pathlib import Path

from src.alert.config import check_paths, database_paths, load_config, parse_time
from src.alert.repository import AlertRepository
from src.report.generator import format_report, generate_report, write_report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", help="BT4 JSON configuration")
    parser.add_argument("--db", help="Override SQLite path from config")
    parser.add_argument("--from", dest="from_time", type=parse_time,
                        help="Unix seconds or ISO 8601 (timezone omitted = UTC)")
    parser.add_argument("--to", dest="to_time", type=parse_time,
                        help="Inclusive upper bound on group first_seen")
    parser.add_argument("--severity", choices=("LOW", "MEDIUM", "HIGH", "CRITICAL"))
    parser.add_argument("--sid", type=int)
    parser.add_argument("--src-ip")
    parser.add_argument("--dst-ip")
    parser.add_argument("--top-n", type=int)
    parser.add_argument("--text-output", default="output/report.txt")
    parser.add_argument("--json-output", default="output/report.json")
    args = parser.parse_args()
    try:
        config = load_config(args.config)
        database = Path(args.db or config.storage_path).resolve()
        outputs = [args.text_output, args.json_output]
        protected = database_paths(database)
        if args.config:
            protected.append(args.config)
        check_paths(outputs, protected)
        repository = AlertRepository(database, read_only=True)
        try:
            alerts = repository.query(args.from_time, args.to_time, args.severity,
                                      args.sid, args.src_ip, args.dst_ip)
        finally:
            repository.close()
        top_n = args.top_n if args.top_n is not None else config.report_top_n
        report = generate_report(alerts, args.from_time, args.to_time, top_n)
        write_report(report, args.text_output, args.json_output)
    except (OSError, ValueError, TypeError, KeyError, OverflowError, sqlite3.Error) as error:
        parser.error(str(error))
    print(format_report(report), end="")


if __name__ == "__main__":
    main()
