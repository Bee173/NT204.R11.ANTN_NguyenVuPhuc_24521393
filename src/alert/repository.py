"""SQLite lưu đầy đủ alert, kèm các cột phục vụ truy vấn."""
import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from src.alert.config import parse_time


class AlertRepository:
    def __init__(self, path, read_only=False):
        path = Path(path).resolve()
        if read_only:
            self.connection = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            self.connection = sqlite3.connect(path)
            with self.connection:
                self.connection.executescript("""
                    CREATE TABLE IF NOT EXISTS alerts (
                        alert_id TEXT PRIMARY KEY,
                        sid INTEGER NOT NULL,
                        src_ip TEXT NOT NULL,
                        dst_ip TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        protocol TEXT NOT NULL,
                        application_protocol TEXT NOT NULL,
                        classtype TEXT,
                        first_seen REAL NOT NULL,
                        last_seen REAL NOT NULL,
                        document TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS alerts_time ON alerts(first_seen);
                    CREATE INDEX IF NOT EXISTS alerts_group
                        ON alerts(sid, src_ip, dst_ip, first_seen);
                """)

    def save(self, alert):
        fields = (
            "alert_id", "sid", "src_ip", "dst_ip", "severity", "protocol",
            "application_protocol", "classtype", "first_seen", "last_seen",
        )
        values = [alert.get(field) for field in fields]
        values.append(json.dumps(alert, ensure_ascii=False, allow_nan=False))
        sql = """
                INSERT INTO alerts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(alert_id) DO UPDATE SET
                    sid=excluded.sid, src_ip=excluded.src_ip, dst_ip=excluded.dst_ip,
                    severity=excluded.severity, protocol=excluded.protocol,
                    application_protocol=excluded.application_protocol,
                    classtype=excluded.classtype, first_seen=excluded.first_seen,
                    last_seen=excluded.last_seen, document=excluded.document
            """
        if self.connection.in_transaction:
            self.connection.execute(sql, values)
        else:
            with self.connection:
                self.connection.execute(sql, values)

    @contextmanager
    def transaction(self):
        """Keep lookup and update atomic across independent SQLite writers."""
        with self.connection:
            self.connection.execute("BEGIN IMMEDIATE")
            yield

    def find_group(self, alert, window):
        timestamp = alert["timestamp"]
        row = self.connection.execute("""
            SELECT document FROM alerts
            WHERE sid=? AND src_ip=? AND dst_ip=? AND severity=?
                AND protocol=? AND application_protocol=? AND classtype IS ?
                AND first_seen <= ? AND first_seen + ? >= ?
            ORDER BY first_seen DESC, alert_id LIMIT 1
        """, (
            alert["sid"], alert["src_ip"], alert["dst_ip"], alert["severity"],
            alert["protocol"], alert["application_protocol"], alert["classtype"],
            timestamp, window, timestamp,
        )).fetchone()
        return json.loads(row[0]) if row else None

    def query(self, from_time=None, to_time=None, severity=None, sid=None,
              src_ip=None, dst_ip=None):
        start = parse_time(from_time) if from_time is not None else None
        end = parse_time(to_time) if to_time is not None else None
        if start is not None and end is not None and start > end:
            raise ValueError("from_time must not exceed to_time")
        conditions, values = [], []
        for column, operator, value in (
            ("first_seen", ">=", start), ("first_seen", "<=", end),
            ("severity", "=", severity), ("sid", "=", sid),
            ("src_ip", "=", src_ip), ("dst_ip", "=", dst_ip),
        ):
            if value is not None:
                conditions.append(f"{column} {operator} ?")
                values.append(value)
        sql = "SELECT document FROM alerts"
        if conditions:
            sql += " WHERE " + " AND ".join(conditions)
        sql += " ORDER BY first_seen, alert_id"
        return [json.loads(row[0]) for row in self.connection.execute(sql, values)]

    def close(self):
        self.connection.close()
