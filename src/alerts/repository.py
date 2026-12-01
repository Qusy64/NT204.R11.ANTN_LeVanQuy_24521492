"""
Alert Repository Module (Bài tập 4 - Mục 2.3 & Mục 4).
Provides persistent storage (JSON Lines and SQLite) and flexible querying
by time range, severity, SID, source/destination IP, and protocol.
"""

import json
import os
import sqlite3
from abc import ABC, abstractmethod
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Union

from .config import AlertConfig, normalize_severity_label
from .models import Alert


def parse_time_bound(value: Union[float, int, str, None]) -> Optional[float]:
    """
    Converts a time boundary (epoch number or ISO-8601 string) to UTC epoch float.
    Returns None if value is None or empty. Raises ValueError on invalid format.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return float(text)
        except ValueError:
            pass
        iso_norm = text.replace("Z", "+00:00")
        dt = datetime.fromisoformat(iso_norm)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    raise ValueError(f"Unsupported time bound type: {type(value).__name__}")


def _alert_from_dict(data: Dict[str, Any]) -> Alert:
    """Reconstructs an Alert object from a stored dictionary without losing fields."""
    notes = data.get("validation_notes")
    if isinstance(notes, str):
        try:
            notes = json.loads(notes)
        except json.JSONDecodeError:
            notes = [notes] if notes else []
    elif not isinstance(notes, list):
        notes = []

    raw_prio = data.get("priority")
    priority = int(raw_prio) if raw_prio is not None and not isinstance(raw_prio, bool) else None

    return Alert(
        alert_id=str(data["alert_id"]),
        timestamp=float(data.get("timestamp", 0.0)),
        timestamp_iso=str(data.get("timestamp_iso", "")),
        sid=int(data["sid"]),
        rev=int(data.get("rev", 1)),
        msg=str(data.get("msg", "")),
        priority=priority,
        severity=normalize_severity_label(data.get("severity"), "LOW"),
        classtype=str(data.get("classtype", "unknown")),
        src_ip=str(data.get("src_ip", "")),
        dst_ip=str(data.get("dst_ip", "")),
        src_port=int(data.get("src_port", 0)),
        dst_port=int(data.get("dst_port", 0)),
        protocol=str(data.get("protocol", "")).upper(),
        application_protocol=str(data.get("application_protocol", "UNKNOWN")).upper(),
        flow_id=str(data.get("flow_id", "UNTRACKED")),
        matched_info=str(data.get("matched_info", "")),
        action=str(data.get("action", "alert")),
        first_seen=float(data.get("first_seen", data.get("timestamp", 0.0))),
        last_seen=float(data.get("last_seen", data.get("timestamp", 0.0))),
        count=int(data.get("count", 1)),
        validation_status=str(data.get("validation_status", "valid")),
        validation_notes=[str(n) for n in notes],
    )


@dataclass
class AlertQuery:
    """Query criteria for filtering stored alerts in AlertRepository."""
    from_time: Union[float, int, str, None] = None
    to_time: Union[float, int, str, None] = None
    severity: Optional[str] = None
    sid: Optional[int] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    protocol: Optional[str] = None

    def normalized_bounds(self) -> tuple[Optional[float], Optional[float]]:
        return parse_time_bound(self.from_time), parse_time_bound(self.to_time)


def _matches_query(alert: Alert, query: AlertQuery) -> bool:
    """Evaluates whether an Alert satisfies all non-None criteria in AlertQuery."""
    from_ts, to_ts = query.normalized_bounds()

    # For aggregated alerts, match if [first_seen, last_seen] overlaps [from_ts, to_ts]
    if from_ts is not None and alert.last_seen < from_ts:
        return False
    if to_ts is not None and alert.first_seen > to_ts:
        return False

    if query.severity is not None:
        target_sev = normalize_severity_label(query.severity, "")
        if not target_sev or alert.severity.upper() != target_sev:
            return False

    if query.sid is not None and alert.sid != int(query.sid):
        return False

    if query.src_ip is not None and alert.src_ip != query.src_ip.strip():
        return False

    if query.dst_ip is not None and alert.dst_ip != query.dst_ip.strip():
        return False

    if query.protocol is not None:
        target_proto = query.protocol.strip().upper()
        if alert.protocol.upper() != target_proto and alert.application_protocol.upper() != target_proto:
            return False

    return True


class BaseAlertRepository(ABC):
    """Abstract interface for persistent Alert storage and retrieval."""

    def __init__(self, storage_path: str):
        self.storage_path = storage_path
        parent = os.path.dirname(storage_path)
        if parent and not os.path.exists(parent):
            os.makedirs(parent, exist_ok=True)

    @abstractmethod
    def save(self, alert: Alert) -> None:
        """Persists a single Alert object."""

    @abstractmethod
    def save_many(self, alerts: Iterable[Alert]) -> int:
        """Persists multiple Alert objects and returns count saved."""

    @abstractmethod
    def load_all(self) -> List[Alert]:
        """Loads all stored Alert objects. Returns [] if storage does not exist yet."""

    def query(self, query: Optional[AlertQuery] = None) -> List[Alert]:
        """Queries stored alerts matching AlertQuery criteria."""
        all_alerts = self.load_all()
        if query is None:
            return all_alerts
        return [a for a in all_alerts if _matches_query(a, query)]


class JsonLinesAlertRepository(BaseAlertRepository):
    """JSON Lines (.jsonl) persistent Alert Repository."""

    def save(self, alert: Alert) -> None:
        self.save_many([alert])

    def save_many(self, alerts: Iterable[Alert]) -> int:
        items = list(alerts)
        if not items:
            return 0
        with open(self.storage_path, "a", encoding="utf-8") as fh:
            for alert in items:
                fh.write(json.dumps(alert.to_dict(), ensure_ascii=False) + "\n")
            fh.flush()
        return len(items)

    def load_all(self) -> List[Alert]:
        if not os.path.exists(self.storage_path):
            return []

        results: List[Alert] = []
        with open(self.storage_path, "r", encoding="utf-8") as fh:
            for line in fh:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    data = json.loads(stripped)
                    if isinstance(data, dict) and "alert_id" in data and "sid" in data:
                        results.append(_alert_from_dict(data))
                except (json.JSONDecodeError, KeyError, TypeError, ValueError):
                    # Skip malformed lines safely without crashing
                    continue
        return results


class SqliteAlertRepository(BaseAlertRepository):
    """SQLite persistent Alert Repository using Python's built-in sqlite3."""

    _CREATE_TABLE_SQL = """
    CREATE TABLE IF NOT EXISTS alerts (
        alert_id TEXT PRIMARY KEY,
        timestamp REAL NOT NULL,
        timestamp_iso TEXT NOT NULL,
        sid INTEGER NOT NULL,
        rev INTEGER NOT NULL,
        msg TEXT NOT NULL,
        priority INTEGER,
        severity TEXT NOT NULL,
        classtype TEXT NOT NULL,
        src_ip TEXT NOT NULL,
        dst_ip TEXT NOT NULL,
        src_port INTEGER NOT NULL,
        dst_port INTEGER NOT NULL,
        protocol TEXT NOT NULL,
        application_protocol TEXT NOT NULL,
        flow_id TEXT NOT NULL,
        matched_info TEXT NOT NULL,
        action TEXT NOT NULL,
        first_seen REAL NOT NULL,
        last_seen REAL NOT NULL,
        count INTEGER NOT NULL,
        validation_status TEXT NOT NULL,
        validation_notes TEXT NOT NULL
    )
    """

    def __init__(self, storage_path: str):
        super().__init__(storage_path)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.storage_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with closing(self._connect()) as conn:
            conn.execute(self._CREATE_TABLE_SQL)
            conn.commit()

    def _row_to_params(self, alert: Alert) -> tuple:
        return (
            alert.alert_id,
            alert.timestamp,
            alert.timestamp_iso,
            alert.sid,
            alert.rev,
            alert.msg,
            alert.priority,
            alert.severity,
            alert.classtype,
            alert.src_ip,
            alert.dst_ip,
            alert.src_port,
            alert.dst_port,
            alert.protocol,
            alert.application_protocol,
            alert.flow_id,
            alert.matched_info,
            alert.action,
            alert.first_seen,
            alert.last_seen,
            alert.count,
            alert.validation_status,
            json.dumps(alert.validation_notes, ensure_ascii=False),
        )

    def save(self, alert: Alert) -> None:
        self.save_many([alert])

    def save_many(self, alerts: Iterable[Alert]) -> int:
        items = list(alerts)
        if not items:
            return 0

        insert_sql = """
        INSERT OR REPLACE INTO alerts (
            alert_id, timestamp, timestamp_iso, sid, rev, msg, priority, severity,
            classtype, src_ip, dst_ip, src_port, dst_port, protocol, application_protocol,
            flow_id, matched_info, action, first_seen, last_seen, count,
            validation_status, validation_notes
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
        with closing(self._connect()) as conn:
            conn.executemany(insert_sql, [self._row_to_params(a) for a in items])
            conn.commit()
        return len(items)

    def load_all(self) -> List[Alert]:
        if not os.path.exists(self.storage_path):
            return []
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT * FROM alerts ORDER BY first_seen ASC, alert_id ASC"
            ).fetchall()
        return [_alert_from_dict(dict(row)) for row in rows]

    def query(self, query: Optional[AlertQuery] = None) -> List[Alert]:
        if query is None:
            return self.load_all()
        if not os.path.exists(self.storage_path):
            return []

        from_ts, to_ts = query.normalized_bounds()
        clauses: List[str] = []
        params: List[Any] = []

        if from_ts is not None:
            clauses.append("last_seen >= ?")
            params.append(from_ts)
        if to_ts is not None:
            clauses.append("first_seen <= ?")
            params.append(to_ts)
        if query.severity is not None:
            target_sev = normalize_severity_label(query.severity, "")
            if not target_sev:
                return []
            clauses.append("UPPER(severity) = ?")
            params.append(target_sev)
        if query.sid is not None:
            clauses.append("sid = ?")
            params.append(int(query.sid))
        if query.src_ip is not None:
            clauses.append("src_ip = ?")
            params.append(query.src_ip.strip())
        if query.dst_ip is not None:
            clauses.append("dst_ip = ?")
            params.append(query.dst_ip.strip())
        if query.protocol is not None:
            target_proto = query.protocol.strip().upper()
            clauses.append("(UPPER(protocol) = ? OR UPPER(application_protocol) = ?)")
            params.extend([target_proto, target_proto])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM alerts {where_sql} ORDER BY first_seen ASC, alert_id ASC"

        with closing(self._connect()) as conn:
            rows = conn.execute(sql, params).fetchall()
        return [_alert_from_dict(dict(row)) for row in rows]


def create_alert_repository(config: Optional[AlertConfig] = None) -> BaseAlertRepository:
    """
    Factory that instantiates the configured Alert Repository backend ('jsonl' or 'sqlite').
    """
    cfg = config or AlertConfig()
    if cfg.storage_type == "sqlite":
        return SqliteAlertRepository(cfg.storage_path)
    return JsonLinesAlertRepository(cfg.storage_path)
