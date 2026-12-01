"""
Alert Manager Module (Bài tập 4 - Mục 2.1).
Validates incoming DetectionEvent objects/dicts, normalizes required fields,
maps rule priority to unified severity via AlertConfig, and generates unique alert_id values.
"""

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple, Union

from src.rules.generator import DetectionEvent
from .config import AlertConfig
from .models import Alert, AlertProcessingResult


class AlertManager:
    """
    Converts raw DetectionEvent inputs (from Core Engine or JSONL) into standardized Alert objects.
    Handles missing or malformed fields gracefully without crashing.
    """

    def __init__(self, config: Optional[AlertConfig] = None):
        """
        Args:
            config: Centralized AlertConfig. Uses default AlertConfig if omitted.
        """
        self.config = config or AlertConfig()

    @staticmethod
    def generate_alert_id() -> str:
        """
        Generates a globally unique, concise alert identifier (e.g., 'A-3F9A1C2B4D5E').
        Using UUID4 avoids collisions across separate runs or persistent storage appends.
        """
        return f"A-{uuid.uuid4().hex[:12].upper()}"

    @staticmethod
    def _extract_raw_dict(event: Any) -> Tuple[Optional[Dict[str, Any]], str]:
        """Normalizes DetectionEvent or dict into a plain dict for uniform validation."""
        if event is None:
            return None, "Detection event is None"

        if isinstance(event, DetectionEvent):
            return event.to_dict(), ""

        if isinstance(event, dict):
            return dict(event), ""

        if hasattr(event, "to_dict") and callable(event.to_dict):
            try:
                data = event.to_dict()
                if isinstance(data, dict):
                    return data, ""
            except Exception as exc:
                return None, f"Failed to convert event via to_dict(): {exc}"

        return None, f"Unsupported event type: {type(event).__name__}"

    @staticmethod
    def _parse_timestamp(raw: Dict[str, Any]) -> Tuple[Optional[float], str, Optional[str]]:
        """
        Extracts and normalizes timestamp (epoch float) and timestamp_iso (UTC ISO-8601).
        Returns (timestamp_float, timestamp_iso, error_message_if_invalid).
        """
        ts_val: Optional[float] = None
        ts_iso: str = ""

        raw_ts = raw.get("timestamp")
        raw_iso = raw.get("timestamp_iso")

        if raw_ts is not None and not isinstance(raw_ts, bool):
            try:
                parsed = float(raw_ts)
                if parsed > 0:
                    ts_val = parsed
            except (TypeError, ValueError):
                ts_val = None

        if isinstance(raw_iso, str) and raw_iso.strip():
            ts_iso = raw_iso.strip()
            if ts_val is None:
                try:
                    iso_norm = ts_iso.replace("Z", "+00:00")
                    dt = datetime.fromisoformat(iso_norm)
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    ts_val = dt.timestamp()
                except ValueError:
                    pass

        if ts_val is None:
            return None, "", "Missing or invalid 'timestamp' / 'timestamp_iso'"

        if not ts_iso:
            try:
                ts_iso = datetime.fromtimestamp(ts_val, tz=timezone.utc).isoformat()
            except (OSError, OverflowError, ValueError):
                ts_iso = ""

        return ts_val, ts_iso, None

    @staticmethod
    def _parse_positive_int(value: Any, field_name: str) -> Tuple[Optional[int], Optional[str]]:
        """Parses a strictly positive integer field (e.g. sid)."""
        if value is None or isinstance(value, bool):
            return None, f"Missing required field '{field_name}'"
        try:
            parsed = int(value)
        except (TypeError, ValueError):
            return None, f"Invalid integer for '{field_name}': {value!r}"
        if parsed <= 0:
            return None, f"Field '{field_name}' must be > 0 (got {parsed})"
        return parsed, None

    @staticmethod
    def _parse_non_empty_str(value: Any, field_name: str) -> Tuple[Optional[str], Optional[str]]:
        """Parses a required non-empty string field."""
        if not isinstance(value, str) or not value.strip():
            return None, f"Missing or empty required field '{field_name}'"
        return value.strip(), None

    @staticmethod
    def _parse_port(value: Any, field_name: str, notes: List[str]) -> int:
        """Parses an optional/defaultable port number (0..65535), recording a note if missing/invalid."""
        if value is None or isinstance(value, bool):
            notes.append(f"Missing '{field_name}', defaulted to 0")
            return 0
        try:
            port = int(value)
            if 0 <= port <= 65535:
                return port
            notes.append(f"Out-of-range '{field_name}' ({port}), defaulted to 0")
            return 0
        except (TypeError, ValueError):
            notes.append(f"Invalid '{field_name}' ({value!r}), defaulted to 0")
            return 0

    def process_event(
        self,
        event: Union[DetectionEvent, Dict[str, Any], Any]
    ) -> AlertProcessingResult:
        """
        Validates and normalizes a DetectionEvent into a standardized Alert Object.

        Validation policy:
        - Core required fields: timestamp (or valid timestamp_iso), sid (>0),
          src_ip, dst_ip, protocol. Missing/invalid core fields -> status='rejected'.
        - Secondary/metadata fields: msg, priority, rev, classtype, src_port, dst_port,
          application_protocol, flow_id. Missing secondary fields -> normalized defaults
          with status='partial' and detailed validation_notes.

        Args:
            event: DetectionEvent instance or dictionary.

        Returns:
            AlertProcessingResult containing status ('valid'|'partial'|'rejected'),
            the created Alert (if accepted), and reason string.
        """
        raw, extract_err = self._extract_raw_dict(event)
        if raw is None:
            return AlertProcessingResult(status="rejected", alert=None, reason=extract_err)

        errors: List[str] = []
        notes: List[str] = []

        # 1. Core required fields
        ts_val, ts_iso, ts_err = self._parse_timestamp(raw)
        if ts_err:
            errors.append(ts_err)

        sid, sid_err = self._parse_positive_int(raw.get("sid"), "sid")
        if sid_err:
            errors.append(sid_err)

        src_ip, src_err = self._parse_non_empty_str(raw.get("src_ip"), "src_ip")
        if src_err:
            errors.append(src_err)

        dst_ip, dst_err = self._parse_non_empty_str(raw.get("dst_ip"), "dst_ip")
        if dst_err:
            errors.append(dst_err)

        proto_raw, proto_err = self._parse_non_empty_str(raw.get("protocol"), "protocol")
        if proto_err:
            errors.append(proto_err)

        if errors:
            return AlertProcessingResult(
                status="rejected",
                alert=None,
                reason="; ".join(errors),
            )

        # 2. Secondary fields with safe normalization & partial tracking
        protocol = proto_raw.upper()  # type: ignore[union-attr]

        raw_msg = raw.get("msg")
        if isinstance(raw_msg, str) and raw_msg.strip():
            msg = raw_msg.strip()
        else:
            msg = "(no message)"
            notes.append("Missing or empty 'msg', defaulted to '(no message)'")

        raw_app_proto = raw.get("application_protocol")
        if isinstance(raw_app_proto, str) and raw_app_proto.strip():
            app_proto = raw_app_proto.strip().upper()
        else:
            app_proto = "UNKNOWN"
            notes.append("Missing 'application_protocol', defaulted to 'UNKNOWN'")

        raw_flow_id = raw.get("flow_id")
        if isinstance(raw_flow_id, str) and raw_flow_id.strip():
            flow_id = raw_flow_id.strip()
        else:
            flow_id = "UNTRACKED"
            notes.append("Missing 'flow_id', defaulted to 'UNTRACKED'")

        raw_classtype = raw.get("classtype")
        if isinstance(raw_classtype, str) and raw_classtype.strip():
            classtype = raw_classtype.strip()
        else:
            classtype = "unknown"

        raw_rev = raw.get("rev")
        rev = 1
        if raw_rev is not None and not isinstance(raw_rev, bool):
            try:
                rev_parsed = int(raw_rev)
                if rev_parsed > 0:
                    rev = rev_parsed
            except (TypeError, ValueError):
                notes.append(f"Invalid 'rev' ({raw_rev!r}), defaulted to 1")

        src_port = self._parse_port(raw.get("src_port"), "src_port", notes)
        dst_port = self._parse_port(raw.get("dst_port"), "dst_port", notes)

        raw_prio = raw.get("priority")
        priority: Optional[int] = None
        if raw_prio is None or isinstance(raw_prio, bool):
            notes.append(
                f"Missing 'priority', mapped to default severity '{self.config.default_severity}'"
            )
        else:
            try:
                priority = int(raw_prio)
            except (TypeError, ValueError):
                notes.append(
                    f"Invalid 'priority' ({raw_prio!r}), mapped to default severity '{self.config.default_severity}'"
                )

        severity = self.config.resolve_severity(priority)

        matched_info = raw.get("matched_info")
        matched_info_str = str(matched_info) if matched_info is not None else ""

        raw_action = raw.get("action")
        action = raw_action.strip().lower() if isinstance(raw_action, str) and raw_action.strip() else "alert"

        validation_status = "partial" if notes else "valid"

        alert = Alert(
            alert_id=self.generate_alert_id(),
            timestamp=ts_val,  # type: ignore[arg-type]
            timestamp_iso=ts_iso,
            sid=sid,  # type: ignore[arg-type]
            rev=rev,
            msg=msg,
            priority=priority,
            severity=severity,
            classtype=classtype,
            src_ip=src_ip,  # type: ignore[arg-type]
            dst_ip=dst_ip,  # type: ignore[arg-type]
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            application_protocol=app_proto,
            flow_id=flow_id,
            matched_info=matched_info_str,
            action=action,
            first_seen=ts_val,  # type: ignore[arg-type]
            last_seen=ts_val,  # type: ignore[arg-type]
            count=1,
            validation_status=validation_status,
            validation_notes=notes,
        )

        return AlertProcessingResult(
            status=validation_status,
            alert=alert,
            reason="; ".join(notes) if notes else "OK",
        )
