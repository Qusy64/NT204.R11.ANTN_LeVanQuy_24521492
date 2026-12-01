"""
Alert Data Models (Bài tập 4 - Mục 2.1 & Mục 2.2).
Defines the standardized Alert Object and the AlertProcessingResult returned by AlertManager.
"""

from dataclasses import dataclass, field, asdict
from typing import Optional, List, Dict, Any


@dataclass
class Alert:
    """
    Standardized Alert Object generated from a validated DetectionEvent.
    Includes normalized network/rule fields and aggregation metadata (first_seen, last_seen, count).
    """
    alert_id: str
    timestamp: float
    timestamp_iso: str
    sid: int
    rev: int
    msg: str
    priority: Optional[int]
    severity: str
    classtype: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    application_protocol: str
    flow_id: str
    matched_info: str = ""
    action: str = "alert"

    # Aggregation fields (Mục 2.2) - initialized for single alert, updated during aggregation
    first_seen: float = 0.0
    last_seen: float = 0.0
    count: int = 1

    # Validation status metadata (TC01 / TC03)
    validation_status: str = "valid"  # "valid" | "partial"
    validation_notes: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.first_seen == 0.0 and self.timestamp > 0.0:
            self.first_seen = self.timestamp
        if self.last_seen == 0.0 and self.timestamp > 0.0:
            self.last_seen = self.timestamp
        if self.count < 1:
            self.count = 1

    def to_dict(self) -> Dict[str, Any]:
        """Converts the Alert Object to a JSON-compatible dictionary."""
        return asdict(self)

    def to_summary_line(self) -> str:
        """Formats a concise human-readable single-line alert summary for console/file output."""
        ts_display = self.timestamp_iso or f"{self.timestamp:.3f}"
        return (
            f"[{ts_display}] [{self.severity}] {self.alert_id} | "
            f"SID:{self.sid} ({self.classtype}) | "
            f"{self.src_ip}:{self.src_port} -> {self.dst_ip}:{self.dst_port} "
            f"[{self.protocol}/{self.application_protocol}] | "
            f"flow={self.flow_id} | count={self.count} | msg=\"{self.msg}\""
        )


@dataclass
class AlertProcessingResult:
    """
    Outcome of AlertManager.process_event().
    Guarantees callers receive an explicit status and reason instead of unhandled exceptions.
    """
    status: str  # "valid" | "partial" | "rejected"
    alert: Optional[Alert] = None
    reason: str = ""

    @property
    def is_accepted(self) -> bool:
        return self.status in ("valid", "partial") and self.alert is not None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "reason": self.reason,
            "alert": self.alert.to_dict() if self.alert is not None else None,
        }
