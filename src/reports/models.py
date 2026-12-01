"""
Report Data Models (Bài tập 4 - Mục 3.1 & Mục 3.2).
Defines the structured SecurityReport model shared by both human-readable text
and machine-readable JSON renderers so their numbers are always consistent.
"""

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List


@dataclass
class RankedStat:
    """Represents a ranked statistic entry with both alert record count and aggregated event count."""
    key: str
    alerts: int
    count: int
    label: str = ""

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        if not self.label:
            data.pop("label", None)
        return data


@dataclass
class TimeBucketStat:
    """Represents aggregated alert statistics for a single time bucket (hour or minute)."""
    bucket: str
    alerts: int
    count: int

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SecurityReport:
    """
    Complete IDS Security Report produced from AlertRepository.
    """
    period_start: str
    period_end: str
    total_alerts: int
    total_count: int
    severity_distribution: Dict[str, int] = field(default_factory=dict)
    severity_event_counts: Dict[str, int] = field(default_factory=dict)
    top_sids: List[RankedStat] = field(default_factory=list)
    top_classtypes: List[RankedStat] = field(default_factory=list)
    top_src_ips: List[RankedStat] = field(default_factory=list)
    top_dst_ips: List[RankedStat] = field(default_factory=list)
    transport_protocols: List[RankedStat] = field(default_factory=list)
    application_protocols: List[RankedStat] = field(default_factory=list)
    timeline: List[TimeBucketStat] = field(default_factory=list)
    top_n: int = 5
    time_granularity: str = "hour"

    def to_dict(self) -> Dict[str, Any]:
        """Serializes the report into a JSON-compatible dictionary."""
        return {
            "period": {
                "from": self.period_start,
                "to": self.period_end,
            },
            "summary": {
                "total_alerts": self.total_alerts,
                "total_count": self.total_count,
                "severity_distribution": dict(self.severity_distribution),
                "severity_event_counts": dict(self.severity_event_counts),
            },
            "top_n": self.top_n,
            "time_granularity": self.time_granularity,
            "top_sids": [item.to_dict() for item in self.top_sids],
            "top_classtypes": [item.to_dict() for item in self.top_classtypes],
            "top_src_ips": [item.to_dict() for item in self.top_src_ips],
            "top_dst_ips": [item.to_dict() for item in self.top_dst_ips],
            "protocols": {
                "transport": [item.to_dict() for item in self.transport_protocols],
                "application": [item.to_dict() for item in self.application_protocols],
            },
            "timeline": [item.to_dict() for item in self.timeline],
        }
