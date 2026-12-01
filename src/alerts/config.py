"""
Alert & Report Configuration Module (Bài tập 4 - Mục 2.1 & Mục 4).
Centralizes severity mapping, filtering, aggregation, storage, and report settings
so no thresholds, mappings, or paths are hard-coded inside processing logic.
"""

import json
import os
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Any, Optional


# Canonical severity levels ordered from lowest to highest
SEVERITY_LEVELS: Dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

# Default Snort priority (1=highest) to unified severity mapping
DEFAULT_PRIORITY_MAP: Dict[int, str] = {
    1: "CRITICAL",
    2: "HIGH",
    3: "MEDIUM",
    4: "LOW",
}


def normalize_severity_label(label: Any, fallback: str = "LOW") -> str:
    """
    Normalizes a severity label to one of LOW/MEDIUM/HIGH/CRITICAL.

    Args:
        label: Raw severity string.
        fallback: Default severity if label is unrecognized.

    Returns:
        Canonical uppercase severity string.
    """
    if isinstance(label, str):
        cleaned = label.strip().upper()
        if cleaned in SEVERITY_LEVELS:
            return cleaned
    return fallback if fallback in SEVERITY_LEVELS else "LOW"


@dataclass
class AlertConfig:
    """
    Centralized configuration for Alert Manager, Filtering, Aggregation, Repository, and Report.
    """
    # Mục 2.1: Priority -> Severity mapping
    severity_mapping: Dict[int, str] = field(
        default_factory=lambda: dict(DEFAULT_PRIORITY_MAP)
    )
    default_severity: str = "LOW"

    # Mục 2.2: Filtering & Suppression
    min_severity: str = "LOW"
    suppressed_sids: List[int] = field(default_factory=list)
    filter_src_ips: List[str] = field(default_factory=list)
    filter_dst_ips: List[str] = field(default_factory=list)
    filter_protocols: List[str] = field(default_factory=list)

    # Mục 2.2: Aggregation
    aggregation_enabled: bool = True
    aggregation_window_seconds: float = 60.0

    # Mục 2.3: Storage / Repository
    storage_type: str = "jsonl"  # "jsonl" | "sqlite"
    storage_path: str = "TEST/outputs/bt4/alerts.jsonl"

    # Mục 3 & 4: Report
    report_top_n: int = 5

    def __post_init__(self) -> None:
        # Normalize severity_mapping keys to int and values to canonical severity labels
        normalized_map: Dict[int, str] = {}
        for k, v in self.severity_mapping.items():
            try:
                prio_key = int(k)
            except (TypeError, ValueError):
                continue
            normalized_map[prio_key] = normalize_severity_label(v, self.default_severity)

        self.severity_mapping = normalized_map or dict(DEFAULT_PRIORITY_MAP)
        self.default_severity = normalize_severity_label(self.default_severity, "LOW")
        self.min_severity = normalize_severity_label(self.min_severity, "LOW")

        # Normalize suppressed SIDs to unique ints
        clean_sids: List[int] = []
        for sid in self.suppressed_sids:
            try:
                sid_int = int(sid)
                if sid_int not in clean_sids:
                    clean_sids.append(sid_int)
            except (TypeError, ValueError):
                continue
        self.suppressed_sids = clean_sids

        # Clamp numeric settings to safe bounds
        try:
            self.aggregation_window_seconds = max(0.0, float(self.aggregation_window_seconds))
        except (TypeError, ValueError):
            self.aggregation_window_seconds = 60.0

        try:
            self.report_top_n = max(1, int(self.report_top_n))
        except (TypeError, ValueError):
            self.report_top_n = 5

        if isinstance(self.storage_type, str):
            st = self.storage_type.strip().lower()
            self.storage_type = st if st in ("jsonl", "sqlite") else "jsonl"
        else:
            self.storage_type = "jsonl"

    def resolve_severity(self, priority: Any) -> str:
        """
        Maps a rule priority integer to a unified severity level using centralized config.

        Args:
            priority: Rule priority value (typically 1..4 in Snort).

        Returns:
            Unified severity string (CRITICAL, HIGH, MEDIUM, or LOW).
        """
        if priority is None or isinstance(priority, bool):
            return self.default_severity

        try:
            prio_int = int(priority)
        except (TypeError, ValueError):
            return self.default_severity

        if prio_int in self.severity_mapping:
            return self.severity_mapping[prio_int]

        # If priority is lower than lowest mapped priority (larger number), map to LOW
        if prio_int > max(self.severity_mapping.keys(), default=4):
            return "LOW"
        if prio_int < min(self.severity_mapping.keys(), default=1):
            return "CRITICAL"

        return self.default_severity

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AlertConfig":
        """Builds an AlertConfig safely from a plain dictionary."""
        if not isinstance(data, dict):
            return cls()

        valid_fields = {
            "severity_mapping",
            "default_severity",
            "min_severity",
            "suppressed_sids",
            "filter_src_ips",
            "filter_dst_ips",
            "filter_protocols",
            "aggregation_enabled",
            "aggregation_window_seconds",
            "storage_type",
            "storage_path",
            "report_top_n",
        }
        filtered = {k: v for k, v in data.items() if k in valid_fields}
        return cls(**filtered)

    @classmethod
    def from_json_file(cls, filepath: str) -> "AlertConfig":
        """
        Loads AlertConfig from a JSON file.
        Raises FileNotFoundError or ValueError on missing/invalid JSON.
        """
        if not filepath or not os.path.exists(filepath):
            raise FileNotFoundError(f"Alert config file not found: {filepath}")

        with open(filepath, "r", encoding="utf-8") as fh:
            raw = json.load(fh)

        if not isinstance(raw, dict):
            raise ValueError("Alert config JSON root must be an object.")
        return cls.from_dict(raw)

    def to_dict(self) -> Dict[str, Any]:
        """Serializes configuration to a JSON-compatible dictionary."""
        data = asdict(self)
        data["severity_mapping"] = {str(k): v for k, v in self.severity_mapping.items()}
        return data
