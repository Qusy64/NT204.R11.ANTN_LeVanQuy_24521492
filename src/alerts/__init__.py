"""
Alert Module Package (Bài tập 4 - Mục 2).
Exports configuration, Alert data models, and AlertManager.
"""

from .config import (
    AlertConfig,
    SEVERITY_LEVELS,
    DEFAULT_PRIORITY_MAP,
    normalize_severity_label,
)
from .models import Alert, AlertProcessingResult
from .manager import AlertManager
from .filter import AlertFilter, FilterDecision
from .aggregator import AlertAggregator
from .repository import (
    AlertQuery,
    BaseAlertRepository,
    JsonLinesAlertRepository,
    SqliteAlertRepository,
    create_alert_repository,
    parse_time_bound,
)
from .output import (
    format_alerts_text,
    export_alerts_console,
    export_alerts_file,
)
from .pipeline import AlertPipeline

__all__ = [
    "AlertConfig",
    "SEVERITY_LEVELS",
    "DEFAULT_PRIORITY_MAP",
    "normalize_severity_label",
    "Alert",
    "AlertProcessingResult",
    "AlertManager",
    "AlertFilter",
    "FilterDecision",
    "AlertAggregator",
    "AlertQuery",
    "BaseAlertRepository",
    "JsonLinesAlertRepository",
    "SqliteAlertRepository",
    "create_alert_repository",
    "parse_time_bound",
    "format_alerts_text",
    "export_alerts_console",
    "export_alerts_file",
    "AlertPipeline",
]
