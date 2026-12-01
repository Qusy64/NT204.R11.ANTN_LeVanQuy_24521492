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

__all__ = [
    "AlertConfig",
    "SEVERITY_LEVELS",
    "DEFAULT_PRIORITY_MAP",
    "normalize_severity_label",
    "Alert",
    "AlertProcessingResult",
    "AlertManager",
]
