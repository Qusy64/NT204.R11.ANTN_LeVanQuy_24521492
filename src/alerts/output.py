"""
Alert Output Module (Bài tập 4 - Mục 2.3).
Formats and exports concise Alert summaries to console or text file.
"""

import os
import sys
from typing import Iterable, List, Optional, TextIO

from .models import Alert


def format_alerts_text(alerts: Iterable[Alert]) -> str:
    """
    Formats a sequence of Alert objects into concise human-readable lines.
    Reuses Alert.to_summary_line() so formatting stays consistent.
    """
    lines: List[str] = [alert.to_summary_line() for alert in alerts]
    if not lines:
        return "No alerts matched."
    return "\n".join(lines)


def export_alerts_console(
    alerts: Iterable[Alert],
    stream: Optional[TextIO] = None,
) -> int:
    """
    Prints concise alert lines to console (stdout by default).
    Returns the number of alerts printed.
    """
    target = stream or sys.stdout
    alert_list = list(alerts)
    for alert in alert_list:
        target.write(alert.to_summary_line() + "\n")
    target.flush()
    return len(alert_list)


def export_alerts_file(alerts: Iterable[Alert], filepath: str) -> int:
    """
    Writes concise alert lines to a text file.
    Creates parent directories automatically and returns the number of alerts written.
    """
    parent = os.path.dirname(filepath)
    if parent and not os.path.exists(parent):
        os.makedirs(parent, exist_ok=True)

    alert_list = list(alerts)
    with open(filepath, "w", encoding="utf-8") as fh:
        for alert in alert_list:
            fh.write(alert.to_summary_line() + "\n")
    return len(alert_list)
