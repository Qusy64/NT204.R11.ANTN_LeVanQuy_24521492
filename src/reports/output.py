"""
Report Output Module (Bài tập 4 - Mục 3.2).
Renders a SecurityReport into consistent human-readable text (console/file)
and machine-readable JSON format.
"""

import json
import os
import sys
from typing import List, Optional, TextIO

from .models import RankedStat, SecurityReport


def _format_ranked_section(title: str, items: List[RankedStat], show_label: bool = False) -> List[str]:
    lines = [f"{title}:"]
    if not items:
        lines.append("  (none)")
        return lines
    for idx, item in enumerate(items, start=1):
        label_part = f" - {item.label}" if (show_label and item.label) else ""
        lines.append(f"  {idx}. {item.key}{label_part} (count={item.count}, alerts={item.alerts})")
    return lines


def format_report_text(report: SecurityReport) -> str:
    """Formats a SecurityReport into a structured, human-readable text report."""
    sev = report.severity_distribution
    lines: List[str] = [
        "IDS SECURITY REPORT",
        f"Period: {report.period_start} -> {report.period_end}",
        (
            f"Total alerts: {report.total_alerts} | Total events (aggregated count): {report.total_count} | "
            f"Critical: {sev.get('CRITICAL', 0)} | High: {sev.get('HIGH', 0)} | "
            f"Medium: {sev.get('MEDIUM', 0)} | Low: {sev.get('LOW', 0)}"
        ),
    ]

    if report.top_sids:
        top_sid = report.top_sids[0]
        top_src = report.top_src_ips[0] if report.top_src_ips else None
        src_str = f" | Top source: {top_src.key} ({top_src.count})" if top_src else ""
        lines.append(f"Top SID: {top_sid.key} ({top_sid.count}){src_str}")

    lines.append("")
    lines.extend(_format_ranked_section(f"Top-{report.top_n} SIDs", report.top_sids, show_label=True))
    lines.extend(_format_ranked_section(f"Top-{report.top_n} Classtypes", report.top_classtypes))
    lines.extend(_format_ranked_section(f"Top-{report.top_n} Source IPs", report.top_src_ips))
    lines.extend(_format_ranked_section(f"Top-{report.top_n} Destination IPs", report.top_dst_ips))
    lines.extend(_format_ranked_section("Transport Protocols", report.transport_protocols))
    lines.extend(_format_ranked_section("Application Protocols", report.application_protocols))

    lines.append(f"Alerts Over Time ({report.time_granularity}):")
    if not report.timeline:
        lines.append("  (none)")
    else:
        for tb in report.timeline:
            lines.append(f"  {tb.bucket}: alerts={tb.alerts}, count={tb.count}")

    return "\n".join(lines)


def export_report_text(
    report: SecurityReport,
    filepath: Optional[str] = None,
    stream: Optional[TextIO] = None,
) -> str:
    """
    Renders human-readable text report to a file (if filepath is given) or console stream.
    Returns the rendered text.
    """
    content = format_report_text(report)
    if filepath:
        parent = os.path.dirname(filepath)
        if parent and not os.path.exists(parent):
            os.makedirs(parent, exist_ok=True)
        with open(filepath, "w", encoding="utf-8") as fh:
            fh.write(content + "\n")
    else:
        target = stream or sys.stdout
        target.write(content + "\n")
        target.flush()
    return content


def export_report_json(
    report: SecurityReport,
    filepath: Optional[str] = None,
    indent: int = 2,
) -> str:
    """
    Serializes SecurityReport to JSON string and optionally writes it to filepath.
    """
    payload = json.dumps(report.to_dict(), ensure_ascii=False, indent=indent)
    if filepath:
        parent = os.path.dirname(filepath)
        if parent and not os.path.exists(parent):
            os.makedirs(parent, exist_ok=True)
        with open(filepath, "w", encoding="utf-8") as fh:
            fh.write(payload + "\n")
    return payload
