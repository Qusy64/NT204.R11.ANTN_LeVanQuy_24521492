"""
Alert Filtering & Suppression Module (Bài tập 4 - Mục 2.2).
Filters standardized Alert objects by minimum severity, suppressed SIDs,
and optional source/destination IP or protocol criteria from AlertConfig.
"""

from dataclasses import dataclass
from typing import Optional, Set

from .config import AlertConfig, SEVERITY_LEVELS, normalize_severity_label
from .models import Alert


@dataclass
class FilterDecision:
    """Result of evaluating an Alert against AlertFilter rules."""
    passed: bool
    reason: str = "OK"


class AlertFilter:
    """
    Applies configurable filtering and suppression rules to Alert objects
    before aggregation and persistent storage.
    """

    def __init__(self, config: Optional[AlertConfig] = None):
        """
        Args:
            config: Centralized AlertConfig. Uses default AlertConfig if omitted.
        """
        self.config = config or AlertConfig()
        self._min_severity_rank: int = SEVERITY_LEVELS.get(
            normalize_severity_label(self.config.min_severity, "LOW"),
            1,
        )
        self._suppressed_sids: Set[int] = set(self.config.suppressed_sids)
        self._allowed_src_ips: Set[str] = {
            ip.strip() for ip in self.config.filter_src_ips if isinstance(ip, str) and ip.strip()
        }
        self._allowed_dst_ips: Set[str] = {
            ip.strip() for ip in self.config.filter_dst_ips if isinstance(ip, str) and ip.strip()
        }
        self._allowed_protocols: Set[str] = {
            p.strip().upper() for p in self.config.filter_protocols if isinstance(p, str) and p.strip()
        }

    def evaluate(self, alert: Optional[Alert]) -> FilterDecision:
        """
        Evaluates whether an Alert passes all configured filters.

        Policy:
        1. Reject None alerts safely.
        2. Suppress if alert.sid is in suppressed_sids (TC05).
        3. Drop if alert.severity rank is below config.min_severity (TC04).
        4. If optional allowlists (filter_src_ips, filter_dst_ips, filter_protocols)
           are non-empty, require the alert to match them.

        Args:
            alert: Standardized Alert object.

        Returns:
            FilterDecision(passed=True/False, reason=...).
        """
        if alert is None:
            return FilterDecision(passed=False, reason="Alert is None")

        if alert.sid in self._suppressed_sids:
            return FilterDecision(
                passed=False,
                reason=f"SID {alert.sid} is suppressed by configuration",
            )

        alert_sev = normalize_severity_label(alert.severity, "LOW")
        alert_rank = SEVERITY_LEVELS.get(alert_sev, 1)
        if alert_rank < self._min_severity_rank:
            return FilterDecision(
                passed=False,
                reason=(
                    f"Severity '{alert_sev}' is below minimum threshold "
                    f"'{self.config.min_severity}'"
                ),
            )

        if self._allowed_src_ips and alert.src_ip not in self._allowed_src_ips:
            return FilterDecision(
                passed=False,
                reason=f"Source IP '{alert.src_ip}' did not match filter_src_ips",
            )

        if self._allowed_dst_ips and alert.dst_ip not in self._allowed_dst_ips:
            return FilterDecision(
                passed=False,
                reason=f"Destination IP '{alert.dst_ip}' did not match filter_dst_ips",
            )

        if self._allowed_protocols:
            proto_candidates = {
                alert.protocol.upper(),
                alert.application_protocol.upper(),
            }
            if not proto_candidates.intersection(self._allowed_protocols):
                return FilterDecision(
                    passed=False,
                    reason=(
                        f"Protocol '{alert.protocol}/{alert.application_protocol}' "
                        "did not match filter_protocols"
                    ),
                )

        return FilterDecision(passed=True, reason="OK")

    def should_keep(self, alert: Optional[Alert]) -> bool:
        """Convenience boolean wrapper around evaluate()."""
        return self.evaluate(alert).passed
