"""
Alert Aggregation Module (Bài tập 4 - Mục 2.2).
Groups repeated alerts sharing the same key (sid, src_ip, dst_ip) within a configurable
time window to prevent alert flooding while preserving first_seen, last_seen, and count.
"""

from dataclasses import replace
from typing import Dict, Iterable, List, Optional, Tuple

from .config import AlertConfig, SEVERITY_LEVELS, normalize_severity_label
from .models import Alert


AggregationKey = Tuple[int, str, str]


class AlertAggregator:
    """
    Stateful time-window aggregator for standardized Alert objects.

    Supports both:
    - Streaming mode: call add(alert) per event (returns any finalized groups whose window expired),
      then call flush() when the stream ends.
    - Batch mode: call aggregate_batch(alerts) to process and flush a collection at once.
    """

    def __init__(self, config: Optional[AlertConfig] = None):
        """
        Args:
            config: Centralized AlertConfig controlling aggregation_enabled and aggregation_window_seconds.
        """
        self.config = config or AlertConfig()
        self._active_groups: Dict[AggregationKey, Alert] = {}

    @staticmethod
    def make_key(alert: Alert) -> AggregationKey:
        """Builds the minimum required aggregation key: (sid, src_ip, dst_ip)."""
        return (alert.sid, alert.src_ip, alert.dst_ip)

    @property
    def active_groups_count(self) -> int:
        """Number of alert groups currently open in memory."""
        return len(self._active_groups)

    def _is_within_window(self, group: Alert, incoming: Alert) -> bool:
        """
        Checks whether an incoming alert belongs to an active group's time window.
        Window is anchored at group.first_seen so sustained floods still emit bounded groups.
        """
        delta = incoming.timestamp - group.first_seen
        return 0.0 <= delta <= self.config.aggregation_window_seconds

    @staticmethod
    def _merge_into_group(group: Alert, incoming: Alert) -> None:
        """Updates an active group's count, time bounds, and highest severity in place."""
        group.count += max(1, incoming.count)
        group.first_seen = min(group.first_seen, incoming.first_seen)
        group.last_seen = max(group.last_seen, incoming.last_seen)

        # Keep the latest timestamp_iso if incoming is newer
        if incoming.timestamp >= group.timestamp and incoming.timestamp_iso:
            group.timestamp = incoming.timestamp
            group.timestamp_iso = incoming.timestamp_iso

        # Escalate severity if incoming has a higher severity level
        cur_rank = SEVERITY_LEVELS.get(normalize_severity_label(group.severity, "LOW"), 1)
        inc_rank = SEVERITY_LEVELS.get(normalize_severity_label(incoming.severity, "LOW"), 1)
        if inc_rank > cur_rank:
            group.severity = normalize_severity_label(incoming.severity, group.severity)

    def add(self, alert: Optional[Alert]) -> List[Alert]:
        """
        Adds a single Alert to the aggregator.

        Args:
            alert: Standardized Alert object (already passed through AlertFilter).

        Returns:
            List of finalized Alert objects ready to be persisted/emitted.
            - If aggregation is disabled: returns [alert] immediately.
            - If incoming falls outside an existing group's window: finalizes and returns
              the old group, then starts a new group with the incoming alert.
            - If incoming is merged into an active group: returns [] until window expires or flush().
        """
        if alert is None:
            return []

        if not self.config.aggregation_enabled:
            return [alert]

        key = self.make_key(alert)
        existing = self._active_groups.get(key)

        if existing is None:
            self._active_groups[key] = replace(
                alert,
                validation_notes=list(alert.validation_notes),
            )
            return []

        if self._is_within_window(existing, alert):
            self._merge_into_group(existing, alert)
            return []

        # Incoming alert is outside the active window: finalize old group, open a new one (TC08)
        self._active_groups[key] = replace(
            alert,
            validation_notes=list(alert.validation_notes),
        )
        return [existing]

    def flush(self) -> List[Alert]:
        """
        Finalizes and returns all remaining active alert groups, clearing internal state.
        Sorted deterministically by (first_seen, alert_id).
        """
        if not self._active_groups:
            return []

        finalized = sorted(
            self._active_groups.values(),
            key=lambda a: (a.first_seen, a.alert_id),
        )
        self._active_groups.clear()
        return finalized

    def aggregate_batch(self, alerts: Iterable[Alert]) -> List[Alert]:
        """
        Convenience method to aggregate a finite collection of alerts and flush all groups.
        """
        emitted: List[Alert] = []
        for alert in alerts:
            emitted.extend(self.add(alert))
        emitted.extend(self.flush())
        emitted.sort(key=lambda a: (a.first_seen, a.alert_id))
        return emitted
