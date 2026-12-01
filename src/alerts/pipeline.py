"""
Alert Pipeline Orchestrator (Bài tập 4 - Mục 2 & Mục 4).
Connects AlertManager -> AlertFilter -> AlertAggregator -> AlertRepository
into a single cohesive flow usable by both ParsingPipeline and standalone scripts/tests.
"""

from typing import Any, Dict, Iterable, List, Optional

from .aggregator import AlertAggregator
from .config import AlertConfig
from .filter import AlertFilter
from .manager import AlertManager
from .models import Alert
from .repository import BaseAlertRepository, create_alert_repository


class AlertPipeline:
    """
    End-to-end Alert processing stage:
    DetectionEvent -> Validation & Severity -> Filtering -> Time-Window Aggregation -> Persistent Repository.
    """

    def __init__(
        self,
        config: Optional[AlertConfig] = None,
        repository: Optional[BaseAlertRepository] = None,
    ):
        self.config = config or AlertConfig()
        self.manager = AlertManager(self.config)
        self.filter = AlertFilter(self.config)
        self.aggregator = AlertAggregator(self.config)
        self.repository = repository or create_alert_repository(self.config)

        # Observability counters
        self.events_received: int = 0
        self.events_rejected: int = 0
        self.events_partial: int = 0
        self.events_filtered: int = 0
        self.alerts_persisted: int = 0

    def process_detection_event(self, event: Any) -> List[Alert]:
        """
        Processes a single DetectionEvent (object or dict) through validation,
        filtering, aggregation, and persists any finalized alerts immediately.
        """
        self.events_received += 1
        result = self.manager.process_event(event)
        if not result.is_accepted or result.alert is None:
            self.events_rejected += 1
            return []

        if result.status == "partial":
            self.events_partial += 1

        decision = self.filter.evaluate(result.alert)
        if not decision.passed:
            self.events_filtered += 1
            return []

        finalized = self.aggregator.add(result.alert)
        if finalized:
            self.alerts_persisted += self.repository.save_many(finalized)
        return finalized

    def flush(self) -> List[Alert]:
        """
        Flushes all remaining active aggregation groups and persists them to the repository.
        """
        finalized = self.aggregator.flush()
        if finalized:
            self.alerts_persisted += self.repository.save_many(finalized)
        return finalized

    def process_batch(self, events: Iterable[Any]) -> List[Alert]:
        """Convenience method to process a finite iterable of DetectionEvents and flush."""
        all_emitted: List[Alert] = []
        for ev in events:
            all_emitted.extend(self.process_detection_event(ev))
        all_emitted.extend(self.flush())
        return all_emitted

    def get_metrics(self) -> Dict[str, int]:
        return {
            "events_received": self.events_received,
            "events_rejected": self.events_rejected,
            "events_partial": self.events_partial,
            "events_filtered": self.events_filtered,
            "alerts_persisted": self.alerts_persisted,
            "active_groups": self.aggregator.active_groups_count,
        }
