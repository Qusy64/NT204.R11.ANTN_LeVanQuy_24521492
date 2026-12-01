"""
Report Generator Module (Bài tập 4 - Mục 3.1 & Mục 4).
Queries AlertRepository for a specified time range and computes summary,
severity, Top-N SID/classtype, Top-N IP, protocol, and timeline statistics.
"""

from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple, Union

from src.alerts.config import AlertConfig, SEVERITY_LEVELS, normalize_severity_label
from src.alerts.models import Alert
from src.alerts.repository import AlertQuery, BaseAlertRepository, parse_time_bound
from .models import RankedStat, SecurityReport, TimeBucketStat


class ReportGenerator:
    """
    Reads persisted alerts from a BaseAlertRepository and builds a SecurityReport.
    Never reads raw packets directly (Mục 3 & Mục 4).
    """

    def __init__(
        self,
        repository: BaseAlertRepository,
        config: Optional[AlertConfig] = None,
    ):
        """
        Args:
            repository: Persistent AlertRepository instance.
            config: Centralized AlertConfig providing default report_top_n.
        """
        self.repository = repository
        self.config = config or AlertConfig()

    @staticmethod
    def _format_epoch(ts: Optional[float]) -> str:
        if ts is None:
            return "N/A"
        try:
            return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        except (OSError, OverflowError, ValueError):
            return str(ts)

    @staticmethod
    def _format_bucket(ts: float, granularity: str) -> str:
        fmt = "%Y-%m-%d %H:%M" if granularity == "minute" else "%Y-%m-%d %H:00"
        try:
            return datetime.fromtimestamp(ts, tz=timezone.utc).strftime(fmt)
        except (OSError, OverflowError, ValueError):
            return "unknown"

    @staticmethod
    def _rank_stats(
        buckets: Dict[str, Tuple[int, int]],
        labels: Optional[Dict[str, str]] = None,
        limit: Optional[int] = None,
    ) -> List[RankedStat]:
        """
        Converts {key: (alert_count, event_count)} into deterministically sorted RankedStat list.
        Sorted by event_count DESC, alert_count DESC, key ASC.
        """
        ranked = [
            RankedStat(
                key=k,
                alerts=v[0],
                count=v[1],
                label=labels.get(k, "") if labels else "",
            )
            for k, v in buckets.items()
        ]
        ranked.sort(key=lambda item: (-item.count, -item.alerts, item.key))
        if limit is not None and limit > 0:
            return ranked[:limit]
        return ranked

    def generate(
        self,
        from_time: Union[float, int, str, None] = None,
        to_time: Union[float, int, str, None] = None,
        top_n: Optional[int] = None,
        time_granularity: str = "hour",
    ) -> SecurityReport:
        """
        Queries AlertRepository for [from_time, to_time] and generates a SecurityReport.
        Returns a valid empty report if no alerts match.
        """
        effective_top_n = max(1, int(top_n)) if top_n is not None else self.config.report_top_n
        granularity = time_granularity.strip().lower() if isinstance(time_granularity, str) else "hour"
        if granularity not in ("hour", "minute"):
            granularity = "hour"

        from_ts = parse_time_bound(from_time)
        to_ts = parse_time_bound(to_time)

        alerts: List[Alert] = self.repository.query(
            AlertQuery(from_time=from_ts, to_time=to_ts)
        )

        # Period display: use explicit bounds if provided, otherwise derive from matched alerts
        if from_ts is not None:
            period_start = self._format_epoch(from_ts)
        elif alerts:
            period_start = self._format_epoch(min(a.first_seen for a in alerts))
        else:
            period_start = "ALL"

        if to_ts is not None:
            period_end = self._format_epoch(to_ts)
        elif alerts:
            period_end = self._format_epoch(max(a.last_seen for a in alerts))
        else:
            period_end = "ALL"

        # Ordered severity keys from highest to lowest
        severity_keys = sorted(
            SEVERITY_LEVELS.keys(),
            key=lambda s: SEVERITY_LEVELS[s],
            reverse=True,
        )
        severity_dist: Dict[str, int] = {k: 0 for k in severity_keys}
        severity_counts: Dict[str, int] = {k: 0 for k in severity_keys}

        sid_buckets: Dict[str, List[int]] = defaultdict(lambda: [0, 0])
        sid_labels: Dict[str, str] = {}
        classtype_buckets: Dict[str, List[int]] = defaultdict(lambda: [0, 0])
        src_buckets: Dict[str, List[int]] = defaultdict(lambda: [0, 0])
        dst_buckets: Dict[str, List[int]] = defaultdict(lambda: [0, 0])
        proto_buckets: Dict[str, List[int]] = defaultdict(lambda: [0, 0])
        app_proto_buckets: Dict[str, List[int]] = defaultdict(lambda: [0, 0])
        time_buckets: Dict[str, List[int]] = defaultdict(lambda: [0, 0])

        total_alerts = len(alerts)
        total_count = 0

        for alert in alerts:
            ev_count = max(1, int(alert.count))
            total_count += ev_count

            sev = normalize_severity_label(alert.severity, "LOW")
            severity_dist[sev] += 1
            severity_counts[sev] += ev_count

            sid_key = str(alert.sid)
            sid_buckets[sid_key][0] += 1
            sid_buckets[sid_key][1] += ev_count
            if sid_key not in sid_labels and alert.msg:
                sid_labels[sid_key] = alert.msg

            ct_key = alert.classtype or "unknown"
            classtype_buckets[ct_key][0] += 1
            classtype_buckets[ct_key][1] += ev_count

            src_buckets[alert.src_ip][0] += 1
            src_buckets[alert.src_ip][1] += ev_count

            dst_buckets[alert.dst_ip][0] += 1
            dst_buckets[alert.dst_ip][1] += ev_count

            p_key = (alert.protocol or "UNKNOWN").upper()
            proto_buckets[p_key][0] += 1
            proto_buckets[p_key][1] += ev_count

            ap_key = (alert.application_protocol or "UNKNOWN").upper()
            app_proto_buckets[ap_key][0] += 1
            app_proto_buckets[ap_key][1] += ev_count

            ts_anchor = alert.first_seen if alert.first_seen > 0 else alert.timestamp
            b_key = self._format_bucket(ts_anchor, granularity)
            time_buckets[b_key][0] += 1
            time_buckets[b_key][1] += ev_count

        timeline = [
            TimeBucketStat(bucket=k, alerts=v[0], count=v[1])
            for k, v in sorted(time_buckets.items(), key=lambda kv: kv[0])
        ]

        return SecurityReport(
            period_start=period_start,
            period_end=period_end,
            total_alerts=total_alerts,
            total_count=total_count,
            severity_distribution=severity_dist,
            severity_event_counts=severity_counts,
            top_sids=self._rank_stats(
                {k: (v[0], v[1]) for k, v in sid_buckets.items()},
                labels=sid_labels,
                limit=effective_top_n,
            ),
            top_classtypes=self._rank_stats(
                {k: (v[0], v[1]) for k, v in classtype_buckets.items()},
                limit=effective_top_n,
            ),
            top_src_ips=self._rank_stats(
                {k: (v[0], v[1]) for k, v in src_buckets.items()},
                limit=effective_top_n,
            ),
            top_dst_ips=self._rank_stats(
                {k: (v[0], v[1]) for k, v in dst_buckets.items()},
                limit=effective_top_n,
            ),
            transport_protocols=self._rank_stats(
                {k: (v[0], v[1]) for k, v in proto_buckets.items()},
            ),
            application_protocols=self._rank_stats(
                {k: (v[0], v[1]) for k, v in app_proto_buckets.items()},
            ),
            timeline=timeline,
            top_n=effective_top_n,
            time_granularity=granularity,
        )
