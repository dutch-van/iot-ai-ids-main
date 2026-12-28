"""Windowed analytics queries for /metrics and /traffic/summary endpoints."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from ..database.models import AlertRecord, FlowRecord, PredictionRecord
from ..schemas.common import (
    AttackBucket,
    ClassCount,
    HistogramBin,
    LatencyStats,
    MetricsResponse,
    ProtocolCount,
    SourceCount,
    TrafficBucket,
    TrafficSummaryResponse,
    WindowLiteral,
)

WINDOW_SECONDS: dict[WindowLiteral, int] = {
    "15m": 15 * 60,
    "1h": 60 * 60,
    "6h": 6 * 60 * 60,
    "24h": 24 * 60 * 60,
}
BUCKET_SECONDS: dict[WindowLiteral, int] = {
    "15m": 60,
    "1h": 300,
    "6h": 1800,
    "24h": 3600,
}
OPEN_STATUSES = {"new", "acknowledged"}


def _percentile(values: list[float], pct: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = int(round((pct / 100.0) * (len(ordered) - 1)))
    return round(ordered[index], 3)


def _floor_bucket(ts: datetime, bucket_seconds: int) -> datetime:
    utc_ts = ts if ts.tzinfo else ts.replace(tzinfo=UTC)
    epoch = int(utc_ts.timestamp())
    floored = epoch - (epoch % bucket_seconds)
    return datetime.fromtimestamp(floored, tz=UTC)


def build_metrics(session: Session, window: WindowLiteral = "1h") -> MetricsResponse:
    """Compute flow, alert, class, latency, and confidence metrics for a time window."""
    cutoff = datetime.now(UTC) - timedelta(seconds=WINDOW_SECONDS[window])
    predictions = session.scalars(
        select(PredictionRecord).where(PredictionRecord.created_at >= cutoff)
    ).all()
    alerts = session.scalars(
        select(AlertRecord).where(AlertRecord.created_at >= cutoff)
    ).all()

    total_flows = len(predictions)
    malicious_flows = sum(1 for item in predictions if item.is_attack)
    benign_flows = total_flows - malicious_flows

    class_counts = Counter(item.predicted_class for item in predictions)
    class_distribution = [
        ClassCount(**{"class": name, "count": count})
        for name, count in sorted(class_counts.items(), key=lambda pair: (-pair[1], pair[0]))
    ]

    latencies = [item.inference_latency_ms for item in predictions]
    latency_stats = LatencyStats(
        median=_percentile(latencies, 50.0),
        p95=_percentile(latencies, 95.0),
    )

    bins = [0] * 10
    for item in predictions:
        idx = min(9, max(0, int(item.confidence * 10)))
        bins[idx] += 1
    histogram = [
        HistogramBin(**{"from": round(i * 0.1, 1), "to": round((i + 1) * 0.1, 1), "count": count})
        for i, count in enumerate(bins)
    ]

    open_alerts = [item for item in alerts if item.status in OPEN_STATUSES]
    open_by_severity = dict(Counter(item.severity for item in open_alerts))
    alerts_by_status = dict(Counter(item.status for item in alerts))

    return MetricsResponse(
        window=window,
        total_flows=total_flows,
        benign_flows=benign_flows,
        malicious_flows=malicious_flows,
        total_alerts=len(alerts),
        open_alerts=len(open_alerts),
        open_alerts_by_severity=open_by_severity,
        alerts_by_status=alerts_by_status,
        class_distribution=class_distribution,
        inference_latency_ms=latency_stats,
        confidence_histogram=histogram,
    )


def build_traffic_summary(session: Session, window: WindowLiteral = "1h") -> TrafficSummaryResponse:
    """Compute time-bucketed traffic timelines, protocol counts, and top sources."""
    bucket_secs = BUCKET_SECONDS[window]
    cutoff = datetime.now(UTC) - timedelta(seconds=WINDOW_SECONDS[window])
    predictions = session.scalars(
        select(PredictionRecord)
        .options(joinedload(PredictionRecord.flow))
        .where(PredictionRecord.created_at >= cutoff)
    ).all()

    timeline_map: dict[datetime, dict[str, int]] = defaultdict(
        lambda: {"benign": 0, "malicious": 0, "packets": 0, "bytes": 0}
    )
    attack_map: dict[tuple[datetime, str], int] = defaultdict(int)
    protocol_counts: Counter[str] = Counter()
    source_stats: dict[tuple[str | None, str | None], dict[str, int]] = defaultdict(
        lambda: {"flows": 0, "malicious": 0}
    )

    for pred in predictions:
        flow: FlowRecord | None = pred.flow
        bucket = _floor_bucket(pred.created_at, bucket_secs)
        entry = timeline_map[bucket]
        if pred.is_attack:
            entry["malicious"] += 1
            attack_map[(bucket, pred.predicted_class)] += 1
        else:
            entry["benign"] += 1

        if flow is not None:
            entry["packets"] += flow.packets
            entry["bytes"] += flow.bytes
            protocol_counts[flow.protocol] += 1
            src = flow.source_metadata
            key = (src.get("device_id"), src.get("ip"))
            source_stats[key]["flows"] += 1
            if pred.is_attack:
                source_stats[key]["malicious"] += 1

    timeline = [
        TrafficBucket(start=start, **vals)
        for start, vals in sorted(timeline_map.items(), key=lambda pair: pair[0])
    ]
    attack_timeline = [
        AttackBucket(start=start, attack_family=family, count=count)
        for (start, family), count in sorted(attack_map.items(), key=lambda pair: (pair[0][0], pair[0][1]))
    ]
    protocols = [
        ProtocolCount(protocol=proto, flows=count)
        for proto, count in protocol_counts.most_common()
    ]
    top_sources = [
        SourceCount(device_id=device_id, ip=ip, flows=vals["flows"], malicious=vals["malicious"])
        for (device_id, ip), vals in sorted(
            source_stats.items(),
            key=lambda pair: (-pair[1]["malicious"], -pair[1]["flows"]),
        )[:10]
    ]

    return TrafficSummaryResponse(
        window=window,
        bucket_seconds=bucket_secs,
        timeline=timeline,
        attack_timeline=attack_timeline,
        protocols=protocols,
        top_sources=top_sources,
    )
