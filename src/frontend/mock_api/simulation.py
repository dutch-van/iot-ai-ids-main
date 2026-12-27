"""In-memory traffic simulation behind the mock API.

It invents flow records only. No packets are generated and nothing touches the
network, so it is safe to run outside the lab.
"""

from __future__ import annotations

import random
import uuid
from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from .sample_model import (
    BENIGN,
    FAMILIES,
    MODEL_VERSION,
    SCHEMA_VERSION,
    explanation_for,
    features_for,
)

WINDOWS = {"15m": (15, 1), "1h": (60, 1), "6h": (360, 5), "24h": (1440, 20)}  # minutes, bucket size
SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
BASE_SEVERITY = {
    "DDoS": "critical",
    "Mirai": "critical",
    "DoS": "high",
    "Brute force": "high",
    "Web-based": "medium",
    "Spoofing": "medium",
    "Reconnaissance": "low",
}
FAMILY_WEIGHTS = {
    "DDoS": 5,
    "DoS": 4,
    "Reconnaissance": 6,
    "Mirai": 3,
    "Spoofing": 2,
    "Brute force": 2,
    "Web-based": 2,
}
INTENSITY = {  # malicious flows per minute during a burst
    "DDoS": 260,
    "DoS": 170,
    "Mirai": 140,
    "Reconnaissance": 60,
    "Spoofing": 30,
    "Brute force": 40,
    "Web-based": 22,
}
DEVICES = {
    "iot-temp-01": "172.20.0.11",
    "iot-temp-02": "172.20.0.12",
    "iot-motion-01": "172.20.0.21",
    "iot-camera-01": "172.20.0.31",
    "iot-plug-01": "172.20.0.41",
    "iot-lock-01": "172.20.0.51",
}
SERVERS = {"mqtt-broker": ("172.20.0.2", 1883), "lab-web": ("172.20.0.3", 80), "lab-ssh": ("172.20.0.4", 22)}
ATTACKERS = {"lab-attacker-01": "172.20.0.201", "lab-attacker-02": "172.20.0.202"}
TARGET = {"Web-based": "lab-web", "Brute force": "lab-ssh"}
PROTOCOL = {"Web-based": "TCP", "Brute force": "TCP", "DDoS": "UDP", "Mirai": "UDP", "Spoofing": "ARP"}


@dataclass
class Minute:
    start: datetime
    benign: int = 0
    attacks: Counter = field(default_factory=Counter)
    packets: int = 0
    bytes: int = 0
    protocols: Counter = field(default_factory=Counter)
    sources: Counter = field(default_factory=Counter)
    bad_sources: Counter = field(default_factory=Counter)

    @property
    def malicious(self) -> int:
        return sum(self.attacks.values())


def iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Simulation:
    def __init__(self, seed: int = 11, now: datetime | None = None):
        self.rng = random.Random(seed)
        self.started_at = datetime.now(UTC)
        self.minutes: deque[Minute] = deque(maxlen=1441)
        self.alerts: dict[str, dict] = {}
        self.confidence = Counter()
        self.latencies: deque[float] = deque(maxlen=500)
        self._flow_number = 0
        self._burst: tuple[str, str, int] | None = None  # family, attacker, seconds left
        self._quiet_seconds = 12
        self._build_history(now or datetime.now(UTC))

    # History ---------------------------------------------------------------

    def _build_history(self, now: datetime) -> None:
        current = now.replace(second=0, microsecond=0)
        burst_left, family, attacker = 0, "", ""
        for age in range(1440, 0, -1):
            minute = Minute(current - timedelta(minutes=age))
            working_hours = 1.25 if 8 <= minute.start.hour < 20 else 0.9
            self._count_benign(minute, int(self.rng.gauss(150, 14) * working_hours))
            if burst_left == 0 and self.rng.random() < 0.035:
                family = self.rng.choices(FAMILIES, [FAMILY_WEIGHTS[f] for f in FAMILIES])[0]
                attacker = self.rng.choice(list(ATTACKERS))
                burst_left = self.rng.randint(2, 9)
                self._open_alert(family, attacker, minute.start + timedelta(seconds=self.rng.randint(2, 50)), age)
            if burst_left:
                count = max(3, int(INTENSITY[family] * self.rng.uniform(0.55, 1.2)))
                self._count_attack(minute, family, attacker, count)
                burst_left -= 1
            self.minutes.append(minute)
        self.minutes.append(Minute(current))

    def _count_benign(self, minute: Minute, count: int) -> None:
        minute.benign += count
        packets = count * self.rng.randint(8, 12)
        minute.packets += packets
        minute.bytes += packets * self.rng.randint(150, 240)
        minute.protocols.update({"MQTT": round(count * 0.62), "TCP": round(count * 0.2), "UDP": round(count * 0.13)})
        minute.protocols["ARP"] += count - round(count * 0.62) - round(count * 0.2) - round(count * 0.13)
        weights = [5, 5, 3, 7, 2, 1]
        for device, weight in zip(DEVICES, weights, strict=True):
            minute.sources[device] += round(count * weight / sum(weights))

    def _count_attack(self, minute: Minute, family: str, attacker: str, count: int) -> None:
        minute.attacks[family] += count
        packets = count * self.rng.randint(14, 60)
        minute.packets += packets
        minute.bytes += packets * self.rng.randint(60, 420)
        minute.protocols[PROTOCOL.get(family, "TCP")] += count
        minute.sources[attacker] += count
        minute.bad_sources[attacker] += count

    # Records ---------------------------------------------------------------

    def _next_flow_id(self) -> str:
        self._flow_number += 1
        return f"flow-{self._flow_number:06d}"

    def _confidence(self, attack: bool) -> float:
        value = self.rng.betavariate(14, 1.6) if attack else self.rng.betavariate(22, 1.2)
        value = round(max(0.5, value), 3)
        self.confidence[min(9, int(value * 10))] += 1
        return value

    def _open_alert(self, family: str, attacker: str, created: datetime, age_minutes: int = 0) -> dict:
        features = features_for(family, self.rng)
        target = TARGET.get(family, "mqtt-broker")
        target_ip, target_port = SERVERS[target]
        severity = BASE_SEVERITY[family]
        if self.rng.random() < 0.25:  # operational context can raise or lower the base severity
            names = list(SEVERITY_ORDER)
            step = self.rng.choice([-1, 1])
            severity = names[max(0, min(3, names.index(severity) + step))]
        flow_id, prediction_id = self._next_flow_id(), f"pred-{uuid.UUID(int=self.rng.getrandbits(128)).hex[:8]}"
        alert_id = f"alert-{len(self.alerts) + 1:04d}"
        confidence = self._confidence(True)
        latency = round(self.rng.uniform(4, 19), 1)
        source = {"device_id": attacker, "ip": ATTACKERS[attacker], "port": self.rng.randint(32768, 60999)}
        destination = {"device_id": target, "ip": target_ip, "port": target_port}
        alert = {
            "alert_id": alert_id,
            "prediction_id": prediction_id,
            "flow_id": flow_id,
            "severity": severity,
            "attack_family": family,
            "status": "new",
            "description": f"{family} traffic from {attacker} towards {target}.",
            "created_at": iso(created),
            "updated_at": iso(created),
            "source_device": attacker,
            "source_ip": source["ip"],
            "dest_device": target,
            "dest_ip": target_ip,
            "confidence": confidence,
            "model_version": MODEL_VERSION,
            "prediction": {
                "prediction_id": prediction_id,
                "flow_id": flow_id,
                "predicted_class": family,
                "is_attack": True,
                "confidence": confidence,
                "model_version": MODEL_VERSION,
                "inference_latency_ms": latency,
            },
            "flow": {
                "schema_version": SCHEMA_VERSION,
                "flow_id": flow_id,
                "timestamp": iso(created - timedelta(milliseconds=self.rng.randint(80, 400))),
                "protocol": PROTOCOL.get(family, "TCP"),
                "source": source,
                "destination": destination,
                "features": features,
            },
            "explanation": explanation_for(family, features, self.rng),
            "history": [{"at": iso(created), "status": "new", "by": "alert manager", "note": None}],
        }
        self.alerts[alert_id] = alert
        # Older incidents have usually been handled already.
        if age_minutes > 45 and self.rng.random() < 0.8:
            seen = created + timedelta(minutes=self.rng.randint(1, 9))
            self._record_status(alert, "acknowledged", seen)
            if self.rng.random() < 0.8:
                final = "false_positive" if self.rng.random() < 0.14 else "resolved"
                self._record_status(alert, final, seen + timedelta(minutes=self.rng.randint(3, 30)))
        return alert

    @staticmethod
    def _record_status(alert: dict, status: str, at: datetime, note: str | None = None) -> None:
        alert["status"], alert["updated_at"] = status, iso(at)
        alert["history"].append({"at": iso(at), "status": status, "by": "operator", "note": note})

    def set_status(self, alert_id: str, status: str, note: str | None) -> dict:
        alert = self.alerts[alert_id]
        self._record_status(alert, status, datetime.now(UTC), note)
        return alert

    # Live ------------------------------------------------------------------

    def _current_minute(self, now: datetime) -> Minute:
        start = now.replace(second=0, microsecond=0)
        while self.minutes[-1].start < start:
            self.minutes.append(Minute(self.minutes[-1].start + timedelta(minutes=1)))
        return self.minutes[-1]

    def tick(self) -> list[dict]:
        """Advance one second and return the WebSocket events it produced."""
        now = datetime.now(UTC)
        minute = self._current_minute(now)
        events: list[dict] = []
        if self._burst is None:
            self._quiet_seconds -= 1
            if self._quiet_seconds <= 0:
                family = self.rng.choices(FAMILIES, [FAMILY_WEIGHTS[f] for f in FAMILIES])[0]
                attacker = self.rng.choice(list(ATTACKERS))
                self._burst = (family, attacker, self.rng.randint(6, 14))
                alert = self._open_alert(family, attacker, now)
                events.append(event("alert.created", now, summary(alert)))
        benign, malicious = self.rng.randint(1, 3), 0
        before = (minute.packets, minute.bytes)
        self._count_benign(minute, benign)
        flows = [(BENIGN, *self.rng.choice(list(DEVICES.items()))) for _ in range(benign)]
        if self._burst:
            family, attacker, left = self._burst
            malicious = max(1, round(INTENSITY[family] / 60 * self.rng.uniform(0.7, 1.3)))
            self._count_attack(minute, family, attacker, malicious)
            flows += [(family, attacker, ATTACKERS[attacker])] * malicious
            self._burst = (family, attacker, left - 1) if left > 1 else None
            if self._burst is None:
                self._quiet_seconds = self.rng.randint(18, 45)
        self.rng.shuffle(flows)
        events += [self._prediction_event(now, *flow) for flow in flows]
        rates = {
            "flows_per_second": benign + malicious,
            "malicious_per_second": malicious,
            "packets_per_second": minute.packets - before[0],
            "bytes_per_second": minute.bytes - before[1],
        }
        events.append(event("traffic", now, rates))
        return events

    def _prediction_event(self, now: datetime, predicted: str, device: str, ip: str) -> dict:
        attack = predicted != BENIGN
        target = TARGET.get(predicted, "mqtt-broker")
        latency = round(self.rng.uniform(4, 19), 1)
        self.latencies.append(latency)
        return event(
            "prediction",
            now,
            {
                "prediction_id": f"pred-{self.rng.getrandbits(32):08x}",
                "flow_id": self._next_flow_id(),
                "protocol": PROTOCOL.get(predicted, "TCP")
                if attack
                else self.rng.choice(["MQTT", "MQTT", "TCP", "UDP"]),
                "source_device": device,
                "source_ip": ip,
                "dest_device": target,
                "dest_ip": SERVERS[target][0],
                "predicted_class": predicted,
                "is_attack": attack,
                "confidence": self._confidence(attack),
                "model_version": MODEL_VERSION,
                "inference_latency_ms": latency,
            },
        )

    # Aggregates ------------------------------------------------------------

    def _window(self, window: str) -> tuple[list[Minute], int]:
        length, bucket = WINDOWS[window]
        return list(self.minutes)[-length:], bucket

    def metrics(self, window: str) -> dict:
        minutes, _ = self._window(window)
        since = iso(minutes[0].start)
        alerts = [a for a in self.alerts.values() if a["created_at"] >= since]
        attacks = sum((m.attacks for m in minutes), Counter())
        benign = sum(m.benign for m in minutes)
        latencies = sorted(self.latencies) or [0.0]
        open_alerts = [a for a in alerts if a["status"] in {"new", "acknowledged"}]
        return {
            "window": window,
            "generated_at": iso(datetime.now(UTC)),
            "total_flows": benign + attacks.total(),
            "benign_flows": benign,
            "malicious_flows": attacks.total(),
            "total_alerts": len(alerts),
            "open_alerts": len(open_alerts),
            "open_alerts_by_severity": dict(Counter(a["severity"] for a in open_alerts)),
            "alerts_by_status": dict(Counter(a["status"] for a in alerts)),
            "class_distribution": [{"class": BENIGN, "count": benign}]
            + [{"class": f, "count": n} for f, n in attacks.most_common()],
            "inference_latency_ms": {
                "median": latencies[len(latencies) // 2],
                "p95": latencies[int((len(latencies) - 1) * 0.95)],
            },
            "confidence_histogram": [
                {"from": i / 10, "to": (i + 1) / 10, "count": self.confidence[i]} for i in range(10)
            ],
        }

    def traffic(self, window: str) -> dict:
        minutes, bucket = self._window(window)
        timeline, attack_timeline = [], []
        for i in range(0, len(minutes), bucket):
            group = minutes[i : i + bucket]
            attacks = sum((m.attacks for m in group), Counter())
            start = iso(group[0].start)
            timeline.append(
                {
                    "start": start,
                    "benign": sum(m.benign for m in group),
                    "malicious": attacks.total(),
                    "packets": sum(m.packets for m in group),
                    "bytes": sum(m.bytes for m in group),
                }
            )
            attack_timeline += [
                {"start": start, "attack_family": f, "count": attacks[f]} for f in FAMILIES if attacks[f]
            ]
        sources = sum((m.sources for m in minutes), Counter())
        bad = sum((m.bad_sources for m in minutes), Counter())
        protocols = sum((m.protocols for m in minutes), Counter())
        addresses = DEVICES | ATTACKERS
        return {
            "window": window,
            "bucket_seconds": bucket * 60,
            "timeline": timeline,
            "attack_timeline": attack_timeline,
            "protocols": [{"protocol": p, "flows": n} for p, n in protocols.most_common()],
            "top_sources": [
                {"device_id": d, "ip": addresses[d], "flows": n, "malicious": bad[d]} for d, n in sources.most_common(8)
            ],
        }


def event(kind: str, moment: datetime, data: dict) -> dict:
    return {"type": kind, "timestamp": iso(moment), "data": data}


def summary(alert: dict) -> dict:
    """The list form of an alert: everything except the detail-only objects."""
    return {k: v for k, v in alert.items() if k not in {"prediction", "flow", "explanation", "history"}}
