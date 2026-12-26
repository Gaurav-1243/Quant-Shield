"""Anomaly detection for QuantShield telemetry (ThreatGuard).

Only observed telemetry is used. Two independent, explainable detectors are
provided:

``StatisticalDetector``
    Robust z-score (median absolute deviation) over feature vectors of recent
    events. Works from the first few dozen events; no training data is invented.

``IsolationForestDetector``
    scikit-learn Isolation Forest trained on the feature vectors already stored by
    this deployment. It stays disabled until enough real samples exist, and it is
    never presented as a validated detection rate.

The resulting score (0-100) is a *signal*: it raises step-up authentication and
alerts, it is not treated as proof of compromise.
"""

from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass, field
from statistics import median
from typing import Any

FEATURE_NAMES = (
    "events_last_15m",
    "distinct_types_last_15m",
    "failure_ratio",
    "high_severity_ratio",
    "off_hours",
    "distinct_sources_15m",
)

_SEVERITY_WEIGHT = {"info": 0.0, "low": 0.25, "medium": 0.5, "high": 0.75, "critical": 1.0}
MIN_STATISTICAL_SAMPLES = 8
MIN_FOREST_SAMPLES = 50


def features_from_window(
    *,
    total_events: int,
    distinct_types: int,
    failures: int,
    high_severity: int,
    hour_local: int,
    distinct_sources: int,
) -> list[float]:
    def ratio(part: int) -> float:
        return round(part / total_events, 4) if total_events else 0.0

    return [
        float(total_events),
        float(distinct_types),
        ratio(failures),
        ratio(high_severity),
        1.0 if hour_local < 6 or hour_local >= 22 else 0.0,
        float(distinct_sources),
    ]


@dataclass
class AnomalyResult:
    score: float
    method: str
    explainable_features: dict[str, float] = field(default_factory=dict)
    note: str = ""

    @property
    def is_anomalous(self) -> bool:
        return self.score >= 70.0

    def as_dict(self) -> dict[str, Any]:
        return {
            "score": round(self.score, 2),
            "method": self.method,
            "features": self.explainable_features,
            "note": self.note,
            "is_anomalous": self.is_anomalous,
        }


class StatisticalDetector:
    """Robust z-score detector using the median absolute deviation."""

    def __init__(self, window: int = 200) -> None:
        self.history: deque[list[float]] = deque(maxlen=window)

    def observe(self, features: list[float]) -> None:
        self.history.append(list(features))

    @property
    def samples(self) -> int:
        return len(self.history)

    def score(self, features: list[float]) -> AnomalyResult:
        if self.samples < MIN_STATISTICAL_SAMPLES:
            self.observe(features)
            return AnomalyResult(
                score=0.0,
                method="statistical-mad",
                explainable_features=dict(zip(FEATURE_NAMES, features, strict=True)),
                note=f"learning baseline ({self.samples}/{MIN_STATISTICAL_SAMPLES} samples)",
            )
        deviations: list[float] = []
        explanation: dict[str, float] = {}
        for idx, value in enumerate(features):
            column = [row[idx] for row in self.history]
            med = median(column)
            mad = median([abs(v - med) for v in column]) or 1e-6
            z = 0.6745 * (value - med) / mad
            deviations.append(abs(z))
            explanation[FEATURE_NAMES[idx]] = round(z, 3)
        # A single strong deviation or a broad moderate deviation both matter.
        strongest = max(deviations) if deviations else 0.0
        broad = sum(1 for d in deviations if d > 2.5) / max(len(deviations), 1)
        raw = 100.0 * (1.0 - math.exp(-(strongest / 6.0) - broad))
        result = AnomalyResult(
            score=min(raw, 100.0),
            method="statistical-mad",
            explainable_features=explanation,
            note=(
                f"strongest deviation {strongest:.2f} robust-sigma across {self.samples} reference events"
            ),
        )
        self.observe(features)
        return result


class IsolationForestDetector:
    """Isolation Forest over observed feature vectors (optional capability)."""

    def __init__(self, window: int = 1000) -> None:
        self.history: deque[list[float]] = deque(maxlen=window)
        self._model = None
        self._trained_at = 0

    @property
    def available(self) -> bool:
        try:
            import sklearn  # noqa: F401

            return True
        except Exception:
            return False

    @property
    def samples(self) -> int:
        return len(self.history)

    def observe(self, features: list[float]) -> None:
        self.history.append(list(features))

    def _train(self) -> None:
        from sklearn.ensemble import IsolationForest

        self._model = IsolationForest(n_estimators=100, contamination="auto", random_state=42)
        self._model.fit(list(self.history))
        self._trained_at = len(self.history)

    def score(self, features: list[float]) -> AnomalyResult:
        if not self.available:
            return AnomalyResult(0.0, "isolation-forest", {}, "scikit-learn not installed")
        features = [float(f) for f in features]
        if self.samples >= MIN_FOREST_SAMPLES and (self._model is None or self.samples - self._trained_at >= 25):
            self._train()
        if self._model is None:
            self.observe(features)
            return AnomalyResult(
                0.0,
                "isolation-forest",
                dict(zip(FEATURE_NAMES, features, strict=True)),
                f"waiting for {MIN_FOREST_SAMPLES} observed events ({self.samples} so far)",
            )
        decision = float(self._model.decision_function([features])[0])
        # decision_function ~0.5 inliers .. negative outliers; map to 0-100.
        score = max(0.0, min(100.0, (0.15 - decision) * 250.0))
        self.observe(features)
        return AnomalyResult(
            score,
            "isolation-forest",
            dict(zip(FEATURE_NAMES, features, strict=True)),
            f"isolated with decision_function={decision:.3f} over {self._trained_at} training samples",
        )


class AnomalyEngine:
    """Combines both detectors and reports which one drove the score."""

    def __init__(self) -> None:
        self.statistical = StatisticalDetector()
        self.forest = IsolationForestDetector()

    def evaluate(self, features: list[float]) -> AnomalyResult:
        stat = self.statistical.score(features)
        forest = self.forest.score(features)
        if forest.score > stat.score:
            forest.note = f"combined: statistical={stat.score:.1f}; {forest.note}"
            return forest
        stat.note = f"combined: isolation-forest={forest.score:.1f}; {stat.note}"
        return stat
