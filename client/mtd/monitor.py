"""Risk score computed from traffic features, used to trigger migration.

What is measured, at the endpoint a session is exposed on, per window:

  new_connections        connections accepted
  unfinished_handshakes  unauthenticated connections still open at the window's end
  failed_checks          connections or records rejected (bad tag, wrong epoch,
                         garbage, no valid record within the deadline)
  accept_queue_fill      open unauthenticated connections / the cap on them
  message_rate           DATA records received on the session

In a quiet chat the only connection to an endpoint is the peer's RESUME after a
migration, so the first four stay near zero. A flood of connections, slow or
half-open connections and injected records all raise them; a burst of
legitimate chatting raises only message_rate, which carries a small weight.
"""

import math
import threading
from collections import deque
from typing import Any

FEATURES = (
    "new_connections",        # new connections per second
    "unfinished_handshakes",
    "failed_checks",
    "accept_queue_fill",
    "message_rate",
)

FLOORS = {
    "new_connections": 1.0,
    "unfinished_handshakes": 1.0,
    "failed_checks": 1.0,
    "accept_queue_fill": 0.1,
    "message_rate": 3.0,
}
"""Smallest standard deviation used per feature.

With a quiet baseline the measured deviation is near zero, and any value at all
would count as extreme. The floor sets how big a change has to be to matter:
one stray connection scores 1/3, a dozen score 1.
"""

ALPHA = 0.1
"""Weight of a new window in the running mean and variance."""
SPREAD = 3.0
"""A value this many (floored) standard deviations above the mean scores 1."""


def level(risk: float, config: dict[str, Any]) -> str:
    """Return "normal", "elevated" or "high" for a risk value."""
    if risk >= config["risk"]["t_high"]:
        return "high"
    if risk >= config["risk"]["t_mid"]:
        return "elevated"
    return "normal"


class RiskMonitor:
    """Scores one time window at a time.

    Each feature keeps a running mean and standard deviation. A window's value is
    mapped to a score in 0..1 according to how far it is above the mean, and the
    risk R is the weighted sum of the scores (config risk.weights).

    The statistics learn only from windows below t_mid, so a sustained attack
    does not become the new normal. Thread safe.
    """

    def __init__(self, config: dict[str, Any]) -> None:
        self.config = config
        risk = config["risk"]
        self.weights = {name: float(risk["weights"].get(name, 0.0)) for name in FEATURES}
        self.t_mid = float(risk["t_mid"])
        self.t_high = float(risk["t_high"])
        self.required = int(risk.get("high_windows_required", 2))
        self._lock = threading.Lock()
        self._window = dict.fromkeys(FEATURES, 0.0)
        self._mean = dict.fromkeys(FEATURES, 0.0)
        self._var = dict.fromkeys(FEATURES, 0.0)
        self._recent: deque[float] = deque(maxlen=max(self.required, 1))
        self.last_risk = 0.0
        self.last_values: dict[str, float] = dict(self._window)
        self.last_scores: dict[str, float] = dict(self._window)

    def record(self, feature: str, value: float) -> None:
        """Add an observation to the current window.

        Raises ValueError if ``feature`` is not in FEATURES.
        """
        if feature not in FEATURES:
            raise ValueError(f"unknown feature {feature!r}")
        with self._lock:
            self._window[feature] += value

    def score(self, feature: str, value: float) -> float:
        """Return the 0..1 score of ``value`` against the feature's statistics."""
        std = max(math.sqrt(self._var[feature]), FLOORS[feature])
        z = (value - self._mean[feature]) / std
        return min(1.0, max(0.0, z / SPREAD))

    def end_window(self) -> float:
        """Close the window, update the statistics and return R in 0..1."""
        with self._lock:
            values, self._window = self._window, dict.fromkeys(FEATURES, 0.0)
            scores = {name: self.score(name, values[name]) for name in FEATURES}
            total = sum(self.weights.values()) or 1.0
            risk = sum(self.weights[name] * scores[name] for name in FEATURES) / max(total, 1.0)
            if risk < self.t_mid:
                for name in FEATURES:
                    delta = values[name] - self._mean[name]
                    self._mean[name] += ALPHA * delta
                    self._var[name] = (1 - ALPHA) * (self._var[name] + ALPHA * delta * delta)
            self._recent.append(risk)
            self.last_risk, self.last_values, self.last_scores = risk, values, scores
            return risk

    def should_migrate(self) -> bool:
        """Return True if R exceeded t_high in each of the last 2 windows."""
        with self._lock:
            return len(self._recent) >= self.required and all(
                risk > self.t_high for risk in list(self._recent)[-self.required:]
            )

    def reset_recent(self) -> None:
        """Forget recent risk values, so one burst triggers one migration."""
        with self._lock:
            self._recent.clear()
