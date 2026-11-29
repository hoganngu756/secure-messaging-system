# Owner: Person B (peer side + MTD)
"""Risk score computed from traffic features, used to trigger migration."""

from typing import Any

FEATURES = (
    "new_connections",        # new connections per second
    "unfinished_handshakes",
    "failed_checks",
    "accept_queue_fill",
    "message_rate",
)


class RiskMonitor:
    """Scores one time window at a time.

    Each feature keeps a running mean and standard deviation. A window's value is
    mapped to a score in 0..1 according to how far it is above the mean, and the
    risk R is the weighted sum of the scores (config risk.weights).
    """

    def __init__(self, config: dict[str, Any]) -> None:
        self.config = config

    def record(self, feature: str, value: float) -> None:
        """Add an observation to the current window.

        Raises ValueError if ``feature`` is not in FEATURES.
        """
        raise NotImplementedError

    def end_window(self) -> float:
        """Close the window, update the statistics and return R in 0..1."""
        raise NotImplementedError

    def should_migrate(self) -> bool:
        """Return True if R exceeded t_high in each of the last 2 windows."""
        raise NotImplementedError
