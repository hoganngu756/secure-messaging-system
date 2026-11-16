"""Risk monitor: per-second features -> z-scores -> [0,1] scores -> weighted sum R."""
import math
import config


class Feature:
    """Running mean/std from normal windows only."""

    def __init__(self):
        self.n, self.mean, self.m2 = 0, 0.0, 0.0

    def update(self, x):
        self.n += 1
        d = x - self.mean
        self.mean += d / self.n
        self.m2 += d * (x - self.mean)

    def score(self, x) -> float:
        if self.n < 5:
            return 0.0
        std = max(math.sqrt(self.m2 / self.n), 1e-6)
        z = (x - self.mean) / std
        return min(max(z / 6.0, 0.0), 1.0)  # TODO: tune mapping


class RiskMonitor:
    def __init__(self):
        self.features = {k: Feature() for k in config.RISK_WEIGHTS}
        self.high_streak = 0

    def observe(self, window: dict) -> tuple[float, str]:
        """window: feature -> value for the last second. Returns (R, 'low'|'mid'|'high')."""
        r = sum(config.RISK_WEIGHTS[k] * self.features[k].score(v) for k, v in window.items())
        if r < config.T_MID:
            for k, v in window.items():
                self.features[k].update(v)  # only normal windows train the baseline
        self.high_streak = self.high_streak + 1 if r > config.T_HIGH else 0
        if self.high_streak >= config.T_HIGH_WINDOWS:
            return r, "high"
        return r, "mid" if r >= config.T_MID else "low"
