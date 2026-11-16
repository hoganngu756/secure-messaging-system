"""Endpoint pool and migration procedure.

Mover: bind E' from pool -> MIG_REQ(e+1, E', nonce) -> MIG_ACK -> ratchet keys ->
peer connects to E' with RESUME proof -> RESUME_OK -> retransmit missed -> close old listener.
Failure (5 s) leaves old endpoint and epoch unchanged.
"""
import time
import config


class EndpointPool:
    def __init__(self, rng, pool=None):
        self.rng, self.pool = rng, list(pool or config.ENDPOINT_POOL)

    def pick(self, exclude=None):
        choices = [e for e in self.pool if e != exclude]
        return choices[self.rng.randint(0, len(choices))]


class MigrationGuard:
    """Cooldown + per-minute cap against forced migrations."""

    def __init__(self):
        self.history: list[float] = []

    def allowed(self) -> bool:
        now = time.time()
        self.history = [t for t in self.history if now - t < 60]
        if self.history and now - self.history[-1] < config.MIGRATION_COOLDOWN:
            return False
        return len(self.history) < config.MIGRATION_MAX_PER_MIN

    def record(self):
        self.history.append(time.time())


def migrate(session, pool, guard):
    raise NotImplementedError


def resume(session, new_endpoint):
    raise NotImplementedError
