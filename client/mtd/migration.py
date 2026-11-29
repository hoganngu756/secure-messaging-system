# Owner: Person B (peer side + MTD)
"""Moving an established session to a new endpoint."""

from typing import Any

from client.mtd.pool import EndpointPool
from client.peer_session import PeerSession


class Migrator:
    """Runs endpoint migrations for one session.

    Protocol, started by one side while the session is ESTABLISHED:
      1. Send MIG_REQ(e+1, E', nonce) inside the session, where E' is a new
         endpoint the sender is listening on.
      2. The peer replies MIG_ACK with its own nonce.
      3. Both ratchet K(e+1) = HMAC(K(e), epoch, both nonces).
      4. The peer connects to E' and sends RESUME (an HMAC proof of K(e+1)).
      5. The sender verifies it and replies RESUME_OK; both switch to the new
         endpoint and epoch.

    If the attempt does not complete within 5 s (migration_attempt_s), the old
    endpoint and epoch are left unchanged.
    """

    def __init__(self, session: PeerSession, pool: EndpointPool, config: dict[str, Any]) -> None:
        self.session = session
        self.pool = pool
        self.config = config

    def migrate(self) -> bool:
        """Start a migration. Return True if the session moved.

        Returns False without sending anything if allowed_now() is False, and
        False with the old endpoint and epoch intact if the attempt fails.
        """
        raise NotImplementedError

    def handle_mig_req(self, payload: bytes) -> None:
        """Act on a received MIG_REQ: validate, ACK, ratchet, connect and RESUME.

        Rejects a request whose epoch is not current + 1, whose endpoint is not
        in the pool, or that arrives when migration is not allowed. On failure
        or timeout the old endpoint and epoch are kept.
        """
        raise NotImplementedError

    def allowed_now(self) -> bool:
        """Return True if rate limits permit a migration now.

        Requires a 10 s cooldown since the last attempt and fewer than
        max_migrations_per_minute in the past 60 s.
        """
        raise NotImplementedError
