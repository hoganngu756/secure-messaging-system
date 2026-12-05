"""Pool of endpoints a session may migrate between."""

import random
from collections.abc import Callable, Sequence
from typing import Any

from common.constants import Endpoint

_fallback = random.Random()


class EndpointPool:
    """A fixed set of candidate endpoints."""

    def __init__(self, endpoints: Sequence[Endpoint]) -> None:
        self.endpoints = list(endpoints)

    @classmethod
    def from_config(cls, config: dict[str, Any]) -> "EndpointPool":
        """Return the pool listed in config mtd.endpoint_pool."""
        return cls([(entry["host"], entry["port"]) for entry in config["mtd"]["endpoint_pool"]])

    def __contains__(self, endpoint: object) -> bool:
        return endpoint in self.endpoints

    def pick(
        self,
        exclude: Endpoint | None = None,
        random_bytes: Callable[[int], bytes] | None = None,
    ) -> Endpoint:
        """Return an endpoint chosen uniformly at random, never ``exclude``.

        ``random_bytes(n)`` supplies the randomness; sessions pass the whitened
        PRNG so the choice cannot be predicted from earlier choices. Without it
        the standard PRNG is used. Raises ValueError if no endpoint is eligible.
        """
        eligible = [endpoint for endpoint in self.endpoints if endpoint != exclude]
        if not eligible:
            raise ValueError("no endpoint in the pool is eligible")
        if random_bytes is None:
            return _fallback.choice(eligible)
        # Rejection sampling keeps the choice uniform.
        limit = (2**32 // len(eligible)) * len(eligible)
        while True:
            value = int.from_bytes(random_bytes(4), "big")
            if value < limit:
                return eligible[value % len(eligible)]
