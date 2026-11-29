# Owner: Person B (peer side + MTD)
"""Pool of endpoints a session may migrate between."""

from collections.abc import Sequence

from common.constants import Endpoint


class EndpointPool:
    """A fixed set of candidate endpoints."""

    def __init__(self, endpoints: Sequence[Endpoint]) -> None:
        self.endpoints = list(endpoints)

    def pick(self, exclude: Endpoint | None = None) -> Endpoint:
        """Return an endpoint chosen uniformly at random, never ``exclude``.

        Raises ValueError if no endpoint is eligible.
        """
        raise NotImplementedError
