# Owner: Person A (server side)
"""TCP server: one thread per client. Run with ``python -m server.server``."""

import socket
from typing import Any

from common.constants import Endpoint
from server.state import StateTable


def handle_client(
    conn: socket.socket,
    addr: Endpoint,
    state_table: StateTable,
    config: dict[str, Any],
) -> None:
    """Serve one client: log in, then process server-channel records.

    Catches and logs every error raised while serving this client, so a failure
    here never stops other handlers. Always closes ``conn`` and marks the user
    OFFLINE on exit.
    """
    raise NotImplementedError


def run_server(config: dict[str, Any]) -> None:
    """Listen on config["server"] and start a handle_client thread per connection.

    A failure in one client's handler, or in accepting one connection, must never
    stop the others.
    """
    raise NotImplementedError


def main() -> None:
    """Load the configuration and run the server."""
    raise NotImplementedError


if __name__ == "__main__":
    main()
