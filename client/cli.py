# Owner: Person A (server side)
"""Command-line client. Run with ``python -m client.cli --user U --key PATH``."""

import argparse

COMMANDS = ("list", "chat", "accept", "decline", "send", "close", "quit")
"""Interactive commands to support:

list              show idle users
chat <user>       request a chat
accept <user>     accept an incoming request
decline <user>    decline an incoming request
send <text>       send a message to the peer
close             end the current session
quit              log out and exit
"""


def build_parser() -> argparse.ArgumentParser:
    """Return the parser for the client's command-line arguments."""
    parser = argparse.ArgumentParser(prog="client.cli", description="Secure chat client")
    parser.add_argument("--user", required=True, help="user ID")
    parser.add_argument("--key", required=True, help="path to the user's RSA private key (PEM)")
    return parser


def main(argv: list[str] | None = None) -> None:
    """Parse arguments, log in and run the interactive command loop."""
    build_parser().parse_args(argv)
    raise NotImplementedError


if __name__ == "__main__":
    main()
