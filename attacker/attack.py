# Owner: split. Person A: replay-login, wrong-key. Person B: tamper, replay-record, flood.
"""Demonstration attacks, for use only against our own local deployment.

Run with ``python -m attacker.attack <command> --target host:port``.
"""

import argparse


# Person A
def replay_login(target: str) -> None:
    """Replay a captured login; the server must reject the stale nonce."""
    raise NotImplementedError


# Person A
def wrong_key(target: str) -> None:
    """Log in as a user while signing with another key; it must be rejected."""
    raise NotImplementedError


# Person B
def tamper(target: str) -> None:
    """Modify a record in transit; the receiver must reject its tag."""
    raise NotImplementedError


# Person B
def replay_record(target: str) -> None:
    """Resend a captured record; the receiver must reject its sequence number."""
    raise NotImplementedError


# Person B
def flood(target: str) -> None:
    """Open many connections to raise the risk score and trigger migration."""
    raise NotImplementedError


COMMANDS = {
    "replay-login": replay_login,
    "wrong-key": wrong_key,
    "tamper": tamper,
    "replay-record": replay_record,
    "flood": flood,
}


def build_parser() -> argparse.ArgumentParser:
    """Return the parser with one subcommand per attack."""
    parser = argparse.ArgumentParser(prog="attacker.attack", description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    for name, func in COMMANDS.items():
        sub = subparsers.add_parser(name, help=func.__doc__)
        sub.add_argument("--target", required=True, metavar="host:port")
        sub.set_defaults(func=func)
    return parser


def main(argv: list[str] | None = None) -> None:
    """Parse arguments and run the chosen attack."""
    args = build_parser().parse_args(argv)
    args.func(args.target)


if __name__ == "__main__":
    main()
