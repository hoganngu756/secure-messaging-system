"""Command-line client: list, chat, accept, decline, send, close, quit."""
import sys


def main(uid: str):
    # TODO: connect + client_login, start peer listener, background thread for server events
    while True:
        try:
            line = input(f"{uid}> ").strip()
        except EOFError:
            break
        if not line:
            continue
        cmd, *args = line.split(maxsplit=1)
        if cmd == "list":
            pass  # LIST
        elif cmd == "chat":
            pass  # CHAT_REQ <user>
        elif cmd == "accept":
            pass  # ACCEPT, open endpoint, reply with E_B
        elif cmd == "decline":
            pass  # DECLINE
        elif cmd == "send":
            pass  # session.send
        elif cmd == "close":
            pass  # CLOSE + END(SID)
        elif cmd == "quit":
            break
        else:
            print("commands: list chat accept decline send close quit")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "alice")
