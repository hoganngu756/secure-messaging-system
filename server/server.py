"""Server: listener + one thread per client. Never relays chat."""
import socket
import threading

import config
from .state import StateTable


def handle_client(conn, table: StateTable):
    try:
        # TODO: server_login -> loop on records (LIST, CHAT_REQ, ACCEPT, DECLINE, END)
        pass
    except Exception:
        pass  # one handler's failure must not stop others
    finally:
        conn.close()


def main():
    table = StateTable()
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(config.SERVER_ADDR)
    srv.listen(64)
    print("server listening on", config.SERVER_ADDR)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle_client, args=(conn, table), daemon=True).start()


if __name__ == "__main__":
    main()
