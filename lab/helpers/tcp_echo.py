#!/usr/bin/env python3
"""Minimal TCP echo server for the pathwhy lab.

Usage: tcp_echo.py ADDR PORT MARKER TOKEN

MARKER and TOKEN are not used by the server logic; they exist only so the
lab's cleanup can verify process ownership by inspecting argv (see
lab/lib/common.sh). Binds ADDR:PORT, echoes bytes back, one thread per client.
Run with -I-style isolation is unnecessary here: this is lab code, not
untrusted input.
"""
import socket
import sys
import threading


def handle(conn):
    with conn:
        while True:
            data = conn.recv(4096)
            if not data:
                return
            conn.sendall(data)


def main():
    if len(sys.argv) < 3:
        print("usage: tcp_echo.py ADDR PORT [MARKER TOKEN]", file=sys.stderr)
        return 2
    addr, port = sys.argv[1], int(sys.argv[2])
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((addr, port))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    sys.exit(main() or 0)
