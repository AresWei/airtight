"""Small network helpers for tests/e2e_linux.sh.

  serve                      HTTP on :80 and UDP echo on :7; replies with "<local> <peer>"
  get URL [DEVICE]           print the reply body, exit 1 on any failure
  udp HOST PORT              send one datagram, exit 0 only if the echo comes back
  connect HOST PORT [DEVICE [MARK]]
                             TCP connect, optionally bound to a card and with SO_MARK (root only)
"""
import http.server
import socket
import socketserver
import sys
import threading
import urllib.request

TIMEOUT = 3


class Echo(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = f"{self.connection.getsockname()[0]} {self.client_address[0]}\n".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def serve() -> None:
    def udp_echo():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("0.0.0.0", 7))
        while True:
            data, peer = s.recvfrom(2048)
            s.sendto(data, peer)

    threading.Thread(target=udp_echo, daemon=True).start()
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    socketserver.ThreadingTCPServer(("0.0.0.0", 80), Echo).serve_forever()


def get(url: str, device: str | None = None) -> int:
    if device:  # bind to a network card, the way an app that ignores the TUN would
        host = url.split("/")[2]
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode())
        s.settimeout(TIMEOUT)
        try:
            s.connect((host, 80))
            s.sendall(f"GET / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
            print(s.recv(4096).decode().split("\r\n\r\n", 1)[1].strip())
            return 0
        except OSError:
            return 1
    try:
        with urllib.request.urlopen(url, timeout=TIMEOUT) as r:
            print(r.read().decode().strip())
        return 0
    except OSError:
        return 1


def udp(host: str, port: int) -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(TIMEOUT)
    try:
        s.sendto(b"airtight", (host, port))
        return 0 if s.recvfrom(2048)[0] == b"airtight" else 1
    except OSError:
        return 1


def connect(host: str, port: int, device: str | None = None, mark: int | None = None) -> int:
    s = socket.socket()
    if device:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode())
    if mark is not None:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
    s.settimeout(TIMEOUT)
    try:
        s.connect((host, port))
        return 0
    except OSError:
        return 1


if __name__ == "__main__":
    cmd, args = sys.argv[1], sys.argv[2:]
    if cmd == "serve":
        serve()
    elif cmd == "get":
        sys.exit(get(*args))
    elif cmd == "udp":
        sys.exit(udp(args[0], int(args[1])))
    elif cmd == "connect":
        sys.exit(connect(args[0], int(args[1]), args[2] if len(args) > 2 else None,
                         int(args[3], 0) if len(args) > 3 else None))
    else:
        sys.exit(f"unknown command {cmd}")
