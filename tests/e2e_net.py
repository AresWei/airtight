"""Small network helpers for tests/e2e_linux.sh.

Servers (in the "internet" namespace):
  serve LOG                  HTTP on :80 and UDP echo on :7, both reply with "<local> <peer>";
                             a DNS server on :53 (UDP and TCP) that answers *.test and *.airtight-e2e.com
                             with 11.0.0.20;
                             a DoT listener on :853; STUN on :3478.
                             DNS, DoT and STUN write "<kind> <local> <peer> [<name>]" lines to LOG,
                             so the test can tell whether anything ever came from the client's address.
Clients (in the "client" namespace):
  get URL [DEVICE]           print the reply body, exit 1 on any failure
  udp HOST PORT              send one datagram, exit 0 only if the echo comes back
  connect HOST PORT [DEVICE [MARK]]
                             TCP connect, optionally bound to a card and with SO_MARK (root only)
  resolve NAME               look a name up with the system resolver, print the address
  dnsq SERVER NAME [DEVICE]  send one DNS query straight to SERVER:53, exit 0 if it is answered
  stun HOST [PORT]           STUN Binding Request, print the address the server saw (XOR-MAPPED-ADDRESS)
"""
import http.server
import os
import socket
import socketserver
import struct
import sys
import threading
import urllib.request

TIMEOUT = float(os.environ.get("E2E_TIMEOUT", "3"))
ANSWER = "11.0.0.20"
STUN_COOKIE = 0x2112A442
_log_lock = threading.Lock()
LOG = None


def log(*fields: str) -> None:
    with _log_lock, open(LOG, "a") as f:
        f.write(" ".join(fields) + "\n")


class Echo(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = f"{self.connection.getsockname()[0]} {self.client_address[0]}\n".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


# ------------------------------------------------------------------ DNS
def recv_local(s: socket.socket) -> tuple[bytes, str, tuple]:
    """Receive on a 0.0.0.0 socket, with the local address the datagram was sent to."""
    msg, anc, _, peer = s.recvmsg(2048, socket.CMSG_SPACE(12))
    local = next((socket.inet_ntoa(d[8:12]) for lvl, typ, d in anc if typ == socket.IP_PKTINFO), "?")
    return msg, local, peer


def reply_from(s: socket.socket, data: bytes, local: str, peer: tuple) -> None:
    """Answer from the address that was asked, as resolvers and WebRTC expect."""
    info = struct.pack("=i4s4s", 0, socket.inet_aton(local), b"\0" * 4)
    s.sendmsg([data], [(socket.SOL_IP, socket.IP_PKTINFO, info)], 0, peer)


def dns_qname(msg: bytes) -> tuple[str, int]:
    """The question name of a DNS message, and the offset just past the question."""
    labels, i = [], 12
    while msg[i]:
        labels.append(msg[i + 1:i + 1 + msg[i]].decode(errors="replace"))
        i += msg[i] + 1
    return ".".join(labels), i + 5


def dns_query(name: str) -> bytes:
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    return struct.pack(">HHHHHH", 0xA17, 0x0100, 1, 0, 0, 0) + q + struct.pack(">HH", 1, 1)


def dns_answer(msg: bytes) -> bytes:
    name, end = dns_qname(msg)
    if name.endswith((".test", ".airtight-e2e.com")):
        flags, an = 0x8180, 1
        answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(ANSWER)
    else:
        flags, an, answer = 0x8183, 0, b""  # NXDOMAIN
    return msg[:2] + struct.pack(">HHHHH", flags, 1, an, 0, 0) + msg[12:end] + answer


def dns_servers() -> None:
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.setsockopt(socket.SOL_IP, socket.IP_PKTINFO, 1)
    u.bind(("0.0.0.0", 53))

    def udp_loop():
        while True:
            msg, local, peer = recv_local(u)
            log("dns", local, peer[0], dns_qname(msg)[0])
            reply_from(u, dns_answer(msg), local, peer)

    class Tcp(socketserver.BaseRequestHandler):
        def handle(self):
            n = struct.unpack(">H", self.request.recv(2))[0]
            msg = self.request.recv(n)
            log("dns", self.request.getsockname()[0], self.client_address[0], dns_qname(msg)[0])
            r = dns_answer(msg)
            self.request.sendall(struct.pack(">H", len(r)) + r)

    class Dot(socketserver.BaseRequestHandler):
        def handle(self):
            log("dot", self.request.getsockname()[0], self.client_address[0])

    threading.Thread(target=udp_loop, daemon=True).start()
    for port, handler in ((53, Tcp), (853, Dot)):
        srv = socketserver.ThreadingTCPServer(("0.0.0.0", port), handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()


# ------------------------------------------------------------------ STUN
def stun_server() -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_IP, socket.IP_PKTINFO, 1)
    s.bind(("0.0.0.0", 3478))
    while True:
        msg, local, peer = recv_local(s)
        log("stun", local, peer[0])
        if len(msg) < 20 or struct.unpack(">HHI", msg[:8]) != (0x0001, 0, STUN_COOKIE):
            continue
        port = peer[1] ^ (STUN_COOKIE >> 16)
        addr = struct.unpack(">I", socket.inet_aton(peer[0]))[0] ^ STUN_COOKIE
        attr = struct.pack(">HHBBHI", 0x0020, 8, 0, 1, port, addr)
        reply_from(s, struct.pack(">HHI", 0x0101, len(attr), STUN_COOKIE) + msg[8:20] + attr, local, peer)


def stun(host: str, port: int = 3478) -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(TIMEOUT)
    tid = os.urandom(12)
    try:
        s.sendto(struct.pack(">HHI", 0x0001, 0, STUN_COOKIE) + tid, (host, port))
        msg = s.recv(2048)
    except OSError:
        return 1
    i = 20
    while i + 4 <= len(msg):
        typ, n = struct.unpack(">HH", msg[i:i + 4])
        if typ == 0x0020:
            addr = struct.unpack(">I", msg[i + 8:i + 12])[0] ^ STUN_COOKIE
            print(socket.inet_ntoa(struct.pack(">I", addr)))
            return 0
        i += 4 + n + (-n % 4)
    return 1


# ------------------------------------------------------------------ server entry
def serve(logfile: str) -> None:
    global LOG
    LOG = logfile
    open(LOG, "a").close()

    def udp_echo():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("0.0.0.0", 7))
        while True:
            data, peer = s.recvfrom(2048)
            s.sendto(data, peer)

    socketserver.ThreadingTCPServer.allow_reuse_address = True
    for fn in (udp_echo, stun_server):
        threading.Thread(target=fn, daemon=True).start()
    dns_servers()
    socketserver.ThreadingTCPServer(("0.0.0.0", 80), Echo).serve_forever()


# ------------------------------------------------------------------ clients
def bound(kind: int, device: str | None) -> socket.socket:
    s = socket.socket(socket.AF_INET, kind)
    if device:  # bind to a network card, the way an app that ignores the TUN would
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode())
    s.settimeout(TIMEOUT)
    return s


def get(url: str, device: str | None = None) -> int:
    if device:
        host = url.split("/")[2]
        s = bound(socket.SOCK_STREAM, device)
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
    s = bound(socket.SOCK_DGRAM, None)
    try:
        s.sendto(b"airtight", (host, port))
        return 0 if s.recvfrom(2048)[0] == b"airtight" else 1
    except OSError:
        return 1


def connect(host: str, port: int, device: str | None = None, mark: int | None = None) -> int:
    s = bound(socket.SOCK_STREAM, device)
    if mark is not None:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
    try:
        s.connect((host, port))
        return 0
    except OSError:
        return 1


def resolve(name: str) -> int:
    socket.setdefaulttimeout(TIMEOUT)
    try:
        print(socket.getaddrinfo(name, 80, socket.AF_INET, socket.SOCK_STREAM)[0][4][0])
        return 0
    except OSError:
        return 1


def dnsq(server: str, name: str, device: str | None = None) -> int:
    s = bound(socket.SOCK_DGRAM, device)
    try:
        s.sendto(dns_query(name), (server, 53))
        s.recv(2048)
        return 0
    except OSError:
        return 1


if __name__ == "__main__":
    cmd, args = sys.argv[1], sys.argv[2:]
    if cmd == "serve":
        serve(args[0])
    elif cmd == "get":
        sys.exit(get(*args))
    elif cmd == "udp":
        sys.exit(udp(args[0], int(args[1])))
    elif cmd == "connect":
        sys.exit(connect(args[0], int(args[1]), args[2] if len(args) > 2 else None,
                         int(args[3], 0) if len(args) > 3 else None))
    elif cmd == "resolve":
        sys.exit(resolve(args[0]))
    elif cmd == "dnsq":
        sys.exit(dnsq(*args))
    elif cmd == "stun":
        sys.exit(stun(args[0], int(args[1]) if len(args) > 1 else 3478))
    else:
        sys.exit(f"unknown command {cmd}")
