#!/usr/bin/env python3
"""Leak probes for the Windows and macOS kill-switch drills (tests/e2e_windows.ps1, tests/e2e_macos.sh).

Each command exits 0 when the traffic got through and 1 when it was blocked, so a drill can say
"expect blocked" or "expect ok". Standard library only.

  tcp HOST PORT [TIMEOUT]           a TCP connection completes
  dns SERVER [TIMEOUT]              a UDP DNS query to SERVER:53 gets an answer
  stun HOST [PORT] [TIMEOUT]        a STUN binding request gets an answer (WebRTC's way to learn your IP)
  race SECONDS HOST PORT            keep starting TCP connections for SECONDS, about one every 10 ms,
                                    and print "attempts=N leaks=M"; exit 1 when M > 0
  established                       print the remote IPv4 addresses of this machine's open TCP connections
"""
import os
import random
import re
import selectors
import socket
import struct
import subprocess
import sys
import time


def tcp(host, port, timeout=3.0):
    try:
        with socket.create_connection((host, int(port)), timeout=float(timeout)):
            return True
    except OSError:
        return False


def dns(server, timeout=3.0):
    qid = random.randrange(65536)
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode() for p in "example.com".split(".")) + b"\x00"
    q += struct.pack(">HH", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(float(timeout))
        try:
            s.sendto(q, (server, 53))
            data, _ = s.recvfrom(2048)
        except OSError:
            return False
    return len(data) >= 2 and struct.unpack(">H", data[:2])[0] == qid


def stun(host, port=19302, timeout=3.0):
    tid = os.urandom(12)
    req = struct.pack(">HHI", 0x0001, 0, 0x2112A442) + tid
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(float(timeout))
        try:
            s.sendto(req, (host, int(port)))
            data, _ = s.recvfrom(2048)
        except OSError:
            return False
    return len(data) >= 20 and data[8:20] == tid


def race(seconds, host, port):
    """Many overlapping connection attempts, so a gap of a few milliseconds in the rules shows up."""
    sel = selectors.DefaultSelector()
    end = time.monotonic() + float(seconds)
    attempts = leaks = 0
    live = {}
    nxt = 0.0
    while time.monotonic() < end or live:
        now = time.monotonic()
        if now < end and now >= nxt and len(live) < 400:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setblocking(False)
            try:
                s.connect_ex((host, int(port)))
            except OSError:
                s.close()
            else:
                sel.register(s, selectors.EVENT_WRITE)
                live[s] = now + 1.5
                attempts += 1
            nxt = now + 0.01
        if not live:  # select() on Windows rejects an empty set
            time.sleep(0.005)
            continue
        for key, _ in sel.select(timeout=0.005):
            s = key.fileobj
            if s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0:
                leaks += 1
            sel.unregister(s)
            s.close()
            live.pop(s, None)
        now = time.monotonic()
        for s, deadline in list(live.items()):
            if now > deadline:
                sel.unregister(s)
                s.close()
                del live[s]
    print(f"attempts={attempts} leaks={leaks}")
    return leaks == 0


def established():
    if sys.platform == "win32":
        out = subprocess.run(["netstat", "-n", "-p", "TCP"], capture_output=True, text=True).stdout
    else:
        out = subprocess.run(["netstat", "-n", "-p", "tcp"], capture_output=True, text=True).stdout
    ips = set()
    for line in out.splitlines():
        if "ESTABLISHED" not in line:
            continue
        cols = line.split()
        remote = cols[2] if sys.platform == "win32" else cols[4]
        m = re.match(r"^(\d+\.\d+\.\d+\.\d+)[.:]\d+$", remote)
        if m and not m.group(1).startswith("127."):
            ips.add(m.group(1))
    print("\n".join(sorted(ips)))
    return True


def main(argv):
    cmd, args = argv[0], argv[1:]
    ok = {"tcp": tcp, "dns": dns, "stun": stun, "race": race, "established": established}[cmd](*args)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
