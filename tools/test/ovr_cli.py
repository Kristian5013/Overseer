#!/usr/bin/env python3
"""ovr_cli — send one JSON-line command to an overseerd socket.

Socket forms:
  /path/to/sock          unix domain socket
  @name                  abstract unix socket
  tcp:host:port          TCP (e.g. tcp:127.0.0.1:12345 after adb forward)
"""
import socket
import sys

sock_path = sys.argv[1]
cmd = " ".join(sys.argv[2:])
try:
    if sock_path.startswith("tcp:"):
        _, host, port = sock_path.split(":")
        s = socket.create_connection((host, int(port)), timeout=20)
    elif sock_path.startswith("@"):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(20)
        s.connect("\0" + sock_path[1:])
    else:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(20)
        s.connect(sock_path)
    f = s.makefile("rw")
    f.write(cmd + "\n")
    f.flush()
    line = f.readline()
    s.close()
except OSError:
    print("CONNECTION_FAILED")
    raise SystemExit(3)
print(line.strip() or "CONNECTION_FAILED")
