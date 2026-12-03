#!/usr/bin/env python3
"""ovr_cli — send one JSON-line command to overseerd's unix socket."""
import socket
import sys

sock_path = sys.argv[1]
cmd = " ".join(sys.argv[2:])
try:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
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
