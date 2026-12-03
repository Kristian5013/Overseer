#!/usr/bin/env python3
"""ovr_cli_tcp — same JSON-line protocol as ovr_cli.py, over TCP
(for `adb forward tcp:PORT localfilesystem:<sock>`, or overseerd --tcp)."""
import socket
import sys

addr = sys.argv[1]
host, port = addr.split(":")
cmd = " ".join(sys.argv[2:])
try:
    s = socket.create_connection((host, int(port)), timeout=5)
except OSError as e:
    print("CONNECTION_FAILED:", e)
    raise SystemExit(3)
try:
    f = s.makefile("rw")
    f.write(cmd + "\n")
    f.flush()
    line = f.readline().strip()
except OSError as e:
    print("IO_FAILED:", e)
    s.close()
    raise SystemExit(3)
s.close()
if not line:
    print("NO_RESPONSE (connection closed)")
    raise SystemExit(4)
print(line)
