import argparse
import csv
import datetime
import os
import socket
import ssl
import time
from pathlib import Path

SERVER = "192.168.10.20"
PORT = 8443

parser = argparse.ArgumentParser()
parser.add_argument("scenario", choices=["normal", "periodic"])
args = parser.parse_args()

intervals = [1, 4, 2, 6, 3, 5, 1, 7] if args.scenario == "normal" else [5] * 8
context = ssl._create_unverified_context()
output = Path.home() / "tlsguard" / "results" / f"{args.scenario}_endpoint.csv"

with output.open("w", newline="") as f:
    writer = csv.writer(f)
    writer.writerow(["timestamp_utc", "pid", "process", "src_ip", "src_port", "dst_ip", "dst_port", "scenario", "response"])
    for index, delay in enumerate(intervals):
        if index:
            time.sleep(delay)
        timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")
        raw = socket.create_connection((SERVER, PORT), timeout=5)
        src_ip, src_port = raw.getsockname()
        with context.wrap_socket(raw, server_hostname=SERVER) as conn:
            request = f"GET / HTTP/1.1\r\nHost: {SERVER}\r\nConnection: close\r\n\r\n".encode()
            conn.sendall(request)
            data = conn.recv(4096).decode(errors="replace")
        status = data.splitlines()[0] if data else "NO_RESPONSE"
        writer.writerow([timestamp, os.getpid(), Path(__file__).name, src_ip, src_port, SERVER, PORT, args.scenario, status])
        f.flush()
