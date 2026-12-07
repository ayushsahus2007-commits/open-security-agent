"""Measure full TLS 1.3 handshakes on a private loopback port with a single local OpenSSL."""
import json
import math
import re
import os
import selectors
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from open_security_agent.crypto_evidence import inspect_handshake

GROUPS = ("X25519", "X25519MLKEM768")
ROUNDS = 20


def command(directory, *args, data=None):
    return subprocess.run(["openssl", *args], cwd=directory, input=data, capture_output=True,
                          timeout=10, check=True).stdout.decode("ascii", errors="replace")


def sample(directory, group, endpoint):
    start = time.perf_counter_ns()
    output = command(directory, "s_client", "-connect", endpoint, "-tls1_3", "-groups", group,
                     "-servername", "localhost", "-verify_hostname", "localhost", "-verify_return_error",
                     "-CAfile", "cert.pem", "-no_ticket", data=b"")
    elapsed = (time.perf_counter_ns() - start) / 1e6
    counts = re.search(r"SSL handshake has read (\d+) bytes and written (\d+) bytes", output)
    agreed = re.search(r"^(?:Negotiated TLS1.3 group|Server Temp Key|Peer Temp Key): ([^,\s]+)", output, re.M)
    if not counts or not agreed or agreed[1].upper() != group.upper() or "Verify return code: 0 (ok)" not in output:
        raise ValueError(f"Could not confirm verified handshake and negotiated group for {group}")
    normalized = inspect_handshake("openssl-sclient", output.encode("ascii", errors="replace"))
    if normalized["negotiated_key_exchange"] != group or normalized["pqc_key_exchange_verified"] != (group == "X25519MLKEM768"):
        raise ValueError(f"Evidence parser disagrees with the negotiated group for {group}")
    return elapsed, int(counts[1]), int(counts[2])


def benchmark():
    with tempfile.TemporaryDirectory() as work:
        directory = Path(work)
        version = command(directory, "version").strip()
        command(directory, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                "-noenc", "-keyout", "key.pem", "-out", "cert.pem", "-days", "1", "-subj", "/CN=localhost",
                "-addext", "subjectAltName=DNS:localhost")
        server = subprocess.Popen(["openssl", "s_server", "-accept", "127.0.0.1:0", "-tls1_3",
                                   "-cert", "cert.pem", "-key", "key.pem", "-groups", ":".join(GROUPS),
                                   "-num_tickets", "0", "-www"], cwd=directory,
                                  stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        try:
            with selectors.DefaultSelector() as ready:
                ready.register(server.stdout, selectors.EVENT_READ)
                banner = b""
                while b"ACCEPT " not in banner or not banner.endswith(b"\n"):
                    if len(banner) > 4096 or not ready.select(timeout=5):
                        raise RuntimeError("Timed out waiting for the local TLS server")
                    chunk = os.read(server.stdout.fileno(), 4096)
                    if not chunk:
                        raise RuntimeError("OpenSSL could not start the TLS 1.3 server with both named groups")
                    banner += chunk
            match = re.search(rb"^ACCEPT (127\.0\.0\.1:[0-9]+)$", banner, re.M)
            if not match:
                raise RuntimeError("Could not confirm the local TLS server endpoint")
            endpoint = match[1].decode("ascii")
            runs = {group: [] for group in GROUPS}
            for index in range(ROUNDS + 1):
                for group in (GROUPS if index % 2 == 0 else reversed(GROUPS)):
                    observation = sample(directory, group, endpoint)
                    if index:
                        runs[group].append(observation)
        finally:
            server.kill()
            server.wait()
            server.stdout.close()
    result = {}
    for group, observations in runs.items():
        times, reads, writes = zip(*observations)
        result[group] = {"samples": len(times), "median_process_ms": round(statistics.median(times), 3),
                         "p95_process_ms": round(sorted(times)[math.ceil(.95 * len(times)) - 1], 3),
                         "median_handshake_bytes_read": statistics.median(reads),
                         "median_handshake_bytes_written": statistics.median(writes)}
    return {"openssl": version, "profile": "TLS 1.3, full handshake, ephemeral ECDSA P-256 certificate, IPv4 loopback",
            "timing": "Client process start through exit, including local certificate verification",
            "groups": result}


if __name__ == "__main__":
    print(json.dumps(benchmark(), indent=2))
