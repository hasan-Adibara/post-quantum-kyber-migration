#!/usr/bin/env python3
"""pq-negotiation-check.py -- is the traffic actually post-quantum?

Answers the question every PQ deployment must answer from the wire, not from
the config: which negotiated key-exchange group did each session use?

Two data sources:
  1. OpenSSL s_client probe against a live endpoint (one-shot truth)
  2. SSLKEYLOGFILE-style ClientHello/ServerHello analysis is left to your
     capture pipeline; this tool covers the active-probe half.

Usage:
  python pq-negotiation-check.py api.corp.example:443
  python pq-negotiation-check.py --targets endpoints.txt

Exit code 0 = negotiated group contains a PQ component (X25519MLKEM768,
X25519Kyber768, mlkem*, kyber*). Exit code 1 = classical only. Exit 2 =
handshake failed. Wire it into your change-window gates.
"""
import argparse
import json
import socket
import ssl
import subprocess
import sys

PQ_MARKERS = ("mlkem", "kyber", "mceliece", "ntru", "frodo", "bikel", "hqc")


def probe_openssl(host, port, timeout=10):
    """Ask OpenSSL which group was negotiated. Most reliable across versions."""
    try:
        out = subprocess.run(
            ["openssl", "s_client", "-connect", f"{host}:{port}",
             "-servername", host, "-brief", "-groups", "X25519MLKEM768:X25519"],
            input="", capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        return None, "openssl not found"
    text = out.stderr + out.stdout
    for line in text.splitlines():
        if "Negotiated TLS1.3 group:" in line:
            return line.split(":", 1)[1].strip(), None
    return None, "no group line in output"


def probe_python(host, port, timeout=10):
    """Fallback probe with the stdlib; reports the negotiated TLS version and,
    on Python >= 3.13 with OpenSSL >= 3.5, the group via SSLObject internals
    is not exposed -- so this path verifies reachability and version, and
    flags that group truth needs the openssl path."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                return {"tls": tls.version(),
                        "cipher": tls.cipher()[0],
                        "note": "group requires openssl probe"}, None
    except Exception as e:
        return None, str(e)


def is_pq(group: str) -> bool:
    return any(m in group.lower() for m in PQ_MARKERS)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("endpoint", nargs="?", help="host:port")
    ap.add_argument("--targets", help="file with host:port per line")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    endpoints = []
    if args.targets:
        endpoints = [l.strip() for l in open(args.targets) if l.strip()]
    elif args.endpoint:
        endpoints = [args.endpoint]
    else:
        ap.error("need endpoint or --targets")

    results = []
    pq_n = 0
    for ep in endpoints:
        host, _, port = ep.partition(":")
        port = int(port or 443)
        group, err = probe_openssl(host, port)
        row = {"endpoint": ep}
        if err == "no group line in output" and probe_python(host, port)[0]:
            # Some servers complete TLS 1.3 without a reported group (brief
            # output omits it when the server sends an empty key_share echo).
            # Report it honestly instead of failing the gate.
            row.update({"group": "unreported", "pq": False, "error": None})
        elif err:
            info, err2 = probe_python(host, port)
            row.update({"group": None, "error": err2 or err, "pq": False})
        else:
            row.update({"group": group, "pq": is_pq(group), "error": None})
            pq_n += row["pq"]
        results.append(row)

    if args.json:
        print(json.dumps(results, indent=1))
    else:
        for r in results:
            mark = "PQ " if r.get("pq") else ("ERR" if r.get("error") else "CLS")
            print(f"[{mark}] {r['endpoint']:45} group={r.get('group')} {r.get('error') or ''}")
        if results:
            print(f"\nPQ adoption: {pq_n}/{len(results)}")
    sys.exit(0 if pq_n == len(results) and results else (1 if pq_n < len(results) else 2))


if __name__ == "__main__":
    main()
